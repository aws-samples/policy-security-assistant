"""Policy Security Assistant — Analyze Lambda adapter.

Thin adapter between API Gateway and the AnalyzePolicy AgentCore Runtime.
The actual analysis (system prompt, Bedrock call, IAM Access Analyzer
validation) lives in the agent — see `backend/agents/analyze_policy/main.py`.

Responsibilities of this adapter (kept from the original Lambda):
- CloudFront origin verification (`x-origin-verify` header)
- Input size limits
- JSON validation on first turn
- Translation between the frontend message format
  ({role, content: "string"}) and the Strands format the agent expects
  ({role, content: [{text: "..."}]})
- DynamoDB audit logging (best effort)
- CORS response headers
"""

import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

agentcore = boto3.client(
    "bedrock-agentcore",
    region_name=os.environ.get("AGENT_REGION", os.environ["AWS_REGION"]),
)
dynamodb = boto3.resource("dynamodb")
table = dynamodb.Table(os.environ["AUDIT_TABLE_NAME"])

AGENT_RUNTIME_ARN = os.environ["AGENT_RUNTIME_ARN"]

MAX_HISTORY_MESSAGES = 20

# Input size limits (bytes)
MAX_POLICY_SIZE = 50_000       # IAM policy JSON
MAX_MESSAGE_SIZE = 2_000       # Follow-up chat message
MAX_HISTORY_MESSAGE_SIZE = 10_000  # Per-message cap in conversation history

ORIGIN_HEADER = os.environ.get("ORIGIN_VERIFY_HEADER", "")

# Origin verification secret resolution.
# In production the secret is stored in Secrets Manager and read at runtime
# (ORIGIN_VERIFY_SECRET_ARN) — the value is never baked into the Lambda
# environment. ORIGIN_VERIFY_SECRET is an inline fallback for local dev/tests.
ORIGIN_SECRET_ARN = os.environ.get("ORIGIN_VERIFY_SECRET_ARN", "")
ORIGIN_SECRET_INLINE = os.environ.get("ORIGIN_VERIFY_SECRET", "")

_secrets_client = None
_cached_origin_secret = None


def _get_origin_secret():
    """Resolve the origin secret, caching it across warm invocations.

    Order: inline env var (local dev/tests) → Secrets Manager (production) → "".
    An empty result disables origin verification (local dev).
    """
    global _cached_origin_secret, _secrets_client
    if _cached_origin_secret is not None:
        return _cached_origin_secret
    if ORIGIN_SECRET_INLINE:
        _cached_origin_secret = ORIGIN_SECRET_INLINE
        return _cached_origin_secret
    if ORIGIN_SECRET_ARN:
        try:
            if _secrets_client is None:
                _secrets_client = boto3.client(
                    "secretsmanager",
                    region_name=os.environ.get("AWS_REGION"),
                )
            resp = _secrets_client.get_secret_value(SecretId=ORIGIN_SECRET_ARN)
            _cached_origin_secret = resp.get("SecretString", "")
        except Exception:
            logger.exception("Failed to read origin secret from Secrets Manager")
            _cached_origin_secret = ""
        return _cached_origin_secret
    _cached_origin_secret = ""
    return _cached_origin_secret


def _verify_origin(event):
    """Verify the request came through CloudFront via the secret header."""
    secret = _get_origin_secret()
    if not secret:
        return True  # skip verification if not configured (local dev)
    headers = event.get("headers", {}) or {}
    return headers.get(ORIGIN_HEADER) == secret


def _to_strands_messages(history):
    """Translate frontend `[{role, content: "str"}]` to Strands message format.

    Strands expects content as a list of content blocks: `[{"text": "..."}]`.
    Drops invalid roles and caps each message to MAX_HISTORY_MESSAGE_SIZE.
    """
    out = []
    for msg in history[-MAX_HISTORY_MESSAGES:]:
        role = msg.get("role")
        content = msg.get("content", "")
        if role in ("user", "assistant") and content:
            text = content[:MAX_HISTORY_MESSAGE_SIZE]
            out.append({"role": role, "content": [{"text": text}]})
    return out


def lambda_handler(event, context):
    request_id = str(uuid.uuid4())
    start_time = time.time()

    if not _verify_origin(event):
        return _response(403, {"error": "Forbidden"})

    try:
        body = json.loads(event.get("body", "{}"))
        policy_text = body.get("policy", "")
        user_text = body.get("message", "")  # follow-up message
        lang = body.get("lang", "en")
        history = body.get("messages", [])  # previous conversation turns

        # Enforce input size limits (defense in depth — agent also validates)
        if len(policy_text) > MAX_POLICY_SIZE:
            return _response(400, {"error": f"Policy exceeds {MAX_POLICY_SIZE} bytes."})
        if len(user_text) > MAX_MESSAGE_SIZE:
            return _response(400, {"error": f"Message exceeds {MAX_MESSAGE_SIZE} bytes."})

        # First turn requires a policy
        if not history and (not policy_text or not policy_text.strip()):
            return _response(400, {"error": "Policy text is required."})

        # Follow-up turns require a message
        if history and not user_text.strip():
            return _response(400, {"error": "Message is required."})

        # Validate JSON early on first turn so we don't pay for the agent call
        if not history and policy_text:
            try:
                json.loads(policy_text)
            except json.JSONDecodeError:
                return _response(400, {"error": "Invalid JSON in policy."})

        # Build the agent payload
        agent_payload = {
            "policy": policy_text,
            "message": user_text,
            "lang": lang,
            "messages": _to_strands_messages(history),
        }

        # Invoke the AgentCore Runtime
        response = agentcore.invoke_agent_runtime(
            agentRuntimeArn=AGENT_RUNTIME_ARN,
            contentType="application/json",
            accept="application/json",
            payload=json.dumps(agent_payload).encode("utf-8"),
        )

        body_bytes = response["response"].read()
        try:
            agent_result = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            logger.exception("Failed to parse agent response")
            return _response(502, {"error": "Invalid response from agent."})

        # The agent may surface a structured error (e.g., invalid JSON)
        if agent_result.get("error"):
            return _response(400, {"error": agent_result["error"]})

        analysis = agent_result.get("message", "")
        aa_findings = agent_result.get("aa_findings", [])
        aa_validated = agent_result.get("aa_validated", False)
        duration_ms = int((time.time() - start_time) * 1000)

        _write_audit(request_id, policy_text or user_text, lang, analysis, duration_ms)

        logger.info(
            "Policy analyzed",
            extra={"request_id": request_id, "lang": lang, "duration_ms": duration_ms},
        )

        return _response(200, {
            "message": analysis,
            "request_id": request_id,
            "aa_findings": aa_findings,
            "aa_validated": aa_validated,
        })

    except KeyError as e:
        logger.error("Missing key: %s", str(e))
        return _response(400, {"error": f"Missing key: {str(e)}"})
    except Exception:
        logger.exception("Unexpected error")
        return _response(500, {"error": "An internal error occurred."})


def _write_audit(request_id, policy, lang, analysis, duration_ms):
    try:
        table.put_item(
            Item={
                "request_id": request_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "policy": policy[:10000],
                "language": lang,
                "analysis": analysis[:10000],
                "duration_ms": duration_ms,
            }
        )
    except Exception:
        logger.exception("Failed to write audit record")


def _response(status_code, body):
    allowed_origin = os.environ.get("ALLOWED_ORIGIN", "*")
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": allowed_origin,
            "Access-Control-Allow-Headers": "Content-Type",
        },
        "body": json.dumps(body),
    }
