"""Policy Security Assistant — Generate Lambda adapter.

Thin adapter between API Gateway and the GeneratePolicy AgentCore Runtime.
The actual generation (system prompt, Bedrock call, code-fence stripping,
IAM Access Analyzer validation) lives in the agent — see
`backend/agents/generate_policy/main.py`.

Responsibilities of this adapter (kept from the original Lambda):
- CloudFront origin verification (`x-origin-verify` header)
- Input size limits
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

MAX_HISTORY_MESSAGES = 20  # cap conversation length

# Input size limits (bytes)
MAX_DESCRIPTION_SIZE = 5_000       # Policy description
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
    secret = _get_origin_secret()
    if not secret:
        return True
    headers = event.get("headers", {}) or {}
    return headers.get(ORIGIN_HEADER) == secret


def _to_strands_messages(history):
    """Translate frontend `[{role, content: "str"}]` to Strands message format."""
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
        description = body.get("description", "")
        lang = body.get("lang", "en")
        history = body.get("messages", [])

        if len(description) > MAX_DESCRIPTION_SIZE:
            return _response(400, {"error": f"Description exceeds {MAX_DESCRIPTION_SIZE} bytes."})

        if not description or not description.strip():
            return _response(400, {"error": "Description is required."})

        # Build the agent payload
        agent_payload = {
            "description": description,
            "lang": lang,
            "messages": _to_strands_messages(history),
        }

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

        duration_ms = int((time.time() - start_time) * 1000)
        raw_text = agent_result.get("raw_assistant", "")

        _write_audit(
            request_id,
            description,
            lang,
            raw_text,
            duration_ms,
            agent_result.get("safe", False),
        )

        logger.info(
            "Policy generated",
            extra={
                "request_id": request_id,
                "lang": lang,
                "duration_ms": duration_ms,
                "safe": agent_result.get("safe"),
            },
        )

        # Pass through the agent response (safe/policy/explanation/aa_findings or
        # safe=false/message), adding request_id. raw_assistant is preserved for
        # the frontend's debug view.
        return _response(200, {**agent_result, "request_id": request_id})

    except KeyError as e:
        logger.error("Missing key: %s", str(e))
        return _response(400, {"error": f"Missing key: {str(e)}"})
    except Exception:
        logger.exception("Unexpected error")
        return _response(500, {"error": "An internal error occurred."})


def _write_audit(request_id, description, lang, response_text, duration_ms, safe):
    try:
        table.put_item(
            Item={
                "request_id": request_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": "generate",
                "description": description[:10000],
                "language": lang,
                "response": response_text[:10000],
                "duration_ms": duration_ms,
                "safe": safe,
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
            "Access-Control-Allow-Headers": "Content-Type,X-Api-Key",
        },
        "body": json.dumps(body),
    }
