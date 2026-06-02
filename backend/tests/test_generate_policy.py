"""Tests for the generate_policy Lambda adapter."""

import json

from tests.helpers import load_lambda, make_event


SAFE_AGENT_RESPONSE = {
    "safe": True,
    "policy": {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ReadOrders",
            "Effect": "Allow",
            "Action": ["dynamodb:GetItem"],
            "Resource": "arn:aws:dynamodb:us-east-1:123456789012:table/orders",
        }],
    },
    "explanation": "Allows reading from the orders table.",
    "aa_findings": [],
    "raw_assistant": "{\"safe\": true, \"policy\": {...}}",
}

UNSAFE_AGENT_RESPONSE = {
    "safe": False,
    "message": "Your request is too broad.",
    "raw_assistant": "{\"safe\": false, \"message\": \"...\"}",
}


# ── Happy paths ──────────────────────────────────────────────────────────────

def test_safe_response_passthrough():
    mod, mock_ac, _ = load_lambda("generate_policy", agent_payload=SAFE_AGENT_RESPONSE)
    result = mod.lambda_handler(make_event({"description": "Read DynamoDB", "lang": "en"}), None)

    assert result["statusCode"] == 200
    body = json.loads(result["body"])
    assert body["safe"] is True
    assert body["policy"]["Version"] == "2012-10-17"
    assert "request_id" in body
    assert body["aa_findings"] == []
    assert mock_ac.invoke_agent_runtime.call_count == 1


def test_unsafe_response_passthrough():
    mod, _, _ = load_lambda("generate_policy", agent_payload=UNSAFE_AGENT_RESPONSE)
    result = mod.lambda_handler(make_event({"description": "full admin", "lang": "en"}), None)

    assert result["statusCode"] == 200
    body = json.loads(result["body"])
    assert body["safe"] is False
    assert body["message"] == "Your request is too broad."


def test_payload_to_agent_includes_description_and_lang():
    mod, mock_ac, _ = load_lambda("generate_policy", agent_payload=SAFE_AGENT_RESPONSE)

    mod.lambda_handler(make_event({"description": "Read S3", "lang": "pt"}), None)

    sent = json.loads(mock_ac.invoke_agent_runtime.call_args.kwargs["payload"].decode())
    assert sent["description"] == "Read S3"
    assert sent["lang"] == "pt"
    assert sent["messages"] == []


# ── Validation failures ──────────────────────────────────────────────────────

def test_rejects_empty_description():
    mod, mock_ac, _ = load_lambda("generate_policy")
    result = mod.lambda_handler(make_event({"description": "", "lang": "en"}), None)
    assert result["statusCode"] == 400
    assert mock_ac.invoke_agent_runtime.call_count == 0


def test_rejects_oversized_description():
    mod, mock_ac, _ = load_lambda("generate_policy")
    result = mod.lambda_handler(make_event({"description": "x" * 6000, "lang": "en"}), None)
    assert result["statusCode"] == 400
    assert mock_ac.invoke_agent_runtime.call_count == 0


# ── Multi-turn ───────────────────────────────────────────────────────────────

def test_multiturn_translates_history_to_strands_format():
    mod, mock_ac, _ = load_lambda("generate_policy", agent_payload=SAFE_AGENT_RESPONSE)

    event = make_event({
        "description": "also restrict to us-east-1",
        "lang": "en",
        "messages": [
            {"role": "user", "content": "Read DynamoDB orders"},
            {"role": "assistant", "content": "Here is a policy"},
        ],
    })
    mod.lambda_handler(event, None)

    sent = json.loads(mock_ac.invoke_agent_runtime.call_args.kwargs["payload"].decode())
    assert sent["messages"] == [
        {"role": "user", "content": [{"text": "Read DynamoDB orders"}]},
        {"role": "assistant", "content": [{"text": "Here is a policy"}]},
    ]


# ── Origin verification ──────────────────────────────────────────────────────

def test_origin_verification_rejects_missing_header(monkeypatch):
    monkeypatch.setenv("ORIGIN_VERIFY_HEADER", "x-origin-verify")
    monkeypatch.setenv("ORIGIN_VERIFY_SECRET", "secret123")
    mod, mock_ac, _ = load_lambda("generate_policy")

    result = mod.lambda_handler(make_event({"description": "Read S3"}), None)
    assert result["statusCode"] == 403
    assert mock_ac.invoke_agent_runtime.call_count == 0


# ── CORS ─────────────────────────────────────────────────────────────────────

def test_cors_headers():
    mod, _, _ = load_lambda("generate_policy")
    result = mod.lambda_handler(make_event({"description": "", "lang": "en"}), None)
    assert result["headers"]["Access-Control-Allow-Origin"] == "*"
    assert result["headers"]["Access-Control-Allow-Headers"] == "Content-Type"
