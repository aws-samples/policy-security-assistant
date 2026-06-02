"""Tests for the analyze_policy Lambda adapter.

The adapter now invokes the AgentCore Runtime instead of calling Bedrock and
IAM Access Analyzer directly. Tests verify the adapter forwards the right
payload and surfaces the agent's response correctly.
"""

import json

from tests.conftest import SAMPLE_POLICY
from tests.helpers import load_lambda, make_event


# ── Happy paths ──────────────────────────────────────────────────────────────

def test_first_turn_returns_200_and_forwards_findings():
    agent_payload = {
        "message": "## Compliance Score\n**3/10** — wildcard action",
        "aa_findings": [{"type": "SECURITY_WARNING", "issueCode": "WILDCARD"}],
    }
    mod, mock_ac, _ = load_lambda("analyze_policy", agent_payload=agent_payload)

    result = mod.lambda_handler(make_event({"policy": SAMPLE_POLICY, "lang": "en"}), None)

    assert result["statusCode"] == 200
    body = json.loads(result["body"])
    assert "**3/10**" in body["message"]
    assert body["aa_findings"][0]["type"] == "SECURITY_WARNING"
    assert "request_id" in body
    assert mock_ac.invoke_agent_runtime.call_count == 1


def test_first_turn_payload_to_agent_includes_policy_and_lang():
    mod, mock_ac, _ = load_lambda("analyze_policy", agent_payload={"message": "ok", "aa_findings": []})

    mod.lambda_handler(make_event({"policy": SAMPLE_POLICY, "lang": "es"}), None)

    call = mock_ac.invoke_agent_runtime.call_args
    sent = json.loads(call.kwargs["payload"].decode())
    assert sent["policy"] == SAMPLE_POLICY
    assert sent["lang"] == "es"
    assert sent["messages"] == []  # first turn has no history


# ── Validation failures (short-circuit before invoking the agent) ────────────

def test_rejects_empty_policy():
    mod, mock_ac, _ = load_lambda("analyze_policy")
    result = mod.lambda_handler(make_event({"policy": "", "lang": "en"}), None)
    assert result["statusCode"] == 400
    assert mock_ac.invoke_agent_runtime.call_count == 0


def test_rejects_invalid_json():
    mod, mock_ac, _ = load_lambda("analyze_policy")
    result = mod.lambda_handler(make_event({"policy": "not json {{{", "lang": "en"}), None)
    assert result["statusCode"] == 400
    assert "Invalid JSON" in json.loads(result["body"])["error"]
    assert mock_ac.invoke_agent_runtime.call_count == 0


def test_rejects_oversized_policy():
    mod, mock_ac, _ = load_lambda("analyze_policy")
    huge = json.dumps({"x": "a" * 60_000})
    result = mod.lambda_handler(make_event({"policy": huge, "lang": "en"}), None)
    assert result["statusCode"] == 400
    assert mock_ac.invoke_agent_runtime.call_count == 0


def test_followup_requires_message():
    mod, mock_ac, _ = load_lambda("analyze_policy")
    event = make_event({
        "policy": SAMPLE_POLICY, "message": "", "lang": "en",
        "messages": [{"role": "user", "content": "analyze this"}],
    })
    result = mod.lambda_handler(event, None)
    assert result["statusCode"] == 400
    assert mock_ac.invoke_agent_runtime.call_count == 0


# ── Multi-turn ───────────────────────────────────────────────────────────────

def test_followup_translates_history_to_strands_format():
    mod, mock_ac, _ = load_lambda("analyze_policy", agent_payload={"message": "Fixed", "aa_findings": []})

    event = make_event({
        "policy": SAMPLE_POLICY, "message": "fix issue #1", "lang": "en",
        "messages": [
            {"role": "user", "content": "Analyze this policy"},
            {"role": "assistant", "content": "## Score 3/10"},
        ],
    })
    result = mod.lambda_handler(event, None)
    assert result["statusCode"] == 200

    sent = json.loads(mock_ac.invoke_agent_runtime.call_args.kwargs["payload"].decode())
    assert sent["message"] == "fix issue #1"
    # History translated to Strands format
    assert sent["messages"] == [
        {"role": "user", "content": [{"text": "Analyze this policy"}]},
        {"role": "assistant", "content": [{"text": "## Score 3/10"}]},
    ]


def test_followup_passes_through_revalidated_findings():
    """When a follow-up re-validates an updated policy, the adapter surfaces
    aa_validated and the fresh findings to the frontend."""
    agent_payload = {
        "message": "Updated policy, score 8/10",
        "aa_findings": [{"type": "SUGGESTION", "issueCode": "EMPTY_ARRAY_ACTION"}],
        "aa_validated": True,
    }
    mod, mock_ac, _ = load_lambda("analyze_policy", agent_payload=agent_payload)

    event = make_event({
        "policy": SAMPLE_POLICY, "message": "fix issue #1", "lang": "en",
        "messages": [
            {"role": "user", "content": "Analyze this policy"},
            {"role": "assistant", "content": "## Score 3/10"},
        ],
    })
    result = mod.lambda_handler(event, None)

    assert result["statusCode"] == 200
    body = json.loads(result["body"])
    assert body["aa_validated"] is True
    assert body["aa_findings"][0]["issueCode"] == "EMPTY_ARRAY_ACTION"


def test_followup_question_reports_aa_not_validated():
    """A plain follow-up question (agent returns aa_validated False) surfaces
    aa_validated=False so the UI hides the findings panel."""
    agent_payload = {"message": "It is risky because...", "aa_findings": [], "aa_validated": False}
    mod, mock_ac, _ = load_lambda("analyze_policy", agent_payload=agent_payload)

    event = make_event({
        "policy": SAMPLE_POLICY, "message": "why is it risky?", "lang": "en",
        "messages": [
            {"role": "user", "content": "Analyze this policy"},
            {"role": "assistant", "content": "## Score 3/10"},
        ],
    })
    result = mod.lambda_handler(event, None)

    assert result["statusCode"] == 200
    body = json.loads(result["body"])
    assert body["aa_validated"] is False
    assert body["aa_findings"] == []


def test_history_caps_per_message_size():
    mod, mock_ac, _ = load_lambda("analyze_policy", agent_payload={"message": "ok", "aa_findings": []})

    huge = "x" * 50_000
    event = make_event({
        "policy": SAMPLE_POLICY, "message": "next", "lang": "en",
        "messages": [{"role": "user", "content": huge}],
    })
    mod.lambda_handler(event, None)

    sent = json.loads(mock_ac.invoke_agent_runtime.call_args.kwargs["payload"].decode())
    # Each message is truncated to MAX_HISTORY_MESSAGE_SIZE (10_000)
    assert len(sent["messages"][0]["content"][0]["text"]) == 10_000


# ── Origin verification ──────────────────────────────────────────────────────

def test_origin_verification_rejects_missing_header(monkeypatch):
    monkeypatch.setenv("ORIGIN_VERIFY_HEADER", "x-origin-verify")
    monkeypatch.setenv("ORIGIN_VERIFY_SECRET", "secret123")
    mod, mock_ac, _ = load_lambda("analyze_policy")

    result = mod.lambda_handler(make_event({"policy": SAMPLE_POLICY}), None)
    assert result["statusCode"] == 403
    assert mock_ac.invoke_agent_runtime.call_count == 0


def test_origin_verification_accepts_valid_header(monkeypatch):
    monkeypatch.setenv("ORIGIN_VERIFY_HEADER", "x-origin-verify")
    monkeypatch.setenv("ORIGIN_VERIFY_SECRET", "secret123")
    mod, mock_ac, _ = load_lambda("analyze_policy", agent_payload={"message": "ok", "aa_findings": []})

    result = mod.lambda_handler(
        make_event({"policy": SAMPLE_POLICY}, headers={"x-origin-verify": "secret123"}),
        None,
    )
    assert result["statusCode"] == 200
    assert mock_ac.invoke_agent_runtime.call_count == 1


# ── Agent error passthrough ──────────────────────────────────────────────────

def test_agent_error_field_returns_400():
    mod, _, _ = load_lambda(
        "analyze_policy",
        agent_payload={"error": "Invalid JSON in policy: ..."},
    )
    result = mod.lambda_handler(make_event({"policy": SAMPLE_POLICY}), None)
    assert result["statusCode"] == 400
    assert "Invalid JSON" in json.loads(result["body"])["error"]


# ── CORS ─────────────────────────────────────────────────────────────────────

def test_cors_headers_on_error():
    mod, _, _ = load_lambda("analyze_policy")
    result = mod.lambda_handler(make_event({"policy": "", "lang": "en"}), None)
    assert result["headers"]["Access-Control-Allow-Origin"] == "*"
    assert result["headers"]["Access-Control-Allow-Headers"] == "Content-Type"


def test_cors_headers_on_success():
    mod, _, _ = load_lambda("analyze_policy", agent_payload={"message": "ok", "aa_findings": []})
    result = mod.lambda_handler(make_event({"policy": SAMPLE_POLICY}), None)
    assert result["headers"]["Access-Control-Allow-Origin"] == "*"


# ── Default language ─────────────────────────────────────────────────────────

def test_default_language_is_en():
    mod, mock_ac, _ = load_lambda("analyze_policy", agent_payload={"message": "ok", "aa_findings": []})
    mod.lambda_handler(make_event({"policy": SAMPLE_POLICY}), None)
    sent = json.loads(mock_ac.invoke_agent_runtime.call_args.kwargs["payload"].decode())
    assert sent["lang"] == "en"
