"""Unit tests for the generate_policy AgentCore Runtime agent."""

import json

from tests.agent_helpers import aa_finding, load_agent


SAFE_RESPONSE = json.dumps({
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
})

UNSAFE_RESPONSE = json.dumps({
    "safe": False,
    "message": "Your request is too broad.",
})

FENCED_RESPONSE = f"```json\n{SAFE_RESPONSE}\n```"
FENCED_RESPONSE_NO_LANG = f"```\n{SAFE_RESPONSE}\n```"


# ── Safe path ────────────────────────────────────────────────────────────────

def test_safe_response_is_parsed_and_validated():
    mod, FakeAgent, mock_aa = load_agent(
        "generate_policy",
        response_text=SAFE_RESPONSE,
        aa_findings=[],
    )

    result = mod.invoke({"description": "Read from DynamoDB orders table", "lang": "en"})

    assert result["safe"] is True
    assert result["policy"]["Version"] == "2012-10-17"
    assert "Allows reading" in result["explanation"]
    assert result["aa_findings"] == []
    assert result["raw_assistant"] == SAFE_RESPONSE
    assert mock_aa.validate_policy.call_count == 1


def test_safe_response_includes_aa_findings_when_present():
    finding = aa_finding(finding_type="SUGGESTION", issue_code="MISSING_VERSION")
    mod, _, _ = load_agent("generate_policy", response_text=SAFE_RESPONSE, aa_findings=[finding])

    result = mod.invoke({"description": "Read from DynamoDB", "lang": "en"})

    assert len(result["aa_findings"]) == 1
    assert result["aa_findings"][0]["type"] == "SUGGESTION"


# ── Unsafe path ──────────────────────────────────────────────────────────────

def test_unsafe_response_skips_access_analyzer():
    mod, _, mock_aa = load_agent("generate_policy", response_text=UNSAFE_RESPONSE)

    result = mod.invoke({"description": "full admin access", "lang": "en"})

    assert result["safe"] is False
    assert result["message"] == "Your request is too broad."
    assert "aa_findings" not in result  # only added on the safe path
    assert mock_aa.validate_policy.call_count == 0


# ── Fenced code blocks ───────────────────────────────────────────────────────

def test_strips_json_code_fences():
    mod, _, _ = load_agent("generate_policy", response_text=FENCED_RESPONSE)
    result = mod.invoke({"description": "Read from DynamoDB", "lang": "en"})

    assert result["safe"] is True
    assert result["policy"]["Version"] == "2012-10-17"


def test_strips_unlabeled_code_fences():
    mod, _, _ = load_agent("generate_policy", response_text=FENCED_RESPONSE_NO_LANG)
    result = mod.invoke({"description": "Read from DynamoDB", "lang": "en"})

    assert result["safe"] is True


# ── Malformed LLM output ─────────────────────────────────────────────────────

def test_unparseable_response_falls_back_to_unsafe():
    mod, _, mock_aa = load_agent(
        "generate_policy",
        response_text="this is not JSON at all",
    )

    result = mod.invoke({"description": "Read from DynamoDB", "lang": "en"})

    assert result["safe"] is False
    assert result["message"] == "this is not JSON at all"
    assert mock_aa.validate_policy.call_count == 0


# ── Multi-turn ───────────────────────────────────────────────────────────────

def test_multiturn_passes_history_to_agent():
    mod, FakeAgent, _ = load_agent("generate_policy", response_text=SAFE_RESPONSE)

    history = [
        {"role": "user", "content": [{"text": "Read from DynamoDB orders table"}]},
        {"role": "assistant", "content": [{"text": SAFE_RESPONSE}]},
    ]
    mod.invoke({
        "description": "also restrict to us-east-1",
        "lang": "en",
        "messages": history,
    })

    last_construct = FakeAgent.constructor_calls[-1]
    assert last_construct["messages"] == history


def test_first_turn_user_message_wraps_description_in_xml_tags():
    mod, _, _ = load_agent("generate_policy", response_text=SAFE_RESPONSE)
    msg = mod._build_user_message("read from S3", "Spanish", is_first_turn=True)
    assert "<user_requirement>" in msg
    assert "read from S3" in msg
    assert "Spanish" in msg


def test_followup_user_message_omits_first_turn_preamble():
    mod, _, _ = load_agent("generate_policy", response_text=SAFE_RESPONSE)
    msg = mod._build_user_message("add region restriction", "English", is_first_turn=False)
    assert "<user_requirement>" in msg
    assert "Generate or update" not in msg


# ── Default language ─────────────────────────────────────────────────────────

def test_default_language_is_english():
    mod, _, _ = load_agent("generate_policy", response_text=SAFE_RESPONSE)
    msg = mod._build_user_message("read from S3", "English", is_first_turn=True)
    assert "English" in msg
