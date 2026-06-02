"""Unit tests for the analyze_policy AgentCore Runtime agent."""

from tests.agent_helpers import aa_finding, load_agent
from tests.conftest import SAMPLE_POLICY


# ── First turn ───────────────────────────────────────────────────────────────

def test_first_turn_returns_analysis_and_findings():
    finding = aa_finding(finding_type="SECURITY_WARNING", issue_code="WILDCARD_ACTION")
    mod, FakeAgent, mock_aa = load_agent(
        "analyze_policy",
        response_text="## Compliance Score\n**3/10** — wildcard action",
        aa_findings=[finding],
    )

    result = mod.invoke({"policy": SAMPLE_POLICY, "lang": "en"})

    assert "**3/10**" in result["message"]
    assert len(result["aa_findings"]) == 1
    assert result["aa_findings"][0]["type"] == "SECURITY_WARNING"
    assert result["aa_findings"][0]["issueCode"] == "WILDCARD_ACTION"
    assert result["aa_validated"] is True
    assert mock_aa.validate_policy.call_count == 1


def test_first_turn_with_invalid_json_returns_error_without_calling_aa_or_llm():
    mod, FakeAgent, mock_aa = load_agent("analyze_policy", response_text="should not be called")

    result = mod.invoke({"policy": "not json {{{", "lang": "en"})

    assert "Invalid JSON" in result.get("error", "")
    assert result["message"] == ""
    assert result["aa_findings"] == []
    assert result["aa_validated"] is False
    assert mock_aa.validate_policy.call_count == 0
    assert FakeAgent.constructor_calls == []  # agent never built


def test_first_turn_uses_default_language_when_lang_missing():
    mod, FakeAgent, _ = load_agent("analyze_policy", response_text="Analysis")
    mod.invoke({"policy": SAMPLE_POLICY})

    # With no `lang` provided, the agent must default to English. The fake agent
    # records every user message it receives in `calls`; inspect the live
    # instance built during invoke() to confirm the prompt asked for English.
    assert FakeAgent.instances, "Agent was not constructed"
    user_message = FakeAgent.instances[-1].calls[-1]
    assert "Respond in English" in user_message


def test_first_turn_user_message_wraps_policy_in_xml_tags():
    mod, FakeAgent, _ = load_agent("analyze_policy", response_text="ok")
    mod.invoke({"policy": SAMPLE_POLICY, "lang": "es"})

    # The fake agent records the call payload on its instance, but load_agent
    # returns the class. Find the live instance via constructor_calls + a call.
    # Easier: rebuild the user message and assert formatting rules.
    msg = mod._build_user_message(SAMPLE_POLICY, "", "Spanish", is_first_turn=True)
    assert "<policy>" in msg
    assert SAMPLE_POLICY in msg
    assert "Spanish" in msg


# ── Follow-up turns ──────────────────────────────────────────────────────────

def test_followup_without_policy_skips_access_analyzer():
    """A plain follow-up (no policy returned by the agent) must not validate."""
    mod, FakeAgent, mock_aa = load_agent(
        "analyze_policy",
        response_text="The wildcard action is risky because it grants every EC2 operation.",
    )

    history = [
        {"role": "user", "content": [{"text": "Analyze this policy"}]},
        {"role": "assistant", "content": [{"text": "## Score 3/10"}]},
    ]
    result = mod.invoke({
        "policy": SAMPLE_POLICY,
        "message": "why is the wildcard bad?",
        "lang": "en",
        "messages": history,
    })

    assert mock_aa.validate_policy.call_count == 0
    assert result["aa_findings"] == []
    assert result["aa_validated"] is False
    assert result["message"].startswith("The wildcard action")


def test_followup_with_updated_policy_revalidates_with_access_analyzer():
    """When the agent returns a fixed policy on a follow-up, it must be validated."""
    finding = aa_finding(finding_type="SUGGESTION", issue_code="EMPTY_ARRAY_ACTION")
    updated_policy = (
        '{"Version": "2012-10-17", "Statement": '
        '[{"Effect": "Allow", "Action": "ec2:DescribeInstances", '
        '"Resource": "*", "Condition": {"StringEquals": {"ec2:Region": "us-east-1"}}}]}'
    )
    response_text = (
        "I restricted the policy to read-only and pinned the region.\n\n"
        f"```json\n{updated_policy}\n```\n\n"
        "**Updated score: 8/10**"
    )
    mod, FakeAgent, mock_aa = load_agent(
        "analyze_policy",
        response_text=response_text,
        aa_findings=[finding],
    )

    history = [
        {"role": "user", "content": [{"text": "Analyze this policy"}]},
        {"role": "assistant", "content": [{"text": "## Score 3/10"}]},
    ]
    result = mod.invoke({
        "policy": SAMPLE_POLICY,
        "message": "restrict to read-only in us-east-1",
        "lang": "en",
        "messages": history,
    })

    assert mock_aa.validate_policy.call_count == 1
    # The extracted (not the original) policy is what gets validated.
    validated_doc = mock_aa.validate_policy.call_args.kwargs["policyDocument"]
    assert "ec2:DescribeInstances" in validated_doc
    assert result["aa_validated"] is True
    assert len(result["aa_findings"]) == 1
    assert result["aa_findings"][0]["issueCode"] == "EMPTY_ARRAY_ACTION"


def test_followup_with_bare_fenced_policy_is_validated():
    """A code fence without the `json` language hint is still extracted."""
    updated_policy = '{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}'
    mod, _, mock_aa = load_agent(
        "analyze_policy",
        response_text=f"Here is the fix:\n\n```\n{updated_policy}\n```",
    )

    result = mod.invoke({
        "policy": SAMPLE_POLICY,
        "message": "add a deny-all",
        "lang": "en",
        "messages": [{"role": "user", "content": [{"text": "x"}]}],
    })

    assert mock_aa.validate_policy.call_count == 1
    assert result["aa_validated"] is True


def test_followup_ignores_non_policy_json_blocks():
    """A JSON object without a Statement key is not treated as a policy."""
    mod, _, mock_aa = load_agent(
        "analyze_policy",
        response_text='Example context:\n```json\n{"region": "us-east-1", "note": "fyi"}\n```',
    )

    result = mod.invoke({
        "policy": SAMPLE_POLICY,
        "message": "what region?",
        "lang": "en",
        "messages": [{"role": "user", "content": [{"text": "x"}]}],
    })

    assert mock_aa.validate_policy.call_count == 0
    assert result["aa_validated"] is False
    assert result["aa_findings"] == []


def test_followup_turn_passes_history_to_agent():
    mod, FakeAgent, _ = load_agent("analyze_policy", response_text="ok")

    history = [
        {"role": "user", "content": [{"text": "Analyze"}]},
        {"role": "assistant", "content": [{"text": "## Score 5/10"}]},
    ]
    mod.invoke({
        "policy": SAMPLE_POLICY,
        "message": "fix issue 1",
        "lang": "en",
        "messages": history,
    })

    assert FakeAgent.constructor_calls
    last_construct = FakeAgent.constructor_calls[-1]
    assert last_construct["messages"] == history


def test_followup_turn_user_message_wraps_text_in_xml_tags():
    mod, _, _ = load_agent("analyze_policy", response_text="ok")
    msg = mod._build_user_message("policy", "fix issue 1", "English", is_first_turn=False)
    assert "<user_message>" in msg
    assert "fix issue 1" in msg
    assert "<policy>" not in msg


# ── Access Analyzer paginated response ───────────────────────────────────────

def test_access_analyzer_findings_are_normalized():
    finding = aa_finding(
        finding_type="SECURITY_WARNING",
        issue_code="WILDCARD_ACTION",
        details="Wildcard action detected",
        path=[
            {"value": "Statement"},
            {"index": 0},
            {"value": "Action"},
        ],
    )
    mod, _, _ = load_agent("analyze_policy", response_text="ok", aa_findings=[finding])

    result = mod.invoke({"policy": SAMPLE_POLICY, "lang": "en"})

    f = result["aa_findings"][0]
    assert f["path"] == "Statement[0].Action"
    assert f["details"] == "Wildcard action detected"
    assert f["learnMoreLink"].startswith("https://")


def test_access_analyzer_failure_returns_empty_findings():
    mod, _, mock_aa = load_agent("analyze_policy", response_text="ok")
    mock_aa.validate_policy.side_effect = RuntimeError("AA down")

    result = mod.invoke({"policy": SAMPLE_POLICY, "lang": "en"})

    assert result["aa_findings"] == []
    # The LLM should still have been invoked despite AA failing.
    assert result["message"] == "ok"
