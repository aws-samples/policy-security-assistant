"""IAM scoping assertions.

The steering rules call out tight IAM scoping as a hard requirement:

- Lambda adapters may call exactly one privileged action against the agent
  runtimes: ``bedrock-agentcore:InvokeAgentRuntime``. They must NOT have any
  Bedrock model or Access Analyzer permission.
- Each agent execution role is scoped to the specific foundation-model ARN and
  the specific inference-profile ARN (derived from ``model_id``), plus
  ``access-analyzer:ValidatePolicy``, scoped CloudWatch Logs, and read access to
  the CDK asset bucket. Nothing broader.
- The agent runtime trust policy uses confused-deputy protection
  (``aws:SourceAccount`` + ``aws:SourceArn``) resolved from CDK tokens.

These tests fail loudly if a future change broadens any of these grants.
"""

from __future__ import annotations

import json

from tests.conftest import (
    FOUNDATION_MODEL_ID,
    MODEL_ID,
    TEST_ACCOUNT,
    TEST_REGION,
)


def _statements(policy_props):
    doc = policy_props["Properties"]["PolicyDocument"]
    return doc["Statement"]


def _all_actions(policy_props):
    actions = set()
    for stmt in _statements(policy_props):
        act = stmt.get("Action")
        if isinstance(act, str):
            actions.add(act)
        elif isinstance(act, list):
            actions.update(act)
    return actions


def _policies_for_role_substring(template, substring):
    """Return the inline IAM policies whose logical id contains ``substring``."""
    policies = template.find_resources("AWS::IAM::Policy")
    return {
        lid: props
        for lid, props in policies.items()
        if substring in lid
    }


# ── Lambda adapter roles ──


def test_lambda_adapters_can_only_invoke_agent_runtime_on_bedrock(template):
    """Adapters must not call Bedrock models or Access Analyzer directly."""
    for fn in ("AnalyzePolicyFnServiceRole", "GeneratePolicyFnServiceRole"):
        policies = _policies_for_role_substring(template, fn)
        assert policies, f"no inline policy found for {fn}"
        actions = set()
        for props in policies.values():
            actions |= _all_actions(props)

        assert "bedrock-agentcore:InvokeAgentRuntime" in actions
        # No direct model or analyzer access on the adapter role.
        assert not any(a.startswith("bedrock:Invoke") for a in actions), actions
        assert "access-analyzer:ValidatePolicy" not in actions


def test_lambda_invoke_runtime_is_scoped_to_specific_runtime_arns(template):
    """The InvokeAgentRuntime grant targets specific runtime ARNs, not '*'."""
    for fn in ("AnalyzePolicyFnServiceRole", "GeneratePolicyFnServiceRole"):
        policies = _policies_for_role_substring(template, fn)
        invoke_stmts = []
        for props in policies.values():
            for stmt in _statements(props):
                act = stmt.get("Action")
                if act == "bedrock-agentcore:InvokeAgentRuntime" or (
                    isinstance(act, list)
                    and "bedrock-agentcore:InvokeAgentRuntime" in act
                ):
                    invoke_stmts.append(stmt)
        assert invoke_stmts, f"no InvokeAgentRuntime statement for {fn}"
        for stmt in invoke_stmts:
            resource = stmt["Resource"]
            assert resource != "*", f"{fn} InvokeAgentRuntime grants Resource '*'"
            # Resources reference the agent runtime ARN (a Ref/attr token).
            assert resource is not None


def test_lambda_secret_access_is_read_only(template):
    """Adapters read the origin secret; they must not write or rotate it."""
    for fn in ("AnalyzePolicyFnServiceRole", "GeneratePolicyFnServiceRole"):
        policies = _policies_for_role_substring(template, fn)
        actions = set()
        for props in policies.values():
            actions |= _all_actions(props)
        secret_actions = {a for a in actions if a.startswith("secretsmanager:")}
        assert secret_actions <= {
            "secretsmanager:GetSecretValue",
            "secretsmanager:DescribeSecret",
        }, secret_actions
        assert "secretsmanager:GetSecretValue" in secret_actions


def test_lambda_dynamodb_access_is_write_only_not_read(template):
    """Audit writes only — adapters never read the audit table back."""
    for fn in ("AnalyzePolicyFnServiceRole", "GeneratePolicyFnServiceRole"):
        policies = _policies_for_role_substring(template, fn)
        actions = set()
        for props in policies.values():
            actions |= _all_actions(props)
        ddb_actions = {a for a in actions if a.startswith("dynamodb:")}
        assert "dynamodb:PutItem" in ddb_actions
        # grant_write_data must not have leaked read actions.
        assert "dynamodb:GetItem" not in ddb_actions
        assert "dynamodb:Query" not in ddb_actions
        assert "dynamodb:Scan" not in ddb_actions


# ── Agent execution roles ──


def test_agent_roles_bedrock_scoped_to_foundation_model_and_profile(template):
    for agent in ("AnalyzePolicyAgentRole", "GeneratePolicyAgentRole"):
        policies = _policies_for_role_substring(template, agent)
        assert policies, f"no inline policy for {agent}"
        bedrock_stmt = None
        for props in policies.values():
            for stmt in _statements(props):
                act = stmt.get("Action")
                if isinstance(act, list) and "bedrock:InvokeModel" in act:
                    bedrock_stmt = stmt
        assert bedrock_stmt is not None, f"{agent} missing bedrock InvokeModel"

        assert set(bedrock_stmt["Action"]) == {
            "bedrock:InvokeModel",
            "bedrock:InvokeModelWithResponseStream",
        }
        resources = bedrock_stmt["Resource"]
        if isinstance(resources, dict):
            resources = [resources]
        rendered = json.dumps(resources)
        # Specific foundation-model ARN and inference-profile ARN, not a wildcard.
        assert f"foundation-model/{FOUNDATION_MODEL_ID}" in rendered
        assert f"inference-profile/{MODEL_ID}" in rendered
        # The grant must not be the broad us.anthropic.* family.
        assert "us.anthropic.*" not in rendered
        assert '"Resource": "*"' not in rendered


def test_agent_roles_have_validate_policy_only_for_access_analyzer(template):
    for agent in ("AnalyzePolicyAgentRole", "GeneratePolicyAgentRole"):
        policies = _policies_for_role_substring(template, agent)
        actions = set()
        for props in policies.values():
            actions |= _all_actions(props)
        analyzer_actions = {a for a in actions if a.startswith("access-analyzer:")}
        assert analyzer_actions == {"access-analyzer:ValidatePolicy"}


def test_agent_roles_logs_scoped_to_agentcore_runtimes_path(template):
    for agent in ("AnalyzePolicyAgentRole", "GeneratePolicyAgentRole"):
        policies = _policies_for_role_substring(template, agent)
        logs_stmt = None
        for props in policies.values():
            for stmt in _statements(props):
                act = stmt.get("Action")
                if isinstance(act, list) and "logs:PutLogEvents" in act:
                    logs_stmt = stmt
        assert logs_stmt is not None, f"{agent} missing logs statement"
        rendered = json.dumps(logs_stmt["Resource"])
        assert "/aws/bedrock-agentcore/runtimes/*" in rendered


def test_agent_roles_have_xray_observability_permissions(template):
    """AgentCore needs X-Ray to emit its own traces (AWS-documented baseline).

    X-Ray segment/telemetry ingestion and sampling APIs are not
    resource-scopable, so Resource '*' here matches the documented role and is
    not a scoping regression.
    """
    expected = {
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
        "xray:GetSamplingRules",
        "xray:GetSamplingTargets",
    }
    for agent in ("AnalyzePolicyAgentRole", "GeneratePolicyAgentRole"):
        policies = _policies_for_role_substring(template, agent)
        xray_stmt = None
        for props in policies.values():
            for stmt in _statements(props):
                act = stmt.get("Action")
                if isinstance(act, list) and "xray:PutTraceSegments" in act:
                    xray_stmt = stmt
        assert xray_stmt is not None, f"{agent} missing X-Ray statement"
        assert set(xray_stmt["Action"]) == expected
        assert xray_stmt["Resource"] == "*"


def test_agent_roles_putmetricdata_is_namespace_scoped(template):
    """PutMetricData is constrained to the bedrock-agentcore namespace.

    Resource must be '*' (CloudWatch metrics are not ARN-scopable), but the
    namespace condition prevents publishing metrics to any other namespace.
    """
    for agent in ("AnalyzePolicyAgentRole", "GeneratePolicyAgentRole"):
        policies = _policies_for_role_substring(template, agent)
        metric_stmt = None
        for props in policies.values():
            for stmt in _statements(props):
                if stmt.get("Action") == "cloudwatch:PutMetricData":
                    metric_stmt = stmt
        assert metric_stmt is not None, f"{agent} missing PutMetricData statement"
        assert metric_stmt["Resource"] == "*"
        assert metric_stmt["Condition"] == {
            "StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}
        }


def test_agent_runtime_trust_policy_has_confused_deputy_protection(template):
    roles = template.find_resources("AWS::IAM::Role")
    agent_roles = {
        lid: props
        for lid, props in roles.items()
        if "AgentRole" in lid and "Default" not in lid
    }
    assert len(agent_roles) == 2, sorted(agent_roles)

    for lid, props in agent_roles.items():
        doc = props["Properties"]["AssumeRolePolicyDocument"]
        stmt = doc["Statement"][0]
        assert stmt["Action"] == "sts:AssumeRole"
        assert stmt["Principal"] == {
            "Service": "bedrock-agentcore.amazonaws.com"
        }
        cond = stmt["Condition"]
        # aws:SourceAccount resolves to the concrete deploy account.
        assert cond["StringEquals"]["aws:SourceAccount"] == TEST_ACCOUNT
        # aws:SourceArn pins the agentcore service in the deploy region.
        source_arn = json.dumps(cond["ArnLike"]["aws:SourceArn"])
        assert "bedrock-agentcore" in source_arn
        assert TEST_REGION in source_arn
        assert TEST_ACCOUNT in source_arn
