"""Resource-inventory and core-config assertions.

A coarse-grained guard against accidental resource drift (something added or
removed unintentionally), plus the AgentCore runtime, Lambda adapter, DynamoDB,
WAF association, and observability configuration that the finer-grained suites
do not cover.
"""

from __future__ import annotations

from tests.conftest import MODEL_ID, TEST_REGION

# Expected counts for the security-relevant resource types. If a deploy adds or
# drops one of these, this test flags it so the change is reviewed deliberately.
EXPECTED_RESOURCE_COUNTS = {
    "AWS::WAFv2::WebACL": 2,
    "AWS::WAFv2::WebACLAssociation": 1,
    "AWS::SecretsManager::Secret": 1,
    "AWS::CloudFront::Distribution": 1,
    "AWS::CloudFront::ResponseHeadersPolicy": 1,
    "AWS::CloudFront::Function": 1,
    "AWS::CloudFront::OriginAccessControl": 1,
    "AWS::ApiGateway::RestApi": 1,
    # No usage plan: throttling is enforced at the stage (MethodSettings), which
    # applies to keyless traffic. A usage plan would be a per-API-key no-op here.
    # See test_api_gateway.test_stage_throttling_applies_to_all_traffic.
    "AWS::ApiGateway::UsagePlan": 0,
    "AWS::DynamoDB::Table": 1,
    "AWS::BedrockAgentCore::Runtime": 2,
    "AWS::S3::Bucket": 2,
    "AWS::S3::BucketPolicy": 2,
}


def test_resource_inventory(template):
    for resource_type, count in EXPECTED_RESOURCE_COUNTS.items():
        template.resource_count_is(resource_type, count)


def test_two_lambda_adapters_runtime_and_limits(template):
    funcs = template.find_resources("AWS::Lambda::Function")
    adapters = {
        lid: props
        for lid, props in funcs.items()
        if "AnalyzePolicyFn" in lid or "GeneratePolicyFn" in lid
    }
    assert len(adapters) == 2
    for props in adapters.values():
        p = props["Properties"]
        assert p["Runtime"] == "python3.13"
        # Aligned with the 29s API Gateway integration ceiling.
        assert p["Timeout"] == 29
        assert p["MemorySize"] == 512
        assert p["TracingConfig"] == {"Mode": "Active"}


def test_agent_runtimes_config(template):
    runtimes = template.find_resources("AWS::BedrockAgentCore::Runtime")
    assert len(runtimes) == 2
    names = set()
    for props in runtimes.values():
        p = props["Properties"]
        names.add(p["AgentRuntimeName"])
        assert p["NetworkConfiguration"] == {"NetworkMode": "PUBLIC"}
        code_cfg = p["AgentRuntimeArtifact"]["CodeConfiguration"]
        assert code_cfg["Runtime"] == "PYTHON_3_13"
        assert code_cfg["EntryPoint"] == ["main.py"]
        env = p["EnvironmentVariables"]
        assert env["MODEL_ID"] == MODEL_ID
        assert env["BEDROCK_REGION"] == TEST_REGION
    assert names == {"policy_security_analyze", "policy_security_generate"}


def test_dynamodb_audit_table_config(template):
    template.has_resource_properties(
        "AWS::DynamoDB::Table",
        {
            "BillingMode": "PAY_PER_REQUEST",
            "KeySchema": [
                {"AttributeName": "request_id", "KeyType": "HASH"},
                {"AttributeName": "timestamp", "KeyType": "RANGE"},
            ],
            "PointInTimeRecoverySpecification": {
                "PointInTimeRecoveryEnabled": True
            },
        },
    )


def test_dynamodb_audit_table_is_retained(template):
    tables = template.find_resources("AWS::DynamoDB::Table")
    (table,) = tables.values()
    assert table.get("DeletionPolicy") == "Retain"


def test_regional_waf_associated_with_api_stage(template):
    assocs = template.find_resources("AWS::WAFv2::WebACLAssociation")
    assert len(assocs) == 1


def test_observability_alarms_and_dashboard(template):
    # Lambda error, Lambda duration, and API 5xx alarms.
    template.resource_count_is("AWS::CloudWatch::Alarm", 3)
    template.resource_count_is("AWS::CloudWatch::Dashboard", 1)


def test_key_outputs_present(template):
    template.has_output("WebsiteURL", {})
    template.has_output("ApiURL", {})
    template.has_output("AnalyzeAgentArn", {})
    template.has_output("GenerateAgentArn", {})
