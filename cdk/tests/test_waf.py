"""WAFv2 assertions.

Two Web ACLs protect the solution:

- ``CLOUDFRONT`` scope — attached to the CloudFront distribution. Rate limit +
  three AWS managed rule groups. It must NOT carry the origin-verify rule
  (the ``x-origin-verify`` header is injected by CloudFront *toward* the origin,
  so it is absent at the CloudFront edge and the rule would block all traffic).
- ``REGIONAL`` scope — associated with the API Gateway stage. Same rules plus a
  highest-precedence ``VerifyOriginHeader`` rule that blocks any request whose
  ``x-origin-verify`` header is absent or does not match the origin secret,
  stopping direct API Gateway hits before they reach the Lambda.

These are the highest-value infra tests: a regression here silently opens the
public API endpoint or breaks legitimate traffic.
"""

from __future__ import annotations

from tests.conftest import ORIGIN_VERIFY_HEADER

EXPECTED_MANAGED_RULE_GROUPS = {
    "AWSManagedRulesAmazonIpReputationList": 1,
    "AWSManagedRulesCommonRuleSet": 2,
    "AWSManagedRulesKnownBadInputsRuleSet": 3,
}


def _web_acls(template):
    """Return {scope: properties} for every WAFv2 WebACL in the template."""
    acls = template.find_resources("AWS::WAFv2::WebACL")
    by_scope = {}
    for props in acls.values():
        by_scope[props["Properties"]["Scope"]] = props["Properties"]
    return by_scope


def _rules_by_name(acl_props):
    return {rule["Name"]: rule for rule in acl_props["Rules"]}


def test_exactly_two_web_acls(template):
    template.resource_count_is("AWS::WAFv2::WebACL", 2)


def test_both_scopes_present(template):
    by_scope = _web_acls(template)
    assert set(by_scope) == {"CLOUDFRONT", "REGIONAL"}


def test_both_acls_default_allow(template):
    """Default action is Allow; the rules do the blocking."""
    for props in _web_acls(template).values():
        assert props["DefaultAction"] == {"Allow": {}}


def test_both_acls_have_the_three_managed_rule_groups(template):
    for scope, props in _web_acls(template).items():
        rules = _rules_by_name(props)
        for group, priority in EXPECTED_MANAGED_RULE_GROUPS.items():
            assert group in rules, f"{group} missing from {scope} ACL"
            stmt = rules[group]["Statement"]["ManagedRuleGroupStatement"]
            assert stmt["VendorName"] == "AWS"
            assert stmt["Name"] == group
            assert rules[group]["Priority"] == priority


def test_rate_limit_rule_present_on_both(template):
    for scope, props in _web_acls(template).items():
        rules = _rules_by_name(props)
        assert "RateLimitPerIP" in rules, f"rate limit missing from {scope} ACL"
        rate = rules["RateLimitPerIP"]
        assert rate["Action"] == {"Block": {}}
        rbs = rate["Statement"]["RateBasedStatement"]
        assert rbs["AggregateKeyType"] == "IP"
        assert rbs["Limit"] == 600


def test_common_rule_set_overrides_size_restrictions_body_to_count(template):
    """The 50 KB adapter limit is the ceiling, not WAF's default 8 KB body cap."""
    for scope, props in _web_acls(template).items():
        rules = _rules_by_name(props)
        stmt = rules["AWSManagedRulesCommonRuleSet"]["Statement"][
            "ManagedRuleGroupStatement"
        ]
        overrides = stmt.get("RuleActionOverrides", [])
        size_overrides = [
            o for o in overrides if o["Name"] == "SizeRestrictions_BODY"
        ]
        assert len(size_overrides) == 1, scope
        assert size_overrides[0]["ActionToUse"] == {"Count": {}}


# ── Origin-verify rule: REGIONAL only ──


def test_regional_acl_has_origin_verify_rule(template):
    regional = _web_acls(template)["REGIONAL"]
    rules = _rules_by_name(regional)
    assert "VerifyOriginHeader" in rules

    rule = rules["VerifyOriginHeader"]
    # Must evaluate before every other rule (lowest priority number).
    assert rule["Priority"] == 0
    assert rule["Priority"] < min(EXPECTED_MANAGED_RULE_GROUPS.values())
    assert rule["Action"] == {"Block": {}}

    # NOT(header EXACTLY matches secret) → blocks absent/mismatched header.
    byte_match = rule["Statement"]["NotStatement"]["Statement"][
        "ByteMatchStatement"
    ]
    assert byte_match["FieldToMatch"] == {
        "SingleHeader": {"Name": ORIGIN_VERIFY_HEADER}
    }
    assert byte_match["PositionalConstraint"] == "EXACTLY"


def test_cloudfront_acl_has_no_origin_verify_rule(template):
    """Critical: the origin-verify rule on the CloudFront ACL would block 100%
    of traffic, because CloudFront injects the header toward the origin."""
    cloudfront = _web_acls(template)["CLOUDFRONT"]
    assert "VerifyOriginHeader" not in _rules_by_name(cloudfront)


def test_origin_verify_search_string_is_a_secrets_manager_reference(template):
    """The secret must be a dynamic ``{{resolve:secretsmanager:...}}`` reference,
    never a plaintext literal baked into the template."""
    regional = _web_acls(template)["REGIONAL"]
    rule = _rules_by_name(regional)["VerifyOriginHeader"]
    search_string = rule["Statement"]["NotStatement"]["Statement"][
        "ByteMatchStatement"
    ]["SearchString"]
    # CDK renders the secret as an Fn::Join producing a resolve reference.
    assert isinstance(search_string, dict)
    rendered = str(search_string)
    assert "resolve:secretsmanager" in rendered
