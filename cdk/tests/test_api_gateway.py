"""API Gateway, CORS, and throttling assertions.

The REST API exposes two POST routes (``/api/security-assistant`` and
``/api/generate-policy``) plus their CORS preflight OPTIONS methods. Access is
gated by the origin secret (no API key), so stage-level throttling (which,
unlike a usage plan, applies without API keys) and the CORS contract are the
relevant invariants to lock in.
"""

from __future__ import annotations


def test_single_rest_api(template):
    template.resource_count_is("AWS::ApiGateway::RestApi", 1)


def test_two_post_methods_and_two_cors_preflights(template):
    methods = template.find_resources("AWS::ApiGateway::Method")
    by_verb = {}
    for props in methods.values():
        verb = props["Properties"]["HttpMethod"]
        by_verb.setdefault(verb, 0)
        by_verb[verb] += 1
    assert by_verb.get("POST") == 2
    assert by_verb.get("OPTIONS") == 2


def test_methods_require_no_api_key_and_no_authorizer(template):
    """Access control is the origin secret + WAF, not API keys/authorizers."""
    methods = template.find_resources("AWS::ApiGateway::Method")
    for props in methods.values():
        p = props["Properties"]
        assert p.get("ApiKeyRequired") in (False, None)
        assert p["AuthorizationType"] == "NONE"


def test_api_resources_are_api_security_assistant_and_generate_policy(template):
    resources = template.find_resources("AWS::ApiGateway::Resource")
    path_parts = {props["Properties"]["PathPart"] for props in resources.values()}
    assert {"api", "security-assistant", "generate-policy"} <= path_parts


def test_cors_preflight_contract(template):
    """OPTIONS preflight allow-origin is pinned to the CloudFront origin.

    The preflight must advertise the same locked origin the Lambda adapters
    return on real responses (a ``https://<distribution-domain>`` value), not
    ``'*'``. Because the CloudFront domain is a synth-time token, the value is a
    ``Fn::Join`` that wraps a ``Fn::GetAtt`` of the distribution's DomainName in
    single quotes.
    """
    methods = template.find_resources("AWS::ApiGateway::Method")
    options = [
        props
        for props in methods.values()
        if props["Properties"]["HttpMethod"] == "OPTIONS"
    ]
    assert len(options) == 2
    for props in options:
        integ = props["Properties"]["Integration"]
        resp_params = integ["IntegrationResponses"][0]["ResponseParameters"]
        allow_origin = resp_params[
            "method.response.header.Access-Control-Allow-Origin"
        ]
        # Not the wildcard anymore.
        assert allow_origin != "'*'"
        # Built from the CloudFront distribution domain name, quote-wrapped.
        join = allow_origin["Fn::Join"]
        parts = join[1]
        assert parts[0] == "'https://"
        assert parts[-1] == "'"
        assert any(
            isinstance(p, dict)
            and p.get("Fn::GetAtt", [None, None])[1] == "DomainName"
            for p in parts
        )
        assert (
            resp_params["method.response.header.Access-Control-Allow-Methods"]
            == "'POST,OPTIONS'"
        )
        assert (
            resp_params["method.response.header.Access-Control-Allow-Headers"]
            == "'Content-Type'"
        )


def test_stage_throttling_applies_to_all_traffic(template):
    """Throttling is enforced at the stage (MethodSettings), not a usage plan.

    A usage plan's throttle/quota only apply per API key, and this API issues
    none (api_key_required=False), so stage-level MethodSettings are the only
    request-rate cap that actually applies to anonymous traffic. There must be
    no usage plan (it would be a misleading no-op).
    """
    template.resource_count_is("AWS::ApiGateway::UsagePlan", 0)

    stages = template.find_resources("AWS::ApiGateway::Stage")
    (stage,) = stages.values()
    settings = stage["Properties"]["MethodSettings"]
    wildcard = [
        s for s in settings
        if s.get("HttpMethod") == "*" and s.get("ResourcePath") == "/*"
    ]
    assert len(wildcard) == 1
    assert wildcard[0]["ThrottlingRateLimit"] == 10
    assert wildcard[0]["ThrottlingBurstLimit"] == 20


def test_stage_has_tracing_and_access_logging(template):
    stages = template.find_resources("AWS::ApiGateway::Stage")
    (stage,) = stages.values()
    p = stage["Properties"]
    assert p.get("TracingEnabled") is True
    assert "AccessLogSetting" in p


def test_regional_endpoint(template):
    template.has_resource_properties(
        "AWS::ApiGateway::RestApi",
        {"EndpointConfiguration": {"Types": ["REGIONAL"]}},
    )
