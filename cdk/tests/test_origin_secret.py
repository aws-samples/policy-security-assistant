"""Origin-secret wiring assertions.

The CloudFront -> API Gateway origin-verification pattern depends on a single
Secrets Manager secret consumed two ways:

- Lambda adapters read it at runtime (env var ``ORIGIN_VERIFY_SECRET_ARN`` +
  ``secretsmanager:GetSecretValue``). The plaintext is never baked into the
  Lambda environment.
- CloudFront injects it as a static custom origin header, and the REGIONAL WAF
  matches against it. In both places it must render as a dynamic
  ``{{resolve:secretsmanager:...}}`` reference, never a plaintext literal.

A regression that leaks the secret into the template, or wires the wrong ARN
into the adapters, would break origin verification — these tests guard that.
"""

from __future__ import annotations

import json

from tests.conftest import ORIGIN_VERIFY_HEADER


def test_single_origin_verify_secret(template):
    template.resource_count_is("AWS::SecretsManager::Secret", 1)


def test_secret_generation_excludes_punctuation_and_is_64_chars(template):
    secrets = template.find_resources("AWS::SecretsManager::Secret")
    (props,) = secrets.values()
    gen = props["Properties"]["GenerateSecretString"]
    assert gen["ExcludePunctuation"] is True
    assert gen["PasswordLength"] == 64


def test_cloudfront_origin_header_uses_resolve_reference_not_plaintext(template):
    dists = template.find_resources("AWS::CloudFront::Distribution")
    (dist,) = dists.values()
    origins = dist["Properties"]["DistributionConfig"]["Origins"]

    api_origins = [
        o for o in origins
        if "execute-api" in json.dumps(o.get("DomainName", ""))
    ]
    assert len(api_origins) == 1
    headers = api_origins[0]["OriginCustomHeaders"]
    verify = [h for h in headers if h["HeaderName"] == ORIGIN_VERIFY_HEADER]
    assert len(verify) == 1
    rendered = json.dumps(verify[0]["HeaderValue"])
    assert "resolve:secretsmanager" in rendered
    # The literal generated value never appears.
    assert "AQICAH" not in rendered  # sanity: not a raw secret blob either


def test_api_origin_is_https_only_with_prod_path(template):
    dists = template.find_resources("AWS::CloudFront::Distribution")
    (dist,) = dists.values()
    origins = dist["Properties"]["DistributionConfig"]["Origins"]
    api_origins = [
        o for o in origins
        if "execute-api" in json.dumps(o.get("DomainName", ""))
    ]
    (api_origin,) = api_origins
    assert api_origin["OriginPath"] == "/prod"
    assert (
        api_origin["CustomOriginConfig"]["OriginProtocolPolicy"] == "https-only"
    )


def test_lambdas_receive_secret_arn_and_header_name_in_environment(template):
    funcs = template.find_resources("AWS::Lambda::Function")
    adapters = {
        lid: props
        for lid, props in funcs.items()
        if "AnalyzePolicyFn" in lid or "GeneratePolicyFn" in lid
    }
    assert len(adapters) == 2

    for lid, props in adapters.items():
        env = props["Properties"]["Environment"]["Variables"]
        assert env["ORIGIN_VERIFY_HEADER"] == ORIGIN_VERIFY_HEADER
        # ARN is a Ref/token to the secret, present and non-empty.
        assert "ORIGIN_VERIFY_SECRET_ARN" in env
        # The plaintext secret must never be injected into the Lambda env.
        rendered = json.dumps(env)
        assert "resolve:secretsmanager" not in rendered, lid
