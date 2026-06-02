"""CloudFront + S3 assertions.

CloudFront is the single public entry point. The security-relevant invariants:

- The distribution is attached to the CloudFront-scoped WAF Web ACL.
- Both behaviors redirect HTTP to HTTPS.
- The SPA fallback function is on the default behavior only, so ``/api/*`` error
  status codes pass through untouched (no distribution-level error_responses
  masking WAF blocks / API errors as 200 index.html).
- A response headers policy applies HSTS, CSP, frame-deny, and nosniff to the
  SPA behavior.
- S3 buckets block all public access, are encrypted, and enforce TLS.
"""

from __future__ import annotations

import json


def _distribution_config(template):
    dists = template.find_resources("AWS::CloudFront::Distribution")
    (dist,) = dists.values()
    return dist["Properties"]["DistributionConfig"]


def test_distribution_attached_to_cloudfront_waf(template):
    dc = _distribution_config(template)
    assert "WebACLId" in dc


def test_default_root_object_and_no_error_response_masking(template):
    """No CustomErrorResponses: /api/* errors must not be rewritten to 200."""
    dc = _distribution_config(template)
    assert dc["DefaultRootObject"] == "index.html"
    assert "CustomErrorResponses" not in dc


def test_both_behaviors_redirect_to_https(template):
    dc = _distribution_config(template)
    assert dc["DefaultCacheBehavior"]["ViewerProtocolPolicy"] == "redirect-to-https"
    for cb in dc.get("CacheBehaviors", []):
        assert cb["ViewerProtocolPolicy"] == "redirect-to-https"


def test_spa_function_on_default_behavior_only(template):
    """The viewer-request SPA function must not be attached to /api/*."""
    dc = _distribution_config(template)
    default_assocs = dc["DefaultCacheBehavior"].get("FunctionAssociations", [])
    assert any(a["EventType"] == "viewer-request" for a in default_assocs)

    api_behaviors = [
        cb for cb in dc.get("CacheBehaviors", []) if cb.get("PathPattern") == "/api/*"
    ]
    assert len(api_behaviors) == 1
    assert not api_behaviors[0].get("FunctionAssociations")


def test_api_behavior_disables_caching(template):
    dc = _distribution_config(template)
    api_behaviors = [
        cb for cb in dc.get("CacheBehaviors", []) if cb.get("PathPattern") == "/api/*"
    ]
    (api,) = api_behaviors
    # CachePolicyId is present (CACHING_DISABLED managed policy id).
    assert "CachePolicyId" in api


def test_response_headers_policy_sets_hsts_csp_frame_deny(template):
    policies = template.find_resources("AWS::CloudFront::ResponseHeadersPolicy")
    (policy,) = policies.values()
    sh = policy["Properties"]["ResponseHeadersPolicyConfig"]["SecurityHeadersConfig"]

    assert sh["FrameOptions"]["FrameOption"] == "DENY"
    assert sh["StrictTransportSecurity"]["AccessControlMaxAgeSec"] == 31536000
    assert sh["StrictTransportSecurity"]["IncludeSubdomains"] is True
    assert sh["ContentTypeOptions"]  # nosniff
    csp = sh["ContentSecurityPolicy"]["ContentSecurityPolicy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp


def test_all_s3_buckets_block_public_access(template):
    buckets = template.find_resources("AWS::S3::Bucket")
    assert len(buckets) == 2
    for props in buckets.values():
        pab = props["Properties"]["PublicAccessBlockConfiguration"]
        assert pab == {
            "BlockPublicAcls": True,
            "BlockPublicPolicy": True,
            "IgnorePublicAcls": True,
            "RestrictPublicBuckets": True,
        }


def test_all_s3_buckets_are_encrypted(template):
    buckets = template.find_resources("AWS::S3::Bucket")
    for props in buckets.values():
        assert "BucketEncryption" in props["Properties"]


def test_all_s3_bucket_policies_enforce_tls(template):
    """Each bucket policy denies non-TLS (aws:SecureTransport=false) requests."""
    policies = template.find_resources("AWS::S3::BucketPolicy")
    assert len(policies) == 2
    for props in policies.values():
        stmts = props["Properties"]["PolicyDocument"]["Statement"]
        deny_insecure = [
            s
            for s in stmts
            if s.get("Effect") == "Deny"
            and s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport")
            == "false"
        ]
        assert deny_insecure, json.dumps(stmts)


def test_website_bucket_has_server_access_logging(template):
    buckets = template.find_resources("AWS::S3::Bucket")
    website = [
        props
        for lid, props in buckets.items()
        if "WebsiteBucket" in lid
    ]
    (props,) = website
    assert "LoggingConfiguration" in props["Properties"]


def test_origin_access_control_uses_sigv4(template):
    oacs = template.find_resources("AWS::CloudFront::OriginAccessControl")
    (oac,) = oacs.values()
    cfg = oac["Properties"]["OriginAccessControlConfig"]
    assert cfg["SigningBehavior"] == "always"
    assert cfg["SigningProtocol"] == "sigv4"
    assert cfg["OriginAccessControlOriginType"] == "s3"
