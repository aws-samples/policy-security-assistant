"""CDK Stack for Policy Security Assistant.

Author: Hernan Fernandez Retamal
"""

import os

from aws_cdk import (
    Duration,
    RemovalPolicy,
    Stack,
    CfnOutput,
    aws_s3 as s3,
    aws_s3_deployment as s3deploy,
    aws_cloudfront as cloudfront,
    aws_cloudfront_origins as origins,
    aws_apigateway as apigw,
    aws_lambda as lambda_,
    aws_iam as iam,
    aws_dynamodb as dynamodb,
    aws_wafv2 as wafv2,
    aws_logs as logs,
    aws_cloudwatch as cw,
    aws_secretsmanager as secretsmanager,
)
from constructs import Construct

from .agent_runtime import AgentRuntime

# Header name used to verify requests come through CloudFront.
# The secret value is stored in Secrets Manager (see stack init).
ORIGIN_VERIFY_HEADER = "x-origin-verify"


class SecurityAssistantStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ── Origin verify secret (stable across deploys) ──
        # Stored in Secrets Manager so the value is generated once and reused
        # on subsequent deploys.
        #
        # Two consumers, two access patterns:
        #  - Lambda adapters read the secret at runtime via GetSecretValue
        #    (ORIGIN_VERIFY_SECRET_ARN below). The plaintext value is never
        #    baked into the Lambda environment.
        #  - CloudFront injects the secret as a static custom origin header.
        #    CloudFront cannot read Secrets Manager at request time, so the
        #    literal value must live in the distribution config. This is the
        #    standard CloudFront→API Gateway origin-verification pattern; the
        #    value is only readable with cloudfront:GetDistributionConfig.
        origin_secret = secretsmanager.Secret(
            self, "OriginVerifySecret",
            description="Origin verification secret for CloudFront -> API Gateway",
            generate_secret_string=secretsmanager.SecretStringGenerator(
                exclude_punctuation=True,
                password_length=64,
            ),
            removal_policy=RemovalPolicy.DESTROY,
        )
        # Used only for the CloudFront custom origin header (unavoidable literal).
        origin_secret_value = origin_secret.secret_value.unsafe_unwrap()

        # ── DynamoDB Audit Table ──
        audit_table = dynamodb.Table(
            self, "AuditTable",
            partition_key=dynamodb.Attribute(name="request_id", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="timestamp", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.RETAIN,
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=True,
            ),
        )

        # ── AgentCore Runtimes (deployed via direct code zip — no Docker) ──
        # The agents call Bedrock + IAM Access Analyzer in the stack deploy
        # region (us-east-1, see cdk/app.py). bedrock_region is omitted so
        # AgentRuntime defaults it to Stack.of(self).region — which is us-east-1
        # here. The model is the US cross-region inference profile (us.anthropic.*),
        # which is why the stack targets a US region.
        analyze_agent = AgentRuntime(
            self, "AnalyzePolicyAgent",
            agent_name="analyze_policy",
            runtime_name="policy_security_analyze",
            model_id="us.anthropic.claude-haiku-4-5-20251001-v1:0",
        )

        generate_agent = AgentRuntime(
            self, "GeneratePolicyAgent",
            agent_name="generate_policy",
            runtime_name="policy_security_generate",
            model_id="us.anthropic.claude-haiku-4-5-20251001-v1:0",
        )

        # ── Analyze Policy Lambda (thin adapter → AgentCore Runtime) ──
        analyze_fn = lambda_.Function(
            self, "AnalyzePolicyFn",
            runtime=lambda_.Runtime.PYTHON_3_13,
            handler="index.lambda_handler",
            code=lambda_.Code.from_asset(
                os.path.join(os.path.dirname(__file__), "..", "..", "backend", "lambda", "analyze_policy")
            ),
            # Aligned with the API Gateway REST integration ceiling (29s). The
            # adapter's only slow call is invoke_agent_runtime; if the agent
            # exceeds 29s the integration returns 504, so a longer Lambda
            # timeout would only keep billing after the client already gave up.
            timeout=Duration.seconds(29),
            memory_size=512,
            tracing=lambda_.Tracing.ACTIVE,
            environment={
                "AUDIT_TABLE_NAME": audit_table.table_name,
                "AGENT_RUNTIME_ARN": analyze_agent.runtime_arn,
                "AGENT_REGION": Stack.of(self).region,
                "ORIGIN_VERIFY_HEADER": ORIGIN_VERIFY_HEADER,
                "ORIGIN_VERIFY_SECRET_ARN": origin_secret.secret_arn,
                # ALLOWED_ORIGIN is set via add_environment after the CloudFront
                # distribution is created (circular dependency workaround).
            },
            log_group=logs.LogGroup(
                self, "AnalyzePolicyLogGroup",
                retention=logs.RetentionDays.TWO_WEEKS,
                removal_policy=RemovalPolicy.DESTROY,
            ),
        )
        audit_table.grant_write_data(analyze_fn)
        origin_secret.grant_read(analyze_fn)
        analyze_fn.add_to_role_policy(iam.PolicyStatement(
            actions=["bedrock-agentcore:InvokeAgentRuntime"],
            resources=[
                analyze_agent.runtime_arn,
                f"{analyze_agent.runtime_arn}/*",
            ],
        ))

        # ── Generate Policy Lambda (thin adapter → AgentCore Runtime) ──
        generate_fn = lambda_.Function(
            self, "GeneratePolicyFn",
            runtime=lambda_.Runtime.PYTHON_3_13,
            handler="index.lambda_handler",
            code=lambda_.Code.from_asset(
                os.path.join(os.path.dirname(__file__), "..", "..", "backend", "lambda", "generate_policy")
            ),
            # See AnalyzePolicyFn: aligned with the 29s API Gateway integration ceiling.
            timeout=Duration.seconds(29),
            memory_size=512,
            tracing=lambda_.Tracing.ACTIVE,
            environment={
                "AUDIT_TABLE_NAME": audit_table.table_name,
                "AGENT_RUNTIME_ARN": generate_agent.runtime_arn,
                "AGENT_REGION": Stack.of(self).region,
                "ORIGIN_VERIFY_HEADER": ORIGIN_VERIFY_HEADER,
                "ORIGIN_VERIFY_SECRET_ARN": origin_secret.secret_arn,
            },
            log_group=logs.LogGroup(
                self, "GeneratePolicyLogGroup",
                retention=logs.RetentionDays.TWO_WEEKS,
                removal_policy=RemovalPolicy.DESTROY,
            ),
        )
        audit_table.grant_write_data(generate_fn)
        origin_secret.grant_read(generate_fn)
        generate_fn.add_to_role_policy(iam.PolicyStatement(
            actions=["bedrock-agentcore:InvokeAgentRuntime"],
            resources=[
                generate_agent.runtime_arn,
                f"{generate_agent.runtime_arn}/*",
            ],
        ))

        # ── API Gateway ──
        api_log_group = logs.LogGroup(
            self, "ApiLogGroup",
            retention=logs.RetentionDays.TWO_WEEKS,
            removal_policy=RemovalPolicy.DESTROY,
        )

        api = apigw.RestApi(
            self, "PolicySecurityAssistantApi",
            rest_api_name="PolicySecurityAssistantApi",
            description="Policy Security Assistant API",
            deploy_options=apigw.StageOptions(
                stage_name="prod",
                tracing_enabled=True,
                # Stage-level (account-wide) throttling. Unlike a usage plan,
                # whose throttle/quota are enforced PER API KEY, these
                # MethodSettings apply to every request on the stage regardless
                # of API keys — and this API issues none (api_key_required=False).
                # This is the real global request-rate cap for anonymous traffic;
                # the WAF per-IP rate rule (600/5min) is the per-client cap on top
                # of it. Daily quotas are intentionally omitted: API Gateway can
                # only enforce a quota per API key, so it would be a no-op here.
                throttling_rate_limit=10,
                throttling_burst_limit=20,
                access_log_destination=apigw.LogGroupLogDestination(api_log_group),
                access_log_format=apigw.AccessLogFormat.json_with_standard_fields(
                    caller=True, http_method=True, ip=True, protocol=True,
                    request_time=True, resource_path=True, response_length=True,
                    status=True, user=True,
                ),
            ),
            endpoint_types=[apigw.EndpointType.REGIONAL],
        )

        # /api/security-assistant
        # Integration timeout pinned to the REST API ceiling (29s). Raising it
        # requires an account-level API Gateway quota increase; revisit with an
        # async pattern if Claude turns routinely exceed 29s.
        api_resource = api.root.add_resource("api")
        security_resource = api_resource.add_resource("security-assistant")
        security_resource.add_method(
            "POST",
            apigw.LambdaIntegration(analyze_fn, timeout=Duration.seconds(29)),
            api_key_required=False,
        )

        # /api/generate-policy
        generate_resource = api_resource.add_resource("generate-policy")
        generate_resource.add_method(
            "POST",
            apigw.LambdaIntegration(generate_fn, timeout=Duration.seconds(29)),
            api_key_required=False,
        )

        # CORS preflight is registered after the CloudFront distribution is
        # created (see below) so the preflight Access-Control-Allow-Origin can be
        # pinned to the CloudFront origin — matching the Lambda's real responses
        # instead of returning "*". Same circular-dependency workaround used for
        # the Lambda ALLOWED_ORIGIN env var.

        # ── S3 Buckets ──
        logging_bucket = s3.Bucket(
            self, "LoggingBucket",
            versioned=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            removal_policy=RemovalPolicy.RETAIN,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_PREFERRED,
        )

        website_bucket = s3.Bucket(
            self, "WebsiteBucket",
            versioned=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            server_access_logs_bucket=logging_bucket,
            server_access_logs_prefix="website-logs/",
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=True,
        )

        # ── CloudFront WAF ──
        # scope=CLOUDFRONT is a global WAFv2 resource and can ONLY be created in
        # us-east-1. This is why the stack is pinned to us-east-1 in cdk/app.py.
        # Do not move this to a REGIONAL scope or another region.
        cloudfront_waf = self._create_waf_web_acl("CloudFrontWAF", "CLOUDFRONT")

        # ── Security response headers (change: HSTS, CSP, anti-clickjacking) ──
        # Applied to the SPA (default) behavior only. The API behavior keeps the
        # CORS headers the Lambda sets; a CSP on JSON responses is not useful and
        # a managed CORS policy here would conflict with the adapter's headers.
        # CSP notes:
        #  - 'unsafe-inline' in style-src is required for the inline style={{...}}
        #    attributes used in the React components.
        #  - connect-src 'self' covers fetch() to /api/* (same CloudFront origin).
        security_headers = cloudfront.ResponseHeadersPolicy(
            self, "SecurityHeadersPolicy",
            response_headers_policy_name=f"{self.stack_name}-SecurityHeaders",
            comment="HSTS, CSP, and anti-clickjacking headers for the SPA",
            security_headers_behavior=cloudfront.ResponseSecurityHeadersBehavior(
                strict_transport_security=cloudfront.ResponseHeadersStrictTransportSecurity(
                    access_control_max_age=Duration.days(365),
                    include_subdomains=True,
                    preload=True,
                    override=True,
                ),
                content_type_options=cloudfront.ResponseHeadersContentTypeOptions(override=True),
                frame_options=cloudfront.ResponseHeadersFrameOptions(
                    frame_option=cloudfront.HeadersFrameOption.DENY,
                    override=True,
                ),
                referrer_policy=cloudfront.ResponseHeadersReferrerPolicy(
                    referrer_policy=cloudfront.HeadersReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN,
                    override=True,
                ),
                content_security_policy=cloudfront.ResponseHeadersContentSecurityPolicy(
                    content_security_policy=(
                        "default-src 'self'; "
                        "script-src 'self'; "
                        "style-src 'self' 'unsafe-inline'; "
                        "img-src 'self' data:; "
                        "font-src 'self'; "
                        "connect-src 'self'; "
                        "object-src 'none'; "
                        "base-uri 'self'; "
                        "frame-ancestors 'none'"
                    ),
                    override=True,
                ),
            ),
        )

        # ── SPA routing function (change: stop masking /api/* errors) ──
        # Previously distribution-level error_responses mapped 403/404 -> 200
        # index.html for EVERY behavior, including /api/*. That turned WAF blocks
        # and real API errors into HTML 200s, breaking the MCP client and the
        # frontend's error handling. This viewer-request function is attached to
        # the SPA (default) behavior only, so /api/* status codes pass through
        # untouched. Requests without a file extension are rewritten to
        # /index.html for client-side routing.
        spa_routing_fn = cloudfront.Function(
            self, "SpaRoutingFunction",
            code=cloudfront.FunctionCode.from_inline(
                "function handler(event) {\n"
                "  var request = event.request;\n"
                "  var uri = request.uri;\n"
                "  if (uri === '/' || uri.indexOf('.') === -1) {\n"
                "    request.uri = '/index.html';\n"
                "  }\n"
                "  return request;\n"
                "}\n"
            ),
            runtime=cloudfront.FunctionRuntime.JS_2_0,
            comment="SPA fallback routing for the default behavior only",
        )

        # ── CloudFront Distribution (two origins: S3 + API Gateway) ──
        # API origin with secret header verification
        api_origin = origins.HttpOrigin(
            f"{api.rest_api_id}.execute-api.{Stack.of(self).region}.amazonaws.com",
            origin_path="/prod",
            custom_headers={ORIGIN_VERIFY_HEADER: origin_secret_value},
            protocol_policy=cloudfront.OriginProtocolPolicy.HTTPS_ONLY,
        )

        distribution = cloudfront.Distribution(
            self, "Distribution",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3BucketOrigin.with_origin_access_control(website_bucket),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                response_headers_policy=security_headers,
                function_associations=[
                    cloudfront.FunctionAssociation(
                        function=spa_routing_fn,
                        event_type=cloudfront.FunctionEventType.VIEWER_REQUEST,
                    ),
                ],
            ),
            additional_behaviors={
                "/api/*": cloudfront.BehaviorOptions(
                    origin=api_origin,
                    viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                    allowed_methods=cloudfront.AllowedMethods.ALLOW_ALL,
                    cache_policy=cloudfront.CachePolicy.CACHING_DISABLED,
                    origin_request_policy=cloudfront.OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
                ),
            },
            default_root_object="index.html",
            minimum_protocol_version=cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
            web_acl_id=cloudfront_waf.attr_arn,
            # No distribution-level error_responses: SPA routing is handled by the
            # viewer-request function above, scoped to the default behavior. This
            # keeps /api/* error status codes intact for the MCP client and frontend.
        )

        # ── Deploy Frontend to S3 ──
        frontend_path = os.path.join(os.path.dirname(__file__), "..", "..", "frontend", "dist")
        s3deploy.BucketDeployment(
            self, "DeployFrontend",
            sources=[s3deploy.Source.asset(frontend_path)],
            destination_bucket=website_bucket,
            distribution=distribution,
            distribution_paths=["/*"],
        )

        # Set ALLOWED_ORIGIN env var on Lambdas now that the CloudFront domain is known
        allowed_origin = f"https://{distribution.distribution_domain_name}"
        analyze_fn.add_environment("ALLOWED_ORIGIN", allowed_origin)
        generate_fn.add_environment("ALLOWED_ORIGIN", allowed_origin)

        # CORS preflight, pinned to the CloudFront origin now that it is known.
        # This matches the Access-Control-Allow-Origin the Lambda adapters return
        # on real responses (ALLOWED_ORIGIN above) instead of returning "*", so
        # the preflight and the actual response advertise the same locked origin.
        for resource in (security_resource, generate_resource):
            resource.add_cors_preflight(
                allow_origins=[allowed_origin], allow_methods=["POST", "OPTIONS"],
                allow_headers=["Content-Type"],
            )

        # ── API WAF ──
        # REGIONAL ACL also carries the VerifyOriginHeader rule (origin_header +
        # origin_secret) so direct hits to the public API Gateway endpoint that
        # lack the CloudFront-injected secret are blocked at the WAF, before the
        # Lambda. The CloudFront ACL above is created WITHOUT these args.
        api_waf = self._create_waf_web_acl(
            "ApiWAF", "REGIONAL",
            origin_header=ORIGIN_VERIFY_HEADER,
            origin_secret=origin_secret_value,
        )
        wafv2.CfnWebACLAssociation(
            self, "ApiWafAssociation",
            resource_arn=api.deployment_stage.stage_arn,
            web_acl_arn=api_waf.attr_arn,
        )

        # ── Observability ──
        lambda_errors = analyze_fn.metric_errors(period=Duration.minutes(5))
        lambda_duration = analyze_fn.metric_duration(period=Duration.minutes(5))
        lambda_invocations = analyze_fn.metric_invocations(period=Duration.minutes(5))
        gen_errors = generate_fn.metric_errors(period=Duration.minutes(5))
        gen_duration = generate_fn.metric_duration(period=Duration.minutes(5))
        gen_invocations = generate_fn.metric_invocations(period=Duration.minutes(5))

        cw.Alarm(self, "LambdaErrorAlarm", metric=lambda_errors, threshold=5,
                 evaluation_periods=1, alarm_description="Lambda errors exceeded 5 in 5 min",
                 comparison_operator=cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD)
        cw.Alarm(self, "LambdaDurationAlarm", metric=lambda_duration, threshold=30000,
                 evaluation_periods=2, alarm_description="Lambda duration exceeded 30s",
                 comparison_operator=cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD)

        api_5xx = api.metric_server_error(period=Duration.minutes(5))
        api_4xx = api.metric_client_error(period=Duration.minutes(5))
        cw.Alarm(self, "Api5xxAlarm", metric=api_5xx, threshold=5,
                 evaluation_periods=1, alarm_description="API 5xx errors exceeded 5 in 5 min")

        dashboard = cw.Dashboard(self, "SecurityAssistantDashboard", dashboard_name="SecurityAssistant")
        dashboard.add_widgets(
            cw.GraphWidget(title="Analyze — Invocations", left=[lambda_invocations]),
            cw.GraphWidget(title="Analyze — Errors", left=[lambda_errors]),
            cw.GraphWidget(title="Analyze — Duration (ms)", left=[lambda_duration]),
            cw.GraphWidget(title="Generate — Invocations", left=[gen_invocations]),
            cw.GraphWidget(title="Generate — Errors", left=[gen_errors]),
            cw.GraphWidget(title="Generate — Duration (ms)", left=[gen_duration]),
            cw.GraphWidget(title="API 4xx / 5xx", left=[api_4xx, api_5xx]),
        )

        # ── Outputs ──
        CfnOutput(self, "WebsiteURL", value=f"https://{distribution.distribution_domain_name}")
        CfnOutput(self, "ApiURL", value=api.url)
        CfnOutput(self, "DashboardURL",
                  value=f"https://console.aws.amazon.com/cloudwatch/home?region=us-east-1#dashboards:name=SecurityAssistant")
        CfnOutput(self, "AnalyzeAgentArn", value=analyze_agent.runtime_arn,
                  description="ARN of the AgentCore Runtime for policy analysis")
        CfnOutput(self, "GenerateAgentArn", value=generate_agent.runtime_arn,
                  description="ARN of the AgentCore Runtime for policy generation")

    # ── Helper: WAF WebACL ──
    def _create_waf_web_acl(
        self, id: str, scope: str,
        origin_header: str | None = None, origin_secret: str | None = None,
    ) -> wafv2.CfnWebACL:
        # Per-IP rate limit (change: denial-of-wallet protection).
        # WAF evaluates the count over a trailing 5-minute window. 600 requests
        # per IP per 5 min (~2 req/s sustained) sits well above normal
        # interactive use but blocks scripted abuse of the public LLM endpoint.
        # This is per-client, unlike the account-wide API Gateway stage throttling.
        RATE_LIMIT_PER_IP = 600

        rate_rule = wafv2.CfnWebACL.RuleProperty(
            name="RateLimitPerIP",
            priority=10,
            action=wafv2.CfnWebACL.RuleActionProperty(block={}),
            statement=wafv2.CfnWebACL.StatementProperty(
                rate_based_statement=wafv2.CfnWebACL.RateBasedStatementProperty(
                    limit=RATE_LIMIT_PER_IP,
                    aggregate_key_type="IP",
                ),
            ),
            visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                sampled_requests_enabled=True, cloud_watch_metrics_enabled=True,
                metric_name=f"{id}RateLimitMetric",
            ),
        )

        # Managed rules start at priority 1 so the REGIONAL ACL's origin-verify
        # rule (priority 0, added below) evaluates first. WAF evaluates rules in
        # ascending priority order.
        managed_rules = [
            ("AWSManagedRulesAmazonIpReputationList", 1),
            ("AWSManagedRulesCommonRuleSet", 2),
            ("AWSManagedRulesKnownBadInputsRuleSet", 3),
        ]
        rules = [rate_rule]

        # Origin verification at the WAF edge (REGIONAL only).
        # CloudFront injects `x-origin-verify: <secret>` into every request it
        # forwards to API Gateway. API Gateway does NOT support CloudFront OAC,
        # so it cannot identify the calling distribution — the secret header is
        # the only signal that a request came through CloudFront. This rule
        # BLOCKS any request whose header is absent or does not match the secret,
        # stopping direct API Gateway hits at the WAF before they ever invoke the
        # Lambda (saving the invocation cost the adapter check would otherwise
        # incur). The adapter's own _verify_origin stays as defense in depth.
        #
        # Only added to the REGIONAL (API Gateway) ACL. The CLOUDFRONT ACL must
        # NOT have it: at the CloudFront edge the header has not been injected
        # yet, so this rule would block all legitimate traffic.
        if origin_header and origin_secret:
            verify_rule = wafv2.CfnWebACL.RuleProperty(
                name="VerifyOriginHeader",
                # Highest precedence: reject spoofed/direct traffic before the
                # rate-based and managed rules spend any evaluation on it. WAF
                # evaluates rules in ascending priority order, so this must be
                # the lowest number of any rule in the ACL.
                priority=0,
                action=wafv2.CfnWebACL.RuleActionProperty(block={}),
                statement=wafv2.CfnWebACL.StatementProperty(
                    # NOT(header == secret) → matches absent or mismatched header.
                    not_statement=wafv2.CfnWebACL.NotStatementProperty(
                        statement=wafv2.CfnWebACL.StatementProperty(
                            byte_match_statement=wafv2.CfnWebACL.ByteMatchStatementProperty(
                                field_to_match=wafv2.CfnWebACL.FieldToMatchProperty(
                                    single_header={"Name": origin_header},
                                ),
                                positional_constraint="EXACTLY",
                                search_string=origin_secret,
                                text_transformations=[
                                    wafv2.CfnWebACL.TextTransformationProperty(
                                        priority=0, type="NONE",
                                    ),
                                ],
                            ),
                        ),
                    ),
                ),
                visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                    sampled_requests_enabled=True, cloud_watch_metrics_enabled=True,
                    metric_name=f"{id}VerifyOriginMetric",
                ),
            )
            rules.append(verify_rule)
        for name, priority in managed_rules:
            # The Common Rule Set's SizeRestrictions_BODY rule blocks request
            # bodies over 8 KB by default. Our adapters accept policies up to
            # 50 KB (MAX_POLICY_SIZE), so without this override a 8-50 KB policy
            # would be blocked by WAF (403) before reaching API Gateway, despite
            # passing the adapter's own size check. Set that single rule to Count
            # so the adapter's 50 KB limit is the effective ceiling. All other
            # Common Rule Set rules keep their default Block action.
            rule_action_overrides = None
            if name == "AWSManagedRulesCommonRuleSet":
                rule_action_overrides = [
                    wafv2.CfnWebACL.RuleActionOverrideProperty(
                        name="SizeRestrictions_BODY",
                        action_to_use=wafv2.CfnWebACL.RuleActionProperty(
                            count=wafv2.CfnWebACL.CountActionProperty(),
                        ),
                    ),
                ]
            rules.append(wafv2.CfnWebACL.RuleProperty(
                name=name, priority=priority,
                override_action=wafv2.CfnWebACL.OverrideActionProperty(none={}),
                statement=wafv2.CfnWebACL.StatementProperty(
                    managed_rule_group_statement=wafv2.CfnWebACL.ManagedRuleGroupStatementProperty(
                        vendor_name="AWS", name=name,
                        rule_action_overrides=rule_action_overrides,
                    )
                ),
                visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                    sampled_requests_enabled=True, cloud_watch_metrics_enabled=True,
                    metric_name=f"{name}Metric",
                ),
            ))
        return wafv2.CfnWebACL(
            self, id, scope=scope,
            default_action=wafv2.CfnWebACL.DefaultActionProperty(allow={}),
            visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                sampled_requests_enabled=True, cloud_watch_metrics_enabled=True,
                metric_name=f"{id}Metric",
            ),
            rules=rules,
        )
