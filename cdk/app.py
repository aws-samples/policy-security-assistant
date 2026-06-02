#!/usr/bin/env python3
"""CDK app entry point for Policy Security Assistant.

This stack is pinned to us-east-1 and is NOT region-agnostic. Two AWS
constraints force this:

1. The stack creates a CloudFront-scoped WAFv2 Web ACL (`scope=CLOUDFRONT`).
   That is a global resource and can only be created in us-east-1.
2. It uses the `us.` Bedrock cross-region inference profile for Claude
   Haiku 4.5, which resolves only from US regions.

The stack env is pinned to us-east-1 below so the CloudFront WAF and the
`execute-api`/CloudFront ARNs resolve to a concrete region instead of a token.
A guard fails fast with a clear message if the ambient environment targets a
different region, so a misconfigured profile produces an explicit error instead
of a confusing CloudFormation failure on the CloudFront WAF.
"""

import os

import aws_cdk as cdk

from stacks.security_assistant_stack import SecurityAssistantStack

STACK_REGION = "us-east-1"

app = cdk.App()

ambient_region = os.environ.get("CDK_DEFAULT_REGION") or os.environ.get("AWS_REGION")
if ambient_region and ambient_region != STACK_REGION:
    raise SystemExit(
        f"SecurityAssistant must be deployed to {STACK_REGION}: it creates a "
        f"CloudFront-scoped WAF (a global resource that only exists in "
        f"{STACK_REGION}) and uses the US Bedrock inference profile. The current "
        f"environment targets '{ambient_region}'. Re-run with a profile/region "
        f"set to {STACK_REGION} (e.g. AWS_REGION={STACK_REGION})."
    )

SecurityAssistantStack(
    app,
    "SecurityAssistantV2",
    env=cdk.Environment(
        account=os.environ.get("CDK_DEFAULT_ACCOUNT"),
        region=STACK_REGION,
    ),
)
app.synth()
