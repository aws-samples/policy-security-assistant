# How to Build a Security Assistant with Generative AI Using Amazon Bedrock and AWS

[Leer en español](./README.es.md) | [Leia em português](./README.pt.md)

Permission approvals slow down delivery. Project teams request [AWS Identity and Access Management (IAM)](https://aws.amazon.com/iam/) access, security teams validate it, and requests that miss least privilege trigger rounds of back-and-forth. This solution is a web self-service portal that checks whether an IAM policy follows the principle of least privilege and generates new policies from natural-language descriptions. It uses [Amazon Bedrock](https://aws.amazon.com/bedrock/) (Claude Haiku 4.5) and [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) to get permissions right the first time, without compromising security.

Organizations develop new projects and applications that need permissions to act on AWS services and resources. These permissions are defined in [IAM policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html), written in JSON.

Project teams request permissions for their applications, and the security team validates, approves, or rejects each request. Issues arise when a request does not follow least privilege. The problem grows when security teams lack detailed insight into the application and can only enforce best practices. These approval cycles become bottlenecks that delay new projects and features.

![security-flow](./images/security_flow.png)

Application teams often interact multiple times with the security department, aiming to gain the accesses their applications require.

Ensuring that permission requests adhere to the principle of least privilege from the start accelerates the approval process, reduces bottlenecks, and diminishes user frustration.

## Table of Contents

- [Web Self-Service Portal](#web-self-service-portal)
  - [Analyze Policy](#analyze-policy)
  - [Generate Policy](#generate-policy)
- [Architecture](#architecture)
- [Security](#security)
  - [Region](#region)
- [Implementation Guide](#implementation-guide)
  - [Prerequisites](#prerequisites)
  - [One-time setup](#one-time-setup)
  - [Build and deploy](#build-and-deploy)
  - [Redeploying after changes](#redeploying-after-changes)
  - [Local frontend development](#local-frontend-development)
- [Running Tests](#running-tests)
- [Cost Estimate](#cost-estimate)
  - [Fixed monthly cost](#fixed-monthly-cost-independent-of-traffic)
  - [Variable cost by usage tier](#variable-cost-by-usage-tier)
  - [Total](#total)
- [Cleanup](#cleanup)
- [MCP Server Integration](#mcp-server-integration)
- [Conclusion](#conclusion)
- [Note](#note)

## Web Self-Service Portal

The application is a web self-service portal with two main features:

### Analyze Policy

Users can paste an IAM policy in JSON format and receive a detailed analysis. Amazon Bedrock (Claude Haiku 4.5) validates the policy's syntax, assesses its compliance with the principle of least privilege based on specificity of actions, resource restrictions, effects, and conditions, highlights potential areas for improvement, and provides a compliance score on a scale of 1 to 10. Additionally, [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) validates the policy to surface syntax errors, security warnings, and best-practice suggestions.

After the initial analysis, users can continue the conversation — asking the assistant to fix specific issues, add conditions, restrict resources, or generate an improved version of the policy.

### Generate Policy

Users can describe the permissions they need in natural language, and the assistant generates a least-privilege IAM policy. If the request is too broad (e.g., "full access to EC2"), the assistant asks for more specific details instead of generating an unsafe policy. Users can refine the policy through conversation — for example, asking to restrict to a specific region, add tag-based conditions, or include additional permissions.

Generated policies are automatically validated by IAM Access Analyzer before being returned to the user.

![website](./images/security-assistant.gif)

## Architecture

The following architecture diagram describes how the self-service portal operates.

![architecture_diagram](./images/architecture_diagram.png)

The self-service portal uses [Amazon CloudFront](https://aws.amazon.com/cloudfront/) (1) as the single entry point, serving both the React frontend from an [Amazon S3](https://aws.amazon.com/s3/) bucket (2) and proxying API calls to [Amazon API Gateway](https://aws.amazon.com/api-gateway/) (3). CloudFront adds a secret origin header to API requests, ensuring that only requests through CloudFront reach the backend.

API Gateway invokes thin [AWS Lambda](https://aws.amazon.com/lambda/) adapters (4) that forward each request to one of two [Amazon Bedrock AgentCore Runtimes](https://docs.aws.amazon.com/bedrock-agentcore/) (5). Each runtime hosts an agent built with the [Strands Agents SDK](https://strandsagents.com/) that calls [Amazon Bedrock](https://aws.amazon.com/bedrock/) (6) with Claude Haiku 4.5, and [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) (7) for ground-truth policy validation. All requests are logged to [Amazon DynamoDB](https://aws.amazon.com/dynamodb/) (8) for audit purposes.

Both CloudFront and API Gateway are protected by [AWS WAFv2](https://aws.amazon.com/waf/) with managed rule groups for IP reputation, common exploits, and known bad inputs, plus a per-IP rate-based rule.

## Security

- The API Gateway is not directly exposed to the internet — all traffic flows through CloudFront, which adds a secret origin verification header. Lambda functions reject requests without this header. Lambdas read the secret from [AWS Secrets Manager](https://aws.amazon.com/secrets-manager/) at runtime; the value is never stored in the Lambda environment configuration.
- [AWS WAFv2](https://aws.amazon.com/waf/) protects both CloudFront and API Gateway with three AWS managed rule groups (IP reputation list, common rule set, known bad inputs) and a per-IP rate-based rule that blocks any source IP exceeding 600 requests in a 5-minute window. The rate rule is per-client and mitigates denial-of-wallet against the Bedrock-backed endpoint, complementing the account-wide API Gateway stage throttling. The common rule set's `SizeRestrictions_BODY` rule (which blocks bodies over 8 KB by default) is set to `Count` so that policies up to the 50 KB application limit are accepted; the Lambda adapter remains the authoritative size check.
- CloudFront returns security response headers on the web app: HSTS (1 year, `includeSubDomains`, `preload`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, a `Referrer-Policy`, and a Content-Security-Policy. These headers apply to the SPA only, not to `/api/*` responses.
- Single-page-app routing is handled by a CloudFront Function scoped to the web app behavior. `/api/*` error status codes (including WAF blocks and rate-limit responses) are passed through unchanged, so the frontend and the MCP client see real errors instead of a masked `200`.
- All traffic is encrypted in transit (HTTPS enforced, TLS 1.2 minimum).
- S3 buckets have public access fully blocked; access is only through CloudFront Origin Access Control (OAC).
- Lambda execution roles are scoped to `bedrock-agentcore:InvokeAgentRuntime` against the specific runtime ARN, plus `secretsmanager:GetSecretValue` on the single origin-verification secret. Lambdas have no direct Bedrock or IAM Access Analyzer permissions.
- Each AgentCore Runtime has its own execution role scoped to the specific Bedrock model ARN, the inference profile, `access-analyzer:ValidatePolicy`, scoped CloudWatch Logs, and the AWS-documented observability permissions (X-Ray trace ingestion plus `cloudwatch:PutMetricData` restricted to the `bedrock-agentcore` namespace). The runtime trust policy uses confused-deputy protection (`aws:SourceAccount` + `aws:SourceArn` conditions).
- API Gateway enforces a global request-rate cap via stage-level throttling (10 req/s steady, burst 20), which applies to all traffic because the API issues no API keys. (A usage-plan throttle/quota would not apply here — those are enforced per API key.) Request timeouts are aligned end-to-end at 29 seconds (the REST API integration ceiling): the API Gateway integration timeout and both Lambda adapter timeouts are set to 29s, so a slow request fails coherently instead of leaving a Lambda billing after the client has received a 504. Raising this ceiling requires an API Gateway account quota increase.
- All requests are logged to DynamoDB for audit trail and to CloudWatch for observability.
- X-Ray tracing is enabled on Lambda and API Gateway. Each AgentCore Runtime's execution role carries the AWS-documented permissions to emit its own traces and metrics; viewing service-generated spans in the CloudWatch GenAI Observability console also requires a one-time, account-level CloudWatch Transaction Search enablement (not performed by this stack).

### Region

This stack must be deployed to **us-east-1**. Two AWS constraints require it:

- It creates a CloudFront-scoped WAFv2 Web ACL (`scope=CLOUDFRONT`), which is a global resource that can only be created in us-east-1.
- It uses the `us.anthropic.claude-haiku-4-5-20251001-v1:0` cross-region inference profile, which resolves only from US regions.

The CDK app pins the stack environment to us-east-1 and fails fast with a clear message if your profile targets a different region, so a misconfigured deploy produces an explicit error rather than a confusing CloudFormation failure. Confirm that Claude Haiku 4.5 is enabled in your account before deploying.

## Implementation Guide

The solution is deployed using [AWS CDK](https://aws.amazon.com/cdk/). Amazon Bedrock models are [automatically accessible](https://aws.amazon.com/blogs/security/simplified-amazon-bedrock-model-access/) — no manual enablement is required.

### Prerequisites

- Python 3.13+
- Node.js 18+
- AWS CDK CLI (`npm install -g aws-cdk@latest`)
- [`uv`](https://docs.astral.sh/uv/) — used by CDK during synth to package the AgentCore Runtime agents (arm64 wheels). Install with `brew install uv` on macOS or follow the official guide.
- AWS CLI configured with appropriate credentials

### One-time setup

```bash
git clone https://github.com/aws-samples/policy-security-assistant.git
cd policy-security-assistant
npm install --prefix frontend
python -m venv cdk/.venv
source cdk/.venv/bin/activate
pip install -r cdk/requirements.txt
```

### Build and deploy

Run these from the repository root (the `--app "python3 cdk/app.py"` flag points the CDK CLI at the app from there). If you `cd cdk` first, drop the flag and the CLI will use `cdk.json` instead.

```bash
npm run build --prefix frontend
cdk bootstrap --app "python3 cdk/app.py" [--profile profilename]  # only needed on first deploy
cdk deploy --app "python3 cdk/app.py" [--profile profilename]
```

The CDK stack creates all the resources defined in the architecture. Once the deployment is completed, the CloudFront website URL will be displayed in the outputs. Open the link to access the security assistant.

No additional configuration is needed — CloudFront serves both the frontend and the API, so there are no API URLs or keys to configure manually.

### Redeploying after changes

- Lambda-only changes: `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`
- Frontend changes: `npm run build --prefix frontend` then `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`
- Infrastructure changes: `cdk diff --app "python3 cdk/app.py" [--profile profilename]` to preview, then `cdk deploy --app "python3 cdk/app.py" [--profile profilename]`

### Local frontend development

The Vite dev server has no proxy configured by default. To work on the frontend against an already-deployed backend, point `/api` at your CloudFront distribution via the `DEV_API_PROXY` environment variable — no need to edit `vite.config.ts`:

```bash
DEV_API_PROXY=https://dXXXXXXXX.cloudfront.net npm run dev --prefix frontend
```

## Running Tests

```bash
pip install -r backend/requirements-test.txt
python -m pytest backend/tests/ -v
```

## Cost Estimate

The figures below are estimates for `us-east-1`, list price, taxes excluded, as of June 2026. Verify against the linked pricing pages before relying on them. Two usage tiers are modeled: a low-traffic internal tool (1,000 requests/month) and a moderate one (10,000 requests/month). Each request is assumed to use about 2,000 input and 1,500 output tokens — a system prompt plus a policy or description, and a markdown response.

### Fixed monthly cost (independent of traffic)

These resources cost the same whether the portal serves 10 requests or 10,000.

| Service | Driver | Estimated monthly cost |
|---|---|---|
| [AWS WAFv2](https://aws.amazon.com/waf/pricing/) | 2 web ACLs (CloudFront + API Gateway) × ($5 ACL + 3 managed rule groups + 1 rate rule) | ~$18 |
| [AWS Secrets Manager](https://aws.amazon.com/secrets-manager/pricing/) | 1 origin-verification secret | ~$0.40 |
| [Amazon CloudWatch](https://aws.amazon.com/cloudwatch/pricing/) | 1 dashboard + 3 alarms | ~$3 |
| **Fixed subtotal** | | **~$21** |

WAF is the dominant fixed cost. Removing the second (REGIONAL) web ACL on API Gateway roughly halves the WAF line if you accept CloudFront-only protection.

### Variable cost by usage tier

| Service | 1,000 req/month | 10,000 req/month |
|---|---|---|
| [Amazon Bedrock](https://aws.amazon.com/bedrock/pricing/) — Claude Haiku 4.5 ($1.00/M input, $5.00/M output) | ~$9 | ~$95 |
| [Amazon Bedrock AgentCore Runtime](https://aws.amazon.com/bedrock/agentcore/pricing/) — active CPU/memory, billed per second (no charge during LLM I/O wait) | a few dollars | a few dollars |
| [Amazon API Gateway](https://aws.amazon.com/api-gateway/pricing/) — REST, $3.50/M requests | <$0.01 | ~$0.04 |
| [AWS Lambda](https://aws.amazon.com/lambda/pricing/) — thin adapters, within the 1M-request free tier | $0 | $0 |
| [Amazon DynamoDB](https://aws.amazon.com/dynamodb/pricing/) — on-demand audit writes | <$0.01 | ~$0.02 |
| [Amazon CloudFront](https://aws.amazon.com/cloudfront/pricing/) — within the 1 TB/month free tier | $0 | $0 |
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) — `ValidatePolicy` | $0 | $0 |
| **Variable subtotal** | **~$11** | **~$100** |

### Total

| Tier | Estimated monthly total |
|---|---|
| Low traffic (1,000 req/month) | **~$32** |
| Moderate traffic (10,000 req/month) | **~$121** |

Bedrock token usage dominates the bill at every tier. To control it: shorten the system prompts in the agents, cap conversation history (already limited to 20 messages), and route low-stakes turns to a smaller model if you add one. The AgentCore Runtime line stays small because billing pauses during the LLM I/O wait, which is most of each request.

Two notes on accuracy:
- The AgentCore Runtime per-second CPU and memory rates are consumption-based and not stated as a single unit price here — confirm the current rate on the [AgentCore pricing page](https://aws.amazon.com/bedrock/agentcore/pricing/). For this low-concurrency workload the cost is minor relative to Bedrock.
- New AWS accounts receive up to $200 in AWS Free Tier credits (applicable to AgentCore and other eligible services), which can offset the first months.

## Cleanup

To remove all resources and stop incurring costs:

```bash
cdk destroy --app "python3 cdk/app.py" [--profile profilename]
```

This will delete all resources created by the stack. Note that the DynamoDB audit table and the S3 logging bucket have `RemovalPolicy.RETAIN` and will not be deleted automatically — remove them manually from the AWS console if no longer needed.

## MCP Server Integration

The repository includes an [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) server in `mcp-server/` so agents like Claude Desktop, Kiro, or Cursor can use the deployed assistant directly. Two tools are exposed:

- `analyze_iam_policy(policy, lang)` — returns the markdown analysis plus IAM Access Analyzer findings.
- `generate_iam_policy(description, lang)` — returns either a generated policy with explanation, or a refusal asking for more specifics.

The server is a thin client over the deployed CloudFront URL — no extra credentials are required.

```bash
pip install -e ./mcp-server
export POLICY_ASSISTANT_URL=https://dXXXXXXXX.cloudfront.net
```

Example Claude Desktop config:

```json
{
  "mcpServers": {
    "policy-security-assistant": {
      "command": "policy-security-assistant-mcp",
      "env": { "POLICY_ASSISTANT_URL": "https://dXXXXXXXX.cloudfront.net" }
    }
  }
}
```

Today the MCP server runs locally over stdio. A future release will add a remote streamable-HTTP transport on the same CloudFront distribution, with API-key auth backed by an API Gateway usage plan (introduced alongside that change). See [`mcp-server/README.md`](./mcp-server/README.md) for details.

## Conclusion

Using Amazon Bedrock and IAM Access Analyzer, it's possible to construct a self-service portal to assess if an Amazon IAM policy adheres to the principle of least privilege, and to generate new policies from natural language descriptions. The conversational interface allows users to iteratively refine policies until they meet security requirements, speeding up interactions between the security and application development areas.

Additionally, it's possible to modify this solution to integrate it into your organization's permission request workflow, for example, to automatically reject requests that don't meet a minimum compliance score. This will reduce the security team's backlog, leaving human interaction only for requests that comply with best practices.

## Note

This solution is a demonstration: The automated policy analysis and generation should be considered a suggestion. Before implementing any policy in your organization, make sure to validate it with a security specialist.


---

Author: Hernan Fernandez Retamal
