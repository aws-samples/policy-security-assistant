# Policy Security Assistant — MCP Server

An [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) server that lets agents (Claude Desktop, Kiro, Cursor, custom clients) use the deployed Policy Security Assistant to analyze and generate AWS IAM policies.

The server is a thin client over the deployed CloudFront URL. CloudFront fronts the API Gateway with a secret origin header and WAF rate limits, so no extra credentials are needed in the MCP client — only the public URL.

The deployed assistant runs as Amazon Bedrock AgentCore Runtimes (Strands Agents + Claude Haiku 4.5) behind thin Lambda adapters, but the MCP server does not need to know that — it consumes the same REST API regardless of how the backend evolves.

## Table of Contents

- [Demo](#demo)
- [Tools](#tools)
- [Transports](#transports)
- [Install](#install)
- [Configure](#configure)
  - [Claude Desktop](#claude-desktop)
  - [Kiro / Cursor / generic clients](#kiro--cursor--generic-clients)
- [Development](#development)
- [Roadmap](#roadmap)
- [Security notes](#security-notes)

## Demo

![MCP server demo](../images/mcp.gif)

## Tools

| Tool | Inputs | Returns |
|---|---|---|
| `analyze_iam_policy` | `policy` (JSON string), `lang` (`en` \| `es` \| `pt`) | `{analysis, aa_findings, request_id}` |
| `generate_iam_policy` | `description` (string), `lang` (`en` \| `es` \| `pt`) | `{safe: true, policy, explanation, aa_findings, request_id}` or `{safe: false, message, request_id}` |

`analysis` is a Markdown response from Claude Haiku 4.5 (compliance score, issues, recommended improvements). `aa_findings` is the structured output of IAM Access Analyzer `ValidatePolicy`.

## Transports

- **stdio** (this version) — local subprocess launched by your MCP client.
- **streamable-http** — planned for a future release as a remote endpoint on the same CloudFront distribution. The tool implementations are transport-agnostic, so the migration will not change the tool contracts.

## Install

Requires Python 3.10+ and a deployed Policy Security Assistant stack. The CloudFront URL is printed as the `WebsiteURL` output of `cdk deploy`.

```bash
pip install -e ./mcp-server          # from the repo root, editable install
# or, once published:
# pip install policy-security-assistant-mcp
```

## Configure

The server needs one environment variable:

```bash
export POLICY_ASSISTANT_URL=https://dXXXXXXXX.cloudfront.net
```

### Claude Desktop

Edit `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "policy-security-assistant": {
      "command": "policy-security-assistant-mcp",
      "env": {
        "POLICY_ASSISTANT_URL": "https://dXXXXXXXX.cloudfront.net"
      }
    }
  }
}
```

### Kiro / Cursor / generic clients

Use the same `command` + `env` pattern in their MCP settings. If the client cannot find the script on `PATH`, use the module form:

```json
{
  "command": "python",
  "args": ["-m", "policy_security_assistant_mcp"],
  "env": { "POLICY_ASSISTANT_URL": "https://dXXXXXXXX.cloudfront.net" }
}
```

## Development

```bash
pip install -e "./mcp-server[dev]"
python -m pytest mcp-server/tests/ -v
```

Run the server manually for debugging:

```bash
POLICY_ASSISTANT_URL=https://dXXXXXXXX.cloudfront.net \
  python -m policy_security_assistant_mcp
```

Inspect with the official MCP Inspector:

```bash
npx -y @modelcontextprotocol/inspector \
  policy-security-assistant-mcp
```

## Roadmap

- v0.1 (this release): stdio transport, two tools.
- v0.2: remote streamable-HTTP transport on `/mcp` of the same CloudFront distribution, with API-key auth backed by an API Gateway usage plan (added alongside that change).
- v0.3: optional `validate_iam_policy` tool that runs only IAM Access Analyzer (no Bedrock, no token cost).

## Security notes

- The client never sends credentials. All trust is delegated to CloudFront + WAF on the upstream API. WAF enforces a per-IP rate limit (600 requests / 5 min) on top of API Gateway's account-wide stage throttling, so abusive clients are throttled at the edge.
- Input size limits enforced upstream: 50 KB policy, 5 KB description.
- The server validates that `policy` is parseable JSON before the network round-trip.
