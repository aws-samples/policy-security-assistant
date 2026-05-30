"""FastMCP server exposing the Policy Security Assistant tools.

The tool implementations are transport-agnostic. The same `build_server`
function is used by the stdio entry point today and can power a future
remote (streamable-HTTP) deployment without changes to the tools.
"""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from mcp.server.fastmcp import FastMCP
from pydantic import Field

from .client import PolicyAssistantClient, PolicyAssistantError

Lang = Literal["en", "es", "pt"]

SERVER_NAME = "policy-security-assistant"

SERVER_INSTRUCTIONS = (
    "Tools for analyzing and generating AWS IAM policies via the Policy "
    "Security Assistant. Use `analyze_iam_policy` to score an existing "
    "policy against the principle of least privilege and surface IAM "
    "Access Analyzer findings. Use `generate_iam_policy` to produce a "
    "least-privilege policy from a natural-language description. The "
    "tool may refuse to generate a policy when the request is too broad "
    "and ask for more specifics."
)


def build_server(client: PolicyAssistantClient | None = None) -> FastMCP:
    """Build the FastMCP server. Accepts an injected client for tests."""
    mcp = FastMCP(name=SERVER_NAME, instructions=SERVER_INSTRUCTIONS)

    def _client() -> PolicyAssistantClient:
        # Lazy resolution: allow the env var to be missing until a tool runs.
        return client if client is not None else PolicyAssistantClient()

    @mcp.tool(
        name="analyze_iam_policy",
        description=(
            "Analyze an AWS IAM policy for least-privilege compliance. "
            "Returns a markdown analysis from Claude Sonnet 4.5 (compliance "
            "score 1-10, issues found, recommended improvements) plus "
            "structured findings from IAM Access Analyzer."
        ),
    )
    async def analyze_iam_policy(
        policy: Annotated[
            str,
            Field(
                description=(
                    "The IAM policy document as a JSON string. Must be valid JSON."
                ),
                min_length=1,
                max_length=50_000,
            ),
        ],
        lang: Annotated[
            Lang,
            Field(description="Response language: 'en', 'es', or 'pt'."),
        ] = "en",
    ) -> dict[str, Any]:
        # Validate JSON locally to fail fast before the network round-trip.
        try:
            json.loads(policy)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Policy is not valid JSON: {exc.msg}") from exc

        try:
            result = await _client().analyze(policy=policy, lang=lang)
        except PolicyAssistantError as exc:
            raise RuntimeError(str(exc)) from exc

        return {
            "analysis": result.get("message", ""),
            "aa_findings": result.get("aa_findings", []),
            "request_id": result.get("request_id", ""),
        }

    @mcp.tool(
        name="generate_iam_policy",
        description=(
            "Generate a least-privilege AWS IAM policy from a natural-language "
            "description. Returns either a generated policy with explanation "
            "and Access Analyzer findings, or a refusal asking for more "
            "specifics when the request is too broad."
        ),
    )
    async def generate_iam_policy(
        description: Annotated[
            str,
            Field(
                description=(
                    "Plain-language description of the access needed. "
                    "Be specific about resources, regions, and conditions "
                    "to avoid a refusal."
                ),
                min_length=1,
                max_length=5_000,
            ),
        ],
        lang: Annotated[
            Lang,
            Field(description="Response language: 'en', 'es', or 'pt'."),
        ] = "en",
    ) -> dict[str, Any]:
        try:
            result = await _client().generate(description=description, lang=lang)
        except PolicyAssistantError as exc:
            raise RuntimeError(str(exc)) from exc

        safe = bool(result.get("safe"))
        if safe:
            return {
                "safe": True,
                "policy": result.get("policy"),
                "explanation": result.get("explanation", ""),
                "aa_findings": result.get("aa_findings", []),
                "request_id": result.get("request_id", ""),
            }
        return {
            "safe": False,
            "message": result.get("message", ""),
            "request_id": result.get("request_id", ""),
        }

    return mcp
