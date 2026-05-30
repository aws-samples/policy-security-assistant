"""Tests for the FastMCP server tools.

Uses an in-memory client/server transport via the MCP SDK so the actual
tool dispatch path is exercised end-to-end without spawning a process.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from policy_security_assistant_mcp.client import PolicyAssistantClient
from policy_security_assistant_mcp.server import build_server


def _fake_client(analyze_return=None, generate_return=None) -> PolicyAssistantClient:
    """Build a PolicyAssistantClient with its network methods stubbed."""
    client = PolicyAssistantClient(base_url="https://example.cloudfront.net")
    client.analyze = AsyncMock(return_value=analyze_return or {})  # type: ignore[method-assign]
    client.generate = AsyncMock(return_value=generate_return or {})  # type: ignore[method-assign]
    return client


def _payload(result) -> dict[str, Any]:
    """Extract structured content from a CallToolResult, falling back to text JSON."""
    if getattr(result, "structuredContent", None):
        return result.structuredContent  # type: ignore[return-value]
    # FastMCP returns text content when the tool returns a dict; parse it.
    text = result.content[0].text  # type: ignore[index, attr-defined]
    return json.loads(text)


async def test_analyze_tool_returns_message_and_findings():
    fake = _fake_client(
        analyze_return={
            "message": "## Compliance Score\n**4/10**",
            "aa_findings": [{"type": "SECURITY_WARNING", "issueCode": "X"}],
            "request_id": "req-1",
        }
    )
    server = build_server(client=fake)

    async with create_connected_server_and_client_session(server._mcp_server) as session:
        result = await session.call_tool(
            "analyze_iam_policy",
            {"policy": '{"Version":"2012-10-17","Statement":[]}', "lang": "en"},
        )

    assert result.isError is False
    body = _payload(result)
    assert "4/10" in body["analysis"]
    assert body["aa_findings"][0]["type"] == "SECURITY_WARNING"
    assert body["request_id"] == "req-1"
    fake.analyze.assert_awaited_once()


async def test_analyze_tool_rejects_invalid_json():
    fake = _fake_client()
    server = build_server(client=fake)

    async with create_connected_server_and_client_session(server._mcp_server) as session:
        result = await session.call_tool(
            "analyze_iam_policy",
            {"policy": "not json {{{", "lang": "en"},
        )

    assert result.isError is True
    fake.analyze.assert_not_called()


async def test_generate_tool_safe_response():
    fake = _fake_client(
        generate_return={
            "safe": True,
            "policy": {"Version": "2012-10-17", "Statement": []},
            "explanation": "Reads the orders table.",
            "aa_findings": [],
            "request_id": "req-2",
        }
    )
    server = build_server(client=fake)

    async with create_connected_server_and_client_session(server._mcp_server) as session:
        result = await session.call_tool(
            "generate_iam_policy",
            {"description": "read DynamoDB orders table", "lang": "en"},
        )

    assert result.isError is False
    body = _payload(result)
    assert body["safe"] is True
    assert body["policy"]["Version"] == "2012-10-17"
    assert body["request_id"] == "req-2"


async def test_generate_tool_unsafe_response():
    fake = _fake_client(
        generate_return={"safe": False, "message": "Too broad.", "request_id": "req-3"}
    )
    server = build_server(client=fake)

    async with create_connected_server_and_client_session(server._mcp_server) as session:
        result = await session.call_tool(
            "generate_iam_policy",
            {"description": "give me admin", "lang": "en"},
        )

    body = _payload(result)
    assert body["safe"] is False
    assert body["message"] == "Too broad."


async def test_tool_listing_exposes_both_tools():
    fake = _fake_client()
    server = build_server(client=fake)

    async with create_connected_server_and_client_session(server._mcp_server) as session:
        tools = await session.list_tools()

    names = {t.name for t in tools.tools}
    assert names == {"analyze_iam_policy", "generate_iam_policy"}
