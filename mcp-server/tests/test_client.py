"""Tests for the HTTP client wrapper."""

from __future__ import annotations

import httpx
import pytest

from policy_security_assistant_mcp.client import (
    PolicyAssistantClient,
    PolicyAssistantError,
)


def _client_with_handler(handler) -> PolicyAssistantClient:
    transport = httpx.MockTransport(handler)
    http = httpx.AsyncClient(transport=transport)
    return PolicyAssistantClient(
        base_url="https://example.cloudfront.net",
        client=http,
    )


async def test_analyze_returns_parsed_json():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/security-assistant"
        assert request.method == "POST"
        return httpx.Response(
            200,
            json={"message": "ok", "aa_findings": [], "request_id": "abc"},
        )

    client = _client_with_handler(handler)
    result = await client.analyze(policy="{}", lang="en")
    assert result["message"] == "ok"
    assert result["request_id"] == "abc"


async def test_generate_returns_parsed_json():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/generate-policy"
        return httpx.Response(
            200,
            json={"safe": True, "policy": {"Version": "2012-10-17"}, "explanation": "x"},
        )

    client = _client_with_handler(handler)
    result = await client.generate(description="read s3", lang="en")
    assert result["safe"] is True


async def test_raises_on_4xx():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "bad input"})

    client = _client_with_handler(handler)
    with pytest.raises(PolicyAssistantError, match="bad input"):
        await client.analyze(policy="{}")


async def test_raises_on_transport_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom")

    client = _client_with_handler(handler)
    with pytest.raises(PolicyAssistantError):
        await client.analyze(policy="{}")


def test_missing_url_raises(monkeypatch):
    monkeypatch.delenv("POLICY_ASSISTANT_URL", raising=False)
    with pytest.raises(ValueError, match="POLICY_ASSISTANT_URL"):
        PolicyAssistantClient()
