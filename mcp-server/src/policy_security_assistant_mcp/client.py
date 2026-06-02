"""HTTP client for the deployed Policy Security Assistant API.

Wraps the two CloudFront-fronted routes:
- POST /api/security-assistant
- POST /api/generate-policy

CloudFront injects the `x-origin-verify` header automatically, so the
client only needs the public URL. No credentials are sent.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

# Upstream hard-caps at the API Gateway REST integration timeout (29s) plus a
# small CloudFront/network margin. A larger client timeout would only keep the
# client waiting on a request the backend has already abandoned with a 504.
DEFAULT_TIMEOUT_SECONDS = 35.0


class PolicyAssistantError(RuntimeError):
    """Raised when the upstream API returns a non-2xx response or is unreachable."""


class PolicyAssistantClient:
    """Async HTTP client for the Policy Security Assistant API."""

    def __init__(
        self,
        base_url: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        resolved = base_url or os.environ.get("POLICY_ASSISTANT_URL", "")
        if not resolved:
            raise ValueError(
                "POLICY_ASSISTANT_URL environment variable is required. "
                "Set it to the CloudFront URL of your deployed stack "
                "(e.g., https://dXXXXXXXX.cloudfront.net)."
            )
        self._base_url = resolved.rstrip("/")
        self._timeout = timeout
        self._client = client  # injected for tests; otherwise created per-call

    async def analyze(
        self,
        policy: str,
        lang: str = "en",
    ) -> dict[str, Any]:
        """Call POST /api/security-assistant for an initial policy analysis."""
        return await self._post(
            "/api/security-assistant",
            {"policy": policy, "lang": lang},
        )

    async def generate(
        self,
        description: str,
        lang: str = "en",
    ) -> dict[str, Any]:
        """Call POST /api/generate-policy."""
        return await self._post(
            "/api/generate-policy",
            {"description": description, "lang": lang},
        )

    async def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self._base_url}{path}"
        try:
            if self._client is not None:
                response = await self._client.post(url, json=payload, timeout=self._timeout)
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    response = await client.post(url, json=payload)
        except httpx.HTTPError as exc:
            raise PolicyAssistantError(f"Request to {url} failed: {exc}") from exc

        if response.status_code >= 400:
            try:
                detail = response.json().get("error", response.text)
            except ValueError:
                detail = response.text
            raise PolicyAssistantError(
                f"{path} returned {response.status_code}: {detail}"
            )

        try:
            return response.json()
        except ValueError as exc:
            raise PolicyAssistantError(
                f"{path} returned non-JSON body: {response.text[:200]}"
            ) from exc
