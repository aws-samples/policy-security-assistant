"""Test helpers for agent unit tests.

The agents (`backend/agents/<name>/main.py`) depend on `strands` and
`bedrock_agentcore`, which only need to be installed inside the AgentCore
Runtime deployment package. We stub them here so the test runner does not
need them as dev dependencies.
"""

from __future__ import annotations

import importlib
import io
import json
import os
import sys
import types
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock


# ── Stub modules ─────────────────────────────────────────────────────────────

class _FakeAgent:
    """Stand-in for `strands.Agent`. Tests inject the response text via
    `_FakeAgent.response_text` before constructing the agent."""

    response_text: str = ""
    constructor_calls: list[dict[str, Any]] = []
    instances: list["_FakeAgent"] = []

    def __init__(self, **kwargs: Any) -> None:
        type(self).constructor_calls.append(kwargs)
        type(self).instances.append(self)
        self.kwargs = kwargs
        self.calls: list[str] = []

    def __call__(self, user_message: str) -> Any:
        self.calls.append(user_message)
        return _FakeResult(type(self).response_text)


class _FakeResult:
    def __init__(self, text: str) -> None:
        self._text = text

    def __str__(self) -> str:
        return self._text


def _fake_tool(*args: Any, **kwargs: Any) -> Any:
    """No-op replacement for the `@tool` decorator (kept for forward-compat)."""
    if args and callable(args[0]) and not kwargs:
        return args[0]

    def wrapper(fn: Any) -> Any:
        return fn

    return wrapper


class _FakeBedrockAgentCoreApp:
    """Stand-in for `bedrock_agentcore.runtime.BedrockAgentCoreApp`."""

    def __init__(self) -> None:
        self.entrypoint_fn: Any = None

    def entrypoint(self, fn: Any) -> Any:
        self.entrypoint_fn = fn
        return fn

    def run(self) -> None:  # pragma: no cover — not called from tests
        pass


def _install_stub_modules() -> None:
    """Install fake `strands` and `bedrock_agentcore.runtime` modules.

    Idempotent: re-installing replaces the previous stubs and resets state.
    """
    _FakeAgent.constructor_calls = []
    _FakeAgent.instances = []
    _FakeAgent.response_text = ""

    strands_mod = types.ModuleType("strands")
    strands_mod.Agent = _FakeAgent  # type: ignore[attr-defined]
    strands_mod.tool = _fake_tool  # type: ignore[attr-defined]
    sys.modules["strands"] = strands_mod

    bac_mod = types.ModuleType("bedrock_agentcore")
    bac_runtime_mod = types.ModuleType("bedrock_agentcore.runtime")
    bac_runtime_mod.BedrockAgentCoreApp = _FakeBedrockAgentCoreApp  # type: ignore[attr-defined]
    bac_mod.runtime = bac_runtime_mod  # type: ignore[attr-defined]
    sys.modules["bedrock_agentcore"] = bac_mod
    sys.modules["bedrock_agentcore.runtime"] = bac_runtime_mod


# ── Loader ───────────────────────────────────────────────────────────────────

def load_agent(
    agent_name: str,
    *,
    response_text: str = "ok",
    aa_findings: list[dict[str, Any]] | None = None,
) -> tuple[Any, type[_FakeAgent], MagicMock]:
    """Load an agent's `main.py` with stubbed dependencies.

    Args:
        agent_name: Folder name under `backend/agents/`, e.g. "analyze_policy".
        response_text: What the fake LLM agent returns when called.
        aa_findings: Findings the stubbed `accessanalyzer:ValidatePolicy` returns.

    Returns:
        (module, FakeAgentClass, mock_aa_client)
    """
    if aa_findings is None:
        aa_findings = []

    os.environ.setdefault("AWS_REGION", "us-east-1")
    os.environ.setdefault("BEDROCK_REGION", "us-east-1")
    os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
    os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")

    _install_stub_modules()
    _FakeAgent.response_text = response_text

    # Stub boto3 so importing the agent doesn't require AWS credentials.
    import boto3
    orig_client = boto3.client

    mock_aa = MagicMock()
    mock_aa.validate_policy.return_value = {"findings": aa_findings, "nextToken": None}

    def _stub_client(svc: str, **_: Any) -> Any:
        if svc == "accessanalyzer":
            return mock_aa
        return MagicMock()

    boto3.client = _stub_client  # type: ignore[assignment]

    # Add the agent directory to sys.path and force a fresh import.
    agent_dir = Path(__file__).resolve().parents[1] / "agents" / agent_name
    if str(agent_dir) not in sys.path:
        sys.path.insert(0, str(agent_dir))

    for key in ("main", f"agents.{agent_name}.main"):
        sys.modules.pop(key, None)

    try:
        mod = importlib.import_module("main")
    finally:
        boto3.client = orig_client  # type: ignore[assignment]

    return mod, _FakeAgent, mock_aa


def aa_finding(
    *,
    finding_type: str = "SECURITY_WARNING",
    issue_code: str = "TEST_ISSUE",
    details: str = "test detail",
    path: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a fake IAM Access Analyzer finding in the AWS API shape."""
    return {
        "findingType": finding_type,
        "issueCode": issue_code,
        "findingDetails": details,
        "learnMoreLink": "https://docs.aws.amazon.com/example",
        "locations": [{"path": path or []}],
    }
