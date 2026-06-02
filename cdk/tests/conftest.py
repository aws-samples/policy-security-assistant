"""Shared fixtures for the CDK infrastructure assertion tests.

These tests synthesize ``SecurityAssistantStack`` and assert on the resulting
CloudFormation template with ``aws_cdk.assertions``. They are hermetic:

- The agent ``uv`` bundler is stubbed so ``cdk synth`` does not need ``uv`` or a
  network connection. The bundler only affects the S3 asset hash of the agent
  zips, which the security/IAM/WAF assertions never inspect.
- ``frontend/dist`` is created with a placeholder ``index.html`` if it is
  missing, so the ``BucketDeployment`` source asset resolves without requiring a
  frontend build first.

The stack is synthesized once per test session (it is deterministic) and shared
via the ``template`` fixture, keeping the suite fast.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

# ``stacks`` is importable because cdk/pyproject.toml sets ``pythonpath = ["."]``
# and the tests run from the cdk/ directory.
import stacks.agent_runtime as agent_runtime  # noqa: E402

_REPO_ROOT = Path(__file__).resolve().parents[2]
_FRONTEND_DIST = _REPO_ROOT / "frontend" / "dist"

# Fixed synth environment so ARNs/account/region resolve to concrete values
# (matching what app.py pins) instead of unresolved tokens.
TEST_ACCOUNT = "111111111111"
TEST_REGION = "us-east-1"

# Values the stack derives from constructor args — asserted across tests.
MODEL_ID = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
FOUNDATION_MODEL_ID = "anthropic.claude-haiku-4-5-20251001-v1:0"
ORIGIN_VERIFY_HEADER = "x-origin-verify"


def _stub_uv_bundler() -> None:
    """Replace the uv-based local bundler with a copy-only stub.

    The real bundler runs ``uv pip install`` for arm64 wheels. For template
    assertions we only need ``main.py`` present in the bundle output so the
    asset staging succeeds; dependency contents do not appear in any property
    these tests check.
    """

    def _copy_only_try_bundle(self, output_dir, options):  # noqa: ANN001
        agent_dir = (
            _REPO_ROOT / "backend" / "agents" / self._agent_name
        )
        shutil.copy2(agent_dir / "main.py", Path(output_dir) / "main.py")
        return True

    agent_runtime._UvLocalBundler.try_bundle = _copy_only_try_bundle


def _ensure_frontend_dist() -> None:
    if not (_FRONTEND_DIST / "index.html").is_file():
        _FRONTEND_DIST.mkdir(parents=True, exist_ok=True)
        (_FRONTEND_DIST / "index.html").write_text(
            "<!doctype html><title>test placeholder</title>\n",
            encoding="utf-8",
        )


@pytest.fixture(scope="session")
def synthesized_template():
    """Synthesize the stack once and return an ``assertions.Template``."""
    import aws_cdk as cdk
    from aws_cdk.assertions import Template

    from stacks.security_assistant_stack import SecurityAssistantStack

    _stub_uv_bundler()
    _ensure_frontend_dist()

    app = cdk.App()
    stack = SecurityAssistantStack(
        app,
        "SecurityAssistant",
        env=cdk.Environment(account=TEST_ACCOUNT, region=TEST_REGION),
    )
    return Template.from_stack(stack)


@pytest.fixture()
def template(synthesized_template):
    """Per-test alias for the session-synthesized template."""
    return synthesized_template
