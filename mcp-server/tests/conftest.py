"""Shared test fixtures."""

from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def _set_env(monkeypatch):
    """Provide a default API URL so client construction does not fail."""
    monkeypatch.setenv("POLICY_ASSISTANT_URL", "https://example.cloudfront.net")
