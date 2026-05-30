"""Stdio entry point for the Policy Security Assistant MCP server.

Run via:
    python -m policy_security_assistant_mcp
or via the installed console script:
    policy-security-assistant-mcp

A future remote-HTTP entry point will live alongside this one.
"""

from __future__ import annotations

from .server import build_server


def main() -> None:
    server = build_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
