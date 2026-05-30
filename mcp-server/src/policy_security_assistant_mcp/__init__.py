"""MCP server for the Policy Security Assistant.

Exposes two tools that mirror the deployed REST API:

- analyze_iam_policy(policy, lang)    -> Markdown analysis + Access Analyzer findings
- generate_iam_policy(description, lang) -> least-privilege IAM policy or refusal
"""

from .server import build_server

__all__ = ["build_server"]
__version__ = "0.1.0"
