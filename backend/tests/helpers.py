"""Shared test helpers for Lambda adapter tests.

Lambdas are now thin adapters that invoke AgentCore Runtimes via
`bedrock-agentcore:invoke_agent_runtime`. Tests mock that single AWS call
plus DynamoDB.
"""

import importlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock


def make_event(body: dict, headers: dict | None = None) -> dict:
    return {
        "body": json.dumps(body),
        "headers": headers or {},
    }


def make_agent_response(payload: dict[str, Any]) -> dict[str, Any]:
    """Build the shape boto3 returns from `bedrock-agentcore.invoke_agent_runtime`.

    The `response` field is a StreamingBody; we use BytesIO to mimic its
    `.read()` interface.
    """
    body_bytes = json.dumps(payload).encode("utf-8")
    return {
        "runtimeSessionId": "test-session",
        "contentType": "application/json",
        "response": io.BytesIO(body_bytes),
        "statusCode": 200,
    }


def load_lambda(handler_name: str, *, agent_payload: dict[str, Any] | None = None):
    """Load a Lambda handler with mocked `bedrock-agentcore` and DynamoDB clients.

    Args:
        handler_name: Folder name under `backend/lambda/`, e.g. "analyze_policy".
        agent_payload: Dict that the mocked agent runtime returns inside its
                       response body. None means the call still succeeds but
                       returns an empty dict.

    Returns:
        (module, mock_agentcore_client, mock_dynamodb_table)
    """
    if agent_payload is None:
        agent_payload = {}

    # Required env vars for the handler module-level globals
    os.environ["AWS_REGION"] = "us-east-1"
    os.environ["AGENT_REGION"] = "us-east-1"
    os.environ["AUDIT_TABLE_NAME"] = "AuditTable"
    os.environ["AGENT_RUNTIME_ARN"] = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/test-runtime"

    import boto3
    orig_client = boto3.client
    orig_resource = boto3.resource

    mock_agentcore = MagicMock()
    mock_agentcore.invoke_agent_runtime.return_value = make_agent_response(agent_payload)

    mock_table = MagicMock()
    mock_dynamo = MagicMock()
    mock_dynamo.Table.return_value = mock_table

    boto3.client = lambda svc, **kw: mock_agentcore if svc == "bedrock-agentcore" else MagicMock()
    boto3.resource = lambda svc, **kw: mock_dynamo if svc == "dynamodb" else MagicMock()

    handler_dir = Path(__file__).resolve().parents[1] / "lambda" / handler_name
    if str(handler_dir) not in sys.path:
        sys.path.insert(0, str(handler_dir))

    # Force fresh import to pick up the patched boto3.
    sys.modules.pop("index", None)

    try:
        mod = importlib.import_module("index")
    finally:
        boto3.client = orig_client
        boto3.resource = orig_resource

    return mod, mock_agentcore, mock_table
