"""Reusable construct for AgentCore Runtime agents deployed via direct code (zip).

The agent code lives in `backend/agents/<name>/`. CDK packages it as an
S3 asset using local bundling (uv pip install --python-platform aarch64-manylinux2014).
No Docker is required — `uv` must be installed on the host running `cdk deploy`.

Each agent gets:
- An execution role with permissions to call Bedrock + IAM Access Analyzer.
- A CfnRuntime pointing to the bundled S3 asset, with PYTHON_3_13 runtime
  and `main.py` as the entry point.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import jsii
import aws_cdk as cdk
from aws_cdk import (
    BundlingOptions,
    DockerImage,
    ILocalBundling,
    Stack,
    aws_bedrockagentcore as bedrockagentcore,
    aws_iam as iam,
    aws_s3_assets as s3_assets,
)
from constructs import Construct


# Bedrock model ARNs — kept in sync with the Lambda IAM policies in security_assistant_stack.py
_BEDROCK_MODEL_ARNS_TEMPLATE = [
    "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-4-5-20250929-v1:0",
    "arn:aws:bedrock:*:{account}:inference-profile/us.anthropic.*",
]


@jsii.implements(ILocalBundling)
class _UvLocalBundler:
    """CDK ILocalBundling implementation that runs `uv pip install` on the host.

    Produces a deployment package that meets AgentCore Runtime requirements:
    - arm64 (aarch64) wheels via --python-platform aarch64-manylinux2014
    - Python 3.13
    - main.py at the root of the zip
    - dependencies installed alongside main.py (no nested venv)
    """

    def __init__(self, agent_name: str) -> None:
        self._agent_name = agent_name

    def try_bundle(self, output_dir: str, options: Any) -> bool:
        if shutil.which("uv") is None:
            print(
                f"[{self._agent_name}] `uv` is not installed. "
                "Install it from https://docs.astral.sh/uv/getting-started/installation/ "
                "and re-run `cdk deploy`."
            )
            return False

        agent_dir = Path(__file__).resolve().parents[2] / "backend" / "agents" / self._agent_name
        pyproject = agent_dir / "pyproject.toml"
        main_py = agent_dir / "main.py"
        lockfile = agent_dir / "uv.lock"
        if not pyproject.is_file() or not main_py.is_file():
            print(f"[{self._agent_name}] missing pyproject.toml or main.py in {agent_dir}")
            return False

        # Reproducible builds: install from uv.lock when present so every deploy
        # resolves the identical dependency tree. Export the universal lock to a
        # pinned requirements file, then install the arm64 wheels for those exact
        # versions. Falls back to pyproject.toml if no lock exists.
        requirements_arg = str(pyproject)
        exported = Path(output_dir) / "_requirements.lock.txt"
        if lockfile.is_file():
            export_cmd = [
                "uv", "export",
                "--frozen",
                "--no-hashes",
                "--no-emit-project",
                "--no-dev",
                "--project", str(agent_dir),
                "-o", str(exported),
            ]
            export_result = subprocess.run(export_cmd, capture_output=True, text=True)
            if export_result.returncode != 0:
                print(f"[{self._agent_name}] uv export failed:\n{export_result.stderr}")
                return False
            requirements_arg = str(exported)
        else:
            print(f"[{self._agent_name}] no uv.lock found — installing from pyproject.toml (not pinned)")

        # Install dependencies for arm64 directly into output_dir.
        cmd = [
            "uv", "pip", "install",
            "--python-platform", "aarch64-manylinux2014",
            "--python-version", "3.13",
            "--target", output_dir,
            "--only-binary", ":all:",
            "-r", requirements_arg,
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            print(f"[{self._agent_name}] uv pip install failed:\n{result.stderr}")
            return False

        # Remove the exported requirements file so it isn't shipped in the zip.
        if exported.is_file():
            exported.unlink()

        # Copy main.py to the root of the bundle (next to dependencies).
        shutil.copy2(main_py, Path(output_dir) / "main.py")
        return True


class AgentRuntime(Construct):
    """An AgentCore Runtime hosting a Python agent deployed via direct code.

    Args:
        agent_name: Folder under `backend/agents/` (also used as the runtime name suffix).
        runtime_name: AWS resource name. Must be unique within the account/region.
        model_id: Bedrock model ID the agent will invoke.
        bedrock_region: Region for Bedrock and IAM Access Analyzer. Defaults to
            the stack deploy region (never hardcoded).
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        agent_name: str,
        runtime_name: str,
        model_id: str,
        bedrock_region: str | None = None,
    ) -> None:
        super().__init__(scope, construct_id)

        # Region for Bedrock + IAM Access Analyzer. Defaults to the deploy
        # region — never hardcoded — so the stack works in any region.
        resolved_bedrock_region = bedrock_region or Stack.of(self).region

        agent_dir = Path(__file__).resolve().parents[2] / "backend" / "agents" / agent_name

        # ── Bundled S3 asset (zip with arm64 wheels + main.py) ──
        # Local bundling via uv. No Docker fallback (project explicitly avoids it).
        self.asset = s3_assets.Asset(
            self, "Asset",
            path=str(agent_dir),
            bundling=BundlingOptions(
                # `image` is required by the construct signature, but the local
                # bundler short-circuits before Docker is ever invoked.
                image=DockerImage.from_registry("public.ecr.aws/docker/library/python:3.13-slim"),
                local=_UvLocalBundler(agent_name),
                command=["bash", "-c", "false"],  # never reached — local bundler always succeeds or aborts deploy
            ),
        )

        # ── Execution role for the agent ──
        account = Stack.of(self).account
        bedrock_resources = [
            arn.format(account=account) for arn in _BEDROCK_MODEL_ARNS_TEMPLATE
        ]

        # Trust policy follows the AWS-recommended pattern with confused-deputy
        # protection (aws:SourceAccount + aws:SourceArn). The CDK tokens
        # `Stack.of(self).account/region/partition` resolve at deploy time —
        # no hardcoded account IDs.
        # See: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-permissions.html
        stack = Stack.of(self)
        self.role = iam.Role(
            self, "Role",
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": stack.account},
                    "ArnLike": {
                        "aws:SourceArn": (
                            f"arn:{stack.partition}:bedrock-agentcore:"
                            f"{stack.region}:{stack.account}:*"
                        ),
                    },
                },
            ),
            description=f"Execution role for AgentCore Runtime '{runtime_name}'",
        )
        self.role.add_to_policy(iam.PolicyStatement(
            actions=["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
            resources=bedrock_resources,
        ))
        self.role.add_to_policy(iam.PolicyStatement(
            actions=["access-analyzer:ValidatePolicy"],
            resources=["*"],
        ))
        self.role.add_to_policy(iam.PolicyStatement(
            actions=[
                "logs:CreateLogGroup",
                "logs:CreateLogStream",
                "logs:PutLogEvents",
            ],
            resources=[
                f"arn:aws:logs:{Stack.of(self).region}:{account}:log-group:/aws/bedrock-agentcore/runtimes/*",
            ],
        ))
        # AgentCore needs to read the deployment artifact from the asset bucket.
        self.asset.grant_read(self.role)

        # ── CfnRuntime (L1 — only construct level available today) ──
        self.runtime = bedrockagentcore.CfnRuntime(
            self, "Runtime",
            agent_runtime_name=runtime_name,
            agent_runtime_artifact=bedrockagentcore.CfnRuntime.AgentRuntimeArtifactProperty(
                code_configuration=bedrockagentcore.CfnRuntime.CodeConfigurationProperty(
                    code=bedrockagentcore.CfnRuntime.CodeProperty(
                        s3=bedrockagentcore.CfnRuntime.S3LocationProperty(
                            bucket=self.asset.s3_bucket_name,
                            prefix=self.asset.s3_object_key,
                        ),
                    ),
                    entry_point=["main.py"],
                    runtime="PYTHON_3_13",
                ),
            ),
            network_configuration=bedrockagentcore.CfnRuntime.NetworkConfigurationProperty(
                network_mode="PUBLIC",
            ),
            role_arn=self.role.role_arn,
            environment_variables={
                "MODEL_ID": model_id,
                "BEDROCK_REGION": resolved_bedrock_region,
            },
        )

    @property
    def runtime_arn(self) -> str:
        return self.runtime.attr_agent_runtime_arn

    @property
    def runtime_id(self) -> str:
        return self.runtime.attr_agent_runtime_id
