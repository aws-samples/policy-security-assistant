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
from aws_cdk import (
    ArnFormat,
    BundlingOptions,
    DockerImage,
    ILocalBundling,
    Stack,
    aws_bedrockagentcore as bedrockagentcore,
    aws_iam as iam,
    aws_s3_assets as s3_assets,
)
from constructs import Construct


# Cross-region inference-profile IDs carry a geography prefix in front of the
# underlying foundation-model ID (e.g. "us.anthropic.claude-..." resolves to the
# "anthropic.claude-..." foundation model). bedrock:InvokeModel against a profile
# requires permission on BOTH the inference-profile ARN and the foundation-model
# ARN, so both are derived from the single model_id parameter to keep the IAM
# grant in lockstep with the configured model.
_INFERENCE_PROFILE_PREFIXES = ("us.", "eu.", "apac.", "us-gov.", "global.")


class AgentBundlingError(Exception):
    """Raised when local uv bundling cannot proceed.

    Raising (rather than returning False from `try_bundle`) aborts the deploy
    immediately with the real cause. Returning False would make CDK fall back
    to Docker and run the placeholder `command`, masking this message behind a
    confusing Docker failure.
    """


def _foundation_model_id(model_id: str) -> str:
    """Return the underlying foundation-model ID for a (possibly profile) model_id.

    Strips the inference-profile geography prefix (us./eu./apac./us-gov./global.)
    when present. A bare foundation-model ID is returned unchanged.
    """
    for prefix in _INFERENCE_PROFILE_PREFIXES:
        if model_id.startswith(prefix):
            return model_id[len(prefix):]
    return model_id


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
        """Bundle the agent locally with uv. Returns True on success.

        Never returns False: every failure path raises AgentBundlingError so
        the deploy aborts with a clear cause instead of falling back to Docker
        (which would run the placeholder `command` and mask the real error).
        """
        if shutil.which("uv") is None:
            raise AgentBundlingError(
                f"[{self._agent_name}] `uv` is not installed. "
                "Install it from https://docs.astral.sh/uv/getting-started/installation/ "
                "and re-run `cdk deploy`."
            )

        agent_dir = Path(__file__).resolve().parents[2] / "backend" / "agents" / self._agent_name
        pyproject = agent_dir / "pyproject.toml"
        main_py = agent_dir / "main.py"
        lockfile = agent_dir / "uv.lock"
        if not pyproject.is_file() or not main_py.is_file():
            raise AgentBundlingError(
                f"[{self._agent_name}] missing pyproject.toml or main.py in {agent_dir}"
            )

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
                raise AgentBundlingError(
                    f"[{self._agent_name}] uv export failed:\n{export_result.stderr}"
                )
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
            raise AgentBundlingError(
                f"[{self._agent_name}] uv pip install failed:\n{result.stderr}"
            )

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
        model_id: Bedrock model ID the agent will invoke. May be a bare
            foundation-model ID or a cross-region inference profile ID
            (e.g. "us.anthropic.claude-..."). The execution role's Bedrock
            permissions are derived from this value, so changing it keeps the
            IAM grant in sync with the configured model.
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

        # Region for Bedrock + IAM Access Analyzer. Defaults to the stack
        # deploy region when not provided. (The stack pins this to us-east-1;
        # see cdk/app.py.)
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
                # Unreachable: the local bundler always returns True or raises
                # AgentBundlingError (which aborts the deploy before Docker is
                # consulted). Kept as a self-explaining guard in case a future
                # edit reintroduces a `return False` path.
                command=[
                    "bash", "-c",
                    "echo 'Local uv bundling did not run; install uv and re-run cdk deploy.' >&2; exit 1",
                ],
            ),
        )

        # ── Execution role for the agent ──
        stack = Stack.of(self)
        # Build ARNs with Stack.format_arn so partition/region/account resolve
        # from the deploy environment (never hardcoded). The Bedrock permissions
        # for these agents live only here — the Lambda adapters call
        # bedrock-agentcore:InvokeAgentRuntime, not Bedrock directly.
        #
        # Both ARNs are derived from `model_id` so the IAM grant always matches
        # the model the agent is configured to invoke. When `model_id` is a
        # cross-region inference profile (e.g. "us.anthropic.claude-..."), the
        # call needs BOTH the inference-profile ARN (the value passed to the API)
        # and the underlying foundation-model ARN (what the profile resolves to);
        # otherwise bedrock:InvokeModel fails with AccessDenied at runtime.
        foundation_model_id = _foundation_model_id(model_id)
        bedrock_resources = [
            # Foundation model the profile resolves to: region wildcard, no
            # account segment. Derived from model_id (geo prefix stripped).
            stack.format_arn(
                service="bedrock",
                region="*",
                account="",
                resource="foundation-model",
                resource_name=foundation_model_id,
                arn_format=ArnFormat.SLASH_RESOURCE_NAME,
            ),
        ]
        # When model_id is an inference profile, also grant the exact profile
        # ARN (region wildcard, account-scoped). Pinned to this profile only —
        # not the broad us.anthropic.* — so the grant stays as specific as the
        # configured model. A bare foundation-model id needs no profile grant.
        if foundation_model_id != model_id:
            bedrock_resources.append(
                stack.format_arn(
                    service="bedrock",
                    region="*",
                    resource="inference-profile",
                    resource_name=model_id,
                    arn_format=ArnFormat.SLASH_RESOURCE_NAME,
                ),
            )

        # Trust policy follows the AWS-recommended pattern with confused-deputy
        # protection (aws:SourceAccount + aws:SourceArn). The CDK tokens
        # `stack.account/region/partition` resolve at deploy time —
        # no hardcoded account IDs.
        # See: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-permissions.html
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
                stack.format_arn(
                    service="logs",
                    resource="log-group",
                    resource_name="/aws/bedrock-agentcore/runtimes/*",
                    arn_format=ArnFormat.COLON_RESOURCE_NAME,
                ),
            ],
        ))
        # ── Observability (X-Ray + CloudWatch metrics) ──
        # The AWS-documented AgentCore "direct deploy execution role" includes
        # these so the runtime can emit its own traces and metrics. Without
        # them, trace/metric delivery fails silently. Both follow the documented
        # baseline exactly:
        #   - X-Ray actions require Resource "*" (sampling rules/targets and
        #     segment/telemetry ingestion are not resource-scopable).
        #   - PutMetricData is constrained to the "bedrock-agentcore" namespace
        #     via a condition, so it cannot publish metrics anywhere else.
        # See: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-permissions.html
        # NB: viewing service spans in the CloudWatch GenAI Observability page
        # also needs a one-time, account-level Transaction Search enablement,
        # and code-level spans need the ADOT SDK added to the agent — neither is
        # done here. These grants only ensure emission is not denied by IAM.
        self.role.add_to_policy(iam.PolicyStatement(
            actions=[
                "xray:PutTraceSegments",
                "xray:PutTelemetryRecords",
                "xray:GetSamplingRules",
                "xray:GetSamplingTargets",
            ],
            resources=["*"],
        ))
        self.role.add_to_policy(iam.PolicyStatement(
            actions=["cloudwatch:PutMetricData"],
            resources=["*"],
            conditions={
                "StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"},
            },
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
