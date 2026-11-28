"""Runtime botocore read-only guard for the crawler and the local lab workloads."""

from __future__ import annotations

from typing import Any, Mapping

import boto3


class ReadOnlyViolationError(PermissionError):
    """Raised when a guarded session attempts an AWS API call outside its allowlist."""


# Every operation crawler.py issues. tests/test_radar.py checks this set against
# infra/iam_readonly_policy.json in both directions, so the two cannot drift apart.
CRAWLER_OPERATIONS: dict[str, frozenset[str]] = {
    "iam": frozenset({"ListRoles", "ListRolePolicies", "GetRolePolicy", "ListAttachedRolePolicies",
                      "GetPolicy", "GetPolicyVersion"}),
    "lambda": frozenset({"ListFunctions", "GetFunction"}),
    "s3": frozenset({"ListBuckets", "GetBucketTagging", "GetBucketEncryption", "GetPublicAccessBlock",
                     "ListObjectsV2", "GetObject"}),
    "secretsmanager": frozenset({"ListSecrets"}),
    "dynamodb": frozenset({"ListTables"}),
    "cloudtrail": frozenset({"DescribeTrails", "LookupEvents"}),
    "bedrock-agent": frozenset({"ListAgents", "GetAgent", "ListKnowledgeBases"}),
    "bedrock": frozenset({"ListFoundationModels"}),
    "sagemaker": frozenset({"ListEndpoints"}),
}

# The local lab workloads read a few extra metadata APIs. They never use the crawler's session.
LAB_WORKLOAD_OPERATIONS: dict[str, frozenset[str]] = {
    **CRAWLER_OPERATIONS,
    "iam": CRAWLER_OPERATIONS["iam"] | {"ListUsers"},
    "secretsmanager": CRAWLER_OPERATIONS["secretsmanager"] | {"DescribeSecret"},
    "dynamodb": CRAWLER_OPERATIONS["dynamodb"] | {"DescribeTable"},
}


def is_operation_readonly(service_name: str, operation_name: str,
                          allowed: Mapping[str, frozenset[str]] = LAB_WORKLOAD_OPERATIONS) -> bool:
    return operation_name in allowed.get(service_name, ())


def attach_readonly_guard(session: boto3.Session,
                          allowed: Mapping[str, frozenset[str]] = CRAWLER_OPERATIONS) -> boto3.Session:
    """Register a before-call hook that rejects any operation outside `allowed`."""

    def _enforce_readonly(model: Any, params: dict[str, Any], **kwargs: Any) -> None:
        op_name = getattr(model, "name", "")
        service_name = getattr(getattr(model, "service_model", None), "service_name", "unknown")
        if not is_operation_readonly(service_name, op_name, allowed):
            raise ReadOnlyViolationError(
                f"Operation '{service_name}:{op_name}' is outside the read-only allowlist."
            )

    session.events.register("before-call.*.*", _enforce_readonly)
    return session


def build_readonly_session(
    aws_access_key_id: str | None,
    aws_secret_access_key: str | None,
    region_name: str,
    aws_session_token: str | None = None,
    *,
    allowed: Mapping[str, frozenset[str]] = CRAWLER_OPERATIONS,
) -> boto3.Session:
    session = boto3.Session(
        aws_access_key_id=aws_access_key_id,
        aws_secret_access_key=aws_secret_access_key,
        aws_session_token=aws_session_token,
        region_name=region_name,
    )
    return attach_readonly_guard(session, allowed)
