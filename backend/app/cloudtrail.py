"""Normalize CloudTrail records before they enter the governance database."""

from __future__ import annotations

from typing import Any


def resource_refs(event_source: str, parameters: dict[str, Any], resources: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Keep asset identifiers and drop object paths, items, and request/response payloads."""
    refs: set[str] = set()
    for resource in resources:
        arn = resource.get("ARN") or resource.get("arn")
        if isinstance(arn, str) and arn.startswith("arn:"):
            refs.add(arn.split("/", 1)[0] if ":s3:::" in arn else arn)
    if event_source == "s3.amazonaws.com" and isinstance(parameters.get("bucketName"), str):
        refs.add(f"arn:aws:s3:::{parameters['bucketName']}")
    if event_source == "secretsmanager.amazonaws.com" and isinstance(parameters.get("secretId"), str):
        refs.add(parameters["secretId"])
    if event_source == "dynamodb.amazonaws.com" and isinstance(parameters.get("tableName"), str):
        refs.add(parameters["tableName"])
    return [{"ARN": ref} for ref in sorted(refs)]


def infer_workload_from_arn(
    actor_arn: str,
    components: list[dict[str, Any]],
    issuer_arn: str = "",
) -> str | None:
    arn = actor_arn.split(":", 5)
    sts = len(arn) == 6 and arn[2] == "sts" and arn[5].startswith("assumed-role/")
    role_parts = arn[5].split("/", 2) if sts else []
    if sts and len(role_parts) != 3:
        return None

    candidates = set()
    for component in components:
        role_arn = component.get("iam_role_arn") or ""
        if not role_arn:
            continue
        if sts:
            role = role_arn.split(":", 5)
            if len(role) != 6 or role[1:5] != [arn[1], "iam", "", arn[4]]:
                continue
            if issuer_arn:
                matches = role_arn == issuer_arn
            else:
                matches = role[5].startswith("role/") and role[5].rsplit("/", 1)[-1] == role_parts[1]
        else:
            matches = role_arn == actor_arn
        if matches:
            candidates.add(component["name"])
    if sts and role_parts[2] in candidates:
        return role_parts[2]
    return next(iter(candidates)) if len(candidates) == 1 else None


def normalize_event(record: dict[str, Any], components: list[dict[str, Any]], origin: str) -> dict[str, Any]:
    identity = record.get("userIdentity") or {}
    actor = identity.get("arn") or ""
    issuer = ((identity.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn") or ""
    source = record["eventSource"]
    return {
        "event_id": record["eventID"],
        "event_time": record["eventTime"],
        "event_source": source,
        "event_name": record["eventName"],
        "actor_arn": actor or None,
        "workload_name": infer_workload_from_arn(actor, components, issuer),
        "resources": resource_refs(source, record.get("requestParameters") or {}, record.get("resources") or []),
        "error_code": record.get("errorCode"),
        "request_id": record.get("requestID"),
        "source_origin": origin,
    }
