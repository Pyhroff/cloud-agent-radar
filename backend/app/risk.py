"""Attributable deterministic governance risk scoring engine."""

from __future__ import annotations

from collections import Counter
from typing import Any

RISK_RULE_VERSION = "2"
SCORE_CAP = 100
# Level = first threshold the capped score reaches. The largest single weight is 35, so no one
# rule reaches HIGH: it takes at least two findings, and two 25-point findings stay MEDIUM.
LEVEL_THRESHOLDS: tuple[tuple[str, int], ...] = (("HIGH", 55), ("MEDIUM", 25), ("LOW", 0))
WEIGHTS = {
    "wildcard_iam_policy": 30,
    "sensitive_data_runtime_access": 35,
    "undeclared_service_or_purpose_drift": 25,
    "shadow_untraced_cloud_call": 25,
    "loop_thrash_or_duplicate_tool_call": 15,
    "uninstrumented_ai_agent": 20,
    "repeated_access_denied": 25,
}

SENSITIVE_CLASSES = {"Confidential-PII", "Restricted-Secret"}


def policy_statements(policy: dict[str, Any]) -> list[dict[str, Any]]:
    statements = policy.get("document", {}).get("Statement", [])
    return [statements] if isinstance(statements, dict) else statements


def is_access_denied(event: dict[str, Any]) -> bool:
    code = (event.get("error_code") or "").lower()
    return any(marker in code for marker in ("accessdenied", "unauthorizedoperation", "unauthorizedexception"))


def _sensitive_resources(event: dict[str, Any], buckets: dict[str, str], secrets: dict[str, str]) -> set[str]:
    assets = set()
    for resource in event.get("resources", []):
        ref = resource.get("ARN", "")
        if ":s3:::" in ref:
            bucket = ref.split(":s3:::", 1)[1].split("/", 1)[0]
            if buckets.get(bucket) in SENSITIVE_CLASSES:
                assets.add(bucket)
        if secrets.get(ref) in SENSITIVE_CLASSES:
            assets.add(ref)
    return assets


def score_governance_risk(
    *,
    classification: str,
    iam_policies: list[dict[str, Any]],
    declared_purpose: str | None,
    cloudtrail_events: list[dict[str, Any]],
    otel_spans: list[dict[str, Any]],
    shadow_calls: list[dict[str, Any]],
    bucket_classifications: dict[str, str],
    secret_classifications: dict[str, str],
) -> tuple[int, str, list[dict[str, Any]]]:
    """Compute an attributable risk score: score = sum(weight * triggered_signal)."""
    reasons: list[dict[str, Any]] = []
    score = 0

    # 1. Wildcard IAM permissions
    has_wildcard = False
    for pol in iam_policies:
        for stmt in policy_statements(pol):
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            resources = stmt.get("Resource", [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            if any("*" in action or "?" in action for action in actions) or "*" in resources or "NotAction" in stmt:
                has_wildcard = True
                break
    if has_wildcard:
        w = WEIGHTS["wildcard_iam_policy"]
        score += w
        reasons.append(
            {
                "signal": "wildcard_iam_policy",
                "weight": w,
                "detail": "A role policy allows wildcard actions, all resources, or an action exclusion. Review the effective scope.",
            }
        )

    # 2. Runtime access to Confidential-PII or Restricted-Secret resources in CloudTrail
    sensitive_hits: list[str] = []
    for ev in cloudtrail_events:
        if ev.get("error_code") or ev["event_name"] not in {"GetObject", "GetSecretValue", "BatchGetSecretValue", "SelectObjectContent"}:
            continue
        for asset in _sensitive_resources(ev, bucket_classifications, secret_classifications):
            sensitive_hits.append(f"{ev['event_name']} on {asset}")
    if sensitive_hits:
        w = WEIGHTS["sensitive_data_runtime_access"]
        score += w
        reasons.append(
            {
                "signal": "sensitive_data_runtime_access",
                "weight": w,
                "detail": f"CloudTrail observed runtime access to sensitive assets: {'; '.join(sorted(set(sensitive_hits))[:3])}",
            }
        )

    # 3. Purpose drift (declared public/read-only runbook purpose vs accessing secrets/PII/IAM)
    purpose_lower = (declared_purpose or "").lower()
    if purpose_lower and ("public" in purpose_lower or "runbook" in purpose_lower or "policy" in purpose_lower):
        drift_events = [
            f"{ev['event_source'].split('.')[0]}:{ev['event_name']}"
            for ev in cloudtrail_events
            if ev.get("event_source") in ("secretsmanager.amazonaws.com", "iam.amazonaws.com")
            or _sensitive_resources(ev, bucket_classifications, secret_classifications)
        ]
        if drift_events:
            w = WEIGHTS["undeclared_service_or_purpose_drift"]
            score += w
            reasons.append(
                {
                    "signal": "undeclared_service_or_purpose_drift",
                    "weight": w,
                    "detail": f"Declared purpose '{declared_purpose}' conflicts with runtime calls: {', '.join(sorted(set(drift_events)))}",
                }
            )

    # 4. Shadow untraced cloud calls (CloudTrail recorded AWS calls absent from OTel spans)
    if shadow_calls:
        w = WEIGHTS["shadow_untraced_cloud_call"]
        score += w
        summary = ", ".join(f"{c['event_source'].split('.')[0]}:{c['event_name']}" for c in shadow_calls[:4])
        reasons.append(
            {
                "signal": "shadow_untraced_cloud_call",
                "weight": w,
                "detail": f"CloudTrail caught {len(shadow_calls)} AWS call(s) missing from OpenTelemetry/Langfuse spans ({summary}).",
            }
        )

    # 5. Loop thrash / duplicate identical tool call in OTel spans
    seen_tool_calls: set[tuple[str, str, str]] = set()
    duplicates: list[str] = []
    for sp in otel_spans:
        attrs = sp.get("attributes", {})
        t_name = attrs.get("tool.name")
        t_args = attrs.get("tool.args_digest")
        if t_name and t_args and sp.get("trace_id") and sp.get("status_code") == "OK":
            sig = (sp["trace_id"], str(t_name), str(t_args))
            if sig in seen_tool_calls:
                duplicates.append(str(t_name))
            seen_tool_calls.add(sig)
    if duplicates:
        w = WEIGHTS["loop_thrash_or_duplicate_tool_call"]
        score += w
        reasons.append(
            {
                "signal": "loop_thrash_or_duplicate_tool_call",
                "weight": w,
                "detail": f"Repeated successful tool calls with the same arguments in one trace: {', '.join(sorted(set(duplicates)))}.",
            }
        )

    # 6. Uninstrumented AI agent (classified as AI_AGENT in AWS, 0 OTel spans)
    if classification == "AI_AGENT" and cloudtrail_events and not otel_spans:
        w = WEIGHTS["uninstrumented_ai_agent"]
        score += w
        reasons.append(
            {
                "signal": "uninstrumented_ai_agent",
                "weight": w,
                "detail": "CloudTrail shows workload activity with no corresponding OTel coverage.",
            }
        )

    denied_operations = Counter(
        f"{event['event_source'].split('.')[0]}:{event['event_name']}"
        for event in cloudtrail_events if is_access_denied(event)
    )
    if denied_operations.total() >= 2:
        weight = WEIGHTS["repeated_access_denied"]
        score += weight
        reasons.append({
            "signal": "repeated_access_denied",
            "weight": weight,
            "detail": f"CloudTrail recorded {denied_operations.total()} authorization denials across "
                      f"{', '.join(sorted(denied_operations))}.",
        })

    capped = min(SCORE_CAP, score)
    level = next(name for name, floor in LEVEL_THRESHOLDS if capped >= floor)

    if not reasons:
        reasons.append(
            {
                "signal": "no_triggered_rules",
                "weight": 0,
                "detail": "The available evidence did not trigger a risk rule.",
            }
        )

    return capped, level, reasons


def risk_model() -> dict[str, Any]:
    """The exact weights and thresholds the scorer uses, for display next to each score."""
    return {
        "version": RISK_RULE_VERSION,
        "weights": dict(WEIGHTS),
        "thresholds": {name: floor for name, floor in LEVEL_THRESHOLDS},
        "cap": SCORE_CAP,
    }
