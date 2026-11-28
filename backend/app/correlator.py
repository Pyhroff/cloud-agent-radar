"""Correlator joining AWS discovery, CloudTrail logs, and OpenTelemetry spans into a Unified Comparison Table."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from app.risk import RISK_RULE_VERSION, is_access_denied, policy_statements, score_governance_risk
from app.telemetry import span_aws_requests


def _normalize_ct_op(ev: dict[str, Any]) -> str:
    ev_name = ev.get("event_name", "")
    svc = ev.get("event_source", "aws").split(".")[0]
    return _normalize_operation(f"{svc}:{ev_name}")


def _normalize_operation(operation: str) -> str:
    if operation == "s3:ListObjectsV2":
        return "s3:ListObjects"
    return operation


def _parse_time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def correlate_and_score(crawl_result: dict[str, Any], all_otel_spans: list[dict[str, Any]]) -> dict[str, Any]:
    """Correlate AWS discovery + CloudTrail + OTel spans into normalized comparison records."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    components = crawl_result["discovered_components"]
    ct_events = crawl_result["cloudtrail_events"]
    bucket_classes = crawl_result["bucket_classifications"]
    secret_classes = crawl_result["secret_classifications"]

    # Index OTel spans and CloudTrail events by workload name
    spans_by_workload: dict[str, list[dict[str, Any]]] = {}
    for sp in all_otel_spans:
        spans_by_workload.setdefault(sp["workload_name"], []).append(sp)

    ct_by_workload: dict[str, list[dict[str, Any]]] = {}
    for ev in ct_events:
        w = ev.get("workload_name")
        if w:
            ct_by_workload.setdefault(w, []).append(ev)

    unified_records: list[dict[str, Any]] = []
    for comp in components:
        w_name = comp["name"]
        w_ct = ct_by_workload.get(w_name, [])
        w_otel = spans_by_workload.get(w_name, [])

        # Index every AWS request the spans recorded. Exact matches need operation + request ID.
        exact_requests: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
        legacy_requests: dict[str, list[dict[str, str]]] = defaultdict(list)
        otel_tools: list[str] = []
        models_used: set[str] = set()
        total_in_tok = 0
        total_out_tok = 0
        trace_ids: set[str] = set()

        for sp in w_otel:
            trace_ids.add(sp["trace_id"])
            attrs = sp.get("attributes", {})
            if attrs.get("gen_ai.request.model"):
                models_used.add(str(attrs["gen_ai.request.model"]))
            if sp["span_name"].startswith("llm."):
                total_in_tok += int(attrs.get("gen_ai.usage.input_tokens", 0) or 0)
                total_out_tok += int(attrs.get("gen_ai.usage.output_tokens", 0) or 0)
            if attrs.get("tool.name"):
                otel_tools.append(str(attrs["tool.name"]))
            span_ref = {"span_id": str(sp.get("span_id", "")), "span_name": str(sp.get("span_name", ""))}
            for operation, request_id in span_aws_requests(attrs):
                operation = _normalize_operation(operation)
                if request_id:
                    exact_requests[operation, request_id].append({**span_ref, "operation": operation,
                                                                  "request_id": request_id})
                else:
                    legacy_requests[operation].append({**span_ref, "operation": operation})
        # Shadow calls are only claimed for workloads whose spans record tools or AWS requests.
        instrumented_for_aws = bool(otel_tools or exact_requests or legacy_requests)

        trace_times = defaultdict(list)
        for sp in w_otel:
            trace_times[sp["trace_id"]].extend(
                time for field in ("start_time", "end_time") if (time := _parse_time(sp.get(field)))
            )
        windows = [(min(times) - timedelta(seconds=1), max(times) + timedelta(seconds=15))
                   for times in trace_times.values() if times]

        # Match each CloudTrail request to at most one span request.
        ct_ops: list[str] = []
        ct_resources: list[str] = []
        shadow_calls: list[dict[str, Any]] = []
        event_matches: dict[str, dict[str, str]] = {}
        matched_requests = approximate_matches = outside_coverage = 0
        for ev in w_ct:
            norm_op = _normalize_ct_op(ev)
            ct_ops.append(norm_op)
            for res in ev.get("resources", []):
                if res.get("ARN"):
                    ct_resources.append(res["ARN"])
            exact = exact_requests.get((norm_op, ev.get("request_id") or ""))
            event_time = _parse_time(ev.get("event_time"))
            in_coverage = not windows or (event_time is not None and any(start <= event_time <= end for start, end in windows))
            if exact:
                span_ref = exact.pop(0)
                matched_requests += 1
                event_matches[ev["event_id"]] = {"status": "matched", "span_id": span_ref["span_id"],
                                                 "span_name": span_ref["span_name"]}
            elif not in_coverage:
                outside_coverage += 1
                event_matches[ev["event_id"]] = {"status": "outside_otel_window"}
            elif not ev.get("request_id") and legacy_requests.get(norm_op):
                span_ref = legacy_requests[norm_op].pop(0)
                approximate_matches += 1
                event_matches[ev["event_id"]] = {"status": "approximate", "span_id": span_ref["span_id"],
                                                 "span_name": span_ref["span_name"]}
            elif instrumented_for_aws:
                event_matches[ev["event_id"]] = {"status": "shadow"}
                shadow_calls.append(
                    {
                        "event_id": ev["event_id"],
                        "event_time": ev["event_time"],
                        "operation": norm_op,
                        "event_source": ev["event_source"],
                        "event_name": ev["event_name"],
                        "request_id": ev.get("request_id"),
                        "resources": ev.get("resources", []),
                        "reason": "No span recorded this operation and request ID during the observed trace window.",
                    }
                )
            else:
                event_matches[ev["event_id"]] = {"status": "no_otel" if not w_otel else "not_comparable"}

        # Requests the spans recorded that CloudTrail never delivered.
        unmatched_span_requests = [ref for refs in exact_requests.values() for ref in refs] + \
                                  [ref for refs in legacy_requests.values() for ref in refs]

        if not w_ct and not w_otel:
            parity_status = "DORMANT_NO_RUNTIME"
        elif shadow_calls:
            parity_status = "DISCREPANCY_SHADOW_CALLS"
        elif w_ct and not w_otel:
            parity_status = "AWS_ONLY_UNINSTRUMENTED"
        elif w_otel and not w_ct:
            parity_status = "OTEL_ONLY"
        elif unmatched_span_requests:
            parity_status = "CLOUDTRAIL_COVERAGE_GAP"
        elif approximate_matches or not matched_requests:
            parity_status = "UNVERIFIED"
        else:
            parity_status = "ALIGNED"

        risk_score, risk_level, risk_reasons = score_governance_risk(
            classification=comp["classification"],
            iam_policies=comp.get("iam_policies", []),
            declared_purpose=comp.get("declared_purpose"),
            cloudtrail_events=w_ct,
            otel_spans=w_otel,
            shadow_calls=shadow_calls,
            bucket_classifications=bucket_classes,
            secret_classifications=secret_classes,
        )

        # Summarize IAM permissions cleanly
        iam_summary = _summarize_iam(comp.get("iam_policies", []))

        unified_records.append(
            {
                "component_id": comp["component_id"],
                "workload_name": w_name,
                "source": comp["source"],
                "classification": comp["classification"],
                "classifier_confidence": comp["confidence"],
                "declared_purpose": comp.get("declared_purpose") or "Not declared",
                "iam_role_arn": comp.get("iam_role_arn"),
                "discovery_signals": {
                    **comp.get("signals", {}),
                    "iam_summary": iam_summary,
                    "component_type": comp["component_type"],
                    "risk_rule_version": RISK_RULE_VERSION,
                },
                "cloudtrail_summary": {
                    "event_count": len(w_ct),
                    "operations": sorted(set(ct_ops)),
                    "resources_touched": sorted(set(ct_resources)),
                    "actor_arns": sorted({ev["actor_arn"] for ev in w_ct if ev.get("actor_arn")}),
                    "denied_count": sum(is_access_denied(ev) for ev in w_ct),
                    "request_matches": matched_requests,
                    "approximate_matches": approximate_matches,
                    "outside_otel_window": outside_coverage,
                    "event_matches": event_matches,
                },
                "otel_summary": {
                    "span_count": len(w_otel),
                    "trace_count": len(trace_ids),
                    "models": sorted(models_used),
                    "tools_called": otel_tools,
                    "input_tokens": total_in_tok,
                    "output_tokens": total_out_tok,
                    "unmatched_aws_calls": len(unmatched_span_requests),
                    "unmatched_span_requests": unmatched_span_requests,
                },
                "parity_status": parity_status,
                "shadow_calls": shadow_calls,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "risk_reasons": risk_reasons,
                "updated_at": now_iso,
            }
        )

    parity_matrix = build_parity_matrix(unified_records)
    return {"unified_records": unified_records, "parity_matrix": parity_matrix}


def _summarize_iam(policies: list[dict[str, Any]]) -> str:
    actions: list[str] = []
    for pol in policies:
        for stmt in policy_statements(pol):
            if stmt.get("Effect") != "Allow":
                continue
            act = stmt.get("Action", [])
            if isinstance(act, str):
                actions.append(act)
            elif isinstance(act, list):
                actions.extend(act)
    if any("*" in action or "?" in action for action in actions):
        return "Wildcard actions"
    return ", ".join(sorted(set(actions))[:4]) or "No inline/managed actions"


def build_parity_matrix(unified_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare what the latest inventory can show from each source."""
    shadow_total = sum(len(r["shadow_calls"]) for r in unified_records)
    total_tokens = sum(r["otel_summary"]["input_tokens"] + r["otel_summary"]["output_tokens"] for r in unified_records)
    exact_matches = sum(r["cloudtrail_summary"].get("request_matches", 0) for r in unified_records)
    denied = sum(r["cloudtrail_summary"].get("denied_count", 0) for r in unified_records)
    repeated = sum(any(reason["signal"] == "loop_thrash_or_duplicate_tool_call" for reason in r["risk_reasons"])
                   for r in unified_records)
    static_agent_count = sum(r["classification"] == "AI_AGENT" for r in unified_records)
    return [
        {
            "dimension": "AWS operations and resource access",
            "aws_cloudtrail": "Operation, resource identifiers, and request ID when available",
            "otel_langfuse": "AWS request ID attached to the active span by SDK instrumentation",
            "winner": "AWS CloudTrail",
            "live_evidence": f"{exact_matches} request ID matches, {shadow_total} unmatched CloudTrail calls during OTel coverage.",
        },
        {
            "dimension": "Actor, privileges, and denied calls",
            "aws_cloudtrail": "Session actor and authorization errors. IAM discovery reads attached role policies.",
            "otel_langfuse": "Application-supplied role labels and tool status",
            "winner": "CloudTrail + IAM",
            "live_evidence": f"{denied} authorization denials attributed to discovered workloads.",
        },
        {
            "dimension": "Model usage and latency",
            "aws_cloudtrail": "AWS API activity",
            "otel_langfuse": "Model ID, latency, message count, and provider token totals",
            "winner": "OpenTelemetry / Langfuse",
            "live_evidence": f"{total_tokens} tokens recorded across attributed LLM spans.",
        },
        {
            "dimension": "Tool calls and repetition",
            "aws_cloudtrail": "Individual AWS API requests",
            "otel_langfuse": "Trace hierarchy, tool names, outcome, and repeated successful arguments within a trace",
            "winner": "OpenTelemetry / Langfuse",
            "live_evidence": f"{repeated} workloads with repeated successful tool calls in a trace.",
        },
        {
            "dimension": "Workload classification",
            "aws_cloudtrail": "Identity and API evidence for the discovered workload",
            "otel_langfuse": "Instrumented tool calls supplement AST and Bedrock registry evidence",
            "winner": "Discovery + OpenTelemetry",
            "live_evidence": f"{static_agent_count} of {len(unified_records)} workloads classified as agents.",
        },
    ]
