"""End-to-end orchestration pipeline for Cloud Agent Radar."""

from __future__ import annotations

from typing import Any
from threading import Lock
from datetime import datetime, timedelta, timezone

from app.config import Settings, get_settings
from app.correlator import correlate_and_score
from app.crawler import CrawlUnavailable, crawl_aws_readonly
from app.db import (
    clear_otel_spans,
    fetch_all_otel_spans,
    init_db,
    replace_scan_snapshot,
)
from app.live_agents import run_live_workloads
from app.provision_lab import provision_aws_lab
from app.telemetry import live_tracer
from evals.run_eval import run_classifier_benchmark


_scan_lock = Lock()


def run_full_pipeline(
    settings: Settings | None = None,
    *,
    provision_and_execute_live: bool = False,
) -> dict[str, Any]:
    """Run AWS read-only crawl, correlate with OTel spans, score risks, and persist to SQLite."""
    with _scan_lock:
        return _run_pipeline(settings or get_settings(), provision_and_execute_live)


def _run_pipeline(cfg: Settings, provision_and_execute_live: bool) -> dict[str, Any]:
    if provision_and_execute_live and not cfg.is_local_emulator:
        raise CrawlUnavailable("Live lab execution requires a loopback Moto endpoint.")
    init_db(cfg.db_path)

    live_runs: list[dict[str, Any]] = []
    mode = "local_moto_boto3" if cfg.is_local_emulator else "aws_live"
    if provision_and_execute_live:
        lab_info = provision_aws_lab(cfg)
        clear_otel_spans(cfg.db_path)
        if cfg.runtime_jsonl_path.exists():
            cfg.runtime_jsonl_path.unlink()
        with live_tracer(cfg) as tracer:
            live_runs = run_live_workloads(cfg, tracer, roles=lab_info["roles"])

    since = datetime.now(timezone.utc) - timedelta(hours=cfg.cloudtrail_hours)
    all_otel = fetch_all_otel_spans(cfg.db_path, since=since.isoformat(), aws_mode=mode)
    otel_counts: dict[str, int] = {}
    for sp in all_otel:
        if sp.get("attributes", {}).get("tool.name"):
            otel_counts[sp["workload_name"]] = otel_counts.get(sp["workload_name"], 0) + 1

    crawl_res = crawl_aws_readonly(cfg, otel_span_counts_by_workload=otel_counts)
    corr_res = correlate_and_score(crawl_res, all_otel)

    eval_res = run_classifier_benchmark()
    metadata = {
        "aws_mode": mode,
        "warnings": crawl_res["warnings"],
        "ai_inventory": crawl_res["ai_inventory"],
        "bucket_posture": crawl_res["bucket_posture"],
        "cloudtrail_hours": cfg.cloudtrail_hours,
        "crawled_at": crawl_res["crawled_at"],
        "otel_since": since.isoformat(),
        "otel_span_count": len(all_otel),
    }
    replace_scan_snapshot(cfg.db_path, crawl_res, corr_res["unified_records"], eval_res, metadata)

    return {
        "mode": mode,
        "aws_endpoint": cfg.aws_endpoint_url or "aws.amazonaws.com",
        "langfuse_enabled": cfg.langfuse_enabled,
        "live_runs": live_runs,
        "discovered_count": len(crawl_res["discovered_components"]),
        "cloudtrail_event_count": len(crawl_res["cloudtrail_events"]),
        "otel_span_count": len(all_otel),
        "unified_records": corr_res["unified_records"],
        "bedrock_status": crawl_res["bedrock_status"],
        "scan": metadata,
        "eval_accuracy": eval_res["accuracy"],
        "eval_macro_f1": eval_res["macro_f1"],
    }
