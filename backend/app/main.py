"""FastAPI application serving Cloud Agent Radar governance APIs."""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.correlator import build_parity_matrix
from app.crawler import CrawlUnavailable
from app.db import (
    fetch_all_raw_counts,
    fetch_comparison_records,
    fetch_component_detail,
    fetch_latest_eval,
    fetch_scan_metadata,
    init_db,
)
from app.pipeline import run_full_pipeline
from app.risk import risk_model

@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db(get_settings().db_path)
    yield


app = FastAPI(
    title="Cloud Agent Radar API",
    description="AWS Read-Only AI Discovery + CloudTrail x OpenTelemetry Risk Correlator",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_methods=["GET", "POST"],
)


@app.get("/api/health")
def health() -> dict[str, str | bool]:
    s = get_settings()
    return {
        "status": "ok",
        "aws_mode": "local_moto_boto3" if s.is_local_emulator else "aws_live",
        "aws_endpoint": s.aws_endpoint_url or "aws.amazonaws.com",
        "langfuse_enabled": s.langfuse_enabled,
    }


@app.get("/api/summary")
def summary() -> dict[str, object]:
    s = get_settings()
    records = fetch_comparison_records(s.db_path)
    counts = fetch_all_raw_counts(s.db_path)
    latest_eval = fetch_latest_eval(s.db_path)
    scan = fetch_scan_metadata(s.db_path)

    total_tokens = sum(
        r["otel_summary"]["input_tokens"] + r["otel_summary"]["output_tokens"] for r in records
    )
    shadow_calls = sum(len(r["shadow_calls"]) for r in records)
    request_matches = sum(r["cloudtrail_summary"].get("request_matches", 0) for r in records)
    attributed_events = sum(r["cloudtrail_summary"].get("event_count", 0) for r in records)

    return {
        "aws_mode": "local_moto_boto3" if s.is_local_emulator else "aws_live",
        "aws_endpoint": s.aws_endpoint_url or "aws.amazonaws.com",
        "langfuse_enabled": s.langfuse_enabled,
        "total_components": len(records),
        "by_classification": {
            "AI_AGENT": sum(1 for r in records if r["classification"] == "AI_AGENT"),
            "NON_AGENT_AI": sum(1 for r in records if r["classification"] == "NON_AGENT_AI"),
            "NON_AI_SERVICE": sum(1 for r in records if r["classification"] == "NON_AI_SERVICE"),
        },
        "by_risk": {
            "HIGH": sum(1 for r in records if r["risk_level"] == "HIGH"),
            "MEDIUM": sum(1 for r in records if r["risk_level"] == "MEDIUM"),
            "LOW": sum(1 for r in records if r["risk_level"] == "LOW"),
        },
        "cloudtrail_events": counts["cloudtrail_events"],
        "otel_spans": scan["otel_span_count"] if scan else counts["otel_spans"],
        "total_llm_tokens": total_tokens,
        "shadow_calls_detected": shadow_calls,
        "request_id_matches": request_matches,
        "attributed_cloudtrail_events": attributed_events,
        "risk_model": risk_model(),
        "eval_macro_f1": latest_eval["macro_f1"] if latest_eval else None,
        "eval_accuracy": latest_eval["accuracy"] if latest_eval else None,
        "eval_cases": latest_eval["total_cases"] if latest_eval else None,
        "scan": scan,
    }


@app.get("/api/comparison-table")
def comparison_table(
    risk: str | None = Query(default=None),
    classification: str | None = Query(default=None),
    source: str | None = Query(default=None),
) -> dict[str, object]:
    s = get_settings()
    records = fetch_comparison_records(s.db_path, risk=risk, classification=classification, source=source)
    return {"count": len(records), "records": records}


@app.get("/api/component/{component_id:path}")
def component_detail(component_id: str) -> dict[str, object]:
    s = get_settings()
    detail = fetch_component_detail(s.db_path, component_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Component '{component_id}' not found")
    return {**detail, "risk_model": risk_model()}


@app.get("/api/parity-matrix")
def parity_matrix() -> dict[str, object]:
    s = get_settings()
    records = fetch_comparison_records(s.db_path)
    return {"rows": build_parity_matrix(records)}


@app.get("/api/eval")
def eval_results() -> dict[str, object]:
    s = get_settings()
    latest = fetch_latest_eval(s.db_path)
    if not latest:
        raise HTTPException(status_code=404, detail="No eval run recorded yet")
    return latest


@app.post("/api/pipeline/run")
def trigger_pipeline() -> dict[str, object]:
    try:
        res = run_full_pipeline(get_settings())
        return {"status": "completed", **res}
    except CrawlUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logging.getLogger(__name__).error("Read-only crawl failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="The crawl failed. The last saved scan is still available.") from exc
