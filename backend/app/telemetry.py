"""OpenTelemetry SDK TracerProvider with SQLite + JSONL + optional Langfuse OTLP HTTP export."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence
from contextlib import contextmanager

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter, SpanExportResult

from app.config import Settings
from app.db import insert_otel_spans


def _ns_to_iso(ns: int | None) -> str:
    if not ns:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return datetime.fromtimestamp(ns / 1e9, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SQLiteAndJSONLSpanExporter(SpanExporter):
    """Exports finished OpenTelemetry spans directly to SQLite and JSONL."""

    def __init__(self, db_path: Path, jsonl_path: Path) -> None:
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        rows: list[dict[str, Any]] = []
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            for sp in spans:
                ctx = sp.get_span_context()
                attrs = dict(sp.attributes or {})
                attrs["radar.aws_mode"] = sp.resource.attributes.get("radar.aws_mode", "unknown")
                workload_name = str(attrs.get("agent.name") or attrs.get("service.name") or "unknown-workload")
                start_ns = sp.start_time or 0
                end_ns = sp.end_time or start_ns
                dur_ms = round((end_ns - start_ns) / 1e6, 2)
                parent_id = f"{sp.parent.span_id:016x}" if sp.parent else None
                row = {
                    "span_id": f"{ctx.span_id:016x}",
                    "trace_id": f"{ctx.trace_id:032x}",
                    "parent_span_id": parent_id,
                    "span_name": sp.name,
                    "workload_name": workload_name,
                    "start_time": _ns_to_iso(sp.start_time),
                    "end_time": _ns_to_iso(sp.end_time),
                    "duration_ms": dur_ms,
                    "status_code": sp.status.status_code.name if sp.status else "UNSET",
                    "attributes": {k: _safe_attr(v) for k, v in attrs.items()},
                }
                rows.append(row)
                fh.write(json.dumps(row) + "\n")
        insert_otel_spans(self.db_path, rows)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None


def _safe_attr(val: Any) -> Any:
    if isinstance(val, (str, int, float, bool)) or val is None:
        return val
    if isinstance(val, (list, tuple)):
        return [_safe_attr(x) for x in val]
    return str(val)


def record_aws_request(span: trace.Span, operation: str, request_id: str | None) -> None:
    """Append one AWS SDK request to the active span.

    A tool that paginates or calls two APIs issues several requests inside one span, so the
    span keeps parallel lists. Keeping only the last request would turn the earlier ones into
    false shadow calls during correlation.
    """
    if not span.is_recording():
        return
    current = getattr(span, "attributes", None) or {}
    operations = [*current.get("aws.operations", ()), operation]
    request_ids = [*current.get("aws.request_ids", ()), request_id or ""]
    span.set_attribute("aws.operations", operations)
    span.set_attribute("aws.request_ids", request_ids)


def span_aws_requests(attributes: dict[str, Any]) -> list[tuple[str, str | None]]:
    """Read (operation, request_id) pairs from current and older span attribute layouts."""
    operations = attributes.get("aws.operations")
    if isinstance(operations, list):
        request_ids = list(attributes.get("aws.request_ids") or [])
        request_ids += [""] * (len(operations) - len(request_ids))
        return [(str(op), str(rid) or None) for op, rid in zip(operations, request_ids)]
    operation = attributes.get("aws.operation") or attributes.get("tool.aws_operation")
    return [(str(operation), attributes.get("aws.request_id") or None)] if operation else []


@contextmanager
def runtime_span(tracer: trace.Tracer, name: str) -> Iterator[trace.Span]:
    """Keep exception messages and stack frames outside both telemetry exporters."""
    with tracer.start_as_current_span(name, record_exception=False, set_status_on_exception=False) as span:
        try:
            yield span
        except Exception:
            span.set_status(trace.StatusCode.ERROR)
            raise


@contextmanager
def live_tracer(settings: Settings) -> Iterator[trace.Tracer]:
    """Use a provider scoped to one execution and drain both exporters on exit."""
    resource = Resource.create({
        "service.name": "cloud-agent-radar-runtime",
        "radar.aws_mode": "local_moto_boto3" if settings.is_local_emulator else "aws_live",
    })
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(
        SimpleSpanProcessor(SQLiteAndJSONLSpanExporter(settings.db_path, settings.runtime_jsonl_path))
    )

    if settings.langfuse_enabled:
        auth_raw = f"{settings.langfuse_public_key}:{settings.langfuse_secret_key}".encode("utf-8")
        auth_b64 = base64.b64encode(auth_raw).decode("ascii")
        endpoint = f"{settings.langfuse_host.rstrip('/')}/api/public/otel/v1/traces"
        otlp_exporter = OTLPSpanExporter(
            endpoint=endpoint,
            headers={"Authorization": f"Basic {auth_b64}", "x-langfuse-ingestion-version": "4"},
            timeout=10,
        )
        provider.add_span_processor(BatchSpanProcessor(otlp_exporter))

    try:
        yield provider.get_tracer("cloud-agent-radar.agents")
    finally:
        try:
            provider.force_flush(timeout_millis=15_000)
        finally:
            provider.shutdown()
