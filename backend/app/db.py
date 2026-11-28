"""SQLite persistence layer with Postgres-compatible relational schema."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Iterator
from app.cloudtrail import resource_refs


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS discovered_components (
    component_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    component_type TEXT NOT NULL,
    source TEXT NOT NULL,
    iam_role_arn TEXT,
    declared_purpose TEXT,
    classification TEXT NOT NULL,
    confidence REAL NOT NULL,
    signals_json TEXT NOT NULL,
    iam_policies_json TEXT NOT NULL,
    raw_metadata_json TEXT NOT NULL,
    discovered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cloudtrail_events (
    event_id TEXT PRIMARY KEY,
    event_time TEXT NOT NULL,
    event_source TEXT NOT NULL,
    event_name TEXT NOT NULL,
    actor_arn TEXT,
    workload_name TEXT,
    source_ip TEXT,
    resources_json TEXT NOT NULL,
    request_params_json TEXT NOT NULL,
    error_code TEXT,
    source_origin TEXT NOT NULL,
    raw_event_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS cloudtrail_workload_idx ON cloudtrail_events (workload_name, event_time);

CREATE TABLE IF NOT EXISTS otel_spans (
    span_id TEXT PRIMARY KEY,
    trace_id TEXT NOT NULL,
    parent_span_id TEXT,
    span_name TEXT NOT NULL,
    workload_name TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    status_code TEXT NOT NULL,
    attributes_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS otel_workload_idx ON otel_spans (workload_name, start_time);

CREATE TABLE IF NOT EXISTS unified_governance_records (
    component_id TEXT PRIMARY KEY,
    workload_name TEXT NOT NULL,
    source TEXT NOT NULL,
    classification TEXT NOT NULL,
    classifier_confidence REAL NOT NULL,
    declared_purpose TEXT,
    iam_role_arn TEXT,
    discovery_signals_json TEXT NOT NULL,
    cloudtrail_summary_json TEXT NOT NULL,
    otel_summary_json TEXT NOT NULL,
    parity_status TEXT NOT NULL,
    shadow_calls_json TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    risk_reasons_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eval_runs (
    eval_id TEXT PRIMARY KEY,
    ran_at TEXT NOT NULL,
    total_cases INTEGER NOT NULL,
    accuracy REAL NOT NULL,
    macro_f1 REAL NOT NULL,
    metrics_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    metadata_json TEXT NOT NULL
);
"""


@contextmanager
def get_conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Path) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.execute("BEGIN IMMEDIATE")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version < 1:
            conn.execute("PRAGMA secure_delete = ON")
            for row in conn.execute("SELECT event_id, event_source, resources_json, raw_event_json FROM cloudtrail_events"):
                raw = json.loads(row["raw_event_json"])
                refs = resource_refs(row["event_source"], raw.get("requestParameters") or {}, json.loads(row["resources_json"]))
                conn.execute(
                    """UPDATE cloudtrail_events SET source_ip = NULL, resources_json = ?, request_params_json = '{}',
                       raw_event_json = ? WHERE event_id = ?""",
                    (json.dumps(refs), json.dumps({"requestID": raw.get("requestID")}), row["event_id"]),
                )
            for row in conn.execute("SELECT span_id, attributes_json FROM otel_spans"):
                attrs = json.loads(row["attributes_json"])
                for key in ("tool.args_redacted", "aws.resource.arn"):
                    attrs.pop(key, None)
                conn.execute("UPDATE otel_spans SET attributes_json = ? WHERE span_id = ?",
                             (json.dumps(attrs), row["span_id"]))
        if version < 2:
            conn.execute("ALTER TABLE cloudtrail_events ADD COLUMN request_id TEXT")
            conn.execute("UPDATE cloudtrail_events SET request_id = json_extract(raw_event_json, '$.requestID'), raw_event_json = '{}'")
            conn.execute("PRAGMA user_version = 2")


def replace_scan_snapshot(db_path: Path, crawl: dict[str, Any], records: list[dict[str, Any]],
                          evaluation: dict[str, Any], metadata: dict[str, Any]) -> None:
    """Publish discovery, comparison, and diagnostics in one SQLite transaction."""
    with get_conn(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        for table in ("discovered_components", "cloudtrail_events", "unified_governance_records"):
            conn.execute(f"DELETE FROM {table}")
        upsert_discovered_components(db_path, crawl["discovered_components"], connection=conn)
        upsert_cloudtrail_events(db_path, crawl["cloudtrail_events"], connection=conn)
        upsert_unified_records(db_path, records, connection=conn)
        insert_eval_run(db_path, evaluation, connection=conn)
        conn.execute("INSERT OR REPLACE INTO scan_metadata VALUES (1, ?)", (json.dumps(metadata),))


def fetch_scan_metadata(db_path: Path) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT metadata_json FROM scan_metadata WHERE singleton = 1").fetchone()
    return json.loads(row[0]) if row else None


def reset_scan_tables(db_path: Path, keep_otel_spans: bool = True) -> None:
    """Reset discovery/correlation tables before a fresh crawl while optionally keeping live OTel spans."""
    with get_conn(db_path) as conn:
        conn.execute("DELETE FROM discovered_components")
        conn.execute("DELETE FROM cloudtrail_events")
        conn.execute("DELETE FROM unified_governance_records")
        if not keep_otel_spans:
            conn.execute("DELETE FROM otel_spans")


def clear_otel_spans(db_path: Path) -> None:
    with get_conn(db_path) as conn:
        conn.execute("DELETE FROM otel_spans")


def upsert_discovered_components(db_path: Path, rows: list[dict[str, Any]], *, connection: sqlite3.Connection | None = None) -> None:
    with (nullcontext(connection) if connection else get_conn(db_path)) as conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO discovered_components (
                component_id, name, component_type, source, iam_role_arn, declared_purpose,
                classification, confidence, signals_json, iam_policies_json, raw_metadata_json, discovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    r["component_id"],
                    r["name"],
                    r["component_type"],
                    r["source"],
                    r.get("iam_role_arn"),
                    r.get("declared_purpose"),
                    r["classification"],
                    float(r["confidence"]),
                    json.dumps(r.get("signals", {})),
                    json.dumps(r.get("iam_policies", [])),
                    json.dumps(r.get("raw_metadata", {})),
                    r["discovered_at"],
                )
                for r in rows
            ],
        )


def upsert_cloudtrail_events(db_path: Path, events: list[dict[str, Any]], *, connection: sqlite3.Connection | None = None) -> None:
    with (nullcontext(connection) if connection else get_conn(db_path)) as conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO cloudtrail_events (
                event_id, event_time, event_source, event_name, actor_arn, workload_name,
                source_ip, resources_json, request_params_json, error_code, source_origin, raw_event_json, request_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    e["event_id"],
                    e["event_time"],
                    e["event_source"],
                    e["event_name"],
                    e.get("actor_arn"),
                    e.get("workload_name"),
                    None,
                    json.dumps(e.get("resources", [])),
                    "{}",
                    e.get("error_code"),
                    e.get("source_origin", "s3_cloudtrail_log"),
                    "{}",
                    e.get("request_id"),
                )
                for e in events
            ],
        )


def insert_otel_spans(db_path: Path, spans: list[dict[str, Any]]) -> None:
    if not spans:
        return
    with get_conn(db_path) as conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO otel_spans (
                span_id, trace_id, parent_span_id, span_name, workload_name,
                start_time, end_time, duration_ms, status_code, attributes_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    s["span_id"],
                    s["trace_id"],
                    s.get("parent_span_id"),
                    s["span_name"],
                    s["workload_name"],
                    s["start_time"],
                    s["end_time"],
                    float(s["duration_ms"]),
                    s["status_code"],
                    json.dumps(s.get("attributes", {})),
                )
                for s in spans
            ],
        )


def upsert_unified_records(db_path: Path, records: list[dict[str, Any]], *, connection: sqlite3.Connection | None = None) -> None:
    with (nullcontext(connection) if connection else get_conn(db_path)) as conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO unified_governance_records (
                component_id, workload_name, source, classification, classifier_confidence,
                declared_purpose, iam_role_arn, discovery_signals_json,
                cloudtrail_summary_json, otel_summary_json, parity_status,
                shadow_calls_json, risk_score, risk_level, risk_reasons_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    r["component_id"],
                    r["workload_name"],
                    r["source"],
                    r["classification"],
                    float(r["classifier_confidence"]),
                    r.get("declared_purpose"),
                    r.get("iam_role_arn"),
                    json.dumps(r["discovery_signals"]),
                    json.dumps(r["cloudtrail_summary"]),
                    json.dumps(r["otel_summary"]),
                    r["parity_status"],
                    json.dumps(r["shadow_calls"]),
                    int(r["risk_score"]),
                    r["risk_level"],
                    json.dumps(r["risk_reasons"]),
                    r["updated_at"],
                )
                for r in records
            ],
        )


def insert_eval_run(db_path: Path, eval_record: dict[str, Any], *, connection: sqlite3.Connection | None = None) -> None:
    with (nullcontext(connection) if connection else get_conn(db_path)) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO eval_runs (
                eval_id, ran_at, total_cases, accuracy, macro_f1, metrics_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                eval_record["eval_id"],
                eval_record["ran_at"],
                int(eval_record["total_cases"]),
                float(eval_record["accuracy"]),
                float(eval_record["macro_f1"]),
                json.dumps(eval_record["metrics"]),
            ),
        )


def fetch_comparison_records(
    db_path: Path,
    risk: str | None = None,
    classification: str | None = None,
    source: str | None = None,
) -> list[dict[str, Any]]:
    query = "SELECT * FROM unified_governance_records WHERE 1=1"
    params: list[Any] = []
    if risk:
        query += " AND UPPER(risk_level) = UPPER(?)"
        params.append(risk)
    if classification:
        query += " AND UPPER(classification) = UPPER(?)"
        params.append(classification)
    if source:
        query += " AND LOWER(source) LIKE LOWER(?)"
        params.append(f"%{source}%")
    query += " ORDER BY risk_score DESC, workload_name ASC"

    with get_conn(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [_hydrate_unified(row) for row in rows]


def fetch_component_detail(db_path: Path, component_id: str) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM unified_governance_records WHERE component_id = ?",
            (component_id,),
        ).fetchone()
        if not row:
            return None
        record = _hydrate_unified(row)

        comp_row = conn.execute(
            "SELECT * FROM discovered_components WHERE component_id = ?",
            (component_id,),
        ).fetchone()
        discovered = _hydrate_discovered(comp_row) if comp_row else None

        workload = record["workload_name"]
        ct_rows = conn.execute(
            """
            SELECT * FROM cloudtrail_events
            WHERE workload_name = ?
            ORDER BY event_time ASC
            """,
            (workload,),
        ).fetchall()

        metadata_row = conn.execute("SELECT metadata_json FROM scan_metadata WHERE singleton = 1").fetchone()
        metadata = json.loads(metadata_row[0]) if metadata_row else {}
        since = metadata.get("otel_since") or "1970-01-01"
        aws_mode = metadata.get("aws_mode")
        otel_rows = conn.execute(
            """SELECT * FROM otel_spans WHERE workload_name = ? AND julianday(start_time) >= julianday(?)
               AND (? IS NULL OR json_extract(attributes_json, '$."radar.aws_mode"') = ?) ORDER BY start_time ASC""",
            (workload, since, aws_mode, aws_mode),
        ).fetchall()

    return {
        "record": record,
        "discovered": discovered,
        "cloudtrail_events": [_hydrate_cloudtrail(r) for r in ct_rows],
        "otel_spans": [_hydrate_otel(r) for r in otel_rows],
    }


def fetch_latest_eval(db_path: Path) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM eval_runs ORDER BY ran_at DESC LIMIT 1"
        ).fetchone()
    if not row:
        return None
    return {
        "eval_id": row["eval_id"],
        "ran_at": row["ran_at"],
        "total_cases": row["total_cases"],
        "accuracy": row["accuracy"],
        "macro_f1": row["macro_f1"],
        "metrics": json.loads(row["metrics_json"]),
    }


def fetch_all_raw_counts(db_path: Path) -> dict[str, int]:
    with get_conn(db_path) as conn:
        comp_cnt = conn.execute("SELECT COUNT(*) FROM discovered_components").fetchone()[0]
        ct_cnt = conn.execute("SELECT COUNT(*) FROM cloudtrail_events").fetchone()[0]
        otel_cnt = conn.execute("SELECT COUNT(*) FROM otel_spans").fetchone()[0]
        uni_cnt = conn.execute("SELECT COUNT(*) FROM unified_governance_records").fetchone()[0]
    return {
        "discovered_components": comp_cnt,
        "cloudtrail_events": ct_cnt,
        "otel_spans": otel_cnt,
        "unified_records": uni_cnt,
    }


def fetch_all_otel_spans(db_path: Path, *, since: str = "1970-01-01", aws_mode: str | None = None) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """SELECT * FROM otel_spans WHERE julianday(start_time) >= julianday(?)
               AND (? IS NULL OR json_extract(attributes_json, '$."radar.aws_mode"') = ?) ORDER BY start_time ASC""",
            (since, aws_mode, aws_mode),
        ).fetchall()
    return [_hydrate_otel(r) for r in rows]


def fetch_all_cloudtrail_events(db_path: Path) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute("SELECT * FROM cloudtrail_events ORDER BY event_time ASC").fetchall()
    return [_hydrate_cloudtrail(r) for r in rows]


def _hydrate_unified(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "component_id": row["component_id"],
        "workload_name": row["workload_name"],
        "source": row["source"],
        "classification": row["classification"],
        "classifier_confidence": row["classifier_confidence"],
        "declared_purpose": row["declared_purpose"],
        "iam_role_arn": row["iam_role_arn"],
        "discovery_signals": json.loads(row["discovery_signals_json"]),
        "cloudtrail_summary": json.loads(row["cloudtrail_summary_json"]),
        "otel_summary": json.loads(row["otel_summary_json"]),
        "parity_status": row["parity_status"],
        "shadow_calls": json.loads(row["shadow_calls_json"]),
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "risk_reasons": json.loads(row["risk_reasons_json"]),
        "updated_at": row["updated_at"],
    }


def _hydrate_discovered(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "component_id": row["component_id"],
        "name": row["name"],
        "component_type": row["component_type"],
        "source": row["source"],
        "iam_role_arn": row["iam_role_arn"],
        "declared_purpose": row["declared_purpose"],
        "classification": row["classification"],
        "confidence": row["confidence"],
        "signals": json.loads(row["signals_json"]),
        "iam_policies": json.loads(row["iam_policies_json"]),
        "raw_metadata": json.loads(row["raw_metadata_json"]),
        "discovered_at": row["discovered_at"],
    }


def _hydrate_cloudtrail(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "event_id": row["event_id"],
        "event_time": row["event_time"],
        "event_source": row["event_source"],
        "event_name": row["event_name"],
        "actor_arn": row["actor_arn"],
        "workload_name": row["workload_name"],
        "resources": json.loads(row["resources_json"]),
        "error_code": row["error_code"],
        "source_origin": row["source_origin"],
        "request_id": row["request_id"],
    }


def _hydrate_otel(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "span_id": row["span_id"],
        "trace_id": row["trace_id"],
        "parent_span_id": row["parent_span_id"],
        "span_name": row["span_name"],
        "workload_name": row["workload_name"],
        "start_time": row["start_time"],
        "end_time": row["end_time"],
        "duration_ms": row["duration_ms"],
        "status_code": row["status_code"],
        "attributes": json.loads(row["attributes_json"]),
    }
