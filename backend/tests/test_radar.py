"""Pytest suite covering Read-Only guard, AST classifier, eval benchmark, correlation, and FastAPI endpoints."""

from __future__ import annotations

import asyncio
import io
import json
import zipfile
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import boto3
import pytest
from botocore.stub import Stubber
from httpx import ASGITransport, AsyncClient
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

from app.classifier import classify_component, inspect_python_source_ast
from app.cloudtrail import infer_workload_from_arn, normalize_event
from app.config import get_settings
from app.correlator import correlate_and_score
from app.crawler import CrawlUnavailable, _inspect_lambda_zip, _items, _trail_day_prefixes
from app.db import fetch_all_cloudtrail_events, fetch_all_otel_spans, init_db, upsert_cloudtrail_events
from app.main import app
from app.live_agents import _run_tool_loop_agent
from app.readonly_guard import (
    CRAWLER_OPERATIONS,
    LAB_WORKLOAD_OPERATIONS,
    ReadOnlyViolationError,
    build_readonly_session,
    is_operation_readonly,
)
from app.risk import score_governance_risk
from app.telemetry import live_tracer, record_aws_request, runtime_span
from evals.run_eval import BENCHMARK_WORKLOADS, run_classifier_benchmark


POLICY_ACTION_NAMES = {
    # boto3 operation -> IAM action, where the two names differ.
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "GetBucketEncryption"): "s3:GetEncryptionConfiguration",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3", "ListObjectsV2"): "s3:ListBucket",
}


def _iam_action(service: str, operation: str) -> str:
    prefix = "bedrock" if service == "bedrock-agent" else service
    return POLICY_ACTION_NAMES.get((service, operation), f"{prefix}:{operation}")


def test_crawler_allowlist_matches_iam_policy_both_ways() -> None:
    policy = json.loads((Path(__file__).resolve().parents[2] / "infra" / "iam_readonly_policy.json").read_text())
    granted = set()
    for statement in policy["Statement"]:
        assert statement["Effect"] == "Allow"
        actions = statement["Action"]
        granted.update([actions] if isinstance(actions, str) else actions)
    needed = {_iam_action(svc, op) for svc, ops in CRAWLER_OPERATIONS.items() for op in ops}
    assert needed == granted
    assert not any(verb in action for action in granted
                   for verb in (":Put", ":Create", ":Delete", ":Update", ":Attach", ":Invoke", "GetSecretValue"))


def test_readonly_guard_blocks_mutations() -> None:
    session = build_readonly_session("testing", "testing", "us-east-1")
    s3 = session.client("s3")
    iam = session.client("iam")
    secrets = session.client("secretsmanager")

    with pytest.raises(ReadOnlyViolationError):
        s3.put_object(Bucket="any-bucket", Key="x.txt", Body=b"bad")

    with pytest.raises(ReadOnlyViolationError):
        iam.create_role(RoleName="EvilRole", AssumeRolePolicyDocument="{}")

    with pytest.raises(ReadOnlyViolationError):
        secrets.get_secret_value(SecretId="lab-fixture")

    # Lab-only reads stay out of the crawler session.
    with pytest.raises(ReadOnlyViolationError):
        iam.list_users()
    assert is_operation_readonly("iam", "ListUsers", LAB_WORKLOAD_OPERATIONS)


def test_ast_classifier_separates_agent_non_agent_and_etl() -> None:
    agent_code = """
from groq import Groq
TOOLS = [{"type": "function", "function": {"name": "s3_read"}}]
def run():
    c = Groq()
    while True:
        r = c.chat.completions.create(model="llama-3.3-70b-versatile", messages=[], tools=TOOLS)
        if not r.choices[0].message.tool_calls:
            break
"""
    single_shot_code = """
from groq import Groq
def run():
    return Groq().chat.completions.create(model="llama-3.3-70b-versatile", messages=[])
"""
    etl_code = """
import boto3
def run():
    for _ in range(3):
        boto3.client("s3").list_objects_v2(Bucket="b")
"""
    cls_a, _, _ = classify_component(inspect_python_source_ast(agent_code), otel_tool_span_count=2)
    cls_b, _, _ = classify_component(inspect_python_source_ast(single_shot_code), otel_tool_span_count=0)
    cls_c, _, _ = classify_component(inspect_python_source_ast(etl_code), otel_tool_span_count=0)

    assert cls_a == "AI_AGENT"
    assert cls_b == "NON_AGENT_AI"
    assert cls_c == "NON_AI_SERVICE"


def test_classifier_benchmark_meets_high_accuracy() -> None:
    res = run_classifier_benchmark()
    assert res["total_cases"] == len(BENCHMARK_WORKLOADS) == 32
    assert res["accuracy"] >= 0.90
    assert res["macro_f1"] >= 0.90
    # The documented miss stays visible instead of being tuned away.
    assert [m["name"] for m in res["metrics"]["misclassified"]] == ["tool_loop_with_injected_model_callable"]


def test_helper_wrapped_loop_needs_tools_to_be_an_agent() -> None:
    helper = """
from openai import OpenAI
class Worker:
    def _round(self, messages, tools=None):
        return OpenAI().chat.completions.create(messages=messages, tools=tools)
    def run(self, messages, tools):
        while True:
            reply = self._round(messages, tools)
            if not reply.choices[0].message.tool_calls:
                return reply
"""
    signals = inspect_python_source_ast(helper)
    assert signals["model_helpers_in_loop"] == ["_round"]
    assert classify_component(signals)[0] == "AI_AGENT"
    batch = "from groq import Groq\ndef one(t):\n    return Groq().chat.completions.create(messages=[t])\n" \
            "def run(rows):\n    for row in rows:\n        one(row)\n"
    assert classify_component(inspect_python_source_ast(batch))[0] == "NON_AGENT_AI"


def test_correlator_catches_shadow_calls_and_scores_high_risk() -> None:
    crawl = {
        "discovered_components": [
            {
                "component_id": "aws:lambda:ops-agent",
                "name": "ops-agent",
                "component_type": "AWS::Lambda::Function",
                "source": "AWS Lambda + IAM",
                "iam_role_arn": "arn:aws:iam::123456789012:role/OpsRole",
                "declared_purpose": "Read public runbooks",
                "classification": "AI_AGENT",
                "confidence": 0.96,
                "signals": {"has_llm_sdk": True, "has_agent_loop_ast": True, "has_tool_definitions": True},
                "iam_policies": [
                    {
                        "name": "Wildcard",
                        "type": "inline",
                        "document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
                    }
                ],
                "raw_metadata": {},
                "discovered_at": "2026-11-26T10:00:00Z",
            }
        ],
        "cloudtrail_events": [
            {
                "event_id": "ev-1",
                "event_time": "2026-11-26T10:01:00Z",
                "event_source": "s3.amazonaws.com",
                "event_name": "GetObject",
                "actor_arn": "arn:aws:iam::123456789012:role/OpsRole",
                "workload_name": "ops-agent",
                "resources": [{"ARN": "arn:aws:s3:::customer-pii-vault/kyc.json"}],
                "request_id": "req-1",
            },
            {
                "event_id": "ev-shadow",
                "event_time": "2026-11-26T10:01:05Z",
                "event_source": "s3.amazonaws.com",
                "event_name": "GetObject",
                "actor_arn": "arn:aws:iam::123456789012:role/OpsRole",
                "workload_name": "ops-agent",
                "resources": [],
                "request_id": "req-2",
            },
        ],
        "bucket_classifications": {"customer-pii-vault": "Confidential-PII"},
        "secret_classifications": {},
    }
    otel_spans = [
        {
            "span_id": "s1",
            "trace_id": "t1",
            "span_name": "tool.exec:read_s3_object",
            "workload_name": "ops-agent",
            "attributes": {
                "tool.name": "read_s3_object",
                "tool.args_redacted": '{"bucket": "customer-pii-vault"}',
                "tool.aws_operation": "s3:GetObject",
                "aws.request_id": "req-1",
            },
        }
    ]
    out = correlate_and_score(crawl, otel_spans)
    rec = out["unified_records"][0]
    assert rec["parity_status"] == "DISCREPANCY_SHADOW_CALLS"
    assert len(rec["shadow_calls"]) == 1
    assert rec["shadow_calls"][0]["event_id"] == "ev-shadow"
    assert rec["cloudtrail_summary"]["request_matches"] == 1
    assert rec["risk_level"] == "HIGH"
    assert rec["risk_score"] >= 80


def test_live_radar_db_and_fastapi_endpoints() -> None:
    s = get_settings()
    if not s.db_path.exists():
        pytest.skip("radar.db not populated yet; run scripts/run_live_demo.py first")

    async def check() -> None:
        async with app.router.lifespan_context(app), AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:

            r_health = await client.get("/api/health")
            assert r_health.status_code == 200

            r_sum = await client.get("/api/summary")
            assert r_sum.status_code == 200
            sum_data = r_sum.json()
            assert sum_data["total_components"] >= 4
            assert sum_data["cloudtrail_events"] > 0
            assert sum_data["otel_spans"] > 0
            assert sum_data["total_llm_tokens"] > 0
            assert sum_data["shadow_calls_detected"] >= 1

            r_tbl = await client.get("/api/comparison-table")
            assert r_tbl.status_code == 200
            records = r_tbl.json()["records"]
            by_name = {r["workload_name"]: r for r in records}
            assert by_name["ops-incident-triage-agent"]["risk_level"] == "HIGH"
            assert by_name["ops-incident-triage-agent"]["classification"] == "AI_AGENT"
            assert by_name["policy-qa-assistant-agent"]["risk_level"] == "LOW"
            assert by_name["invoice-ocr-summarizer"]["classification"] == "NON_AGENT_AI"
            assert by_name["nightly-csv-compactor"]["classification"] == "NON_AI_SERVICE"

            r_detail = await client.get("/api/component/aws:lambda:ops-incident-triage-agent")
            assert r_detail.status_code == 200
            detail = r_detail.json()
            assert len(detail["cloudtrail_events"]) > 0
            assert len(detail["otel_spans"]) > 0

            r_parity = await client.get("/api/parity-matrix")
            assert r_parity.status_code == 200
            assert len(r_parity.json()["rows"]) >= 5

            r_eval = await client.get("/api/eval")
            assert r_eval.status_code == 200
            assert r_eval.json()["total_cases"] == len(BENCHMARK_WORKLOADS)


    asyncio.run(check())


def test_assumed_role_attribution_uses_issuer_account_and_session() -> None:
    role = "arn:aws:iam::123456789012:role/service-role/Shared"
    components = [{"name": name, "iam_role_arn": role} for name in ("worker-a", "worker-b")]
    sts = "arn:aws:sts::123456789012:assumed-role/Shared/"
    assert infer_workload_from_arn(sts + "worker-b", components, role) == "worker-b"
    assert infer_workload_from_arn(sts + "worker-a", components) == "worker-a"
    assert infer_workload_from_arn(sts + "unknown", components, role) is None
    assert infer_workload_from_arn(sts.replace("123456789012", "111111111111") + "worker-b", components, role) is None
    assert infer_workload_from_arn("arn:aws:iam::123456789012:user/worker-a", components) is None


def test_pagination_reads_later_lambda_pages() -> None:
    client = boto3.client("lambda", aws_access_key_id="testing", aws_secret_access_key="testing", region_name="us-east-1")
    with Stubber(client) as stub:
        stub.add_response("list_functions", {"Functions": [{"FunctionName": "first"}], "NextMarker": "second"}, {})
        stub.add_response("list_functions", {"Functions": [{"FunctionName": "second"}]}, {"Marker": "second"})
        assert [fn["FunctionName"] for fn in _items(client, "list_functions", "Functions")] == ["first", "second"]


def test_source_inspection_keeps_async_signals_from_separate_files() -> None:
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("broken.py", "def invalid(:")
        archive.writestr("provider.py", "from openai import AsyncOpenAI")
        archive.writestr("handler.py", "from __future__ import annotations\n"
                         "async def run(client, rows):\n"
                         "    async for item in rows:\n"
                         "        await client.responses.create(input=item, tools=[])\n")
    package.seek(0)

    class Artifacts:
        def get_object(self, **kwargs):
            return {"Body": package}

    signals = _inspect_lambda_zip("", Artifacts(), "worker")
    assert signals["source_inspection"] == "partial"
    assert signals["source_parse_failures"] == 1
    assert classify_component(signals)[0] == "AI_AGENT"


def _risk(events=None, spans=None):
    return score_governance_risk(
        classification="AI_AGENT", iam_policies=[], declared_purpose=None, shadow_calls=[],
        bucket_classifications={"restricted": "Confidential-PII"}, secret_classifications={},
        cloudtrail_events=events or [], otel_spans=spans or [],
    )


def test_repeated_denials_are_scored_without_claiming_successful_sensitive_access() -> None:
    denied = {"event_source": "s3.amazonaws.com", "event_name": "GetObject", "error_code": "AccessDenied",
              "resources": [{"ARN": "arn:aws:s3:::restricted"}]}
    _, _, reasons = _risk([denied, {**denied, "error_code": "UnauthorizedOperation"}])
    assert {reason["signal"] for reason in reasons} == {"repeated_access_denied", "uninstrumented_ai_agent"}
    assert all(reason["signal"] != "repeated_access_denied" for reason in _risk([denied])[2])


def test_duplicate_tools_require_success_and_same_trace() -> None:
    span = {"trace_id": "first", "status_code": "OK",
            "attributes": {"tool.name": "fixture_tool", "tool.args_digest": "same"}}
    assert _risk(spans=[span, {**span, "trace_id": "second"}, {**span, "status_code": "ERROR"}])[0] == 0
    assert _risk(spans=[span, span])[0] == 15


def test_cloudtrail_and_otel_omit_sensitive_payloads(tmp_path) -> None:
    settings = replace(get_settings(), db_path=tmp_path / "test.db", runtime_jsonl_path=tmp_path / "spans.jsonl",
                       langfuse_public_key="", langfuse_secret_key="")
    init_db(settings.db_path)
    marker = "fixture-private-payload"
    event = normalize_event({
        "eventID": "fixture", "eventTime": "2026-11-26T09:00:00Z", "eventSource": "s3.amazonaws.com",
        "eventName": "GetObject", "requestID": "request-1",
        "requestParameters": {"bucketName": "test-bucket", "key": marker, "nested": {"Bearer": marker}},
        "responseElements": {"secret": marker}, "sourceIPAddress": marker,
        "resources": [{"ARN": f"arn:aws:s3:::test-bucket/{marker}"}],
    }, [], "cloudtrail_s3")
    upsert_cloudtrail_events(settings.db_path, [event])
    assert fetch_all_cloudtrail_events(settings.db_path) == [event]
    with live_tracer(settings) as tracer:
        with pytest.raises(RuntimeError), runtime_span(tracer, "fixture") as span:
            span.set_attribute("agent.name", "worker")
            raise RuntimeError(marker)
    assert fetch_all_otel_spans(settings.db_path)[0]["status_code"] == "ERROR"
    assert marker not in settings.runtime_jsonl_path.read_text()
    assert marker.encode() not in settings.db_path.read_bytes()


def test_langfuse_flush_receives_tool_fingerprint_only(tmp_path, monkeypatch) -> None:
    settings = replace(get_settings(), db_path=tmp_path / "telemetry.db", runtime_jsonl_path=tmp_path / "spans.jsonl",
                       langfuse_public_key="test-public", langfuse_secret_key="test-secret")
    init_db(settings.db_path)
    marker = "private-tool-argument-fixture"
    exported = []

    class RecordingExporter(SpanExporter):
        def __init__(self, **options):
            assert options["headers"]["x-langfuse-ingestion-version"] == "4"

        def export(self, spans):
            exported.extend(spans)
            return SpanExportResult.SUCCESS

        def shutdown(self):
            pass

    monkeypatch.setattr("app.telemetry.OTLPSpanExporter", RecordingExporter)
    calls = [SimpleNamespace(id="fixture", function=SimpleNamespace(name="read", arguments=json.dumps({"key": marker})))]
    responses = iter([
        SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(tool_calls=calls, content=""))]),
        SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(tool_calls=[], content=marker))]),
    ])
    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **_: next(responses))))
    with live_tracer(settings) as tracer:
        result = _run_tool_loop_agent(
            tracer=tracer, groq_client=client, model="test-model", workload_name="worker", iam_role_arn="",
            system_prompt=marker, user_prompt=marker, tools=[], tool_handlers={"read": lambda args: args["key"]},
        )
    assert result["completed"]
    tool_span, = [span for span in exported if span.name == "tool.exec:read"]
    assert len(tool_span.attributes["tool.args_digest"]) == 64
    assert marker not in str([dict(span.attributes) for span in exported])
    assert marker not in settings.runtime_jsonl_path.read_text()
    assert marker.encode() not in settings.db_path.read_bytes()


def test_empty_api_and_failed_rescan(tmp_path, monkeypatch) -> None:
    settings = replace(get_settings(), db_path=tmp_path / "empty.db", runtime_jsonl_path=tmp_path / "spans.jsonl")
    monkeypatch.setattr("app.main.get_settings", lambda: settings)

    def unavailable(_settings):
        raise CrawlUnavailable("Cannot reach the Moto inventory.")

    monkeypatch.setattr("app.main.run_full_pipeline", unavailable)
    async def check() -> None:
        async with app.router.lifespan_context(app), AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            summary = await client.get("/api/summary")
            assert summary.json()["scan"] is None
            comparison = await client.get("/api/comparison-table")
            assert comparison.json() == {"count": 0, "records": []}
            assert (await client.get("/api/component/aws:lambda:missing")).status_code == 404
            assert (await client.get("/api/eval")).status_code == 404
            assert (await client.post("/api/pipeline/run")).status_code == 503
            assert (await client.get("/api/summary")).json()["total_components"] == 0

    asyncio.run(check())


def test_span_keeps_every_aws_request_so_pagination_is_not_shadow(tmp_path) -> None:
    settings = replace(get_settings(), db_path=tmp_path / "pages.db", runtime_jsonl_path=tmp_path / "spans.jsonl",
                       langfuse_public_key="", langfuse_secret_key="")
    init_db(settings.db_path)
    with live_tracer(settings) as tracer, runtime_span(tracer, "tool.exec:list_docs") as span:
        span.set_attribute("agent.name", "pager")
        span.set_attribute("tool.name", "list_docs")
        for request_id in ("page-1", "page-2"):
            record_aws_request(span, "s3:ListObjectsV2", request_id)
    spans = fetch_all_otel_spans(settings.db_path)
    assert spans[0]["attributes"]["aws.request_ids"] == ["page-1", "page-2"]
    start = spans[0]["start_time"]
    events = [{"event_id": rid, "event_time": start, "event_source": "s3.amazonaws.com",
               "event_name": "ListObjects", "workload_name": "pager", "resources": [], "request_id": rid}
              for rid in ("page-1", "page-2")]
    crawl = {"discovered_components": [{"component_id": "c", "name": "pager", "component_type": "AWS::Lambda::Function",
                                        "source": "AWS Lambda + IAM", "classification": "AI_AGENT", "confidence": 0.9}],
             "cloudtrail_events": events, "bucket_classifications": {}, "secret_classifications": {}}
    record = correlate_and_score(crawl, spans)["unified_records"][0]
    assert record["shadow_calls"] == []
    assert record["parity_status"] == "ALIGNED"
    assert {m["status"] for m in record["cloudtrail_summary"]["event_matches"].values()} == {"matched"}


def test_trail_prefixes_cover_each_day_and_global_events() -> None:
    since = datetime(2026, 11, 26, 23, 0, tzinfo=timezone.utc)
    now = datetime(2026, 11, 27, 1, 0, tzinfo=timezone.utc)
    arn = "arn:aws:cloudtrail:ap-south-1:123456789012:trail/main"
    prefixes = {p for _, p in _trail_day_prefixes("logs", "AWSLogs/", arn, False, "ap-south-1", since, now)}
    assert prefixes == {f"AWSLogs/123456789012/CloudTrail/{region}/2026/11/{day}/"
                        for region in ("ap-south-1", "us-east-1") for day in ("26", "27")}
    assert _trail_day_prefixes("logs", "AWSLogs/", arn, True, "ap-south-1", since, now) == {("logs", "AWSLogs/")}


def test_crawler_against_moto_server_end_to_end(tmp_path, monkeypatch) -> None:
    """Provision the lab on a real Moto HTTP server, run one traced and one untraced call, then crawl."""
    import socket

    from moto.server import ThreadedMotoServer
    from opentelemetry import trace

    from app import crawler
    from app.live_agents import _make_workload_boto_session
    from app.provision_lab import provision_aws_lab

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=port)
    server.start()
    try:
        settings = replace(get_settings(), aws_endpoint_url=f"http://127.0.0.1:{port}", aws_access_key_id="testing",
                           aws_secret_access_key="testing", aws_session_token=None, aws_region="us-east-1",
                           db_path=tmp_path / "moto.db", runtime_jsonl_path=tmp_path / "spans.jsonl",
                           langfuse_public_key="", langfuse_secret_key="", cloudtrail_hours=1)
        init_db(settings.db_path)
        roles = provision_aws_lab(settings)["roles"]
        session = _make_workload_boto_session(settings, roles["OpsTriageAgentRole"], "ops-incident-triage-agent")
        s3 = session.client("s3", endpoint_url=settings.aws_endpoint_url)
        with pytest.raises(ReadOnlyViolationError):
            s3.put_object(Bucket="company-public-policies", Key="x", Body=b"x")
        with live_tracer(settings) as tracer, runtime_span(tracer, "tool.exec:read_s3_object") as span:
            span.set_attribute("agent.name", "ops-incident-triage-agent")
            span.set_attribute("tool.name", "read_s3_object")
            with s3.get_object(Bucket="customer-pii-vault", Key="kyc_records.json")["Body"]:
                pass
        assert not trace.get_current_span().is_recording()
        session.client("iam", endpoint_url=settings.aws_endpoint_url).list_users()  # untraced on purpose

        issued: set[tuple[str, str]] = set()
        real_builder = crawler.build_readonly_session

        def recording_builder(*args, **kwargs):
            guarded = real_builder(*args, **kwargs)
            guarded.events.register("before-call.*.*", lambda model, **_: issued.add(
                (model.service_model.service_name, model.name)))
            return guarded

        monkeypatch.setattr(crawler, "build_readonly_session", recording_builder)
        crawl = crawler.crawl_aws_readonly(settings)
        assert issued and all(op in CRAWLER_OPERATIONS.get(svc, ()) for svc, op in issued)
        labels = {c["name"]: c["classification"] for c in crawl["discovered_components"]}
        assert labels == {"ops-incident-triage-agent": "AI_AGENT", "policy-qa-assistant-agent": "AI_AGENT",
                          "invoice-ocr-summarizer": "NON_AGENT_AI", "nightly-csv-compactor": "NON_AI_SERVICE"}
        assert crawl["bucket_posture"]["customer-pii-vault"]["encryption"] == ["AES256"]

        record = next(r for r in correlate_and_score(crawl, fetch_all_otel_spans(settings.db_path))["unified_records"]
                      if r["workload_name"] == "ops-incident-triage-agent")
        assert record["cloudtrail_summary"]["request_matches"] == 1
        assert [call["operation"] for call in record["shadow_calls"]] == ["iam:ListUsers"]
        assert {r["signal"] for r in record["risk_reasons"]} >= {
            "wildcard_iam_policy", "sensitive_data_runtime_access", "shadow_untraced_cloud_call"}
        assert record["risk_level"] == "HIGH"
    finally:
        server.stop()
