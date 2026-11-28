"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  ChevronRight,
  Cloud,
  Code2,
  Database,
  FileWarning,
  KeyRound,
  Layers,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sigma,
  Terminal,
  X,
} from "lucide-react";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE || "http://localhost:8000";

// ---------------------------------------------------------------------------
// API types
// ---------------------------------------------------------------------------

type Classification = "AI_AGENT" | "NON_AGENT_AI" | "NON_AI_SERVICE";
type RiskLevel = "LOW" | "MEDIUM" | "HIGH";

interface RiskReason {
  signal: string;
  weight: number;
  detail: string;
}

interface ResourceRef {
  ARN?: string;
}

interface ShadowCall {
  event_id: string;
  event_time: string;
  operation: string;
  event_source: string;
  event_name: string;
  request_id?: string | null;
  resources: ResourceRef[];
  reason: string;
}

interface EventMatch {
  status: "matched" | "approximate" | "shadow" | "outside_otel_window" | "no_otel" | "not_comparable";
  span_id?: string;
  span_name?: string;
}

interface SpanRequest {
  span_id: string;
  span_name: string;
  operation: string;
  request_id?: string;
}

interface UnifiedRecord {
  component_id: string;
  workload_name: string;
  source: string;
  classification: Classification;
  classifier_confidence: number;
  declared_purpose: string;
  iam_role_arn: string | null;
  discovery_signals: {
    has_llm_sdk?: boolean;
    llm_imports?: string[];
    has_agent_loop_ast?: boolean;
    has_tool_definitions?: boolean;
    has_agent_framework?: boolean;
    agent_frameworks?: string[];
    model_helpers_in_loop?: string[];
    has_mcp_tool_calls?: boolean;
    aws_clients_used?: string[];
    iam_summary?: string;
    component_type?: string;
    evidence?: string[];
    classifier_version?: string;
    risk_rule_version?: string;
    source_inspection?: string;
    source_files_parsed?: number;
  };
  cloudtrail_summary: {
    event_count: number;
    operations: string[];
    resources_touched: string[];
    actor_arns?: string[];
    request_matches?: number;
    approximate_matches?: number;
    denied_count?: number;
    outside_otel_window?: number;
    event_matches?: Record<string, EventMatch>;
  };
  otel_summary: {
    span_count: number;
    trace_count: number;
    models: string[];
    tools_called: string[];
    input_tokens: number;
    output_tokens: number;
    unmatched_aws_calls?: number;
    unmatched_span_requests?: SpanRequest[];
  };
  parity_status: string;
  shadow_calls: ShadowCall[];
  risk_score: number;
  risk_level: RiskLevel;
  risk_reasons: RiskReason[];
  updated_at: string;
}

interface RiskModel {
  version: string;
  weights: Record<string, number>;
  thresholds: Record<string, number>;
  cap: number;
}

interface BucketPosture {
  classification: string;
  encryption: string[] | string;
  public_access_block: Record<string, boolean> | string | null;
}

interface SummaryData {
  aws_mode: string;
  aws_endpoint: string;
  langfuse_enabled: boolean;
  total_components: number;
  by_classification: Record<string, number>;
  by_risk: Record<string, number>;
  cloudtrail_events: number;
  otel_spans: number;
  total_llm_tokens: number;
  shadow_calls_detected: number;
  request_id_matches?: number;
  attributed_cloudtrail_events?: number;
  risk_model?: RiskModel;
  eval_macro_f1: number | null;
  eval_accuracy: number | null;
  eval_cases: number | null;
  scan: {
    aws_mode: string;
    crawled_at: string;
    cloudtrail_hours: number;
    warnings: string[];
    ai_inventory: Record<string, number | null>;
    bucket_posture: Record<string, BucketPosture>;
  } | null;
}

interface ParityRow {
  dimension: string;
  aws_cloudtrail: string;
  otel_langfuse: string;
  winner: string;
  live_evidence: string;
}

interface EvalData {
  eval_id: string;
  ran_at: string;
  total_cases: number;
  accuracy: number;
  macro_f1: number;
  metrics: {
    classifier_version?: string;
    per_class: Record<string, { tp: number; fp: number; fn: number; precision: number; recall: number; f1: number }>;
    confusion_matrix: Record<string, Record<string, number>>;
    misclassified: { name: string; expected: string; predicted: string; evidence: string[] }[];
    known_limitations: string[];
  };
}

interface PolicyStatement {
  Effect?: string;
  Action?: string | string[];
  NotAction?: string | string[];
  Resource?: string | string[];
}

interface IamPolicy {
  name: string;
  type: string;
  arn?: string;
  document?: { Statement?: PolicyStatement | PolicyStatement[] };
}

interface CloudTrailEvent {
  event_id: string;
  event_time: string;
  event_source: string;
  event_name: string;
  actor_arn: string | null;
  resources: ResourceRef[];
  error_code: string | null;
  request_id: string | null;
  source_origin: string;
}

interface OtelSpan {
  span_id: string;
  trace_id: string;
  parent_span_id: string | null;
  span_name: string;
  start_time?: string;
  duration_ms: number;
  status_code: string;
  attributes: Record<string, unknown>;
}

interface ComponentDetail {
  record: UnifiedRecord;
  discovered: { iam_policies: IamPolicy[]; raw_metadata?: Record<string, unknown> } | null;
  cloudtrail_events: CloudTrailEvent[];
  otel_spans: OtelSpan[];
  risk_model?: RiskModel;
}

// ---------------------------------------------------------------------------
// Display vocabulary
// ---------------------------------------------------------------------------

const RULES: { signal: string; label: string; short: string }[] = [
  { signal: "wildcard_iam_policy", label: "Wildcard IAM permissions", short: "wildcard IAM" },
  { signal: "sensitive_data_runtime_access", label: "Successful read of a sensitive asset", short: "sensitive read" },
  { signal: "undeclared_service_or_purpose_drift", label: "Activity outside the declared purpose", short: "purpose drift" },
  { signal: "shadow_untraced_cloud_call", label: "CloudTrail call with no matching span", short: "shadow call" },
  { signal: "loop_thrash_or_duplicate_tool_call", label: "Repeated successful tool call in one trace", short: "repeated tool" },
  { signal: "uninstrumented_ai_agent", label: "Agent active in CloudTrail with no spans", short: "no spans" },
  { signal: "repeated_access_denied", label: "Two or more authorization denials", short: "denials" },
];
const RULE_BY_SIGNAL = Object.fromEntries(RULES.map((rule) => [rule.signal, rule]));

const DEFAULT_RISK_MODEL: RiskModel = {
  version: "2",
  weights: {
    wildcard_iam_policy: 30,
    sensitive_data_runtime_access: 35,
    undeclared_service_or_purpose_drift: 25,
    shadow_untraced_cloud_call: 25,
    loop_thrash_or_duplicate_tool_call: 15,
    uninstrumented_ai_agent: 20,
    repeated_access_denied: 25,
  },
  thresholds: { HIGH: 55, MEDIUM: 25, LOW: 0 },
  cap: 100,
};

const CLASS_STYLE: Record<Classification, { badge: string; bar: string; label: string }> = {
  AI_AGENT: { badge: "bg-violet-500/15 text-violet-200 ring-violet-400/40", bar: "bg-violet-400", label: "AI agent" },
  NON_AGENT_AI: { badge: "bg-sky-500/15 text-sky-200 ring-sky-400/40", bar: "bg-sky-400", label: "Non-agent AI" },
  NON_AI_SERVICE: { badge: "bg-slate-500/15 text-slate-300 ring-slate-400/30", bar: "bg-slate-500", label: "Non-AI service" },
};

const RISK_STYLE: Record<RiskLevel, { badge: string; dot: string; text: string; band: string }> = {
  HIGH: { badge: "bg-rose-500/15 text-rose-200 ring-rose-400/50", dot: "bg-rose-400", text: "text-rose-300", band: "bg-rose-500/30" },
  MEDIUM: { badge: "bg-orange-500/15 text-orange-200 ring-orange-400/50", dot: "bg-orange-400", text: "text-orange-300", band: "bg-orange-500/25" },
  LOW: { badge: "bg-emerald-500/15 text-emerald-200 ring-emerald-400/40", dot: "bg-emerald-400", text: "text-emerald-300", band: "bg-emerald-500/20" },
};

const MATCH_STYLE: Record<EventMatch["status"] | "unknown", { label: string; cls: string }> = {
  matched: { label: "Matched", cls: "bg-emerald-500/15 text-emerald-200 ring-emerald-400/40" },
  approximate: { label: "Operation only", cls: "bg-orange-500/15 text-orange-200 ring-orange-400/40" },
  shadow: { label: "Shadow: no span", cls: "bg-rose-500/20 text-rose-100 ring-rose-400/60" },
  outside_otel_window: { label: "Outside trace window", cls: "bg-slate-500/15 text-slate-300 ring-slate-400/30" },
  no_otel: { label: "No spans", cls: "bg-slate-500/15 text-slate-300 ring-slate-400/30" },
  not_comparable: { label: "Not comparable", cls: "bg-slate-500/15 text-slate-300 ring-slate-400/30" },
  unknown: { label: "Re-scan to compare", cls: "bg-slate-500/15 text-slate-300 ring-slate-400/30" },
};

const PARITY_LABEL: Record<string, string> = {
  ALIGNED: "Aligned",
  DISCREPANCY_SHADOW_CALLS: "Shadow calls",
  DORMANT_NO_RUNTIME: "No runtime",
  AWS_ONLY_UNINSTRUMENTED: "CloudTrail only",
  OTEL_ONLY: "OTel only",
  CLOUDTRAIL_COVERAGE_GAP: "CloudTrail gap",
  UNVERIFIED: "Unverified",
};

const asList = (value: string | string[] | undefined): string[] => (value === undefined ? [] : Array.isArray(value) ? value : [value]);
const isWildcard = (value: string) => value.includes("*") || value.includes("?");
const tokens = (r: UnifiedRecord) => r.otel_summary.input_tokens + r.otel_summary.output_tokens;
const opOf = (ev: { event_source: string; event_name: string }) => `${ev.event_source.split(".")[0]}:${ev.event_name}`;
const clock = (iso?: string) => (iso ? iso.slice(11, 19) : "");
const shortArn = (arn: string) => arn.replace(/^arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d*:/, "");

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

type LoadState = "loading" | "ready" | "unreachable";

export default function DashboardPage() {
  const [tab, setTab] = useState<"comparison" | "parity" | "eval">("comparison");
  const [summary, setSummary] = useState<SummaryData | null>(null);
  const [records, setRecords] = useState<UnifiedRecord[]>([]);
  const [parityRows, setParityRows] = useState<ParityRow[]>([]);
  const [evalData, setEvalData] = useState<EvalData | null>(null);
  const [filterMode, setFilterMode] = useState<"ALL" | "AI_AGENT" | "HIGH" | "SHADOW">("ALL");
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [rescanning, setRescanning] = useState(false);
  const [banner, setBanner] = useState<{ tone: "error" | "ok"; text: string } | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ComponentDetail | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);

  const loadAll = useCallback(async (quiet = false) => {
    if (!quiet) setLoadState("loading");
    try {
      const [sRes, cRes, pRes, eRes] = await Promise.all([
        fetch(`${API_BASE}/api/summary`),
        fetch(`${API_BASE}/api/comparison-table`),
        fetch(`${API_BASE}/api/parity-matrix`),
        fetch(`${API_BASE}/api/eval`),
      ]);
      if (!sRes.ok || !cRes.ok) throw new Error("bad status");
      setSummary(await sRes.json());
      setRecords(((await cRes.json()).records as UnifiedRecord[]) || []);
      setParityRows(pRes.ok ? (await pRes.json()).rows || [] : []);
      setEvalData(eRes.ok ? await eRes.json() : null);
      setLoadState("ready");
    } catch {
      setLoadState("unreachable");
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const openDetail = useCallback(async (componentId: string) => {
    setSelectedId(componentId);
    setDetailError(null);
    try {
      const res = await fetch(`${API_BASE}/api/component/${encodeURIComponent(componentId)}`);
      if (!res.ok) throw new Error();
      setDetail(await res.json());
    } catch {
      setDetail(null);
      setDetailError("Could not load evidence for this workload from the API.");
    }
  }, []);

  const closeDetail = useCallback(() => {
    setSelectedId(null);
    setDetail(null);
    setDetailError(null);
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") closeDetail();
    };
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    document.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", onKey);
    };
  }, [selectedId, closeDetail]);

  async function handleRescan() {
    setRescanning(true);
    setBanner(null);
    try {
      const res = await fetch(`${API_BASE}/api/pipeline/run`, { method: "POST" });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || "The crawl failed. The last saved scan is still shown.");
      }
      const result = await res.json();
      await loadAll(true);
      setBanner({ tone: "ok", text: `Read-only crawl complete: ${result.discovered_count} workloads, ${result.cloudtrail_event_count} CloudTrail events.` });
    } catch (err) {
      const message = err instanceof TypeError ? `API not reachable at ${API_BASE}.` : err instanceof Error ? err.message : "Crawl failed.";
      setBanner({ tone: "error", text: message });
    } finally {
      setRescanning(false);
    }
  }

  const filteredRecords = records.filter((r) => {
    if (filterMode === "AI_AGENT") return r.classification === "AI_AGENT";
    if (filterMode === "HIGH") return r.risk_level === "HIGH";
    if (filterMode === "SHADOW") return r.shadow_calls.length > 0;
    return true;
  });
  const riskModel = summary?.risk_model ?? DEFAULT_RISK_MODEL;
  const hasScan = Boolean(summary?.scan) && records.length > 0;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <Header summary={summary} rescanning={rescanning} onRescan={handleRescan} disabled={loadState === "unreachable"} />

      <main className="mx-auto max-w-[1400px] px-6 py-5 space-y-5">
        {banner && (
          <div
            role={banner.tone === "error" ? "alert" : "status"}
            className={`flex items-center justify-between gap-4 rounded-lg px-4 py-2.5 text-sm ring-1 ${
              banner.tone === "error" ? "bg-rose-950/50 text-rose-100 ring-rose-800" : "bg-emerald-950/40 text-emerald-100 ring-emerald-800"
            }`}
          >
            <span>{banner.text}</span>
            <button onClick={() => setBanner(null)} aria-label="Dismiss message" className="opacity-70 hover:opacity-100">
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {loadState === "loading" && <LoadingSkeleton />}

        {loadState === "unreachable" && (
          <StatePanel
            icon={<Cloud className="h-6 w-6 text-rose-300" />}
            title={`API not reachable at ${API_BASE}`}
            body={"Start the stack with .\\start_all.ps1, or run uvicorn app.main:app --port 8000 from backend\\."}
            action={<button onClick={() => loadAll()} className="rounded-md bg-slate-800 px-3 py-1.5 text-sm hover:bg-slate-700">Retry</button>}
          />
        )}

        {loadState === "ready" && summary && !hasScan && (
          <StatePanel
            icon={<Database className="h-6 w-6 text-slate-300" />}
            title="No scan saved yet"
            body={"Run backend\\scripts\\run_live_demo.py for the Moto lab with live Groq traces, or click Re-run read-only crawl to inventory the configured AWS endpoint."}
          />
        )}

        {loadState === "ready" && summary && hasScan && (
          <>
            <Overview summary={summary} records={records} onPick={openDetail} />
            <ScanContext summary={summary} />

            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800">
              <nav className="flex items-center gap-1" aria-label="Views">
                <TabButton active={tab === "comparison"} onClick={() => setTab("comparison")} icon={<Layers className="h-4 w-4" />}>
                  Unified comparison
                </TabButton>
                <TabButton active={tab === "parity"} onClick={() => setTab("parity")} icon={<ArrowLeftRight className="h-4 w-4" />}>
                  What each source sees
                </TabButton>
                <TabButton active={tab === "eval"} onClick={() => setTab("eval")} icon={<Terminal className="h-4 w-4" />}>
                  Classifier eval
                  {summary.eval_accuracy !== null && (
                    <span className="ml-1 font-mono text-[11px] text-slate-400">{(summary.eval_accuracy * 100).toFixed(1)}%</span>
                  )}
                </TabButton>
              </nav>
              {tab === "comparison" && (
                <div className="flex items-center gap-1.5 pb-2 text-xs" role="group" aria-label="Filter workloads">
                  {(["ALL", "AI_AGENT", "HIGH", "SHADOW"] as const).map((f) => (
                    <button
                      key={f}
                      onClick={() => setFilterMode(f)}
                      aria-pressed={filterMode === f}
                      className={`rounded-md px-2.5 py-1 ring-1 transition ${
                        filterMode === f ? "bg-slate-100 text-slate-900 ring-slate-100" : "text-slate-300 ring-slate-700 hover:ring-slate-500"
                      }`}
                    >
                      {f === "ALL" ? `All ${records.length}` : f === "AI_AGENT" ? "AI agents" : f === "HIGH" ? "High risk" : "Shadow calls"}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {tab === "comparison" && <ComparisonTable records={filteredRecords} onOpen={openDetail} selectedId={selectedId} />}
            {tab === "parity" && <ParityTable rows={parityRows} />}
            {tab === "eval" && (evalData ? <EvalView data={evalData} /> : (
              <StatePanel icon={<Terminal className="h-6 w-6 text-slate-300" />} title="No evaluation recorded" body="The benchmark runs with every scan." />
            ))}
          </>
        )}
      </main>

      {selectedId && (
        <EvidenceDrawer
          records={records}
          selectedId={selectedId}
          detail={detail}
          error={detailError}
          riskModel={detail?.risk_model ?? riskModel}
          onSelect={openDetail}
          onClose={closeDetail}
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Header, overview, and scan context
// ---------------------------------------------------------------------------

function Header({ summary, rescanning, onRescan, disabled }: { summary: SummaryData | null; rescanning: boolean; onRescan: () => void; disabled: boolean }) {
  const local = summary?.aws_mode === "local_moto_boto3";
  return (
    <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-[1400px] items-center justify-between gap-4 px-6 py-3">
        <div className="flex min-w-0 items-center gap-3">
          <div className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-slate-900 ring-1 ring-slate-700">
            <ShieldAlert className="h-5 w-5 text-slate-100" />
          </div>
          <div className="min-w-0">
            <h1 className="text-[17px] font-semibold tracking-tight text-white">Cloud Agent Radar</h1>
            <p className="truncate text-xs text-slate-400">
              Read-only AWS discovery · CloudTrail × OpenTelemetry correlation · deterministic risk scoring
            </p>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2 text-xs">
          {summary && (
            <>
              <Chip>{local ? "Moto lab endpoint" : "AWS account"}</Chip>
              <Chip>{summary.langfuse_enabled ? "OTel → SQLite + Langfuse" : "OTel → SQLite"}</Chip>
              {summary.scan && (
                <span className="hidden text-slate-400 xl:inline">
                  Scanned {new Date(summary.scan.crawled_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                </span>
              )}
            </>
          )}
          <button
            onClick={onRescan}
            disabled={rescanning || disabled}
            className="inline-flex items-center gap-2 rounded-md bg-white px-3 py-1.5 text-xs font-semibold text-slate-900 transition hover:bg-slate-200 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${rescanning ? "animate-spin" : ""}`} />
            {rescanning ? "Crawling…" : "Re-run read-only crawl"}
          </button>
        </div>
      </div>
    </header>
  );
}

function Overview({ summary, records, onPick }: { summary: SummaryData; records: UnifiedRecord[]; onPick: (id: string) => void }) {
  const total = Math.max(1, summary.total_components);
  const classes: Classification[] = ["AI_AGENT", "NON_AGENT_AI", "NON_AI_SERVICE"];
  const attributed = summary.attributed_cloudtrail_events ?? summary.cloudtrail_events;
  const matched = summary.request_id_matches ?? 0;
  const shadows = records.flatMap((r) => r.shadow_calls.map((call) => ({ call, record: r })));

  return (
    <section className="grid grid-cols-4 gap-3" aria-label="Scan overview">
      <Panel title="1 · What is running" icon={<Code2 className="h-3.5 w-3.5" />}>
        <div className="flex items-baseline gap-2">
          <span className="text-3xl font-semibold tabular-nums text-white">{summary.total_components}</span>
          <span className="text-xs text-slate-400">workloads discovered</span>
        </div>
        <div className="mt-3 flex h-2 overflow-hidden rounded-full bg-slate-800" aria-hidden>
          {classes.map((cls) => (
            <div key={cls} className={CLASS_STYLE[cls].bar} style={{ width: `${((summary.by_classification[cls] || 0) / total) * 100}%` }} />
          ))}
        </div>
        <ul className="mt-3 space-y-1 text-xs">
          {classes.map((cls) => (
            <li key={cls} className="flex items-center justify-between">
              <ClassBadge cls={cls} />
              <span className="font-mono tabular-nums text-slate-200">{summary.by_classification[cls] || 0}</span>
            </li>
          ))}
        </ul>
      </Panel>

      <Panel title="2 · CloudTrail vs OpenTelemetry" icon={<ArrowLeftRight className="h-3.5 w-3.5" />}>
        <div className="grid grid-cols-2 gap-2">
          <SourceStat label="CloudTrail events" value={attributed} tone="amber" sub="attributed to workloads" />
          <SourceStat label="OTel spans" value={summary.otel_spans} tone="teal" sub={`${summary.total_llm_tokens.toLocaleString()} LLM tokens`} />
        </div>
        <div className="mt-3 rounded-md bg-slate-900 px-3 py-2 text-xs ring-1 ring-slate-800">
          <div className="flex items-center justify-between">
            <span className="text-slate-300">Joined on AWS request ID</span>
            <span className="font-mono tabular-nums text-emerald-300">{matched} / {attributed}</span>
          </div>
          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-slate-800">
            <div className="h-full bg-emerald-400" style={{ width: `${attributed ? (matched / attributed) * 100 : 0}%` }} />
          </div>
        </div>
      </Panel>

      <Panel
        title="3 · Shadow calls caught"
        icon={<FileWarning className="h-3.5 w-3.5" />}
        highlight={shadows.length > 0}
      >
        <div className="flex items-baseline gap-2">
          <span className={`text-3xl font-semibold tabular-nums ${shadows.length ? "text-rose-300" : "text-white"}`}>{shadows.length}</span>
          <span className="text-xs text-slate-400">AWS calls CloudTrail saw that no span recorded</span>
        </div>
        <ul className="mt-3 space-y-1.5">
          {shadows.slice(0, 3).map(({ call, record }) => (
            <li key={call.event_id}>
              <button
                onClick={() => onPick(record.component_id)}
                className="flex w-full items-center justify-between gap-2 rounded-md bg-rose-950/40 px-2.5 py-1.5 text-left text-xs ring-1 ring-rose-900 hover:ring-rose-700"
              >
                <span className="font-mono text-rose-100">{call.operation}</span>
                <span className="truncate text-rose-200/70">{record.workload_name}</span>
              </button>
            </li>
          ))}
          {shadows.length === 0 && <li className="text-xs text-slate-400">Every CloudTrail call inside a trace window has a matching span.</li>}
        </ul>
      </Panel>

      <Panel title="4 · Risk verdicts" icon={<ShieldAlert className="h-3.5 w-3.5" />}>
        <div className="grid grid-cols-3 gap-2">
          {(["HIGH", "MEDIUM", "LOW"] as RiskLevel[]).map((level) => (
            <div key={level} className={`rounded-md px-2 py-2 text-center ring-1 ${RISK_STYLE[level].badge}`}>
              <div className="text-2xl font-semibold tabular-nums">{summary.by_risk[level] || 0}</div>
              <div className="text-[10px] font-semibold tracking-wider">{level}</div>
            </div>
          ))}
        </div>
        <ul className="mt-3 space-y-1">
          {records.slice(0, 2).map((r) => (
            <li key={r.component_id} className="flex items-center justify-between gap-2 text-xs">
              <button onClick={() => onPick(r.component_id)} className="truncate text-left text-slate-300 hover:text-white hover:underline">
                {r.workload_name}
              </button>
              <span className={`font-mono tabular-nums ${RISK_STYLE[r.risk_level].text}`}>{r.risk_score}</span>
            </li>
          ))}
        </ul>
      </Panel>
    </section>
  );
}

function ScanContext({ summary }: { summary: SummaryData }) {
  const scan = summary.scan;
  if (!scan) return null;
  const inventory = scan.ai_inventory;
  return (
    <details className="group rounded-lg bg-slate-900/40 px-4 py-2 text-xs text-slate-300 ring-1 ring-slate-800">
      <summary className="flex cursor-pointer list-none items-center gap-2 marker:hidden">
        <ChevronRight className="h-3.5 w-3.5 transition group-open:rotate-90" />
        <span>
          Scan context · {scan.cloudtrail_hours} h CloudTrail window · {scan.aws_mode === "local_moto_boto3" ? "lab CloudTrail records written from real Moto SDK responses" : "CloudTrail event history + trail S3 delivery"}
        </span>
        {scan.warnings.length > 0 ? (
          <span className="ml-auto rounded bg-orange-500/15 px-2 py-0.5 text-orange-200 ring-1 ring-orange-400/40">{scan.warnings.length} coverage warnings</span>
        ) : (
          <span className="ml-auto text-slate-500">no coverage warnings</span>
        )}
      </summary>
      <div className="mt-3 grid grid-cols-3 gap-4 pb-1">
        <div>
          <h4 className="mb-1 font-semibold text-slate-200">Coverage warnings</h4>
          {scan.warnings.length ? (
            <ul className="list-disc space-y-0.5 pl-4 text-orange-200">{scan.warnings.map((w) => <li key={w}>{w}</li>)}</ul>
          ) : (
            <p className="text-slate-400">All log and inventory sources were readable.</p>
          )}
        </div>
        <div>
          <h4 className="mb-1 font-semibold text-slate-200">AI service inventory (read-only)</h4>
          <p>Bedrock foundation models: {inventory.list_foundation_models ?? "not available on this endpoint"}</p>
          <p>Bedrock knowledge bases: {inventory.list_knowledge_bases ?? "not available on this endpoint"}</p>
          <p>SageMaker endpoints: {inventory.list_endpoints ?? "not available on this endpoint"}</p>
        </div>
        <div>
          <h4 className="mb-1 font-semibold text-slate-200">S3 bucket posture</h4>
          <ul className="space-y-0.5">
            {Object.entries(scan.bucket_posture).map(([name, b]) => (
              <li key={name} className="flex justify-between gap-2">
                <span className="truncate font-mono">{name}</span>
                <span className="shrink-0 text-slate-400">
                  {b.classification} · {Array.isArray(b.encryption) ? b.encryption.join(",") : String(b.encryption).replaceAll("_", " ")} · PAB{" "}
                  {b.public_access_block && typeof b.public_access_block === "object"
                    ? `${Object.values(b.public_access_block).filter(Boolean).length}/4`
                    : b.public_access_block ?? "unknown"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </details>
  );
}

// ---------------------------------------------------------------------------
// Unified comparison table
// ---------------------------------------------------------------------------

function ComparisonTable({ records, onOpen, selectedId }: { records: UnifiedRecord[]; onOpen: (id: string) => void; selectedId: string | null }) {
  if (records.length === 0) {
    return <StatePanel icon={<Layers className="h-6 w-6 text-slate-300" />} title="No workloads match this filter" body="Choose All to see every discovered workload." />;
  }
  return (
    <section className="overflow-hidden rounded-xl ring-1 ring-slate-800">
      <table className="w-full table-fixed border-collapse text-left text-xs">
        <colgroup>
          <col className="w-[20%]" />
          <col className="w-[15%]" />
          <col className="w-[18%]" />
          <col className="w-[18%]" />
          <col className="w-[13%]" />
          <col className="w-[13.5%]" />
          <col className="w-[2.5%]" />
        </colgroup>
        <thead>
          <tr className="text-[11px] uppercase tracking-wider text-slate-400">
            <th className="bg-slate-900 px-4 py-2.5 font-medium">Workload</th>
            <th className="bg-slate-900 px-3 py-2.5 font-medium">Static discovery</th>
            <th className="border-t-2 border-amber-400/70 bg-amber-500/[0.07] px-3 py-2.5 font-medium text-amber-200">
              <span className="inline-flex items-center gap-1.5"><Database className="h-3.5 w-3.5" /> AWS CloudTrail sees</span>
            </th>
            <th className="border-t-2 border-teal-400/70 bg-teal-500/[0.07] px-3 py-2.5 font-medium text-teal-200">
              <span className="inline-flex items-center gap-1.5"><Activity className="h-3.5 w-3.5" /> OpenTelemetry sees</span>
            </th>
            <th className="bg-slate-900 px-3 py-2.5 font-medium">Request-ID join</th>
            <th className="bg-slate-900 px-3 py-2.5 font-medium">Risk</th>
            <th className="bg-slate-900" aria-label="Open" />
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/80">
          {records.map((r) => {
            const s = r.discovery_signals;
            const ct = r.cloudtrail_summary;
            const ot = r.otel_summary;
            const triggered = r.risk_reasons.filter((reason) => reason.weight > 0);
            const selected = selectedId === r.component_id;
            return (
              <tr
                key={r.component_id}
                onClick={() => onOpen(r.component_id)}
                className={`cursor-pointer align-top transition ${selected ? "bg-slate-800/70" : "hover:bg-slate-900/80"}`}
              >
                <td className="px-4 py-3">
                  <button
                    onClick={(event) => { event.stopPropagation(); onOpen(r.component_id); }}
                    className="block max-w-full truncate text-left text-[13px] font-semibold text-white hover:underline"
                    title={r.workload_name}
                  >
                    {r.workload_name}
                  </button>
                  <div className="mt-1.5 flex items-center gap-1.5">
                    <ClassBadge cls={r.classification} />
                    <span className="font-mono text-[10px] text-slate-500">{Math.round(r.classifier_confidence * 100)}%</span>
                  </div>
                  <p className="mt-1.5 truncate text-[11px] text-slate-400" title={r.declared_purpose}>{r.declared_purpose}</p>
                </td>

                <td className="px-3 py-3">
                  <div className="flex flex-wrap gap-1">
                    <SignalPill on={Boolean(s.has_llm_sdk)}>LLM SDK</SignalPill>
                    <SignalPill on={Boolean(s.has_agent_loop_ast)}>Loop</SignalPill>
                    <SignalPill on={Boolean(s.has_tool_definitions)}>Tools</SignalPill>
                  </div>
                  <p className={`mt-2 truncate font-mono text-[11px] ${s.iam_summary?.includes("Wildcard") ? "font-semibold text-rose-300" : "text-slate-400"}`} title={s.iam_summary}>
                    IAM: {s.iam_summary || "none"}
                  </p>
                </td>

                <td className="bg-amber-500/[0.03] px-3 py-3">
                  <div className="font-mono text-[13px] tabular-nums text-amber-100">
                    {ct.event_count} <span className="text-[11px] text-slate-400">events</span>
                    {!!ct.denied_count && <span className="ml-1 text-[11px] text-rose-300">· {ct.denied_count} denied</span>}
                  </div>
                  <OpList items={ct.operations} tone="amber" />
                </td>

                <td className="bg-teal-500/[0.03] px-3 py-3">
                  <div className="font-mono text-[13px] tabular-nums text-teal-100">
                    {ot.span_count} <span className="text-[11px] text-slate-400">spans · {tokens(r).toLocaleString()} tok</span>
                  </div>
                  <OpList items={Array.from(new Set(ot.tools_called))} tone="teal" empty={ot.span_count ? "no tool calls" : "not instrumented"} />
                </td>

                <td className="px-3 py-3">
                  <JoinCell record={r} />
                </td>

                <td className="px-3 py-3">
                  <RiskBadge level={r.risk_level} score={r.risk_score} />
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {triggered.length === 0 ? (
                      <span className="text-[11px] text-slate-500">no rules triggered</span>
                    ) : (
                      triggered.map((reason) => (
                        <span key={reason.signal} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                          {RULE_BY_SIGNAL[reason.signal]?.short ?? reason.signal}
                        </span>
                      ))
                    )}
                  </div>
                </td>

                <td className="py-3 pr-3 text-slate-500"><ChevronRight className="h-4 w-4" /></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

function JoinCell({ record }: { record: UnifiedRecord }) {
  const ct = record.cloudtrail_summary;
  const matched = ct.request_matches ?? 0;
  const shadow = record.shadow_calls.length;
  const status = record.parity_status;
  const tone = status === "DISCREPANCY_SHADOW_CALLS" ? "bg-rose-500/20 text-rose-100 ring-rose-400/60"
    : status === "ALIGNED" ? "bg-emerald-500/15 text-emerald-200 ring-emerald-400/40"
    : "bg-slate-500/15 text-slate-300 ring-slate-400/30";
  return (
    <div>
      <span className={`inline-block rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ring-1 ${tone}`}>
        {PARITY_LABEL[status] ?? status}{shadow ? ` · ${shadow}` : ""}
      </span>
      {ct.event_count > 0 && (
        <>
          <div className="mt-2 flex h-1.5 overflow-hidden rounded-full bg-slate-800" aria-hidden>
            <div className="bg-emerald-400" style={{ width: `${(matched / ct.event_count) * 100}%` }} />
            <div className="bg-rose-400" style={{ width: `${(shadow / ct.event_count) * 100}%` }} />
          </div>
          <p className="mt-1 font-mono text-[10px] text-slate-400">{matched}/{ct.event_count} matched{shadow ? ` · ${shadow} shadow` : ""}</p>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Evidence drawer: static proof -> request-ID join -> risk math
// ---------------------------------------------------------------------------

function EvidenceDrawer({
  records, selectedId, detail, error, riskModel, onSelect, onClose,
}: {
  records: UnifiedRecord[];
  selectedId: string;
  detail: ComponentDetail | null;
  error: string | null;
  riskModel: RiskModel;
  onSelect: (id: string) => void;
  onClose: () => void;
}) {
  const loading = !error && (!detail || detail.record.component_id !== selectedId);
  const record = detail?.record;
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="evidence-title"
        onClick={(event) => event.stopPropagation()}
        className="flex h-full flex-col border-l border-slate-800 bg-slate-950 shadow-2xl"
        style={{ width: "min(1080px, calc(100vw - 96px))" }}
      >
        <div className="border-b border-slate-800 px-6 pt-4 pb-3">
          <div className="flex items-center justify-between gap-3">
            <div className="flex min-w-0 flex-wrap gap-1.5" role="tablist" aria-label="Workloads">
              {records.map((r) => (
                <button
                  key={r.component_id}
                  role="tab"
                  aria-selected={r.component_id === selectedId}
                  onClick={() => onSelect(r.component_id)}
                  className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] ring-1 transition ${
                    r.component_id === selectedId ? "bg-slate-100 text-slate-900 ring-slate-100" : "text-slate-300 ring-slate-700 hover:ring-slate-500"
                  }`}
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${RISK_STYLE[r.risk_level].dot}`} />
                  {r.workload_name}
                </button>
              ))}
            </div>
            <button autoFocus onClick={onClose} aria-label="Close evidence" className="shrink-0 rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white">
              <X className="h-5 w-5" />
            </button>
          </div>
          {record && !loading && (
            <div className="mt-3">
              <div className="flex flex-wrap items-center gap-2">
                <h2 id="evidence-title" className="text-lg font-semibold text-white">{record.workload_name}</h2>
                <ClassBadge cls={record.classification} />
                <RiskBadge level={record.risk_level} score={record.risk_score} />
              </div>
              <p className="mt-1 truncate font-mono text-[11px] text-slate-400" title={record.iam_role_arn ?? undefined}>
                {record.iam_role_arn ?? "no execution role"} · purpose: {record.declared_purpose}
              </p>
            </div>
          )}
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5">
          {error && <StatePanel icon={<AlertTriangle className="h-6 w-6 text-rose-300" />} title="Evidence unavailable" body={error} />}
          {loading && (
            <div className="flex items-center gap-2 text-sm text-slate-400" role="status">
              <Loader2 className="h-4 w-4 animate-spin" /> Loading evidence…
            </div>
          )}
          {detail && record && !loading && (
            <div className="space-y-6">
              <StaticStep detail={detail} />
              <JoinStep detail={detail} />
              <RiskStep record={record} model={riskModel} />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function Step({ n, title, sub, children }: { n: number; title: string; sub: string; children: React.ReactNode }) {
  return (
    <section>
      <div className="mb-3 flex items-baseline gap-3">
        <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-slate-800 font-mono text-xs text-white ring-1 ring-slate-600">{n}</span>
        <div>
          <h3 className="text-sm font-semibold text-white">{title}</h3>
          <p className="text-xs text-slate-400">{sub}</p>
        </div>
      </div>
      <div className="pl-9">{children}</div>
    </section>
  );
}

function StaticStep({ detail }: { detail: ComponentDetail }) {
  const s = detail.record.discovery_signals;
  const policies = detail.discovered?.iam_policies ?? [];
  const checks: { label: string; on: boolean; note?: string }[] = [
    { label: "LLM SDK or model call", on: Boolean(s.has_llm_sdk), note: s.llm_imports?.join(", ") },
    { label: "Model call inside a loop", on: Boolean(s.has_agent_loop_ast), note: s.model_helpers_in_loop?.length ? `via ${s.model_helpers_in_loop.join(", ")}()` : undefined },
    { label: "Tool schema or tool dispatch", on: Boolean(s.has_tool_definitions), note: s.has_mcp_tool_calls ? "MCP call_tool" : undefined },
    { label: "Agent framework import", on: Boolean(s.has_agent_framework), note: s.agent_frameworks?.join(", ") },
  ];
  return (
    <Step n={1} title="Static evidence" sub="Read before anything runs: Lambda ZIP AST and the execution role's IAM policy documents.">
      <div className="grid grid-cols-2 gap-3">
        <div className="rounded-lg bg-slate-900/60 p-3 ring-1 ring-slate-800">
          <h4 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            <Code2 className="h-3.5 w-3.5" /> Source AST · classifier v{s.classifier_version ?? "?"}
            {s.source_inspection && <span className="font-normal normal-case tracking-normal text-slate-500">· source {s.source_inspection}</span>}
          </h4>
          <ul className="space-y-1.5 text-xs">
            {checks.map((check) => (
              <li key={check.label} className="flex items-center gap-2">
                <span className={`grid h-4 w-4 place-items-center rounded-sm text-[10px] font-bold ${check.on ? "bg-violet-400 text-slate-950" : "bg-slate-800 text-slate-500"}`}>
                  {check.on ? "✓" : "–"}
                </span>
                <span className={check.on ? "text-slate-100" : "text-slate-500"}>{check.label}</span>
                {check.on && check.note && <span className="truncate font-mono text-[10px] text-slate-400">{check.note}</span>}
              </li>
            ))}
          </ul>
          <div className="mt-3 border-t border-slate-800 pt-2 text-xs">
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Verdict</span>
              <ClassBadge cls={detail.record.classification} />
              <span className="font-mono text-[10px] text-slate-500">rule confidence {Math.round(detail.record.classifier_confidence * 100)}%</span>
            </div>
            <ul className="mt-1.5 list-disc space-y-0.5 pl-4 text-[11px] text-slate-400">
              {s.evidence?.map((line) => <li key={line}>{line}</li>)}
            </ul>
          </div>
        </div>

        <div className="rounded-lg bg-slate-900/60 p-3 ring-1 ring-slate-800">
          <h4 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            <KeyRound className="h-3.5 w-3.5" /> IAM execution role policies
          </h4>
          {policies.length === 0 ? (
            <p className="text-xs text-slate-500">No inline or managed policies were readable.</p>
          ) : (
            <div className="space-y-2">
              {policies.map((policy) => {
                const doc = policy.document?.Statement;
                const statements = doc === undefined ? [] : Array.isArray(doc) ? doc : [doc];
                return (
                  <div key={`${policy.type}:${policy.name}`} className="text-xs">
                    <div className="font-mono text-[11px] text-slate-200">{policy.name} <span className="text-slate-500">({policy.type})</span></div>
                    {statements.map((st, idx) => {
                      const actions = asList(st.Action);
                      const notActions = asList(st.NotAction);
                      const resources = asList(st.Resource);
                      return (
                        <div key={idx} className="mt-1 rounded bg-slate-950 p-2 ring-1 ring-slate-800">
                          <div className="flex flex-wrap items-center gap-1">
                            <span className={`text-[10px] font-semibold ${st.Effect === "Allow" ? "text-slate-300" : "text-slate-500"}`}>{st.Effect}</span>
                            {actions.map((a) => <PolicyToken key={a} value={a} />)}
                            {notActions.map((a) => <PolicyToken key={`not-${a}`} value={`NOT ${a}`} danger />)}
                          </div>
                          <div className="mt-1 flex flex-wrap gap-1">
                            {resources.map((res) => <PolicyToken key={res} value={res} subtle />)}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </Step>
  );
}

function JoinStep({ detail }: { detail: ComponentDetail }) {
  const record = detail.record;
  const matches = record.cloudtrail_summary.event_matches ?? {};
  const spansById = useMemo(() => new Map(detail.otel_spans.map((sp) => [sp.span_id, sp])), [detail.otel_spans]);
  const matchedSpanIds = new Set(Object.values(matches).filter((m) => m.span_id).map((m) => m.span_id as string));
  const unmatchedSpanRequests = record.otel_summary.unmatched_span_requests ?? [];
  const ct = record.cloudtrail_summary;

  return (
    <Step
      n={2}
      title="Runtime: CloudTrail joined to OpenTelemetry"
      sub="Each CloudTrail request is matched to at most one span by AWS operation + request ID. A request inside a trace window with no span is a shadow call."
    >
      <div className="mb-2 flex flex-wrap gap-2 text-[11px]">
        <Chip>{ct.event_count} CloudTrail events</Chip>
        <Chip>{detail.otel_spans.length} spans in {record.otel_summary.trace_count} trace{record.otel_summary.trace_count === 1 ? "" : "s"}</Chip>
        <Chip tone="ok">{ct.request_matches ?? 0} request-ID matches</Chip>
        <Chip tone={record.shadow_calls.length ? "bad" : undefined}>{record.shadow_calls.length} shadow</Chip>
        {!!ct.outside_otel_window && <Chip>{ct.outside_otel_window} outside trace windows</Chip>}
      </div>

      {detail.cloudtrail_events.length === 0 ? (
        <p className="rounded-lg bg-slate-900/60 p-3 text-xs text-slate-400 ring-1 ring-slate-800">
          CloudTrail recorded no activity for this workload in the lookback window.
        </p>
      ) : (
        <div className="overflow-hidden rounded-lg ring-1 ring-slate-800">
          <table className="w-full table-fixed text-left text-xs">
            <colgroup>
              <col className="w-[9%]" />
              <col className="w-[30%]" />
              <col className="w-[19%]" />
              <col className="w-[4%]" />
              <col className="w-[22%]" />
              <col className="w-[16%]" />
            </colgroup>
            <thead className="text-[10px] uppercase tracking-wider">
              <tr>
                <th className="bg-amber-500/[0.08] px-3 py-2 font-medium text-amber-200">Time</th>
                <th className="bg-amber-500/[0.08] px-3 py-2 font-medium text-amber-200">CloudTrail: operation + resource</th>
                <th className="bg-slate-900 px-3 py-2 font-medium text-slate-300">AWS request ID</th>
                <th className="bg-slate-900" aria-label="joined to" />
                <th className="bg-teal-500/[0.08] px-3 py-2 font-medium text-teal-200">OpenTelemetry span</th>
                <th className="bg-slate-900 px-3 py-2 font-medium text-slate-300">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {detail.cloudtrail_events.map((ev) => {
                const match = matches[ev.event_id];
                const status = match?.status ?? "unknown";
                const style = MATCH_STYLE[status];
                const span = match?.span_id ? spansById.get(match.span_id) : undefined;
                return (
                  <tr key={ev.event_id} className={status === "shadow" ? "bg-rose-950/40" : ""}>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-400">{clock(ev.event_time)}</td>
                    <td className="px-3 py-2">
                      <div className="font-mono text-[11px] text-amber-100">{opOf(ev)}{ev.error_code && <span className="ml-1 text-rose-300">{ev.error_code}</span>}</div>
                      {ev.resources.slice(0, 1).map((res, idx) => (
                        <div key={idx} className="truncate font-mono text-[10px] text-slate-500" title={res.ARN}>{res.ARN && shortArn(res.ARN)}</div>
                      ))}
                    </td>
                    <td className="truncate px-3 py-2 font-mono text-[10px] text-slate-300" title={ev.request_id ?? undefined}>{ev.request_id ?? "—"}</td>
                    <td className="text-center text-slate-600">{status === "matched" || status === "approximate" ? "⟷" : "·"}</td>
                    <td className="px-3 py-2">
                      {span || match?.span_name ? (
                        <div className="truncate font-mono text-[11px] text-teal-100" title={match?.span_name}>{match?.span_name}</div>
                      ) : (
                        <span className="text-[11px] text-slate-500">{status === "shadow" ? "no span recorded this call" : "—"}</span>
                      )}
                      {span && <div className="font-mono text-[10px] text-slate-500">{span.duration_ms} ms · {span.status_code}</div>}
                    </td>
                    <td className="px-3 py-2">
                      <span className={`inline-block rounded px-1.5 py-0.5 text-[10px] font-semibold ring-1 ${style.cls}`}>{style.label}</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {unmatchedSpanRequests.length > 0 && (
        <div className="mt-2 rounded-lg bg-orange-950/30 p-3 text-xs ring-1 ring-orange-900">
          <div className="font-semibold text-orange-200">Spans recorded {unmatchedSpanRequests.length} AWS request(s) CloudTrail did not deliver</div>
          <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-orange-100/80">
            {unmatchedSpanRequests.map((req, idx) => <li key={idx}>{req.operation} · {req.request_id ?? "no request ID"} · {req.span_name}</li>)}
          </ul>
        </div>
      )}

      <TraceTree spans={detail.otel_spans} matchedSpanIds={matchedSpanIds} />
    </Step>
  );
}

function TraceTree({ spans, matchedSpanIds }: { spans: OtelSpan[]; matchedSpanIds: Set<string> }) {
  const rows = useMemo(() => {
    const ids = new Set(spans.map((sp) => sp.span_id));
    const children = new Map<string, OtelSpan[]>();
    const roots: OtelSpan[] = [];
    const byStart = [...spans].sort((a, b) => (a.start_time ?? "").localeCompare(b.start_time ?? ""));
    for (const sp of byStart) {
      if (sp.parent_span_id && ids.has(sp.parent_span_id)) {
        children.set(sp.parent_span_id, [...(children.get(sp.parent_span_id) ?? []), sp]);
      } else {
        roots.push(sp);
      }
    }
    const out: { span: OtelSpan; depth: number }[] = [];
    const walk = (sp: OtelSpan, depth: number) => {
      out.push({ span: sp, depth });
      (children.get(sp.span_id) ?? []).forEach((child) => walk(child, depth + 1));
    };
    roots.forEach((root) => walk(root, 0));
    return out;
  }, [spans]);

  if (spans.length === 0) {
    return (
      <p className="mt-3 rounded-lg bg-slate-900/60 p-3 text-xs text-slate-400 ring-1 ring-slate-800">
        No OpenTelemetry spans for this workload. CloudTrail is the only runtime evidence.
      </p>
    );
  }
  return (
    <details className="group mt-3 rounded-lg bg-slate-900/40 ring-1 ring-slate-800">
      <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-2 text-xs text-teal-200 marker:hidden">
        <ChevronRight className="h-3.5 w-3.5 transition group-open:rotate-90" />
        OpenTelemetry trace tree ({spans.length} spans) · prompts, outputs, and raw tool arguments are not recorded
      </summary>
      <ul className="divide-y divide-slate-800/70 border-t border-slate-800">
        {rows.map(({ span, depth }) => {
          const a = span.attributes;
          const inTok = Number(a["gen_ai.usage.input_tokens"] ?? 0);
          const outTok = Number(a["gen_ai.usage.output_tokens"] ?? 0);
          const ops = Array.isArray(a["aws.operations"]) ? (a["aws.operations"] as string[]) : a["aws.operation"] ? [String(a["aws.operation"])] : [];
          const isLlm = span.span_name.startsWith("llm.");
          return (
            <li key={span.span_id} className="flex items-center gap-3 px-3 py-1.5 text-[11px]" style={{ paddingLeft: `${12 + depth * 18}px` }}>
              <span className={`truncate font-mono ${span.status_code === "ERROR" ? "text-rose-300" : "text-slate-200"}`}>{span.span_name}</span>
              {isLlm && <span className="shrink-0 font-mono text-slate-500">{String(a["gen_ai.request.model"] ?? "")} · {inTok}→{outTok} tok</span>}
              {ops.map((op, idx) => <span key={idx} className="shrink-0 rounded bg-slate-800 px-1.5 font-mono text-[10px] text-amber-200">{op}</span>)}
              {matchedSpanIds.has(span.span_id) && <span className="shrink-0 rounded bg-emerald-500/15 px-1.5 text-[10px] text-emerald-200 ring-1 ring-emerald-400/40">in CloudTrail</span>}
              <span className="ml-auto shrink-0 font-mono text-slate-500">{span.duration_ms} ms</span>
            </li>
          );
        })}
      </ul>
    </details>
  );
}

function RiskStep({ record, model }: { record: UnifiedRecord; model: RiskModel }) {
  const fired = new Map(record.risk_reasons.filter((r) => r.weight > 0).map((r) => [r.signal, r]));
  const raw = Array.from(fired.values()).reduce((sum, r) => sum + r.weight, 0);
  const capped = Math.min(model.cap, raw);
  const high = model.thresholds.HIGH ?? 55;
  const medium = model.thresholds.MEDIUM ?? 25;
  const knownSignals = new Set(RULES.map((rule) => rule.signal));
  const extra = Array.from(fired.values()).filter((r) => !knownSignals.has(r.signal));

  return (
    <Step n={3} title="Risk math" sub={`score = Σ weight × signal, capped at ${model.cap}. Rules v${model.version}. Every rule is evaluated; only fired rules add weight.`}>
      <div className="overflow-hidden rounded-lg ring-1 ring-slate-800">
        <table className="w-full table-fixed text-left text-xs">
          <colgroup>
            <col className="w-[30%]" />
            <col />
            <col className="w-[10%]" />
          </colgroup>
          <tbody className="divide-y divide-slate-800/80">
            {[...RULES.map((rule) => ({ signal: rule.signal, label: rule.label })), ...extra.map((r) => ({ signal: r.signal, label: r.signal }))].map(({ signal, label }) => {
              const reason = fired.get(signal);
              const weight = model.weights[signal] ?? reason?.weight ?? 0;
              return (
                <tr key={signal} className={reason ? "bg-rose-950/25" : ""}>
                  <td className={`px-3 py-2 ${reason ? "font-medium text-white" : "text-slate-500"}`}>{label}</td>
                  <td className={`px-3 py-2 ${reason ? "text-slate-300" : "text-slate-600"}`}>{reason ? reason.detail : "not triggered"}</td>
                  <td className={`px-3 py-2 text-right font-mono tabular-nums ${reason ? "font-semibold text-rose-200" : "text-slate-600"}`}>
                    {reason ? `+${reason.weight}` : `0 / ${weight}`}
                  </td>
                </tr>
              );
            })}
          </tbody>
          <tfoot>
            <tr className="bg-slate-900">
              <td className="px-3 py-2.5 font-semibold text-white"><span className="inline-flex items-center gap-1.5"><Sigma className="h-3.5 w-3.5" /> Total</span></td>
              <td className="px-3 py-2.5 font-mono text-slate-300">
                {raw > model.cap ? `${raw} raw → capped at ${model.cap}` : `${raw}`} → {record.risk_level} ({record.risk_level === "HIGH" ? `≥ ${high}` : record.risk_level === "MEDIUM" ? `${medium}–${high - 1}` : `< ${medium}`})
              </td>
              <td className="px-3 py-2.5 text-right font-mono text-sm font-semibold tabular-nums text-white">{capped}</td>
            </tr>
          </tfoot>
        </table>
      </div>

      <div className="mt-3" aria-label={`Score ${capped} of ${model.cap}`}>
        <div className="relative">
          <div className="flex h-2.5 overflow-hidden rounded-full">
            <div className={RISK_STYLE.LOW.band} style={{ width: `${(medium / model.cap) * 100}%` }} />
            <div className={RISK_STYLE.MEDIUM.band} style={{ width: `${((high - medium) / model.cap) * 100}%` }} />
            <div className={RISK_STYLE.HIGH.band} style={{ width: `${((model.cap - high) / model.cap) * 100}%` }} />
          </div>
          <div className="absolute -top-[3px] h-4 w-1 rounded bg-white shadow" style={{ left: `calc(${(capped / model.cap) * 100}% - 2px)` }} />
        </div>
        <div className="relative mt-1 h-3 font-mono text-[10px] text-slate-500">
          <span className="absolute left-0">0 LOW</span>
          <span className="absolute" style={{ left: `${(medium / model.cap) * 100}%` }}>{medium} MEDIUM</span>
          <span className="absolute" style={{ left: `${(high / model.cap) * 100}%` }}>{high} HIGH</span>
          <span className="absolute right-0">{model.cap}</span>
        </div>
      </div>
    </Step>
  );
}

// ---------------------------------------------------------------------------
// Parity and eval tabs
// ---------------------------------------------------------------------------

function ParityTable({ rows }: { rows: ParityRow[] }) {
  return (
    <section className="overflow-hidden rounded-xl ring-1 ring-slate-800">
      <table className="w-full table-fixed border-collapse text-left text-xs">
        <colgroup>
          <col className="w-[18%]" />
          <col className="w-[24%]" />
          <col className="w-[24%]" />
          <col className="w-[13%]" />
          <col className="w-[21%]" />
        </colgroup>
        <thead className="text-[11px] uppercase tracking-wider">
          <tr>
            <th className="bg-slate-900 px-4 py-2.5 font-medium text-slate-400">Governance question</th>
            <th className="border-t-2 border-amber-400/70 bg-amber-500/[0.07] px-4 py-2.5 font-medium text-amber-200">AWS CloudTrail + IAM</th>
            <th className="border-t-2 border-teal-400/70 bg-teal-500/[0.07] px-4 py-2.5 font-medium text-teal-200">OpenTelemetry / Langfuse</th>
            <th className="bg-slate-900 px-4 py-2.5 font-medium text-slate-400">Primary source</th>
            <th className="bg-slate-900 px-4 py-2.5 font-medium text-slate-400">This scan</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {rows.map((row) => (
            <tr key={row.dimension} className="align-top">
              <td className="px-4 py-3 font-medium text-white">{row.dimension}</td>
              <td className="bg-amber-500/[0.03] px-4 py-3 text-slate-300">{row.aws_cloudtrail}</td>
              <td className="bg-teal-500/[0.03] px-4 py-3 text-slate-300">{row.otel_langfuse}</td>
              <td className="px-4 py-3"><Chip>{row.winner}</Chip></td>
              <td className="px-4 py-3 font-mono text-[11px] text-slate-300">{row.live_evidence}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function EvalView({ data }: { data: EvalData }) {
  const classes: Classification[] = ["AI_AGENT", "NON_AGENT_AI", "NON_AI_SERVICE"];
  return (
    <section className="space-y-4">
      <p className="text-xs text-slate-400">
        {data.total_cases} labelled source fixtures · classifier v{data.metrics.classifier_version ?? "?"} · accuracy{" "}
        <span className="font-mono text-slate-200">{(data.accuracy * 100).toFixed(1)}%</span> · macro-F1{" "}
        <span className="font-mono text-slate-200">{data.macro_f1.toFixed(3)}</span>. Scores describe these fixtures, not production accuracy.
      </p>
      <div className="grid grid-cols-3 gap-3">
        {classes.map((cls) => {
          const m = data.metrics.per_class[cls];
          if (!m) return null;
          return (
            <div key={cls} className="rounded-xl bg-slate-900/60 p-4 ring-1 ring-slate-800">
              <div className="flex items-center justify-between">
                <ClassBadge cls={cls} />
                <span className="font-mono text-sm font-semibold text-white">F1 {(m.f1 * 100).toFixed(1)}%</span>
              </div>
              <div className="mt-3 grid grid-cols-3 gap-2 font-mono text-[11px] text-slate-300">
                <div>P {(m.precision * 100).toFixed(1)}%</div>
                <div>R {(m.recall * 100).toFixed(1)}%</div>
                <div>TP/FP/FN {m.tp}/{m.fp}/{m.fn}</div>
              </div>
            </div>
          );
        })}
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div className="rounded-xl bg-slate-900/60 p-4 ring-1 ring-slate-800">
          <h3 className="mb-3 text-sm font-semibold text-white">Confusion matrix</h3>
          <table className="w-full border-collapse font-mono text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 text-left font-normal">actual \ predicted</th>
                {classes.map((cls) => <th key={cls} className="py-2 text-right font-normal">{cls}</th>)}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {classes.map((actual) => (
                <tr key={actual}>
                  <td className="py-2 text-slate-200">{actual}</td>
                  {classes.map((pred) => {
                    const n = data.metrics.confusion_matrix[actual]?.[pred] ?? 0;
                    return (
                      <td key={pred} className={`py-2 text-right tabular-nums ${actual === pred ? "text-white" : n ? "font-semibold text-rose-300" : "text-slate-600"}`}>{n}</td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="space-y-3 rounded-xl bg-slate-900/60 p-4 ring-1 ring-slate-800">
          <h3 className="text-sm font-semibold text-white">Misses and limits</h3>
          {data.metrics.misclassified.map((m) => (
            <div key={m.name} className="rounded-lg bg-orange-950/30 p-3 text-xs ring-1 ring-orange-900">
              <div className="font-mono text-orange-100">{m.name}</div>
              <div className="mt-0.5 text-orange-200/80">expected {m.expected} → predicted {m.predicted}</div>
              <ul className="mt-1 list-disc pl-4 text-[11px] text-slate-400">{m.evidence.map((e) => <li key={e}>{e}</li>)}</ul>
            </div>
          ))}
          <ul className="list-disc space-y-1 pl-4 text-xs text-slate-300">
            {data.metrics.known_limitations.map((limit) => <li key={limit}>{limit}</li>)}
          </ul>
        </div>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// Small pieces
// ---------------------------------------------------------------------------

function Panel({ title, icon, highlight = false, children }: { title: string; icon: React.ReactNode; highlight?: boolean; children: React.ReactNode }) {
  return (
    <div className={`rounded-xl p-4 ring-1 ${highlight ? "bg-rose-950/20 ring-rose-900" : "bg-slate-900/50 ring-slate-800"}`}>
      <h2 className="mb-3 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">{icon}{title}</h2>
      {children}
    </div>
  );
}

function SourceStat({ label, value, sub, tone }: { label: string; value: number; sub: string; tone: "amber" | "teal" }) {
  const cls = tone === "amber" ? "border-amber-400/70 text-amber-100" : "border-teal-400/70 text-teal-100";
  return (
    <div className={`border-l-2 pl-2.5 ${cls}`}>
      <div className="text-2xl font-semibold tabular-nums">{value}</div>
      <div className="text-[11px] text-slate-300">{label}</div>
      <div className="text-[10px] text-slate-500">{sub}</div>
    </div>
  );
}

function StatePanel({ icon, title, body, action }: { icon: React.ReactNode; title: string; body: string; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 rounded-xl bg-slate-900/40 px-6 py-12 text-center ring-1 ring-slate-800">
      {icon}
      <h2 className="text-sm font-semibold text-white">{title}</h2>
      <p className="max-w-xl text-xs text-slate-400">{body}</p>
      {action}
    </div>
  );
}

function LoadingSkeleton() {
  return (
    <div className="space-y-5" role="status" aria-label="Loading scan">
      <div className="grid grid-cols-4 gap-3">
        {[0, 1, 2, 3].map((i) => <div key={i} className="h-40 animate-pulse rounded-xl bg-slate-900/70" />)}
      </div>
      <div className="space-y-2">
        {[0, 1, 2, 3].map((i) => <div key={i} className="h-16 animate-pulse rounded-lg bg-slate-900/60" />)}
      </div>
    </div>
  );
}

function TabButton({ active, onClick, icon, children }: { active: boolean; onClick: () => void; icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <button
      onClick={onClick}
      aria-current={active ? "page" : undefined}
      className={`-mb-px inline-flex items-center gap-2 border-b-2 px-3 py-2.5 text-xs font-medium transition ${
        active ? "border-white text-white" : "border-transparent text-slate-400 hover:text-slate-200"
      }`}
    >
      {icon}
      {children}
    </button>
  );
}

function Chip({ children, tone }: { children: React.ReactNode; tone?: "ok" | "bad" }) {
  const cls = tone === "ok" ? "text-emerald-200 ring-emerald-500/40" : tone === "bad" ? "text-rose-200 ring-rose-500/50" : "text-slate-300 ring-slate-700";
  return <span className={`inline-flex items-center rounded-md px-2 py-0.5 ring-1 ${cls}`}>{children}</span>;
}

function SignalPill({ on, children }: { on: boolean; children: React.ReactNode }) {
  return (
    <span className={`rounded px-1.5 py-0.5 text-[10px] ring-1 ${on ? "bg-violet-500/15 text-violet-200 ring-violet-400/40" : "text-slate-600 ring-slate-800 line-through decoration-slate-700"}`}>
      {children}
    </span>
  );
}

function OpList({ items, tone, empty = "none" }: { items: string[]; tone: "amber" | "teal"; empty?: string }) {
  if (items.length === 0) return <p className="mt-1.5 text-[11px] text-slate-500">{empty}</p>;
  const cls = tone === "amber" ? "text-amber-200" : "text-teal-200";
  const shown = items.slice(0, 3);
  return (
    <div className="mt-1.5 flex flex-wrap gap-1">
      {shown.map((item) => (
        <span key={item} className={`max-w-full truncate rounded bg-slate-800/80 px-1.5 py-0.5 font-mono text-[10px] ${cls}`} title={item}>{item}</span>
      ))}
      {items.length > shown.length && <span className="px-1 py-0.5 font-mono text-[10px] text-slate-500">+{items.length - shown.length}</span>}
    </div>
  );
}

function PolicyToken({ value, danger = false, subtle = false }: { value: string; danger?: boolean; subtle?: boolean }) {
  const wild = danger || isWildcard(value);
  return (
    <span
      className={`max-w-full truncate rounded px-1.5 py-0.5 font-mono text-[10px] ${
        wild ? "bg-rose-500/20 font-semibold text-rose-100 ring-1 ring-rose-400/50" : subtle ? "bg-slate-900 text-slate-400" : "bg-slate-800 text-slate-200"
      }`}
      title={value}
    >
      {subtle && !wild ? value.replace(/^arn:aws:/, "") : value}
    </span>
  );
}

function ClassBadge({ cls }: { cls: Classification }) {
  const style = CLASS_STYLE[cls] ?? CLASS_STYLE.NON_AI_SERVICE;
  return (
    <span className={`inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[10px] font-medium ring-1 ${style.badge}`} title={style.label}>
      {cls}
    </span>
  );
}

function RiskBadge({ level, score }: { level: RiskLevel; score: number }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[11px] font-semibold ring-1 ${RISK_STYLE[level].badge}`}>
      {level === "LOW" ? <ShieldCheck className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}
      {level} {score}
    </span>
  );
}
