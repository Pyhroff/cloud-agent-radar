# Cloud Agent Radar

Cloud Agent Radar reads AWS inventory, classifies workloads, and compares CloudTrail activity with OpenTelemetry spans. The dashboard shows the evidence behind each classification, coverage gap, and risk score.

## Run the local demo

Install Python 3.11 or newer and Node.js with npm. The live model run needs an Internet connection and your own Groq API key. Moto runs locally and requires no AWS account.

### 1. Install the backend and create the configuration

**Windows (PowerShell):**

```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

**macOS / Linux (`bash` / `zsh`):**

```bash
python3 -m venv backend/.venv
./backend/.venv/bin/python -m pip install -r requirements.txt
cp -n .env.example .env
```

In the project-root `.env`, set `GROQ_API_KEY` to your own key. Keep the template's Moto endpoint for the local demo. See [configuration](#configuration) for each setting. Keep your filled-in `.env` outside any submission or review upload.

### 2. Build and start the stack

**Windows (PowerShell):**

```powershell
npm --prefix frontend ci
npm --prefix frontend run build
.\start_all.ps1
```

**macOS / Linux (`bash` / `zsh`):**

```bash
npm --prefix frontend ci
npm --prefix frontend run build
chmod +x start_all.sh && ./start_all.sh
```

Wait for the live run summary and the dashboard URL. Keep the launcher open while inspecting the lab. It starts or reuses one Moto HTTP server, seeds the fixtures, runs the live Groq workloads, and launches FastAPI and Next.js. Open the [dashboard](http://127.0.0.1:3000) or [API docs](http://127.0.0.1:8000/docs). Press Enter in the launcher when you finish.

### 3. Inspect the result

1. Open **Unified comparison**. The lab provisions two agents, one fixed-workflow AI summarizer, and one non-AI CSV job.
2. Open **Incident triage** by its workload name, `ops-incident-triage-agent`. Inspect its request-ID matches and the deliberate, uninstrumented `iam:ListUsers` call. Expand **Risk math** for the triggered rules and the cap.
3. Open `policy-qa-assistant-agent` for the scoped workload. Compare its matched S3 calls with the triage workload's coverage and risk.
4. Open **Classifier eval** to see the fixture results and the documented miss.
5. Click **Re-run read-only crawl** to refresh discovery and correlation. This uses the running Moto server and the existing spans. It makes no model calls.

A verified run found four workloads, nine CloudTrail-format events, 19 app spans, eight request-ID matches, and one unmatched IAM call. The incident agent scored high and the policy assistant scored low. Live model tool choices, counts, and token usage can vary.

The seed step creates test resources through boto3 and starts a fresh demo with an empty lab trail bucket. Lambda ZIP artifacts supply static discovery evidence. A separate local Python runner executes three workloads using the live Groq model. The lab recorder generates CloudTrail-format files from actual SDK responses to Moto and labels the ingested events `moto_sdk_log`. Lab role ARNs are test attribution. The crawler's operation allowlist matches the [discovery IAM policy](infra/iam_readonly_policy.json). The lab workload allowance adds `iam:ListUsers`, `secretsmanager:DescribeSecret`, and `dynamodb:DescribeTable`.

## Configuration

Copy [`.env.example`](.env.example) to `.env` in the project root. The backend reads this file at runtime. An assignment in the file takes precedence over the corresponding inherited environment variable.

| Setting | Local default and purpose |
|---|---|
| `AWS_ENDPOINT_URL` | `http://127.0.0.1:5055` in the template. Use a loopback HTTP endpoint for Moto. Leave it empty for real AWS. |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | Leave blank for Moto. The app supplies dummy credentials automatically. In AWS mode, use an authorized read-only SDK profile or credentials. Set the session token if using temporary credentials directly. |
| `AWS_DEFAULT_REGION` | `us-east-1`. Controls the AWS region used by the crawler and the lab. |
| `RADAR_CLOUDTRAIL_HOURS` | `24`. Integer lookback for CloudTrail and saved spans, clamped to 1–2160 hours. |
| `RADAR_DB_PATH` | `data/radar.db`. Relative paths are resolved from the project root. Span JSONL is stored in the `runtime` subdirectory next to the database. |
| `GROQ_API_KEY` | Blank in the template. Required to start a fresh live Groq run. A read-only rescan, fixture eval, and the isolated Moto tests can run without it. |
| `GROQ_MODEL` | `openai/gpt-oss-120b`. The model requested by the live workload runner. |
| `LANGFUSE_HOST` | `https://cloud.langfuse.com`. Set this to the host for your Langfuse project when using remote trace export. |
| `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY` | Leave both blank for local export. Set both to also send traces to Langfuse. |
| `NEXT_PUBLIC_API_BASE` | `http://localhost:8000`. Optional frontend build setting. Set it in PowerShell before running `npm --prefix frontend run build` if the browser should use a different API URL. The backend permits dashboard origins on localhost or `127.0.0.1` at port 3000. |

## Reproduce and inspect the evidence

Use the launcher for this walkthrough so the in-memory Moto log bucket stays available. Open a second PowerShell window in the project root while the launcher is running.

| Evidence | Location with default configuration | How it is written |
|---|---|---|
| Lab AWS audit events | Moto S3 bucket `cloudtrail-audit-logs`, under `AWSLogs/…/CloudTrail/…` | The lab recorder writes compressed JSON from SDK responses. The SDK supplies the operation, request ID, and error result. The recorder adds the lab role, timestamp, and event ID. |
| OpenTelemetry spans | `data/runtime/otel_spans.jsonl` | The app writes one JSON record per span. Model and tool steps include timing, outcomes, and request IDs where available. |
| Radar's saved scan | `data/radar.db` | Radar stores normalized CloudTrail events, spans, workload matches, scores, and rule explanations. The dashboard reads this snapshot through FastAPI. |

Each fresh live run resets the lab trail and spans. The read-only crawl refreshes the audit snapshot using the evidence in the selected window.

### Read the saved spans

```powershell
Get-Content .\data\runtime\otel_spans.jsonl -TotalCount 3 |
    ForEach-Object { $_ | ConvertFrom-Json } |
    Select-Object span_name, workload_name, duration_ms, status_code
```

### Export the lab's CloudTrail-format JSON

This example reads the lab bucket through the same read-only session guard as the crawler. It writes an uncompressed copy under the database directory, `data/moto_cloudtrail_events.json` by default.

```powershell
Push-Location backend
@'
import gzip
import json

from app.config import get_settings
from app.readonly_guard import build_readonly_session

settings = get_settings()
if not settings.is_local_emulator:
    raise SystemExit("Run this export in Moto mode with the launcher open.")

session = build_readonly_session(
    settings.aws_access_key_id, settings.aws_secret_access_key, settings.aws_region
)
s3 = session.client("s3", endpoint_url=settings.aws_endpoint_url)
bucket = "cloudtrail-audit-logs"
records = []
for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="AWSLogs/"):
    for obj in page.get("Contents", []):
        key = obj["Key"]
        if key.endswith(".json.gz"):
            with s3.get_object(Bucket=bucket, Key=key)["Body"] as body:
                records.extend(json.loads(gzip.decompress(body.read()))["Records"])

path = settings.db_path.with_name("moto_cloudtrail_events.json")
path.write_text(json.dumps({"Records": records}, indent=2) + "\n", encoding="utf-8")
print(f"Exported {len(records)} events to {path}")
'@ | .\.venv\Scripts\python.exe -
Pop-Location
```

### Export what the dashboard shows

With the default database location, these requests create two JSON files under the ignored `data` directory. The summary contains counts, coverage, and the classifier benchmark. The workload response contains the result, CloudTrail events, and app spans used in the evidence drawer.

```powershell
$api = "http://127.0.0.1:8000"
Invoke-RestMethod "$api/api/summary" |
    ConvertTo-Json -Depth 12 |
    Set-Content .\data\radar-summary.json -Encoding utf8
Invoke-RestMethod "$api/api/component/aws:lambda:ops-incident-triage-agent" |
    ConvertTo-Json -Depth 24 |
    Set-Content .\data\triage-evidence.json -Encoding utf8
```

For an exact match, compare the CloudTrail event's request ID to the AWS request IDs on an OpenTelemetry tool span. The triage demo also includes the IAM call that has an AWS-style event and no matching span. The **What each source sees** dashboard tab explains the evidence each source supplies.

## Verification commands

```powershell
.\backend\.venv\Scripts\python.exe backend\scripts\run_live_demo.py
Push-Location backend
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m evals.run_eval
Pop-Location
npm --prefix frontend run build
```

The pytest suite includes an end-to-end crawl against an in-process Moto HTTP server. It provisions the lab, makes one traced and one untraced call, and checks the classifications, the request-ID match, the shadow call, and that every AWS operation the crawler issued is in the discovery policy. It needs no Groq key. One test reads the saved `data/radar.db` and skips until the live demo has run.

The standalone live script can start its own Moto server and stops that server when it finishes. The SQLite and JSONL files survive. Use the full-stack launcher when you also want to inspect or export the compressed logs from Moto S3.

### Troubleshooting

| Symptom | Check |
|---|---|
| The fresh live run fails at the model step | Check that your Groq key is set in the project-root `.env`, that you can reach Groq, and that the requested model is available to your key. |
| The dashboard cannot reach the API | Keep the launcher open and confirm [API health](http://127.0.0.1:8000/api/health) loads on the same machine. If you changed the frontend API URL, rebuild before starting it. |
| Rescan cannot reach Moto or JSON export cannot find the lab bucket | Start the full-stack launcher in Moto mode and wait for the first live run to complete. A failed read-only rescan keeps the previous saved scan available. |
| The fixture benchmark passes but the live-data test skips | Run the live demo once to populate the configured SQLite database. |

## Evidence and scoring

| SQLite table | Evidence |
|---|---|
| `discovered_components` | Lambda ZIP AST signals, Bedrock Agent registry, and IAM execution-role policy statements |
| `cloudtrail_events` | Event time, operation, actor, attributable workload, resource identifiers, authorization result, request ID, and provenance |
| `otel_spans` | Trace and parent span IDs, model, tokens, latency, tool names, outcome, and AWS request IDs |
| `unified_governance_records` | Per-workload evidence and coverage, classifier version, risk-rule version, and individual score contributions |

The correlator checks operations and request IDs one request at a time. Spans record every SDK request they make (`aws.operations` and `aws.request_ids`), so a tool that paginates does not produce false shadow calls. Each CloudTrail event is stored with its match result and the span it matched, and the dashboard's evidence drawer shows that join row by row. Calls during an observed trace window can expose gaps in application instrumentation. One-to-one operation-only matches use weaker evidence and are marked unverified. Events outside trace windows remain visible in CloudTrail counts. Raw CloudTrail payloads, object keys, prompt text and model output, raw tool arguments, and exception messages are omitted from telemetry. Argument fingerprints are keyed per trace and used to detect repeated successful calls within that trace.

Classifier v3 labels `AI_AGENT`, `NON_AGENT_AI`, or `NON_AI_SERVICE` from AST, Bedrock registry, and runtime signals. It follows helper functions within a file (`for ...: self._round(...)` where `_round` calls the model), treats MCP `call_tool`/`list_tools` as tool dispatch, and recognizes LiteLLM calls. A loop over model calls without tools stays `NON_AGENT_AI`. Its fixture benchmark scored **31/32 (96.88% accuracy, 0.971 macro-F1)**. The miss is kept on purpose: a tool loop whose model client is passed in as a parameter. Helpers in another file of the ZIP are not followed, and an imported agent framework can overclassify a workflow. The fixtures measure these rules on labelled snippets, including supplied runtime counts for some cases. The dashboard shows the confusion matrix and misses.

Risk v2 sums triggered weights and caps the result at 100. **Low** is 0–24, **medium** is 25–54, and **high** is 55–100. The largest single weight is 35, so no one rule reaches high. The API serves the weights and thresholds from `risk.py`, and the drawer lists every rule with its fired or zero contribution.

| Signal | Weight |
|---|---:|
| Wildcard IAM permissions | 30 |
| Successful read of a classified sensitive asset | 35 |
| Activity outside the declared-purpose heuristic | 25 |
| CloudTrail request without a matching span inside observed coverage | 25 |
| Repeated successful tool call in one trace | 15 |
| Agent activity observed in CloudTrail with no OTel spans | 20 |
| Two or more AWS authorization denials | 25 |

The lab deliberately includes an uninstrumented IAM read and an incident agent with broad role permissions. The latest verified lab run showed a high-risk incident agent, a low-risk policy agent, a low-risk single-shot invoice workload, and an inactive CSV workload. Model tool sequences and token counts can vary across runs.

## AWS and Langfuse

- Clear `AWS_ENDPOINT_URL` to scan AWS using the SDK credential chain or explicit credentials, including `AWS_SESSION_TOKEN` for temporary credentials. Use [the discovery IAM policy](infra/iam_readonly_policy.json) and scope its S3 log statements to your trail buckets. In AWS mode the launcher and CLI run the read-only crawl. Lab provisioning requires a loopback Moto endpoint.
- The crawler inventories the configured region and queries CloudTrail event history and S3 trail delivery. The default lookback is 24 hours. Trail objects are listed only under the day folders in the window for the configured region and `us-east-1`, where trails deliver IAM and STS events. Organization trails fall back to listing the trail root. Data such as S3 object reads require trail data-event selectors, which can incur AWS charges. Encrypted trail buckets may need scoped KMS access. The dashboard reports partial coverage when log sources cannot be read. [AWS CloudTrail data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
- Set `LANGFUSE_HOST`, `LANGFUSE_PUBLIC_KEY`, and `LANGFUSE_SECRET_KEY` to forward OTel spans over OTLP/HTTP. The provider flushes on exit. The local comparison reads spans from the configured SQLite file. To contribute AWS workload spans, instrument the workload with `app.telemetry.live_tracer` using AWS-mode settings and the same database. Use `agent.name` for the discovered workload and record `aws.operation` and `aws.request_id` for each SDK request. [Langfuse OpenTelemetry](https://langfuse.com/integrations/native/opentelemetry)
- ZIP inspection is bounded and Python-only. Ambiguous shared-role sessions remain unattributed. Bucket-level S3 settings are posture indicators. The score does not model effective IAM authorization across SCPs, resource policies, and permission boundaries. These checks were verified on Moto with live Groq. A real AWS account and a hosted Langfuse ingestion run remain unverified.

## Dashboard preview

![Unified comparison dashboard](docs/dashboard-overview.png)

![Evidence drawer with request-ID join and risk math](docs/evidence-drawer.png)

## License

[MIT](LICENSE)
