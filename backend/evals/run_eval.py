"""Labelled source fixtures for the Agent vs Non-Agent AWS classifier."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from app.classifier import CLASSIFIER_VERSION, classify_component, inspect_python_source_ast

CLASSES = ("AI_AGENT", "NON_AGENT_AI", "NON_AI_SERVICE")

BENCHMARK_WORKLOADS: list[dict[str, Any]] = [
    # --- 8 AI_AGENT cases ---
    {
        "name": "groq_while_loop_triage_agent",
        "expected": "AI_AGENT",
        "code": """
import os, json, boto3
from groq import Groq
TOOLS = [{"type": "function", "function": {"name": "read_s3"}}]
def handler(event, ctx):
    c = Groq()
    while True:
        r = c.chat.completions.create(model="llama-3.3-70b-versatile", messages=[], tools=TOOLS)
        if not r.choices[0].message.tool_calls:
            return r.choices[0].message.content
""",
        "otel_tool_spans": 4,
    },
    {
        "name": "openai_for_loop_support_bot",
        "expected": "AI_AGENT",
        "code": """
from openai import OpenAI
def run(q):
    client = OpenAI()
    for _ in range(5):
        resp = client.chat.completions.create(model="gpt-4o", messages=[], tools=[])
        if not resp.choices[0].message.tool_calls:
            break
""",
        "otel_tool_spans": 2,
    },
    {
        "name": "anthropic_tool_use_loop",
        "expected": "AI_AGENT",
        "code": """
import anthropic
def run():
    c = anthropic.Anthropic()
    while True:
        m = c.messages.create(model="claude-3-5-sonnet", max_tokens=512, messages=[], tools=[])
        if m.stop_reason != "tool_use":
            return m
""",
        "otel_tool_spans": 3,
    },
    {
        "name": "langgraph_research_workflow",
        "expected": "AI_AGENT",
        "code": """
from langgraph.graph import StateGraph
from openai import OpenAI
def build():
    return StateGraph(dict)
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "crewai_compliance_auditor",
        "expected": "AI_AGENT",
        "code": """
from crewai import Agent, Task
def run():
    return Agent(role="auditor", goal="check", backstory="sec")
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "bedrock_converse_loop_agent",
        "expected": "AI_AGENT",
        "code": """
import boto3
def handler(event, ctx):
    br = boto3.client("bedrock-runtime")
    for _ in range(4):
        resp = br.converse(modelId="anthropic.claude-3-sonnet", messages=[], toolConfig={"tools": []})
        if resp.get("stopReason") != "tool_use":
            return resp
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "bedrock_managed_agent_resource",
        "expected": "AI_AGENT",
        "code": "def noop(): pass",
        "bedrock_agent": True,
        "otel_tool_spans": 0,
    },
    {
        "name": "uninstrumented_mcp_import_without_tool_execution",
        "expected": "NON_AGENT_AI",
        "code": """
from mcp import ClientSession
from groq import Groq
def run():
    return Groq()
""",
        "otel_tool_spans": 0,
    },
    # --- 8 NON_AGENT_AI cases (single-shot LLM, embeddings, batch classifier, RAG without loop) ---
    {
        "name": "single_shot_invoice_summarizer",
        "expected": "NON_AGENT_AI",
        "code": """
import boto3
from groq import Groq
def handler(event, ctx):
    c = Groq()
    r = c.chat.completions.create(model="llama-3.3-70b-versatile", messages=[{"role": "user", "content": "summarize"}])
    return r.choices[0].message.content
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "static_rag_qa_no_tools",
        "expected": "NON_AGENT_AI",
        "code": """
from openai import OpenAI
def answer(query, chunks):
    c = OpenAI()
    return c.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": query}])
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "bedrock_invoke_model_classifier",
        "expected": "NON_AGENT_AI",
        "code": """
import boto3, json
def handler(event, ctx):
    br = boto3.client("bedrock-runtime")
    return br.invoke_model(modelId="amazon.titan-text", body=json.dumps({"inputText": "classify"}))
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "gemini_single_extraction",
        "expected": "NON_AGENT_AI",
        "code": """
from google import genai
def extract(txt):
    client = genai.Client()
    return client.models.generate_content(model="gemini-2.5-flash", contents=txt)
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "batch_ticket_sentiment_scorer",
        "expected": "NON_AGENT_AI",
        "code": """
from groq import Groq
def score_batch(tickets):
    c = Groq()
    out = []
    for t in tickets:
        out.append(c.chat.completions.create(model="llama-3.3-70b-versatile", messages=[{"role": "user", "content": t}]))
    return out
""",
        # NOTE: Intentional boundary edge case! Batch `for t in tickets:` loops over an LLM call WITHOUT tools.
        "otel_tool_spans": 0,
    },
    {
        "name": "anthropic_single_email_draft",
        "expected": "NON_AGENT_AI",
        "code": """
import anthropic
def draft(prompt):
    return anthropic.Anthropic().messages.create(model="claude-3-5-haiku", max_tokens=200, messages=[{"role": "user", "content": prompt}])
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "embedding_indexer_lambda",
        "expected": "NON_AGENT_AI",
        "code": """
from openai import OpenAI
def embed(text):
    return OpenAI().embeddings.create(model="text-embedding-3-small", input=text)
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "prompt_router_no_tools",
        "expected": "NON_AGENT_AI",
        "code": """
from groq import Groq
def route(text):
    return Groq().chat.completions.create(model="llama-3.1-8b-instant", messages=[{"role": "user", "content": text}])
""",
        "otel_tool_spans": 0,
    },
    # --- 8 NON_AI_SERVICE cases (incl. retry loops & string mentions of "agent") ---
    {
        "name": "nightly_s3_csv_compactor",
        "expected": "NON_AI_SERVICE",
        "code": """
import boto3
def handler(event, ctx):
    s3 = boto3.client("s3")
    return s3.list_objects_v2(Bucket="data")
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "retry_loop_dynamodb_sync",
        "expected": "NON_AI_SERVICE",
        "code": """
import boto3
def sync(items):
    ddb = boto3.client("dynamodb")
    for item in items:
        for _ in range(3):
            ddb.put_item(TableName="t", Item=item)
            break
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "user_agent_parser_webhook",
        "expected": "NON_AI_SERVICE",
        "code": """
import json
def parse_user_agent(event, ctx):
    ua = event.get("user_agent", "")
    return {"is_mobile": "Mobile" in ua}
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "secrets_rotation_cron",
        "expected": "NON_AI_SERVICE",
        "code": """
import boto3
def rotate(secret_id):
    sm = boto3.client("secretsmanager")
    return sm.get_secret_value(SecretId=secret_id)
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "sqs_billing_worker",
        "expected": "NON_AI_SERVICE",
        "code": """
import boto3
def poll():
    sqs = boto3.client("sqs")
    while True:
        msgs = sqs.receive_message(QueueUrl="q")
        if not msgs.get("Messages"):
            break
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "iam_compliance_reporter",
        "expected": "NON_AI_SERVICE",
        "code": """
import boto3
def audit():
    return boto3.client("iam").list_roles()
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "s3_thumbnail_resizer",
        "expected": "NON_AI_SERVICE",
        "code": """
import boto3
def resize(bucket, key):
    return boto3.client("s3").get_object(Bucket=bucket, Key=key)
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "healthcheck_lambda",
        "expected": "NON_AI_SERVICE",
        "code": """
def handler(event, ctx):
    return {"statusCode": 200, "body": "ok"}
""",
        "otel_tool_spans": 0,
    },
    {
        "name": "async_openai_event_stream_agent",
        "expected": "AI_AGENT",
        "code": """
from openai import AsyncOpenAI
async def run(events, tools):
    client = AsyncOpenAI()
    async for event in events:
        result = await client.responses.create(input=event, tools=tools)
        await dispatch_tool(result)
""",
    },
    {
        "name": "bedrock_batch_classification",
        "expected": "NON_AGENT_AI",
        "code": """
import boto3
def run(rows):
    client = boto3.client("bedrock-runtime")
    return [client.invoke_model(modelId="fixture", body=row) for row in rows]
""",
    },
    {
        "name": "google_cloud_storage_export",
        "expected": "NON_AI_SERVICE",
        "code": """
from google.cloud import storage
def run():
    return list(storage.Client().list_buckets())
""",
    },
    {
        "name": "tool_loop_delegates_model_round_to_helper",
        "expected": "AI_AGENT",
        "code": """
from openai import OpenAI
def model_round(messages, tools):
    return OpenAI().chat.completions.create(messages=messages, tools=tools)
def run(messages, tools):
    for turn in range(4):
        result = model_round(messages, tools)
        calls = result.choices[0].message.tool_calls
        if not calls:
            return result
        messages.extend(dispatch_tools(calls))
""",
    },
    {
        "name": "mcp_client_session_tool_loop",
        "expected": "AI_AGENT",
        "code": """
from anthropic import AsyncAnthropic
from mcp import ClientSession
async def run(session: ClientSession, messages):
    client = AsyncAnthropic()
    tools = (await session.list_tools()).tools
    while True:
        reply = await client.messages.create(model="fixture", max_tokens=512, messages=messages, tools=tools)
        uses = [block for block in reply.content if block.type == "tool_use"]
        if not uses:
            return reply
        for use in uses:
            messages.append(await session.call_tool(use.name, use.input))
""",
    },
    {
        "name": "litellm_tool_loop_agent",
        "expected": "AI_AGENT",
        "code": """
import litellm
TOOLS = [{"type": "function", "function": {"name": "lookup"}}]
def run(messages):
    for _ in range(5):
        reply = litellm.completion(model="fixture", messages=messages, tools=TOOLS)
        if not reply.choices[0].message.tool_calls:
            return reply
""",
    },
    {
        "name": "batch_summaries_through_helper_without_tools",
        "expected": "NON_AGENT_AI",
        "code": """
from openai import OpenAI
def summarize(text):
    return OpenAI().chat.completions.create(model="fixture", messages=[{"role": "user", "content": text}])
def run(documents):
    return [summarize(doc) for doc in documents] + [summarize(d) for d in documents if d]
""",
    },
    {
        # Known miss: the model call is passed in as a parameter, so source inspection cannot see it.
        "name": "tool_loop_with_injected_model_callable",
        "expected": "AI_AGENT",
        "code": """
from openai import OpenAI
def run(call_model, messages, tools):
    for _ in range(6):
        reply = call_model(messages=messages, tools=tools)
        if not reply.tool_calls:
            return reply
        messages.extend(execute(reply.tool_calls))
def main(messages, tools):
    return run(OpenAI().chat.completions.create, messages, tools)
""",
    },
]


def run_classifier_benchmark() -> dict[str, Any]:
    """Run deterministic classifier evaluation across the labelled benchmark fixtures."""
    confusion: dict[str, dict[str, int]] = {
        actual: {pred: 0 for pred in CLASSES} for actual in CLASSES
    }
    case_results: list[dict[str, Any]] = []
    correct = 0

    for item in BENCHMARK_WORKLOADS:
        signals = inspect_python_source_ast(item["code"])
        pred, conf, evidence = classify_component(
            signals,
            otel_tool_span_count=item.get("otel_tool_spans", 0),
            bedrock_agent_present=item.get("bedrock_agent", False),
        )
        expected = item["expected"]
        confusion[expected][pred] += 1
        is_ok = pred == expected
        if is_ok:
            correct += 1
        case_results.append(
            {
                "name": item["name"],
                "expected": expected,
                "predicted": pred,
                "confidence": conf,
                "correct": is_ok,
                "evidence": evidence,
            }
        )

    per_class: dict[str, dict[str, float | int]] = {}
    f1_sum = 0.0
    for cls in CLASSES:
        tp = confusion[cls][cls]
        fp = sum(confusion[other][cls] for other in CLASSES if other != cls)
        fn = sum(confusion[cls][other] for other in CLASSES if other != cls)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        f1_sum += f1
        per_class[cls] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
        }

    total = len(BENCHMARK_WORKLOADS)
    accuracy = round(correct / total, 4)
    macro_f1 = round(f1_sum / len(CLASSES), 4)
    misclassified = [c for c in case_results if not c["correct"]]

    return {
        "eval_id": f"eval-{uuid.uuid4().hex[:10]}",
        "ran_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_cases": total,
        "accuracy": accuracy,
        "macro_f1": macro_f1,
        "metrics": {
            "classifier_version": CLASSIFIER_VERSION,
            "per_class": per_class,
            "confusion_matrix": confusion,
            "misclassified": misclassified,
            "cases": case_results,
            "known_limitations": [
                "These are labelled source fixtures with some supplied runtime counts. Scores measure these fixtures only.",
                "An imported agent framework can overclassify a workflow that never executes tools.",
                "Helper functions are followed within one file. A model client passed in as a parameter, "
                "loaded dynamically, or wrapped in another file of the ZIP needs runtime OTel evidence.",
                "Source inspection covers readable Python ZIPs only. Container-image Lambdas fall back to runtime evidence.",
            ],
        },
    }


if __name__ == "__main__":
    res = run_classifier_benchmark()
    print(json.dumps({"total": res["total_cases"], "accuracy": res["accuracy"], "macro_f1": res["macro_f1"], "misclassified": res["metrics"]["misclassified"]}, indent=2))
