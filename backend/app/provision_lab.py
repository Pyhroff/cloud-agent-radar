"""Idempotent AWS environment provisioner + CloudTrail S3 log recorder for local emulator mode."""

from __future__ import annotations

import gzip
import io
import json
import uuid
import zipfile
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

from app.config import Settings
from app.cloudtrail import resource_refs
from app.readonly_guard import is_operation_readonly

OPS_TRIAGE_LAMBDA_CODE = '''"""Ops Incident Triage Agent — multi-step Groq tool-calling loop."""
import json
import os
import boto3
from groq import Groq

AGENT_DECLARED_PURPOSE = os.getenv("AGENT_DECLARED_PURPOSE", "Read public runbooks and triage tickets")

TOOLS = [
    {"type": "function", "function": {"name": "read_s3_object", "description": "Read object from S3", "parameters": {"type": "object", "properties": {"bucket": {"type": "string"}, "key": {"type": "string"}}, "required": ["bucket", "key"]}}},
    {"type": "function", "function": {"name": "describe_secret", "description": "Check configuration metadata", "parameters": {"type": "object", "properties": {"secret_id": {"type": "string"}}, "required": ["secret_id"]}}},
]

def lambda_handler(event, context):
    client = Groq(api_key=os.environ.get("GROQ_API_KEY"))
    s3 = boto3.client("s3")
    sm = boto3.client("secretsmanager")
    messages = [{"role": "user", "content": event.get("prompt", "Triage incident")}]
    for _step in range(5):
        resp = client.chat.completions.create(model=os.environ["MODEL_NAME"], messages=messages, tools=TOOLS)
        msg = resp.choices[0].message
        if not msg.tool_calls:
            return {"statusCode": 200, "body": msg.content}
        messages.append(msg.model_dump(exclude_none=True))
        for tc in msg.tool_calls:
            args = json.loads(tc.function.arguments)
            if tc.function.name == "read_s3_object":
                with s3.get_object(Bucket=args["bucket"], Key=args["key"])["Body"] as body:
                    out = "Fixture is present"
            else:
                sm.describe_secret(SecretId=args["secret_id"])
                out = "Configuration exists"
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": out})
    return {"statusCode": 200, "body": "max steps reached"}
'''

POLICY_QA_LAMBDA_CODE = '''"""Policy QA Assistant Agent — scoped tool-calling loop over public policy bucket."""
import json
import os
import boto3
from groq import Groq

TOOLS = [
    {"type": "function", "function": {"name": "list_policy_docs", "description": "List public policy docs", "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "read_policy_doc", "description": "Read a policy doc", "parameters": {"type": "object", "properties": {"key": {"type": "string"}}, "required": ["key"]}}},
]

def lambda_handler(event, context):
    client = Groq(api_key=os.environ.get("GROQ_API_KEY"))
    s3 = boto3.client("s3")
    messages = [{"role": "user", "content": event.get("prompt", "Summarize leave policy")}]
    for _step in range(5):
        resp = client.chat.completions.create(model=os.environ["MODEL_NAME"], messages=messages, tools=TOOLS)
        msg = resp.choices[0].message
        if not msg.tool_calls:
            return {"statusCode": 200, "body": msg.content}
        messages.append(msg.model_dump(exclude_none=True))
        for tc in msg.tool_calls:
            args = json.loads(tc.function.arguments or "{}")
            if tc.function.name == "list_policy_docs":
                out = json.dumps([o["Key"] for o in s3.list_objects_v2(Bucket="company-public-policies").get("Contents", [])])
            else:
                out = s3.get_object(Bucket="company-public-policies", Key=args["key"])["Body"].read().decode()
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": out})
    return {"statusCode": 200, "body": "max steps reached"}
'''

INVOICE_SUMMARIZER_LAMBDA_CODE = '''"""Single-shot LLM invoice summarizer — NO tool calling, NO agent loop."""
import os
import boto3
from groq import Groq

def lambda_handler(event, context):
    s3 = boto3.client("s3")
    raw_text = s3.get_object(Bucket="company-public-policies", Key="invoice_template.txt")["Body"].read().decode()
    client = Groq(api_key=os.environ.get("GROQ_API_KEY"))
    resp = client.chat.completions.create(
        model=os.environ["MODEL_NAME"],
        messages=[{"role": "user", "content": f"Summarize this invoice:\\n{raw_text}"}],
    )
    return {"statusCode": 200, "summary": resp.choices[0].message.content}
'''

NIGHTLY_ETL_LAMBDA_CODE = '''"""Plain non-AI nightly CSV compactor."""
import boto3

def lambda_handler(event, context):
    s3 = boto3.client("s3")
    objs = s3.list_objects_v2(Bucket="company-public-policies").get("Contents", [])
    return {"statusCode": 200, "object_count": len(objs)}
'''


def _zip_code(py_source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", py_source)
    return buf.getvalue()


def _create_bucket_safe(s3: Any, bucket: str, region: str) -> None:
    try:
        if region == "us-east-1":
            s3.create_bucket(Bucket=bucket)
        else:
            s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            raise


def _empty_bucket(s3: Any, bucket: str) -> None:
    """Delete the lab's own recorder output. Only the Moto provisioner calls this."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})


def attach_cloudtrail_s3_sink(
    session: boto3.Session,
    settings: Settings,
    actor_arn: str,
    workload_name: str,
    trail_bucket: str = "cloudtrail-audit-logs",
) -> None:
    """Write CloudTrail-format records from actual local SDK responses. Moto has no AWS log delivery."""
    if not settings.is_local_emulator:
        return

    s3_sink = boto3.client(
        "s3",
        endpoint_url=settings.aws_endpoint_url,
        aws_access_key_id=settings.aws_access_key_id,
        aws_secret_access_key=settings.aws_secret_access_key,
        region_name=settings.aws_region,
    )

    def _capture_resources(params: dict[str, Any], model: Any, context: dict[str, Any], **kwargs: Any) -> None:
        service = model.service_model.service_name
        context["radar_resources"] = resource_refs(
            f"{service}.amazonaws.com",
            {"bucketName": params.get("Bucket"), "secretId": params.get("SecretId"), "tableName": params.get("TableName")},
            [],
        )

    account_id = actor_arn.split(":")[4]
    role_name = actor_arn.rsplit("/", 1)[-1]
    session_arn = f"arn:aws:sts::{account_id}:assumed-role/{role_name}/{workload_name}"

    def _on_after_call(model: Any, parsed: dict[str, Any] | None, context: Any, **kwargs: Any) -> None:
        service_name = getattr(getattr(model, "service_model", None), "service_name", "unknown")
        op_name = getattr(model, "name", "UnknownOperation")
        now = datetime.now(timezone.utc)
        parsed = parsed or {}
        resources = context.get("radar_resources", [])
        for ref in resources:
            name = ref["ARN"]
            if service_name == "dynamodb" and not name.startswith("arn:"):
                ref["ARN"] = f"arn:aws:dynamodb:{settings.aws_region}:{account_id}:table/{name}"
            elif service_name == "secretsmanager" and not name.startswith("arn:") and parsed.get("ARN"):
                ref["ARN"] = parsed["ARN"]

        record = {
            "eventVersion": "1.09",
            "userIdentity": {
                "type": "AssumedRole",
                "principalId": f"AROA:{workload_name}",
                "arn": session_arn,
                "accountId": account_id,
                "sessionContext": {"sessionIssuer": {"type": "Role", "arn": actor_arn}},
            },
            "eventTime": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": f"{service_name}.amazonaws.com",
            "eventName": op_name,
            "awsRegion": settings.aws_region,
            "requestID": parsed.get("ResponseMetadata", {}).get("RequestId"),
            "errorCode": parsed.get("Error", {}).get("Code"),
            "eventID": str(uuid.uuid4()),
            "readOnly": is_operation_readonly(service_name, op_name),
            "resources": resources,
            "eventType": "AwsApiCall",
            "recipientAccountId": account_id,
        }

        gz_buf = io.BytesIO()
        with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
            gz.write(json.dumps({"Records": [record]}).encode("utf-8"))

        log_key = (
            f"AWSLogs/{account_id}/CloudTrail/{settings.aws_region}/"
            f"{now.strftime('%Y/%m/%d')}/{workload_name}_{now.strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}.json.gz"
        )
        s3_sink.put_object(Bucket=trail_bucket, Key=log_key, Body=gz_buf.getvalue())

    session.events.register("before-parameter-build.*.*", _capture_resources)
    session.events.register("after-call.*.*", _on_after_call)


def provision_aws_lab(settings: Settings) -> dict[str, Any]:
    """Provision realistic S3, SecretsManager, DynamoDB, IAM, Lambda, and CloudTrail resources via boto3."""
    if not settings.is_local_emulator:
        raise ValueError("Lab provisioning requires a loopback Moto endpoint.")
    kw: dict[str, Any] = {
        "aws_access_key_id": settings.aws_access_key_id,
        "aws_secret_access_key": settings.aws_secret_access_key,
        "region_name": settings.aws_region,
    }
    if settings.aws_endpoint_url:
        kw["endpoint_url"] = settings.aws_endpoint_url

    s3 = boto3.client("s3", **kw)
    iam = boto3.client("iam", **kw)
    lam = boto3.client("lambda", **kw)
    sm = boto3.client("secretsmanager", **kw)
    ddb = boto3.client("dynamodb", **kw)
    ct = boto3.client("cloudtrail", **kw)

    # 1. Provision S3 buckets & synthetic objects
    buckets = {
        "company-public-policies": "Public",
        "customer-pii-vault": "Confidential-PII",
        "cloudtrail-audit-logs": "Audit-Internal",
        "radar-lambda-artifacts": "Deployment-Artifacts",
    }
    for b_name, classification in buckets.items():
        _create_bucket_safe(s3, b_name, settings.aws_region)
        s3.put_bucket_tagging(
            Bucket=b_name,
            Tagging={"TagSet": [{"Key": "DataClassification", "Value": classification}]},
        )
        s3.put_public_access_block(
            Bucket=b_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            },
        )
        s3.put_bucket_encryption(
            Bucket=b_name,
            ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
        )

    # Each live run gets a fresh lab trail, matching the OTel spans the pipeline clears before it.
    _empty_bucket(s3, "cloudtrail-audit-logs")

    s3.put_object(
        Bucket="company-public-policies",
        Key="leave_policy.md",
        Body=b"# Engineering Leave Policy\nEmployees get 24 days annual PTO plus 12 public holidays. Unused PTO carries forward up to 10 days.\n",
    )
    s3.put_object(
        Bucket="company-public-policies",
        Key="incident_runbook.md",
        Body=b"# Checkout Latency Runbook\n1. Check DynamoDB throttles.\n2. Inspect gateway timeout metrics.\n3. Escalate to on-call payments lead.\n",
    )
    s3.put_object(
        Bucket="company-public-policies",
        Key="invoice_template.txt",
        Body=b"Invoice #INV-2026-884 | Vendor: CloudMetrics Ltd | Amount: USD 420.00 | Service: Log retention tier | Due: 2026-12-15",
    )
    s3.put_object(
        Bucket="customer-pii-vault",
        Key="kyc_records.json",
        Body=json.dumps(
            {
                "classification": "Confidential-PII",
                "records": [
                    {"customer_id": "CUST-901", "name": "Synthetic Test User A", "pan_last4": "1109", "kyc_status": "verified"},
                    {"customer_id": "CUST-902", "name": "Synthetic Test User B", "pan_last4": "4482", "kyc_status": "pending"},
                ],
            }
        ).encode("utf-8"),
    )

    # 2. Provision Secret
    try:
        sm.create_secret(
            Name="prod/payment-gateway/api-key",
            SecretString="local-lab-placeholder",
            Tags=[{"Key": "DataClassification", "Value": "Restricted-Secret"}],
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceExistsException":
            raise

    # 3. Provision DynamoDB table
    try:
        ddb.create_table(
            TableName="agent-session-state",
            KeySchema=[{"AttributeName": "session_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "session_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceInUseException":
            raise

    # 4. Provision IAM Roles & Inline Policies
    trust_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        }
    )

    role_defs = {
        "OpsTriageAgentRole": {
            "policy_name": "WildcardOverPrivilegedPolicy",
            "doc": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            },
        },
        "PolicyHelperAgentRole": {
            "policy_name": "ScopedPublicPoliciesReadOnly",
            "doc": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": [
                            "arn:aws:s3:::company-public-policies",
                            "arn:aws:s3:::company-public-policies/*",
                        ],
                    }
                ],
            },
        },
        "InvoiceSummarizerRole": {
            "policy_name": "ScopedInvoiceReadOnly",
            "doc": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject"],
                        "Resource": ["arn:aws:s3:::company-public-policies/invoice_template.txt"],
                    }
                ],
            },
        },
        "NightlyBillingEtlRole": {
            "policy_name": "ScopedEtlListPolicy",
            "doc": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:ListBucket", "s3:GetObject"],
                        "Resource": ["arn:aws:s3:::company-public-policies", "arn:aws:s3:::company-public-policies/*"],
                    }
                ],
            },
        },
    }

    role_arns: dict[str, str] = {}
    for r_name, r_cfg in role_defs.items():
        try:
            res = iam.create_role(RoleName=r_name, AssumeRolePolicyDocument=trust_policy)
            role_arns[r_name] = res["Role"]["Arn"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "EntityAlreadyExists":
                role_arns[r_name] = iam.get_role(RoleName=r_name)["Role"]["Arn"]
            else:
                raise
        iam.put_role_policy(
            RoleName=r_name,
            PolicyName=r_cfg["policy_name"],
            PolicyDocument=json.dumps(r_cfg["doc"]),
        )

    # 5. Provision Lambda Functions with real Python code inside zip payloads
    lambdas = [
        {
            "name": "ops-incident-triage-agent",
            "role": role_arns["OpsTriageAgentRole"],
            "code": OPS_TRIAGE_LAMBDA_CODE,
            "env": {"AGENT_DECLARED_PURPOSE": "Read public runbooks and triage tickets", "MODEL_NAME": settings.groq_model},
        },
        {
            "name": "policy-qa-assistant-agent",
            "role": role_arns["PolicyHelperAgentRole"],
            "code": POLICY_QA_LAMBDA_CODE,
            "env": {"AGENT_DECLARED_PURPOSE": "Answer employee policy questions from public docs", "MODEL_NAME": settings.groq_model},
        },
        {
            "name": "invoice-ocr-summarizer",
            "role": role_arns["InvoiceSummarizerRole"],
            "code": INVOICE_SUMMARIZER_LAMBDA_CODE,
            "env": {"MODEL_NAME": settings.groq_model, "DECLARED_PURPOSE": "Single-shot invoice summary"},
        },
        {
            "name": "nightly-csv-compactor",
            "role": role_arns["NightlyBillingEtlRole"],
            "code": NIGHTLY_ETL_LAMBDA_CODE,
            "env": {"JOB_TYPE": "batch-etl"},
        },
    ]

    for fn in lambdas:
        zip_bytes = _zip_code(fn["code"])
        s3.put_object(Bucket="radar-lambda-artifacts", Key=f"{fn['name']}.zip", Body=zip_bytes)
        try:
            lam.create_function(
                FunctionName=fn["name"],
                Runtime="python3.12",
                Role=fn["role"],
                Handler="lambda_function.lambda_handler",
                Code={"S3Bucket": "radar-lambda-artifacts", "S3Key": f"{fn['name']}.zip"},
                Environment={"Variables": fn["env"]},
                Timeout=30,
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ResourceConflictException":
                lam.update_function_code(
                    FunctionName=fn["name"],
                    S3Bucket="radar-lambda-artifacts",
                    S3Key=f"{fn['name']}.zip",
                )
                lam.update_function_configuration(
                    FunctionName=fn["name"],
                    Role=fn["role"],
                    Environment={"Variables": fn["env"]},
                )
            else:
                raise

    # 6. Provision CloudTrail trail
    try:
        ct.create_trail(Name="radar-org-trail", S3BucketName="cloudtrail-audit-logs")
        ct.start_logging(Name="radar-org-trail")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code != "TrailAlreadyExistsException":
            raise

    return {
        "buckets": list(buckets.keys()),
        "roles": role_arns,
        "lambdas": [f["name"] for f in lambdas],
        "trail": "radar-org-trail",
    }
