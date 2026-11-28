"""Read-only AWS discovery and CloudTrail collection."""

from __future__ import annotations

import gzip
import io
import json
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator
from urllib.parse import urlsplit

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.classifier import CLASSIFIER_VERSION, classify_component, inspect_python_source_ast
from app.cloudtrail import infer_workload_from_arn as _infer_workload_from_arn, normalize_event
from app.config import Settings
from app.readonly_guard import build_readonly_session

MAX_PACKAGE_BYTES = 32 * 1024 * 1024
MAX_SOURCE_BYTES = 16 * 1024 * 1024
MAX_TRAIL_JSON_BYTES = 32 * 1024 * 1024


class CrawlUnavailable(RuntimeError):
    """The crawl could not establish a fresh inventory."""


def _items(client: Any, operation: str, key: str, **kwargs: Any) -> Iterator[Any]:
    if client.can_paginate(operation):
        for page in client.get_paginator(operation).paginate(**kwargs):
            yield from page.get(key, [])
    else:
        yield from getattr(client, operation)(**kwargs).get(key, [])


def _extract_iam_role_policies(iam: Any, role_name: str) -> Iterator[dict[str, Any]]:
    for name in _items(iam, "list_role_policies", "PolicyNames", RoleName=role_name):
        doc = iam.get_role_policy(RoleName=role_name, PolicyName=name)["PolicyDocument"]
        yield {"name": name, "type": "inline", "document": json.loads(doc) if isinstance(doc, str) else doc}
    for attached in _items(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=role_name):
        arn = attached["PolicyArn"]
        version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
        doc = iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"]
        yield {"name": attached["PolicyName"], "arn": arn, "type": "managed",
               "document": json.loads(doc) if isinstance(doc, str) else doc}


def _inspect_lambda_zip(code_url: str, s3_client: Any = None, fn_name: str = "") -> dict[str, Any]:
    try:
        if s3_client is not None:
            with s3_client.get_object(Bucket="radar-lambda-artifacts", Key=f"{fn_name}.zip")["Body"] as body:
                package = body.read(MAX_PACKAGE_BYTES + 1)
        else:
            parsed = urlsplit(code_url)
            if parsed.scheme != "https" or not parsed.hostname:
                return {"source_inspection": "unavailable"}
            with urllib.request.urlopen(code_url, timeout=10) as body:
                package = body.read(MAX_PACKAGE_BYTES + 1)
        if len(package) > MAX_PACKAGE_BYTES:
            return {"source_inspection": "package_size_limit"}

        signals: dict[str, Any] = {}
        total_source = parsed_count = failed_count = 0
        limited = False
        with zipfile.ZipFile(io.BytesIO(package)) as archive:
            for member in archive.infolist():
                if not member.filename.endswith(".py") or member.is_dir():
                    continue
                total_source += member.file_size
                if total_source > MAX_SOURCE_BYTES:
                    limited = True
                    break
                file_signals = inspect_python_source_ast(archive.read(member).decode("utf-8-sig", errors="replace"))
                if file_signals.pop("parse_error"):
                    failed_count += 1
                    continue
                parsed_count += 1
                for key, value in file_signals.items():
                    if isinstance(value, list):
                        signals[key] = sorted(set(signals.get(key, [])) | set(value))
                    else:
                        signals[key] = bool(signals.get(key) or value)
        signals.update(
            source_inspection="partial" if limited or failed_count else "complete" if parsed_count else "no_python",
            source_files_parsed=parsed_count,
            source_parse_failures=failed_count,
        )
        return signals
    except (BotoCoreError, ClientError, OSError, ValueError, zipfile.BadZipFile, RuntimeError):
        # Presigned code URLs and SDK exception messages can contain credentials.
        return {"source_inspection": "unavailable"}


def _bucket_posture(s3: Any, bucket: str, classification: str) -> dict[str, Any]:
    posture: dict[str, Any] = {"classification": classification, "encryption": "unknown", "public_access_block": None}
    try:
        config = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
        posture["encryption"] = sorted({rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
                                        for rule in config.get("Rules", []) if rule.get("ApplyServerSideEncryptionByDefault")})
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
            posture["encryption"] = "no_bucket_configuration"
    try:
        posture["public_access_block"] = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            posture["public_access_block"] = "no_bucket_configuration"
    return posture


def _trail_day_prefixes(bucket: str, base: str, trail_arn: str, organization_trail: bool,
                        region: str, since: datetime, now: datetime) -> set[tuple[str, str]]:
    """S3 prefixes CloudTrail uses for one account, per region and UTC day in the window."""
    arn = trail_arn.split(":")
    account = arn[4] if len(arn) > 5 else ""
    if not account or organization_trail:
        # Organization trails nest logs under the org ID; fall back to the trail root.
        return {(bucket, base)}
    # IAM and STS are global services; trails deliver their events under us-east-1.
    regions = {region, "us-east-1"}
    prefixes = set()
    day = since.date()
    while day <= now.date():
        prefixes.update((bucket, f"{base}{account}/CloudTrail/{r}/{day:%Y/%m/%d}/") for r in regions)
        day += timedelta(days=1)
    return prefixes


def _crawl_cloudtrail(session: Any, client_kw: dict[str, Any], components: list[dict[str, Any]],
                      buckets: dict[str, str], settings: Settings, now: datetime,
                      warnings: set[str]) -> list[dict[str, Any]]:
    ct = session.client("cloudtrail", **client_kw)
    s3 = session.client("s3", **client_kw)
    since = now - timedelta(hours=settings.cloudtrail_hours)
    events: dict[str, dict[str, Any]] = {}

    def add(record: dict[str, Any], origin: str) -> None:
        event_time = datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))
        if since <= event_time <= now:
            event = normalize_event(record, components, origin)
            prior = events.get(event["event_id"])
            if prior and len(prior["resources"]) > len(event["resources"]):
                event["resources"] = prior["resources"]
            events[event["event_id"]] = event

    if not settings.is_local_emulator:
        try:
            for event in _items(ct, "lookup_events", "Events", StartTime=since, EndTime=now, MaxResults=50):
                try:
                    raw = json.loads(event["CloudTrailEvent"])
                    add(raw, "cloudtrail_lookup_api")
                except (KeyError, ValueError, TypeError):
                    warnings.add("CloudTrail event history contains unreadable records")
        except (BotoCoreError, ClientError):
            warnings.add("CloudTrail event history is incomplete")

    # List only the day folders inside the lookback window. Listing all of AWSLogs/ on every
    # crawl is fine on Moto but grows without bound on a real trail bucket.
    trail_locations: set[tuple[str, str]] = set()
    trail_buckets: set[str] = set()
    try:
        for trail in ct.describe_trails().get("trailList", []):
            bucket = trail.get("S3BucketName")
            if not bucket:
                continue
            trail_buckets.add(bucket)
            prefix = (trail.get("S3KeyPrefix") or "").strip("/")
            trail_locations.update(_trail_day_prefixes(
                bucket, f"{prefix}/AWSLogs/" if prefix else "AWSLogs/", trail.get("TrailARN") or "",
                bool(trail.get("IsOrganizationTrail")), settings.aws_region, since, now,
            ))
    except (BotoCoreError, ClientError):
        warnings.add("CloudTrail trail configuration is unavailable")
    if settings.is_local_emulator and "cloudtrail-audit-logs" in buckets and "cloudtrail-audit-logs" not in trail_buckets:
        trail_locations.add(("cloudtrail-audit-logs", "AWSLogs/"))
    if not trail_locations:
        warnings.add("No CloudTrail S3 delivery location was found")

    for bucket, prefix in sorted(trail_locations):
        try:
            for obj in _items(s3, "list_objects_v2", "Contents", Bucket=bucket, Prefix=prefix):
                key = obj["Key"]
                if "/CloudTrail/" not in key or not key.endswith(".json.gz") or obj["LastModified"] < since:
                    continue
                try:
                    with s3.get_object(Bucket=bucket, Key=key)["Body"] as body, gzip.GzipFile(fileobj=body) as log:
                        contents = log.read(MAX_TRAIL_JSON_BYTES + 1)
                    if len(contents) > MAX_TRAIL_JSON_BYTES:
                        warnings.add("Some CloudTrail S3 objects exceeded the inspection limit")
                        continue
                    payload = json.loads(contents)
                    for record in payload.get("Records", []):
                        try:
                            add(record, "moto_sdk_log" if settings.is_local_emulator else "cloudtrail_s3")
                        except (KeyError, ValueError, TypeError):
                            warnings.add("Some CloudTrail S3 records could not be parsed")
                except (BotoCoreError, ClientError, OSError, ValueError):
                    warnings.add("Some CloudTrail S3 objects could not be read")
        except (BotoCoreError, ClientError):
            warnings.add("CloudTrail S3 coverage is incomplete")
    return sorted(events.values(), key=lambda event: (event["event_time"], event["event_id"]))


def crawl_aws_readonly(settings: Settings, otel_span_counts_by_workload: dict[str, int] | None = None) -> dict[str, Any]:
    """Collect a single-region inventory through the guarded boto3 session."""
    if settings.aws_endpoint_url and not settings.is_local_emulator:
        raise CrawlUnavailable("AWS_ENDPOINT_URL must be empty for AWS or a loopback HTTP URL for Moto.")
    try:
        session = build_readonly_session(settings.aws_access_key_id, settings.aws_secret_access_key,
                                         settings.aws_region, settings.aws_session_token)
    except BotoCoreError as exc:
        raise CrawlUnavailable("Cannot load AWS credentials from the configured SDK credential chain.") from exc
    client_kw = {"config": Config(connect_timeout=3, read_timeout=12, retries={"mode": "standard", "total_max_attempts": 4})}
    if settings.aws_endpoint_url:
        client_kw["endpoint_url"] = settings.aws_endpoint_url

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat(timespec="seconds")
    warnings: set[str] = set()
    counts = otel_span_counts_by_workload or {}
    iam = session.client("iam", **client_kw)
    lam = session.client("lambda", **client_kw)
    s3 = session.client("s3", **client_kw)

    try:
        functions = list(_items(lam, "list_functions", "Functions"))
    except (BotoCoreError, ClientError) as exc:
        message = (
            "Cannot reach the Moto inventory. Start the local emulator and retry."
            if settings.is_local_emulator else
            "Cannot read the AWS Lambda inventory. Check credentials, region, and lambda:ListFunctions."
        )
        raise CrawlUnavailable(message) from exc

    roles: dict[str, str] = {}
    roles_policies: dict[str, list[dict[str, Any]]] = {}
    try:
        for role in _items(iam, "list_roles", "Roles"):
            roles[role["Arn"]] = role["RoleName"]
    except (BotoCoreError, ClientError):
        warnings.add("IAM role inventory is incomplete")

    def policies_for(role_arn: str) -> list[dict[str, Any]]:
        if role_arn and role_arn not in roles_policies:
            policies: list[dict[str, Any]] = []
            try:
                policies.extend(_extract_iam_role_policies(iam, roles.get(role_arn, role_arn.split("/")[-1])))
            except (BotoCoreError, ClientError):
                warnings.add("IAM policy evidence is incomplete")
            roles_policies[role_arn] = policies
        return roles_policies.get(role_arn, [])

    buckets: dict[str, str] = {}
    bucket_posture: dict[str, Any] = {}
    try:
        for bucket in _items(s3, "list_buckets", "Buckets"):
            name = bucket["Name"]
            try:
                tags = s3.get_bucket_tagging(Bucket=name).get("TagSet", [])
            except ClientError as exc:
                tags = []
                if exc.response["Error"]["Code"] != "NoSuchTagSet":
                    warnings.add("Some S3 classification tags are unavailable")
            buckets[name] = next((tag["Value"] for tag in tags if tag["Key"] == "DataClassification"), "Unclassified")
            bucket_posture[name] = _bucket_posture(s3, name, buckets[name])
    except (BotoCoreError, ClientError):
        warnings.add("S3 inventory or posture evidence is incomplete")

    secrets = {}
    sm = session.client("secretsmanager", **client_kw)
    try:
        for secret in _items(sm, "list_secrets", "SecretList"):
            label = next((tag["Value"] for tag in secret.get("Tags", []) if tag["Key"] == "DataClassification"), "Restricted-Secret")
            secrets[secret["Name"]] = secrets[secret["ARN"]] = label
    except (BotoCoreError, ClientError):
        warnings.add("Secrets Manager metadata is incomplete")

    ddb = session.client("dynamodb", **client_kw)
    tables = []
    try:
        tables.extend(_items(ddb, "list_tables", "TableNames"))
    except (BotoCoreError, ClientError):
        warnings.add("DynamoDB inventory is incomplete")

    components: list[dict[str, Any]] = []
    for function in functions:
        name = function["FunctionName"]
        role = function.get("Role") or ""
        try:
            detail = lam.get_function(FunctionName=name)
        except (BotoCoreError, ClientError):
            detail = {}
            warnings.add("Some Lambda function details could not be read")
        config = detail.get("Configuration", function)
        env = config.get("Environment", {}).get("Variables", {})
        code_url = detail.get("Code", {}).get("Location", "")
        signals = {"source_inspection": "unavailable"}
        if function.get("PackageType") != "Image" and detail:
            signals = _inspect_lambda_zip(code_url, s3 if settings.is_local_emulator else None, name)
            if signals["source_inspection"] in ("unavailable", "package_size_limit"):
                warnings.add("Some Lambda packages could not be inspected; their labels rely on runtime evidence")
        if env.get("MODEL_NAME"):
            signals["has_bedrock_model_env"] = True
        classification, confidence, evidence = classify_component(signals, otel_tool_span_count=counts.get(name, 0))
        signals.update(evidence=evidence, classifier_version=CLASSIFIER_VERSION)
        components.append({
            "component_id": f"aws:lambda:{name}", "name": name, "component_type": "AWS::Lambda::Function",
            "source": "AWS Lambda + IAM", "iam_role_arn": role, "classification": classification,
            "confidence": confidence, "signals": signals, "iam_policies": policies_for(role),
            "declared_purpose": env.get("AGENT_DECLARED_PURPOSE") or env.get("DECLARED_PURPOSE"),
            "raw_metadata": {"function_arn": function.get("FunctionArn"), "runtime": function.get("Runtime"),
                             "timeout": function.get("Timeout")},
            "discovered_at": now_iso,
        })

    ai_inventory: dict[str, int | None] = {}
    for service, operation, result_key in (
        ("bedrock", "list_foundation_models", "modelSummaries"),
        ("bedrock-agent", "list_knowledge_bases", "knowledgeBaseSummaries"),
        ("sagemaker", "list_endpoints", "Endpoints"),
    ):
        try:
            ai_inventory[operation] = sum(1 for _ in _items(session.client(service, **client_kw), operation, result_key))
        except (BotoCoreError, ClientError):
            ai_inventory[operation] = None

    bedrock_status = "unavailable"
    try:
        bedrock = session.client("bedrock-agent", **client_kw)
        agents = list(_items(bedrock, "list_agents", "agentSummaries"))
        bedrock_status = f"ok ({len(agents)} agents)"
        for agent in agents:
            agent_id = agent["agentId"]
            try:
                detail = bedrock.get_agent(agentId=agent_id)["agent"]
            except (BotoCoreError, ClientError):
                warnings.add("Some Bedrock agent metadata is unavailable")
                detail = {}
            role = detail.get("agentResourceRoleArn", "")
            classification, confidence, evidence = classify_component({"has_llm_sdk": True}, bedrock_agent_present=True)
            components.append({
                "component_id": f"aws:bedrock-agent:{agent_id}", "name": agent["agentName"],
                "component_type": "AWS::Bedrock::Agent", "source": "AWS Bedrock Agents", "iam_role_arn": role,
                "declared_purpose": None, "classification": classification, "confidence": confidence,
                "signals": {"has_llm_sdk": True, "evidence": evidence, "classifier_version": CLASSIFIER_VERSION},
                "iam_policies": policies_for(role),
                "raw_metadata": {key: detail[key] for key in ("agentArn", "agentStatus", "foundationModel") if key in detail},
                "discovered_at": now_iso,
            })
    except (BotoCoreError, ClientError):
        warnings.add("Bedrock agent registry is unavailable")

    events = _crawl_cloudtrail(session, client_kw, components, buckets, settings, now, warnings)
    return {
        "discovered_components": components, "cloudtrail_events": events, "bucket_classifications": buckets,
        "bucket_posture": bucket_posture, "secret_classifications": secrets, "dynamodb_tables": tables,
        "bedrock_status": bedrock_status, "ai_inventory": ai_inventory, "warnings": sorted(warnings),
        "crawled_at": now_iso,
    }
