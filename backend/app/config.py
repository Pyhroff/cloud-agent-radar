"""Configuration loader for Cloud Agent Radar."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    aws_endpoint_url: str | None
    aws_access_key_id: str | None
    aws_secret_access_key: str | None
    aws_region: str
    groq_api_key: str
    groq_model: str
    langfuse_host: str
    langfuse_public_key: str
    langfuse_secret_key: str
    db_path: Path
    runtime_jsonl_path: Path
    aws_session_token: str | None = None
    cloudtrail_hours: int = 24

    @property
    def is_local_emulator(self) -> bool:
        if not self.aws_endpoint_url:
            return False
        endpoint = urlsplit(self.aws_endpoint_url)
        return endpoint.scheme == "http" and endpoint.hostname in {"localhost", "127.0.0.1"} and not endpoint.username

    @property
    def langfuse_enabled(self) -> bool:
        return bool(self.langfuse_public_key and self.langfuse_secret_key)


def get_settings() -> Settings:
    load_dotenv(PROJECT_ROOT / ".env", override=True)
    raw_endpoint = os.getenv("AWS_ENDPOINT_URL", "").strip()
    local = bool(raw_endpoint)
    raw_db = os.getenv("RADAR_DB_PATH", "data/radar.db").strip() or "data/radar.db"
    db_path = Path(raw_db)
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    runtime_jsonl = db_path.parent / "runtime" / "otel_spans.jsonl"
    runtime_jsonl.parent.mkdir(parents=True, exist_ok=True)
    return Settings(
        aws_endpoint_url=raw_endpoint or None,
        aws_access_key_id="testing" if local else os.getenv("AWS_ACCESS_KEY_ID", "").strip() or None,
        aws_secret_access_key="testing" if local else os.getenv("AWS_SECRET_ACCESS_KEY", "").strip() or None,
        aws_region=os.getenv("AWS_DEFAULT_REGION", "us-east-1").strip() or "us-east-1",
        groq_api_key=os.getenv("GROQ_API_KEY", "").strip(),
        groq_model=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b").strip() or "openai/gpt-oss-120b",
        langfuse_host=os.getenv("LANGFUSE_HOST", "https://cloud.langfuse.com").strip() or "https://cloud.langfuse.com",
        langfuse_public_key=os.getenv("LANGFUSE_PUBLIC_KEY", "").strip(),
        langfuse_secret_key=os.getenv("LANGFUSE_SECRET_KEY", "").strip(),
        db_path=db_path,
        runtime_jsonl_path=runtime_jsonl,
        aws_session_token=None if local else os.getenv("AWS_SESSION_TOKEN", "").strip() or None,
        cloudtrail_hours=max(1, min(2160, int(os.getenv("RADAR_CLOUDTRAIL_HOURS", "24")))),
    )
