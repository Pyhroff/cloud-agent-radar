"""Run live end-to-end demo: Moto AWS HTTP server (if local) + Groq OTel agents + Read-Only Crawler + Correlator."""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import get_settings
from app.crawler import CrawlUnavailable
from app.pipeline import run_full_pipeline


def _is_port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _ensure_moto_server(endpoint_url: str | None) -> subprocess.Popen[bytes] | None:
    if not endpoint_url:
        return None
    parsed = urlparse(endpoint_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 5055
    if host not in ("127.0.0.1", "localhost"):
        return None
    if _is_port_open(host, port):
        print(f"[moto] Reusing running AWS emulator at {endpoint_url}")
        return None

    print(f"[moto] Starting local Moto AWS HTTP server on {host}:{port}...")
    proc = subprocess.Popen(
        [sys.executable, "-m", "moto.server", "-H", host, "-p", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(40):
        if _is_port_open(host, port):
            print(f"[moto] Ready at {endpoint_url}")
            return proc
        time.sleep(0.25)
    proc.terminate()
    raise RuntimeError(f"Failed to start moto_server at {endpoint_url}")


def main() -> None:
    settings = get_settings()
    proc = None
    try:
        if settings.is_local_emulator:
            proc = _ensure_moto_server(settings.aws_endpoint_url)
            if not settings.groq_api_key:
                raise CrawlUnavailable("Set GROQ_API_KEY to run the live Moto demo.")
        res = run_full_pipeline(settings, provision_and_execute_live=settings.is_local_emulator)
        print("\n=== CLOUD AGENT RADAR RUN COMPLETE ===")
        print(f"AWS Mode          : {res['mode']} ({res['aws_endpoint']})")
        print(f"Bedrock Status    : {res['bedrock_status']}")
        print(f"Discovered Assets : {res['discovered_count']}")
        print(f"CloudTrail Events : {res['cloudtrail_event_count']}")
        print(f"OTel Spans        : {res['otel_span_count']}")
        print(f"Classifier Eval   : accuracy={res['eval_accuracy']} | macro_f1={res['eval_macro_f1']}")
        for warning in res["scan"]["warnings"]:
            print(f"Coverage warning  : {warning}")
        print("\n--- Unified Comparison Table ---")
        for rec in res["unified_records"]:
            ct = rec["cloudtrail_summary"]
            ot = rec["otel_summary"]
            print(
                f"{rec['workload_name']:<28} | {rec['classification']:<14} | "
                f"CT={ct['event_count']:<2} | OTel={ot['span_count']:<2} (tok={ot['input_tokens']+ot['output_tokens']:<4}) | "
                f"Parity={rec['parity_status']:<25} | Risk={rec['risk_level']} ({rec['risk_score']})"
            )
    except CrawlUnavailable as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
    except Exception as exc:
        print(f"Demo failed ({type(exc).__name__}). Check the emulator, AWS credentials, or model configuration.", file=sys.stderr)
        raise SystemExit(1) from None
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
