#!/usr/bin/env bash
# Start Cloud Agent Radar using one emulator from seed through dashboard rescans.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$ROOT/backend"
FRONTEND="$ROOT/frontend"
BACKEND_PY="$BACKEND/.venv/bin/python"

if [[ ! -x "$BACKEND_PY" ]]; then
  echo "Missing virtualenv python at $BACKEND_PY" >&2
  exit 1
fi

MOTO_PID=""
API_PID=""
UI_PID=""

cleanup() {
  for pid in "$UI_PID" "$API_PID" "$MOTO_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT INT TERM

wait_http() {
  local url="$1"
  local pid="${2:-}"
  for _ in $(seq 1 40); do
    if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
      echo "A service exited while starting at $url" >&2
      return 1
    fi
    if "$BACKEND_PY" -c "import urllib.request; urllib.request.urlopen('$url', timeout=2)" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "Service did not become ready at $url" >&2
  return 1
}

RUNTIME="$(
  cd "$BACKEND" && "$BACKEND_PY" -c "
from urllib.parse import urlsplit
from app.config import get_settings
s = get_settings()
u = urlsplit(s.aws_endpoint_url or '')
print(str(u.port or 80) if s.is_local_emulator else ('invalid' if s.aws_endpoint_url else 'aws'))
"
)"

if [[ "$RUNTIME" == "invalid" || -z "$RUNTIME" ]]; then
  echo "Check AWS_ENDPOINT_URL in .env." >&2
  exit 1
fi

if [[ "$RUNTIME" != "aws" ]]; then
  MOTO_URL="http://127.0.0.1:$RUNTIME"
  if ! "$BACKEND_PY" -c "import socket; s=socket.create_connection(('127.0.0.1', int('$RUNTIME')), 0.5); s.close()" >/dev/null 2>&1; then
    (cd "$BACKEND" && "$BACKEND_PY" -m moto.server -H 127.0.0.1 -p "$RUNTIME" >/dev/null 2>&1) &
    MOTO_PID=$!
  fi
  wait_http "$MOTO_URL" "$MOTO_PID"
fi

"$BACKEND_PY" "$BACKEND/scripts/run_live_demo.py"

(cd "$BACKEND" && "$BACKEND_PY" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 >/dev/null 2>&1) &
API_PID=$!
(cd "$FRONTEND" && node node_modules/next/dist/bin/next start --hostname 127.0.0.1 --port 3000 >/dev/null 2>&1) &
UI_PID=$!

wait_http "http://127.0.0.1:8000/api/health" "$API_PID"
wait_http "http://127.0.0.1:3000" "$UI_PID"

echo "Dashboard http://127.0.0.1:3000"
echo "API docs http://127.0.0.1:8000/docs"
read -r -p "Press Enter to stop the services started by this script"
