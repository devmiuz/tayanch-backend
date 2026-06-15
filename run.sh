#!/usr/bin/env bash
# Dev runner: create venv (first run), install deps, start the API with reload.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

# API on http://localhost:8000  (Swagger UI at /docs)
exec uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
