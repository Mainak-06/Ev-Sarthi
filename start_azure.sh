#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env from .env.example — remember to fill SMTP_APP_PASSWORD & GEMINI_API_KEY."
fi
python3 -m pip install -r requirements.txt
PORT_VAL=$(grep -E '^PORT=' .env | cut -d= -f2 || echo "8001")
exec uvicorn server:app --host 0.0.0.0 --port "${PORT_VAL:-8001}"
