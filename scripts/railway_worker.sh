#!/usr/bin/env bash
# (Re)start the public worker inside its Railway sandbox. Run from anywhere in the sandbox:
#   bash /root/proofpatch/scripts/railway_worker.sh
#
# Settings that are not in the sandbox's variables live in files, so a restart keeps them:
#   /root/.railway_token     a Railway project token for this project's environment. With it, any
#                            public repo is proven on a throwaway sandbox (REMOTE_SANDBOX=1);
#                            without it, only the prepared examples run.
#   /root/.frontend_origin   the page's address, e.g. https://proofpatch.up.railway.app
# The project and environment ids come from the token's own scope, passed explicitly below.
set -euo pipefail
cd "$(dirname "$0")/../backend"

PROJECT=${REMOTE_SANDBOX_PROJECT:-abb66e76-5e9d-41cf-9e3a-fe6d38ecaf9a}
ENVIRONMENT=${REMOTE_SANDBOX_ENVIRONMENT:-49eacac8-1254-4abb-b9e6-2f16157f39fa}

pkill -f "uvicorn proofpatch.server:app" || true
sleep 1

if [ -s /root/.railway_token ]; then
  export RAILWAY_TOKEN="$(cat /root/.railway_token)" REMOTE_SANDBOX=1
  export REMOTE_SANDBOX_PROJECT="$PROJECT" REMOTE_SANDBOX_ENVIRONMENT="$ENVIRONMENT"
else
  export REMOTE_SANDBOX=0
fi
if [ -s /root/.frontend_origin ]; then
  export FRONTEND_ORIGIN="$(cat /root/.frontend_origin)"
fi

# Railway's proxy terminates HTTPS and passes the visitor's address in X-Forwarded-For.
setsid nohup uv run uvicorn proofpatch.server:app --host 0.0.0.0 --port 8000 \
  --proxy-headers --forwarded-allow-ips "*" > /root/worker.log 2>&1 &

for _ in $(seq 1 30); do
  curl -fs 127.0.0.1:8000/health >/dev/null 2>&1 && break
  sleep 1
done
echo "worker: $(curl -s 127.0.0.1:8000/health | grep -o '"remote_sandbox":[a-z]*')"
