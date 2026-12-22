#!/usr/bin/env bash
# (Re)start the public worker inside its Railway sandbox. Run from anywhere in the sandbox:
#   bash /root/proofpatch/scripts/railway_worker.sh
#
# Settings that are not in the sandbox's variables live in files, so a restart keeps them:
#   /root/.railway_token     a Railway project token for this project's environment. With it, any
#                            public repo is proven on a throwaway sandbox (REMOTE_SANDBOX=1);
#                            without it, only the prepared examples run.
#   /root/.frontend_origin   the page's address, e.g. https://proofpatch.up.railway.app
#   /root/.clerk_issuer      Clerk issuer URL for session verification (optional, P2)
#   /root/.clerk_secret_key  Clerk Backend API key (optional, P2; keep mode 600)
# The project and environment ids come from the token's own scope, passed explicitly below.
set -euo pipefail
cd "$(dirname "$0")/../backend"

PROJECT=${REMOTE_SANDBOX_PROJECT:-abb66e76-5e9d-41cf-9e3a-fe6d38ecaf9a}
ENVIRONMENT=${REMOTE_SANDBOX_ENVIRONMENT:-49eacac8-1254-4abb-b9e6-2f16157f39fa}

# A visitor run (up to RUN_TIMEOUT_S, 20 minutes) must not be killed mid-stream. Wait until the
# worker's /health reports no active run (busy is null) before stopping it. If a run is still
# going after WAIT_FOR_IDLE_S (default 1200 s), give up and leave the old worker running.
WAIT_FOR_IDLE_S=${WAIT_FOR_IDLE_S:-1200}
worker_busy() {
  # the id of the run in progress (or "guard" for a PR Guard check), or nothing when idle or not answering
  local h
  h=$(curl -fs --max-time 5 127.0.0.1:8000/health 2>/dev/null) || return 0
  printf '%s' "$h" | python3 -c 'import json,sys; h=json.load(sys.stdin); print("" if not h.get("busy") and not h.get("guard_busy") else (h.get("busy") or "guard"))' 2>/dev/null && return 0
  printf 'busy'
}
waited=0
while busy=$(worker_busy) && [ -n "$busy" ]; do
  if [ "$waited" -ge "$WAIT_FOR_IDLE_S" ]; then
    echo "a run ($busy) is still in progress after ${WAIT_FOR_IDLE_S}s; not restarting the worker" >&2
    exit 1
  fi
  [ "$waited" -eq 0 ] && echo "waiting for run $busy to finish before restarting (up to ${WAIT_FOR_IDLE_S}s)"
  sleep 5
  waited=$((waited + 5))
done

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
# Opening pull requests (P2) also needs the Guard App and database configured as well.
if [ -s /root/.clerk_issuer ] && [ -s /root/.clerk_secret_key ]; then
  export CLERK_ISSUER="$(tr -d '[:space:]' < /root/.clerk_issuer)"
  export CLERK_SECRET_KEY="$(cat /root/.clerk_secret_key)"
fi
# PR Guard (G2): on when the App key, webhook secret, App id and database URL are all present.
# The deploy workflow writes these files from GitHub secrets and the Railway guard-db service.
if [ -s /root/github_app.pem ] && [ -s /root/.github_webhook_secret ] && [ -s /root/.github_app_id ] \
   && [ -s /root/.database_url ]; then
  export GUARD=1
  export GITHUB_APP_PRIVATE_KEY_PATH=/root/github_app.pem
  export GITHUB_WEBHOOK_SECRET="$(cat /root/.github_webhook_secret)"
  export GITHUB_APP_ID="$(tr -d '[:space:]' < /root/.github_app_id)"
  export GITHUB_APP_SLUG="${GITHUB_APP_SLUG:-proofpatch-guard}"
  export DATABASE_URL="$(tr -d '[:space:]' < /root/.database_url)"
  if [ -s /root/.frontend_origin ]; then export SITE_URL="$(cat /root/.frontend_origin)"; fi
else
  export GUARD=0
fi
# Proof receipts: signed when the deploy workflow has written the Ed25519 signing key.
if [ -s /root/receipt_signing_key.pem ]; then
  export RECEIPT_SIGNING_KEY_PATH=/root/receipt_signing_key.pem
fi
# Docker build network policy (read by the worker, not by the throwaway sandboxes: the worker
# sends --network to whichever Docker daemon DOCKER_HOST points at). A throwaway remote sandbox
# exists to build an arbitrary repo's own Dockerfile, so the worker defaults to allow when
# REMOTE_SANDBOX=1; /root/.sandbox_build_network (written by the deploy workflow from the
# SANDBOX_BUILD_NETWORK repository variable) or an inherited SANDBOX_BUILD_NETWORK overrides it.
if [ -s /root/.sandbox_build_network ]; then
  export SANDBOX_BUILD_NETWORK="$(tr -d '[:space:]' < /root/.sandbox_build_network)"
elif [ "${REMOTE_SANDBOX:-0}" = "1" ]; then
  export SANDBOX_BUILD_NETWORK="${SANDBOX_BUILD_NETWORK:-allow}"
fi

# Railway's proxy terminates HTTPS and passes the visitor's address in X-Forwarded-For.
setsid nohup uv run uvicorn proofpatch.server:app --host 0.0.0.0 --port 8000 \
  --proxy-headers --forwarded-allow-ips "*" > /root/worker.log 2>&1 &

for _ in $(seq 1 30); do
  curl -fs 127.0.0.1:8000/health >/dev/null 2>&1 && break
  sleep 1
done
echo "worker: $(curl -s 127.0.0.1:8000/health | grep -o '"remote_sandbox":[a-z]*')"
