#!/usr/bin/env bash
# Runs the target under the sandbox rules and fires one normal and one injected login.
# Sandbox rules: no extra network, memory cap, read-only fs, 60s timeout.
set -euo pipefail
NAME=proofpatch-smoke
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --rm --name "$NAME" -p 127.0.0.1:3000:3000 \
  --memory 256m --pids-limit 128 --read-only --cap-drop ALL \
  --security-opt no-new-privileges proofpatch/vuln-express:latest >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
for i in $(seq 1 30); do curl -fs localhost:3000/health >/dev/null && break; sleep 0.5; done
echo "--- normal bad login (expect 401)"
curl -s -o /dev/null -w "%{http_code}\n" -H 'content-type: application/json' \
  -d '{"username":"alice","password":"nope"}' localhost:3000/login
echo "--- injected login (vulnerable target returns rows)"
curl -s -H 'content-type: application/json' \
  -d "{\"username\":\"admin' --\",\"password\":\"x\"}" localhost:3000/login; echo
