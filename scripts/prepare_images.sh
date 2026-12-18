#!/usr/bin/env bash
# Pre-pull and pre-build every image while your internet is good,
# so a demo run needs only the Nexus calls online.
set -euo pipefail
cd "$(dirname "$0")/.."
docker pull node:22-slim
docker pull python:3.12-slim
docker build -t proofpatch/vuln-express:latest targets/vuln-express
docker build -t proofpatch/vuln-nest:latest targets/vuln-nest
docker build -t proofpatch/vuln-fastapi:latest targets/vuln-fastapi
docker build -t proofpatch/vuln-flask:latest targets/vuln-flask
echo "Images ready:"
docker images | grep -E 'proofpatch|node|python' || true
