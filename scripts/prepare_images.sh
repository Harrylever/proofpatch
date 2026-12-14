#!/usr/bin/env bash
# Pre-pull and pre-build every image while your internet is good,
# so a demo run needs only the Nexus calls online.
set -euo pipefail
cd "$(dirname "$0")/.."
docker pull node:22-slim
docker build -t proofpatch/vuln-express:latest targets/vuln-express
echo "Images ready:"
docker images | grep -E 'proofpatch|node' || true
