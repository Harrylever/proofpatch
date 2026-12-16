#!/usr/bin/env bash
# Update the public worker inside its Railway sandbox after a merge to main:
#   1. bring the checkout at /root/proofpatch to origin/main (re-clone it if it is missing or not a git repo)
#   2. rebuild the prepared target images and check they build offline (scripts/public_prepare.sh)
#   3. restart the worker (scripts/railway_worker.sh)
# Safe to run again: every step is idempotent. The checkout is a deploy copy, so local edits
# there are discarded by the reset.
set -euo pipefail

REPO=${PROOFPATCH_REPO:-/root/proofpatch}
REMOTE=${PROOFPATCH_REMOTE:-https://github.com/Harrylever/proofpatch.git}
DRAIN_FILE=${DRAIN_FILE:-/root/.draining}

# Drain first: the worker keeps answering and a run in progress is left alone, but it refuses new
# runs while its checkout changes and the images rebuild. The flag is removed when this script
# exits, however it ends (the workflow sets it even earlier, before its own bootstrap reset).
echo "deploy $(date -u '+%Y-%m-%dT%H:%M:%SZ')" > "$DRAIN_FILE" 2>/dev/null || true
trap 'rm -f "$DRAIN_FILE"' EXIT

if [ ! -d "$REPO/.git" ]; then
  echo "== no checkout at $REPO: cloning $REMOTE"
  mkdir -p "$(dirname "$REPO")"
  git clone --quiet --branch main "$REMOTE" "$REPO"
fi
echo "== updating $REPO to origin/main"
git -C "$REPO" fetch --quiet origin main
git -C "$REPO" reset --hard --quiet origin/main
git -C "$REPO" log --oneline -1

cd "$REPO"
echo "== preparing target images"
./scripts/public_prepare.sh
echo "== restarting the worker"
bash "$REPO/scripts/railway_worker.sh"
