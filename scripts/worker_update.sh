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
