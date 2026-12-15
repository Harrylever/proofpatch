#!/usr/bin/env bash
# NodeGoat (OWASP's deliberately vulnerable Node.js app) in the sandbox.
#   ./scripts/nodegoat.sh prepare   clone at a pinned commit and build the image (needs internet)
#   ./scripts/nodegoat.sh up        start Mongo + NodeGoat on an internal network, seed the DB
#   ./scripts/nodegoat.sh smoke     log in as user1 from a probe container on the same network
#   ./scripts/nodegoat.sh down      remove containers and network
# Sandbox rules: internal network only (no internet, nothing published to the host), memory caps,
# read-only root filesystems with tmpfs scratch, all capabilities dropped. Mongo data is tmpfs,
# so every `up` starts from NodeGoat's own seed data.
set -euo pipefail
cd "$(dirname "$0")/.."

NG_REPO=https://github.com/OWASP/NodeGoat.git
NG_COMMIT=c5cb68a7084e4ae7dcc60e6a98768720a81841e8
NG_DIR=workdir/nodegoat
NET=pp-nodegoat
MONGO=pp-ng-mongo
APP=pp-ng-app
IMG=proofpatch/nodegoat:latest
PROBE_IMG=node:22-slim
HARDEN=(--cap-drop ALL --security-opt no-new-privileges --pids-limit 256)

probe() {  # run a node one-liner against the app from inside the network
  docker run --rm --network "$NET" --memory 128m "${HARDEN[@]}" --read-only "$PROBE_IMG" \
    node -e "$1"
}

case "${1:-}" in
  prepare)
    if [ ! -d "$NG_DIR/.git" ]; then git clone -q "$NG_REPO" "$NG_DIR"; fi
    git -C "$NG_DIR" fetch -q --depth 1 origin "$NG_COMMIT" 2>/dev/null || true
    git -C "$NG_DIR" checkout -q "$NG_COMMIT"
    docker pull -q mongo:4.4 && docker pull -q node:12-alpine && docker pull -q "$PROBE_IMG"
    docker build -q -t "$IMG" "$NG_DIR"
    ;;
  up)
    "$0" down >/dev/null 2>&1 || true
    docker network create --internal "$NET" >/dev/null
    docker run -d --name "$MONGO" --network "$NET" --network-alias mongo --memory 512m \
      "${HARDEN[@]}" --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add DAC_OVERRIDE \
      --read-only --tmpfs /data/db:uid=999,gid=999 --tmpfs /data/configdb:uid=999,gid=999 \
      --tmpfs /tmp mongo:4.4 >/dev/null
    for i in $(seq 1 60); do
      docker exec "$MONGO" mongo --quiet --eval 'db.runCommand({ping:1}).ok' 2>/dev/null | grep -q 1 && break
      sleep 1
    done
    docker run -d --name "$APP" --network "$NET" --network-alias nodegoat --memory 256m \
      "${HARDEN[@]}" --read-only --tmpfs /tmp -e MONGODB_URI=mongodb://mongo:27017/nodegoat \
      "$IMG" sh -c "node artifacts/db-reset.js && exec node server.js" >/dev/null
    for i in $(seq 1 60); do
      probe "fetch('http://nodegoat:4000/login').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" \
        >/dev/null 2>&1 && { echo "NodeGoat is up at http://nodegoat:4000 on network $NET"; exit 0; }
      sleep 1
    done
    echo "NodeGoat did not come up. Last app logs:"; docker logs --tail 30 "$APP"; exit 1
    ;;
  smoke)
    probe "
      const body = new URLSearchParams({userName: 'user1', password: 'User1_123'});
      fetch('http://nodegoat:4000/login', {method: 'POST', body, redirect: 'manual'})
        .then(r => { console.log('login as user1 ->', r.status, r.headers.get('location'));
                     process.exit(r.status === 302 && r.headers.get('location') === '/dashboard' ? 0 : 1); })
        .catch(e => { console.error(e.message); process.exit(1); });"
    ;;
  down)
    docker rm -f "$APP" "$MONGO" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    ;;
  *) sed -n '2,6p' "$0"; exit 2 ;;
esac
