#!/usr/bin/env bash
# Prepare the public worker's sandbox targets. Run once on the server, with internet, before
# starting the worker with PUBLIC_MODE=1 (and again after changing a target).
#
#   1. NodeGoat is cloned at its pinned commit (scripts/nodegoat.sh prepare).
#   2. Base images are pulled: node:22-slim (demo app and probe), node:12-alpine (NodeGoat), mongo:4.4,
#      python:3.12-slim (FastAPI and Flask demo apps).
#   3. Each target's own Dockerfile is built once, here, and tagged proofpatch/cache:<key>.
#      That image holds the app and its installed dependencies.
#   4. Each is rebuilt the way the public worker builds it: FROM the cached image, COPY the source
#      in, with no network and no RUN step. If that works, no public run will download anything
#      or run any step of the repo's Dockerfile.
#
# Keep the proofpatch/cache:* images. Keys, work dirs and users match backend/proofpatch/targets.py.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== NodeGoat at its pinned commit"
./scripts/nodegoat.sh prepare

echo "== base images"
for img in node:22-slim node:12-alpine mongo:4.4 python:3.12-slim php:8.3-cli composer:2 golang:1.22-bookworm; do docker pull -q "$img" >/dev/null; done

echo "== target images (each built once, with network)"
docker build -q -t proofpatch/cache:vuln-express targets/vuln-express >/dev/null
docker build -q -t proofpatch/cache:vuln-nest targets/vuln-nest >/dev/null
docker build -q -t proofpatch/cache:vuln-fastify targets/vuln-fastify >/dev/null
docker build -q -t proofpatch/cache:vuln-hono targets/vuln-hono >/dev/null
docker build -q -t proofpatch/cache:nodegoat workdir/nodegoat >/dev/null
docker build -q -t proofpatch/cache:vuln-go-nethttp targets/vuln-go-nethttp >/dev/null
docker build -q -t proofpatch/cache:vuln-go-gin targets/vuln-go-gin >/dev/null
docker build -q -t proofpatch/cache:vuln-fastapi targets/vuln-fastapi >/dev/null
docker build -q -t proofpatch/cache:vuln-flask targets/vuln-flask >/dev/null
docker build -q -t proofpatch/cache:vuln-next targets/vuln-next >/dev/null
docker build -q -t proofpatch/cache:vuln-remix targets/vuln-remix >/dev/null
docker build -q -t proofpatch/cache:vuln-sveltekit targets/vuln-sveltekit >/dev/null
docker build -q -t proofpatch/cache:vuln-nuxt targets/vuln-nuxt >/dev/null
docker build -q -t proofpatch/cache:vuln-django targets/vuln-django >/dev/null
docker build -q -t proofpatch/cache:vuln-laravel targets/vuln-laravel >/dev/null
docker build -q -t proofpatch/cache:vuln-chain targets/vuln-chain >/dev/null

check() {  # key, source dir, work dir, owner: build exactly like the public worker does
  local df; df=$(mktemp)
  printf 'FROM proofpatch/cache:%s\nCOPY --chown=%s . %s\nUSER %s\n' "$1" "$4" "$3" "${4%%:*}" >"$df"
  docker build -q --network none -f "$df" -t "proofpatch/check:$1" "$2" >/dev/null
  docker rmi -f "proofpatch/check:$1" >/dev/null
  rm -f "$df"
  echo "   $1: builds offline"
}
echo "== offline build check"
check vuln-express targets/vuln-express /app node:node
check vuln-nest targets/vuln-nest /app node:node
check vuln-fastify targets/vuln-fastify /app node:node
check vuln-hono targets/vuln-hono /app node:node
check nodegoat workdir/nodegoat /home/node/app node:node
check vuln-go-nethttp targets/vuln-go-nethttp /app 65534:65534
check vuln-go-gin targets/vuln-go-gin /app 65534:65534
check vuln-fastapi targets/vuln-fastapi /app 65534:65534
check vuln-flask targets/vuln-flask /app 65534:65534
check vuln-next targets/vuln-next /app node:node
check vuln-remix targets/vuln-remix /app node:node
check vuln-sveltekit targets/vuln-sveltekit /app node:node
check vuln-nuxt targets/vuln-nuxt /app node:node
check vuln-django targets/vuln-django /app 65534:65534
check vuln-laravel targets/vuln-laravel /app 65534:65534
check vuln-chain targets/vuln-chain /app node:node

echo "Ready."
