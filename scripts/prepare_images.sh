#!/usr/bin/env bash
# Pre-pull and pre-build every image while your internet is good,
# so a demo run needs only the Nexus calls online.
set -euo pipefail
cd "$(dirname "$0")/.."
docker pull node:22-slim
docker pull python:3.12-slim
docker pull php:8.3-cli
docker pull composer:2
docker pull golang:1.22-bookworm
docker build -t proofpatch/vuln-express:latest targets/vuln-express
docker build -t proofpatch/vuln-nest:latest targets/vuln-nest
docker build -t proofpatch/vuln-fastify:latest targets/vuln-fastify
docker build -t proofpatch/vuln-hono:latest targets/vuln-hono
docker build -t proofpatch/vuln-go-nethttp:latest targets/vuln-go-nethttp
docker build -t proofpatch/vuln-go-gin:latest targets/vuln-go-gin
docker build -t proofpatch/vuln-fastapi:latest targets/vuln-fastapi
docker build -t proofpatch/vuln-flask:latest targets/vuln-flask
docker build -t proofpatch/vuln-next:latest targets/vuln-next
docker build -t proofpatch/vuln-remix:latest targets/vuln-remix
docker build -t proofpatch/vuln-sveltekit:latest targets/vuln-sveltekit
docker build -t proofpatch/vuln-nuxt:latest targets/vuln-nuxt
docker build -t proofpatch/vuln-django:latest targets/vuln-django
docker build -t proofpatch/vuln-laravel:latest targets/vuln-laravel
echo "Images ready:"
docker images | grep -E 'proofpatch|node|python' || true
