#!/usr/bin/env bash
# Verifies the local toolchain: ./scripts/check_tools.sh
set -u
ok=1
need() { if command -v "$1" >/dev/null 2>&1; then printf "ok   %-8s %s\n" "$1" "$($1 --version 2>&1 | head -1)"; else printf "MISS %-8s %s\n" "$1" "$2"; ok=0; fi; }
need git    "xcode-select --install"
need docker "install Docker Desktop and start it"
need node   "brew install node@22"
need npm    "comes with node"
need python3 "brew install python@3.13"
need uv     "brew install uv"
need gh     "brew install gh"
docker info >/dev/null 2>&1 && echo "ok   docker daemon running" || { echo "MISS docker daemon not running"; ok=0; }
[ -f .env ] && echo "ok   .env present" || echo "note .env missing: cp .env.example .env and add your Fireworks key"
[ $ok -eq 1 ] && echo "All good." || { echo "Fix the MISS lines above."; exit 1; }
