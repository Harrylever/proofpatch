.PHONY: check images smoke setup nexus worker web cli cli-test
check:   ; ./scripts/check_tools.sh
images:  ; ./scripts/prepare_images.sh
smoke:   ; ./scripts/smoke_target.sh
setup:   ; cd backend && uv sync
nexus:   ; cd backend && uv run python ../scripts/nexus_smoke.py
worker:  ; cd backend && uv run uvicorn proofpatch.server:app --port 8000
web:     ; cd frontend && bun dev
cli:      ; cd cli && cargo build --release
cli-test: ; cd cli && cargo test && node --test tests/npm-shim.mjs
.PHONY: nodegoat-prepare nodegoat-up nodegoat-smoke nodegoat-down
nodegoat-prepare: ; ./scripts/nodegoat.sh prepare
nodegoat-up:      ; ./scripts/nodegoat.sh up
nodegoat-smoke:   ; ./scripts/nodegoat.sh smoke
nodegoat-down:    ; ./scripts/nodegoat.sh down
