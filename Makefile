.PHONY: check images smoke setup nexus
check:   ; ./scripts/check_tools.sh
images:  ; ./scripts/prepare_images.sh
smoke:   ; ./scripts/smoke_target.sh
setup:   ; cd backend && uv sync
nexus:   ; cd backend && uv run python ../scripts/nexus_smoke.py
