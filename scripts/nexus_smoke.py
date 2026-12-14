"""Sends one prompt to model="auto" and prints which model answered.
Setup check for Monday night only; not part of the pipeline.
Run: cd backend && uv run python ../scripts/nexus_smoke.py
"""
import os
import sys

import httpx
from dotenv import load_dotenv

load_dotenv()
key = os.environ.get("FIREWORKS_API_KEY")
if not key:
    sys.exit("FIREWORKS_API_KEY is empty. Copy .env.example to .env and fill it in.")

base = os.environ.get("FIREWORKS_BASE_URL", "https://api.fireworks.ai/inference/v1")
r = httpx.post(
    f"{base}/chat/completions",
    headers={"Authorization": f"Bearer {key}"},
    json={"model": os.environ.get("NEXUS_MODEL", "auto"),
          "messages": [{"role": "user", "content": "Reply with the single word: ready"}]},
    timeout=60,
)
r.raise_for_status()
data = r.json()
print("served by:", data.get("model"))
print("reply:", data["choices"][0]["message"]["content"])
