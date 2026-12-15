"""Thin Fireworks Nexus Auto client. Every call appends one line to routing.jsonl
with the model the response says served it."""
import hashlib
import json
import time
from pathlib import Path

import httpx

from .config import Settings


class NexusError(RuntimeError):
    pass


class Nexus:
    def __init__(self, settings: Settings, log_path: Path | None = None,
                 transport: httpx.BaseTransport | None = None):
        if not settings.api_key and transport is None:
            raise NexusError("FIREWORKS_API_KEY is empty (see .env.example)")
        self.s = settings
        self.log_path = log_path
        self.client = httpx.Client(
            base_url=settings.base_url, timeout=90, transport=transport,
            headers={"Authorization": f"Bearer {settings.api_key}"},
        )

    def chat(self, step: str, system: str, user: str, max_tokens: int = 600,
             reasoning_effort: str | None = None) -> str:
        body = {
            "model": self.s.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": max_tokens,
            "temperature": 0,
        }
        if reasoning_effort:  # low | medium | high; keeps reasoning models from spending the whole budget thinking
            body["reasoning_effort"] = reasoning_effort
        t0 = time.time()
        r = self.client.post("/chat/completions", json=body)
        if r.status_code >= 400:
            raise NexusError(f"{step}: HTTP {r.status_code}: {r.text[:200]}")
        data = r.json()
        choice = data["choices"][0]
        text = choice["message"].get("content") or ""
        self._log({
            "step": step,
            "model": data.get("model"),
            "finish_reason": choice.get("finish_reason"),
            "reasoning_effort": reasoning_effort,
            "reply_preview": text[:300],
            "latency_s": round(time.time() - t0, 2),
            "usage": data.get("usage"),
            "prompt_sha": hashlib.sha256((system + user).encode()).hexdigest()[:12],
        })
        return text

    def _log(self, row: dict) -> None:
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a") as f:
                f.write(json.dumps(row) + "\n")
