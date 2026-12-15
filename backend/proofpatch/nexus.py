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


TIMEOUT_S = 180  # exploit calls on larger models have taken 74 s; 90 s was too tight
RETRY_STATUS = {429, 500, 502, 503, 504}


class Nexus:
    def __init__(self, settings: Settings, log_path: Path | None = None,
                 transport: httpx.BaseTransport | None = None, on_call=None):
        if not settings.api_key and transport is None:
            raise NexusError("FIREWORKS_API_KEY is empty (see .env.example)")
        self.s = settings
        self.log_path = log_path
        self.on_call = on_call  # called with each routing row, so the web page can show the model live
        self.client = httpx.Client(
            base_url=settings.base_url, timeout=TIMEOUT_S, transport=transport,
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
        r = None
        for attempt in (1, 2):  # one retry on timeouts, dropped connections, rate limits and 5xx
            try:
                r = self.client.post("/chat/completions", json=body)
            except httpx.TransportError as e:  # includes timeouts
                self._log({"step": step, "error": f"{type(e).__name__}: {e}"[:200], "attempt": attempt,
                           "latency_s": round(time.time() - t0, 2)})
                if attempt == 2:
                    raise NexusError(f"{step}: {type(e).__name__} after retry") from e
                continue
            if r.status_code in RETRY_STATUS and attempt == 1:
                self._log({"step": step, "error": f"HTTP {r.status_code}", "attempt": attempt,
                           "latency_s": round(time.time() - t0, 2)})
                continue
            break
        if r.status_code >= 400:
            self._log({"step": step, "error": f"HTTP {r.status_code}", "latency_s": round(time.time() - t0, 2)})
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
        if self.on_call:
            self.on_call(row)
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a") as f:
                f.write(json.dumps(row) + "\n")
