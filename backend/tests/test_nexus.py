"""Offline tests for the Nexus client's retry: one retry on timeouts, dropped connections, 429 and 5xx,
and every failed call is logged (a run once died after triage with no trace of why)."""
import json

import httpx
import pytest

from proofpatch.config import Settings
from proofpatch.nexus import Nexus, NexusError

OK = {"model": "m1", "choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}]}


def client(tmp_path, script):
    script = list(script)

    def handler(req):
        step = script.pop(0)
        if isinstance(step, Exception):
            raise step
        return httpx.Response(step, json=OK if step == 200 else {"error": "x"})
    return Nexus(Settings("k", "https://x.test/v1", "auto", 200, tmp_path), log_path=tmp_path / "r.jsonl",
                 transport=httpx.MockTransport(handler))


def rows(tmp_path):
    return [json.loads(line) for line in (tmp_path / "r.jsonl").read_text().splitlines()]


@pytest.mark.parametrize("first", [httpx.ReadTimeout("slow"), httpx.ConnectError("down"), 429, 503])
def test_retries_once_then_succeeds(tmp_path, first):
    assert client(tmp_path, [first, 200]).chat("exploit", "s", "u") == "hi"
    log = rows(tmp_path)
    assert "error" in log[0] and log[1]["model"] == "m1"


def test_two_timeouts_raise_and_are_logged(tmp_path):
    with pytest.raises(NexusError, match="ReadTimeout after retry"):
        client(tmp_path, [httpx.ReadTimeout("slow"), httpx.ReadTimeout("slow")]).chat("exploit", "s", "u")
    assert [r["attempt"] for r in rows(tmp_path)] == [1, 2]


def test_client_errors_are_not_retried(tmp_path):
    with pytest.raises(NexusError, match="HTTP 400"):
        client(tmp_path, [400]).chat("triage", "s", "u")
    assert len(rows(tmp_path)) == 1
