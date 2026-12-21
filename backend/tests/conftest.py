"""Test-wide defaults: the backend suite never touches the network.

``OSV_OFFLINE=1`` turns off the dependency scan's live OSV lookup; tests that exercise it inject a
``fetch`` function instead (an injected fetch is always used, offline or not).
"""
import pytest


@pytest.fixture(autouse=True)
def _osv_offline(monkeypatch):
    monkeypatch.setenv("OSV_OFFLINE", "1")
