"""A sandbox build failure: it is a proof-stage error, and the steps that never ran say why."""
from proofpatch import pipeline
from proofpatch.ingest import IngestResult
from proofpatch.sandbox import SandboxError


def test_build_failure_is_reported_on_verify_and_skips_the_steps_that_never_ran(tmp_path, monkeypatch):
    class FailingSandbox:
        def __init__(self, *a, **k): ...
        def __enter__(self): raise SandboxError("image build failed: COPY failed: ...")
        def __exit__(self, *a): ...

    monkeypatch.setattr(pipeline, "Sandbox", FailingSandbox)
    ing = IngestResult(root=tmp_path, files=["app.js"], truncated=False)
    (tmp_path / "app.js").write_text("app.get('/x', (req,res)=>res.sendFile(req.query.f));")
    events = []
    finding = {"parsed": True, "exploitable": True, "path": {"id": "P1", "file": "app.js", "route": "/x",
               "method": "GET", "handler_line": 1, "sources": [], "via": "",
               "sink": {"kind": "path", "call": "res.sendFile", "line": 1, "dynamic": True, "file": ""}}}
    out = pipeline.run_exploits([finding], ing, object(), tmp_path / "run", 1, patch=True,
                                emit=lambda *a, **k: events.append(k))
    assert out["error"].startswith("SandboxError")
    steps = {e["step"]: e for e in events if "step" in e}
    assert steps["verify"]["status"] == "error"        # the sandbox is the proof stage, not exploit writing
    assert steps["patch"]["status"] == "skipped"
    assert steps["patch"]["reason"] == "sandbox build failed"
    assert steps["exploit"]["status"] == "skipped"     # it never planned anything
    assert steps["exploit"]["reason"] == "sandbox build failed"
