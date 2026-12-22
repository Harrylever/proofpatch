"""Proof receipts: built from saved runs, checked offline, and refused when anything was changed."""
import io
import json
import os
import shutil
import subprocess
import zipfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from proofpatch import cli, ingest as ingest_mod, receipt
from proofpatch.config import REPO_ROOT, Settings
from proofpatch.ingest import IngestError, commit_of, ingest
from proofpatch.mapper import map_repo
from proofpatch.sandbox import copy_source
from proofpatch.server import create_app

GALLERY = REPO_ROOT / "gallery"
RUNS = sorted(p.parent.name for p in GALLERY.glob("*/result.json"))
RUN = "20261221-165034-3356"  # Go Gin, SQL injection on POST /login
KEY = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
PUB = KEY.public_key()


def files_of(bundle):
    with zipfile.ZipFile(io.BytesIO(bundle)) as z:
        return {n: z.read(n) for n in z.namelist()}


def zipped(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, b in files.items():
            z.writestr(n, b)
    return buf.getvalue()


def edited_run(tmp_path, change):
    d = tmp_path / RUN
    shutil.copytree(GALLERY / RUN, d)
    r = json.loads((d / "result.json").read_text())
    change(r)
    (d / "result.json").write_text(json.dumps(r))
    return d


@pytest.mark.parametrize("run_id", RUNS)
def test_every_marker_proven_gallery_run_gives_a_receipt_that_verifies(run_id):
    result = json.loads((GALLERY / run_id / "result.json").read_text())
    if (result["exploit"]["proven"] or {}).get("proof") != "marker":  # judged, or proven only as a chain
        with pytest.raises(receipt.ReceiptError):
            receipt.build(run_id, GALLERY / run_id, KEY)
        return
    bundle = receipt.build(run_id, GALLERY / run_id, KEY)
    assert bundle == receipt.build(run_id, GALLERY / run_id, KEY)
    r = receipt.verify(bundle, [PUB])
    assert r["verdict"]["fixed"] and r["target"]["commit"] is None
    f = files_of(bundle)
    assert f["patch.diff"].decode() == result["exploit"]["patch"]["diff"]
    phases = {e["_phase"] for e in json.loads(f["exploit.har"])["log"]["entries"]}
    assert phases == {"before the patch", "after the patch", "normal use after the patch"}
    assert receipt.render(r).startswith("VALID")


def test_har_holds_the_request_as_sent_and_both_responses():
    har = json.loads(files_of(receipt.build(RUN, GALLERY / RUN, KEY))["exploit.har"])
    before, after = har["log"]["entries"][:2]
    assert before["request"]["url"].startswith("http://target:") and before["request"]["url"].endswith("/login")
    assert json.loads(before["request"]["postData"]["text"])["username"].startswith("' UNION")
    assert (before["response"]["status"], after["response"]["status"]) == (200, 401)
    assert "pp437920" in before["response"]["content"]["text"]
    assert "pp437920" not in after["response"]["content"]["text"]


def test_har_encodes_forms_and_marks_shortened_bodies():
    req = receipt._request({"method": "POST", "path": "/x?a=1", "form": True, "body": {"q": "a b", "n": 2}}, "http://t")
    assert req["postData"] == {"mimeType": "application/x-www-form-urlencoded", "text": "q=a+b&n=2"}
    assert req["queryString"] == [{"name": "a", "value": "1"}]
    content = receipt._response({"status": 200, "body": "x" * 2000, "body_length": 9000})["content"]
    assert content["size"] == 9000 and "truncated" in content["comment"]
    assert receipt._response({"error": "timed out"})["status"] == 0


def test_form_values_serialize_exactly_as_urlsearchparams_does():
    body = {"q": ["admin", "user"], "o": {"x": 1}, "n": None, "b": True, "f": 1.0, "e": 1e-7,
            "z": -0.0, "sym": "~*!'()", "nest": [None, ["a", "b"]], "space": "a b", "u": "é"}
    req = receipt._request({"method": "POST", "path": "/x", "form": True, "body": body}, "http://t")
    assert req["postData"]["text"] == ("q=admin%2Cuser&o=%5Bobject+Object%5D&n=null&b=true&f=1&e=1e-7&z=0"
                                       "&sym=%7E*%21%27%28%29&nest=%2Ca%2Cb&space=a+b&u=%C3%A9")
    assert [receipt._js_number(n) for n in (1e-6, 1e-7, 1e20, 1e21, 1.23e-7, 123456789012345680000, 100.0)] == [
        "0.000001", "1e-7", "100000000000000000000", "1e+21", "1.23e-7", "123456789012345680000", "100"]
    pairs = [["q", "admin"], ["q", "user"], ["v", ["a", "b"]], ["o", {"x": 1}], ["n", None]]
    req = receipt._request({"method": "POST", "path": "/x", "form": True, "body": pairs}, "http://t")
    assert req["postData"] == {"mimeType": "application/x-www-form-urlencoded",
                               "text": "q=admin&q=user&v=a%2Cb&o=%5Bobject+Object%5D&n=null"}
    req = receipt._request({"method": "POST", "path": "/x", "form": False, "body": pairs}, "http://t")
    assert req["postData"] == {"mimeType": "application/json", "text": json.dumps(pairs, separators=(",", ":"))}


@pytest.mark.parametrize("name", ["receipt.json", "exploit.har", "patch.diff"])
def test_a_changed_file_fails(name):
    f = files_of(receipt.build(RUN, GALLERY / RUN, KEY))
    f[name] = f[name].replace(b"a", b"b", 1)
    with pytest.raises(receipt.ReceiptError, match="changed"):
        receipt.verify(zipped(f), [PUB])


def test_added_removed_and_unreadable_bundles_fail():
    f = files_of(receipt.build(RUN, GALLERY / RUN, KEY))
    with pytest.raises(receipt.ReceiptError, match="added"):
        receipt.verify(zipped(f | {"note.txt": b"hi"}), [PUB])
    with pytest.raises(receipt.ReceiptError, match="removed"):
        receipt.verify(zipped({k: v for k, v in f.items() if k != "patch.diff"}), [PUB])
    with pytest.raises(receipt.ReceiptError, match="receipt.sig"):
        receipt.verify(zipped({k: v for k, v in f.items() if k != "receipt.sig"}), [PUB])
    for junk in (b"", b"not a zip", zipped(f | {"receipt.sig": b"[]"})):
        with pytest.raises(receipt.ReceiptError):
            receipt.verify(junk, [PUB])


def test_another_key_cannot_pass_as_ours():
    other = Ed25519PrivateKey.generate()
    f = files_of(receipt.build(RUN, GALLERY / RUN, other))
    with pytest.raises(receipt.ReceiptError, match="not trusted"):
        receipt.verify(zipped(f), [PUB])
    sig = json.loads(f["receipt.sig"]) | {"key_id": receipt.key_id(PUB)}  # claims to be our key
    with pytest.raises(receipt.ReceiptError, match="signature"):
        receipt.verify(zipped(f | {"receipt.sig": json.dumps(sig).encode()}), [PUB])
    with pytest.raises(receipt.ReceiptError, match="no public key"):
        receipt.verify(zipped(f), [])


def test_a_judged_or_missing_proof_is_never_signed(tmp_path):
    d = edited_run(tmp_path / "a", lambda r: r["exploit"]["proven"].update(proof="judged"))
    with pytest.raises(receipt.ReceiptError):
        receipt.build(RUN, d, KEY)
    d = edited_run(tmp_path / "b", lambda r: r["exploit"].update(proven=None))
    with pytest.raises(receipt.ReceiptError):
        receipt.build(RUN, d, KEY)


def test_a_failed_fix_is_not_claimed(tmp_path):
    d = edited_run(tmp_path, lambda r: r["exploit"]["patch"].update(fixed=False))
    bundle = receipt.build(RUN, d, KEY)
    r = receipt.verify(bundle, [PUB])
    assert not r["verdict"]["fixed"] and not r["verdict"]["root_cause_verified"]
    assert "patch.diff" not in files_of(bundle)
    assert "no fix in this receipt" in receipt.render(r)


# commit -----------------------------------------------------------------------------------------
def git_env(**extra):
    """The test's own Git commands must ignore GIT_* left in the environment, like ingest does."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(extra)
    return env


def git(d, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                           "-C", str(d), *args], check=True, capture_output=True, text=True,
                          env=git_env()).stdout.strip()


def test_commit_is_recorded_only_when_the_files_are_exactly_at_it(tmp_path):
    app = tmp_path / "repo" / "app"
    app.mkdir(parents=True)
    (app / "server.js").write_text("a")
    assert commit_of(app, ["server.js"]) is None  # not a repo
    git(app.parent, "init", "-q")
    git(app.parent, "add", ".")
    git(app.parent, "commit", "-qm", "x")
    assert ingest(str(app), tmp_path / "w", 10).commit == git(app, "rev-parse", "HEAD")
    (app / "new.js").write_text("b")  # scanned, but not in the commit
    assert ingest(str(app), tmp_path / "w", 10).commit is None
    (app / "new.js").unlink()
    (app / "server.js").write_text("changed")
    assert ingest(str(app), tmp_path / "w", 10).commit is None


def test_a_bare_repo_planted_in_the_scanned_folder_is_not_used(tmp_path):
    d = tmp_path / "evil"
    subprocess.run(["git", "init", "-q", "--bare", str(d)], check=True, env=git_env())
    ran = tmp_path / "ran"
    git(d, "config", "core.bare", "false")
    git(d, "config", "core.worktree", ".")
    git(d, "config", "core.fsmonitor", f"touch {ran}")
    (d / "a.js").write_text("a")
    assert commit_of(d, ["a.js"]) is None
    assert not ran.exists()


def test_commit_lookup_uses_the_resolved_head_not_a_newer_commit(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "server.js").write_text("a")
    git(root, "init", "-q")
    git(root, "add", ".")
    git(root, "commit", "-qm", "first")
    real_git = ingest_mod._git

    def moving_head(*args, **kw):
        out = real_git(*args, **kw)
        if args[1] == "rev-parse":  # a new commit lands between resolving HEAD and reading its tree
            (root / "server.js").write_text("b")
            git(root, "add", ".")
            git(root, "commit", "-qm", "second")
        return out

    monkeypatch.setattr(ingest_mod, "_git", moving_head)
    assert commit_of(root, ["server.js"]) is None


def test_mapper_uses_the_same_snapshot_as_the_commit_check(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    original = 'const express = require("express"); const app = express();\n' \
               'app.get("/original", (req, res) => { eval(req.query.x); });\n'
    (root / "app.js").write_text(original)
    (root / "package.json").write_text('{"name":"before","scripts":{"start":"node app.js"}}')
    git(root, "init", "-q")
    git(root, "add", ".")
    git(root, "commit", "-qm", "first")
    ing = ingest(str(root), tmp_path / "work", 10)
    head = git(root, "rev-parse", "HEAD")
    assert ing.commit == head
    (root / "app.js").write_text(original.replace("/original", "/changed"))
    (root / "package.json").write_text('{"name":"after"}')  # unscanned, but copied into the sandbox
    assert commit_of(root, ing.files, contents=ing.contents) == head
    assert [p.route for p in map_repo(ing.root, ing.files, contents=ing.contents)] == ["/original"]
    sandbox_src = copy_source(ing.root, tmp_path / "sandbox")
    assert (sandbox_src / "app.js").read_text() == original
    assert json.loads((sandbox_src / "package.json").read_text())["name"] == "before"
    assert not (sandbox_src / ".git").exists()


def test_subfolder_snapshot_skips_siblings_and_dangling_symlinks(tmp_path):
    repo = tmp_path / "repo"
    app, sibling = repo / "app", repo / "sibling"
    app.mkdir(parents=True)
    sibling.mkdir()
    (app / "server.js").write_text("a")
    (sibling / "unreadable-or-broken.txt").write_text("not part of this audit")
    os.symlink("missing.js", app / "dangling.js")
    os.symlink("missing.js", sibling / "broken.js")
    git(repo, "init", "-q")
    git(repo, "add", "app/server.js")
    git(repo, "commit", "-qm", "x")
    ing = ingest(str(app), tmp_path / "work", 10)
    assert ing.files == ["server.js"]
    assert ing.commit == git(repo, "rev-parse", "HEAD")
    assert not (ing.root / "dangling.js").exists()
    assert not (ing.root.parent / "sibling").exists()


def test_snapshot_refuses_to_delete_a_source_inside_its_destination(tmp_path):
    workdir = tmp_path / "work"
    root = workdir / "source" / "app"
    root.mkdir(parents=True)
    original = root / "app.js"
    original.write_text("a")
    with pytest.raises(IngestError, match="inside the snapshot destination"):
        ingest(str(root), workdir, 10)
    assert original.read_text() == "a"


def test_snapshot_refuses_a_symlink_destination(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    keep = unrelated / "keep.txt"
    keep.write_text("keep")
    (workdir / "source").symlink_to(unrelated, target_is_directory=True)
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.js").write_text("a")
    with pytest.raises(IngestError, match="must not be a symlink"):
        ingest(str(root), workdir, 10)
    assert keep.read_text() == "keep"


def test_snapshot_refuses_a_symlinked_workdir(tmp_path):
    unrelated = tmp_path / "unrelated"
    (unrelated / "source").mkdir(parents=True)
    keep = unrelated / "source" / "keep.txt"
    keep.write_text("keep")
    workdir = tmp_path / "work"
    workdir.symlink_to(unrelated, target_is_directory=True)
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.js").write_text("a")
    with pytest.raises(IngestError, match="must not be a symlink"):
        ingest(str(root), workdir, 10)
    assert keep.read_text() == "keep"


def test_snapshot_skips_directory_symlinks(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.js").write_text("a")
    (root / "loop").symlink_to(root, target_is_directory=True)
    ing = ingest(str(root), tmp_path / "work", 10)
    assert ing.files == ["app.js"]
    assert not (ing.root / "loop").exists()


def test_self_scan_excludes_all_previous_run_output(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.js").write_text("app")
    (root / "src").mkdir()
    (root / "src" / "util.js").write_text("util")
    runs = root / "runs"
    old = runs / "old" / "work" / "source" / "nested"
    old.mkdir(parents=True)
    (old / "old.js").write_text("old")
    ing = ingest(str(root), runs / "new" / "work", 200, runs_dir=runs)
    assert set(ing.files) == {"app.js", "src/util.js"}
    assert not (ing.root / "runs").exists()


def test_inherited_git_location_variables_do_not_redirect_the_commit_check(tmp_path, monkeypatch):
    app, other = tmp_path / "app", tmp_path / "other"
    for root, content in ((app, "a"), (other, "b")):
        root.mkdir()
        (root / "server.js").write_text(content)
        git(root, "init", "-q")
        git(root, "add", ".")
        git(root, "commit", "-qm", "x")
    head = git(app, "rev-parse", "HEAD")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(other))
    monkeypatch.setenv("GIT_INDEX_FILE", str(other / ".git" / "index"))
    assert commit_of(app, ["server.js"]) == head


@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
def test_modified_file_hidden_from_git_status_is_not_recorded(tmp_path, flag):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "server.js").write_text("a")
    git(root, "init", "-q")
    git(root, "add", ".")
    git(root, "commit", "-qm", "x")
    git(root, "update-index", flag, "server.js")
    (root / "server.js").write_text("changed")
    assert git(root, "status", "--porcelain") == ""  # Git itself no longer reports the edit
    assert commit_of(root, ["server.js"]) is None


def test_a_tracked_symlink_is_not_recorded(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "real.js").write_text("a")
    os.symlink("real.js", root / "link.js")
    git(root, "init", "-q")
    git(root, "add", ".")
    git(root, "commit", "-qm", "x")
    assert commit_of(root, ["link.js"]) is None
    assert commit_of(root, ["real.js"]) == git(root, "rev-parse", "HEAD")


# worker and command line ------------------------------------------------------------------------
@pytest.fixture
def client(tmp_path, monkeypatch):
    def make(key=True):
        pem = tmp_path / "key.pem"
        if key is True:
            pem.write_bytes(KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        elif key:
            pem.write_text(key)
        monkeypatch.setenv("RECEIPT_SIGNING_KEY_PATH", str(pem) if key else "")
        s = Settings("k", "https://x.test/v1", "auto", 200, tmp_path / "runs", gallery_dir=GALLERY)
        return TestClient(create_app(s, sandbox_available=lambda: False, public=True, remote_sandbox=False,
                                     guard_setup=None))
    return make


def test_download_then_verify_with_the_published_key(client, tmp_path, capsys):
    c = client()
    assert c.get("/health").json()["receipts"] is True
    r = c.get(f"/runs/{RUN}/receipt")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    assert f"proofpatch-receipt-{RUN}.zip" in r.headers["content-disposition"]
    bundle, pub = tmp_path / "r.zip", tmp_path / "pub.pem"
    bundle.write_bytes(r.content)
    pub.write_bytes(c.get("/receipts/key").content)
    assert b"PRIVATE" not in pub.read_bytes()
    assert cli.main(["verify", str(bundle), "--key", str(pub)]) == 0
    assert "VALID" in capsys.readouterr().out
    bundle.write_bytes(b"junk")
    assert cli.main(["verify", str(bundle), "--key", str(pub)]) == 1
    assert "NOT VALID" in capsys.readouterr().err
    assert c.get("/runs/20200101-000000-abcd/receipt").status_code == 404


@pytest.mark.parametrize("key", [None, "not a key"])
def test_without_a_usable_key_receipts_are_off_and_the_worker_still_starts(client, key):
    c = client(key)
    assert c.get("/health").json()["receipts"] is False
    assert c.get(f"/runs/{RUN}/receipt").status_code == 503
    assert c.get("/receipts/key").status_code == 503


def test_committed_keys_are_public_keys():
    for p in receipt.KEYS_DIR.glob("*.pem"):
        assert "PRIVATE" not in p.read_text()
    receipt.trusted_keys()
