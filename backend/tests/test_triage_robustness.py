"""Unparseable model replies are retried and never silently rated 'unlikely'; one flaw seen on
several lines is triaged once. Nexus is faked, so no credits are used."""
import json

import httpx

from proofpatch.cli import render
from proofpatch.config import Settings
from proofpatch.mapper import group_paths, map_sources
from proofpatch.nexus import Nexus
from proofpatch.triage import parse_verdict, triage

EVALS = {"a.js": b"""
const app = require('express')();
app.post('/c', (req, res) => {
  const a = eval(req.body.a);
  const b = eval(req.body.b);
  const c = eval(req.body.c);
  res.json({ a, b, c });
});
"""}
GOOD = '{"exploitable": true, "vuln_type": "eval injection", "score": 9, "reason": "r"}'


def nexus(tmp_path, replies):
    """Fake Nexus returning `replies` in order as (content, finish_reason)."""
    it = iter(replies)

    def handler(req):
        content, fin = next(it)
        return httpx.Response(200, json={"model": "m", "choices": [
            {"message": {"content": content}, "finish_reason": fin}]})
    s = Settings("k", "https://x.test/v1", "auto", 200, tmp_path)
    return Nexus(s, log_path=tmp_path / "r.jsonl", transport=httpx.MockTransport(handler))


def test_same_flaw_on_several_lines_is_grouped_and_triaged_once(tmp_path):
    paths = map_sources(EVALS)
    assert len(paths) == 3
    groups = group_paths(paths)
    assert len(groups) == 1 and groups[0].lines == [4, 5, 6]
    out = triage(paths, nexus(tmp_path, [(GOOD, "stop")]))
    assert len(out) == 1 and out[0]["path"]["lines"] == [4, 5, 6]
    assert "a.js:4,5,6" in render({"files": 1, "truncated": False, "candidates": 3, "triaged": 1,
                                   "findings": out, "run_dir": "x"})


def test_different_calls_are_not_grouped():
    code = b"""const app = require('express')();
    app.post('/c', (req, res) => { eval(req.body.a); db.prepare('x' + req.body.b).all(); });"""
    assert len(group_paths(map_sources({"a.js": code}))) == 2


def test_unparseable_reply_is_retried_once_and_recovers(tmp_path):
    nx = nexus(tmp_path, [("Let me think about this...", "length"), (GOOD, "stop")])
    out = triage(map_sources(EVALS), nx)
    assert out[0]["parsed"] and out[0]["retried"] and out[0]["exploitable"]
    log = [json.loads(l) for l in (tmp_path / "r.jsonl").read_text().splitlines()]
    assert [r["step"] for r in log] == ["triage", "triage_retry"]
    assert log[0]["finish_reason"] == "length" and "think" in log[0]["reply_preview"]


def test_still_unparseable_is_unscored_not_unlikely_and_ranks_below_scored(tmp_path):
    code = b"""const app = require('express')();
    app.post('/a', (req, res) => { eval(req.body.a); });
    app.post('/b', (req, res) => { res.sendFile(req.query.f); });"""
    replies = [("nope", "length"), ("still nope", "length"),
               ('{"exploitable": false, "score": 1, "reason": "safe"}', "stop")]
    out = triage(map_sources({"a.js": code}), nexus(tmp_path, replies))
    assert [r["parsed"] for r in out] == [True, False]  # scored 'unlikely' first, unscored last
    text = render({"files": 1, "truncated": False, "candidates": 2, "triaged": 2,
                   "findings": out, "run_dir": "x"})
    assert "[unscored]" in text and "UNSCORED" in text


def test_parse_verdict_accepts_key_variants_and_truncated_json():
    v = parse_verdict('{"exploitability": "likely", "vuln_type": "NoSQLi", "score": 8, "reason": "x"}')
    assert v["parsed"] and v["exploitable"] and v["score"] == 8 and not v["inferred"]
    cut = parse_verdict('{"exploitable": true, "vuln_type": "SSJS injection (eval)", "score": 9, "reason": "req.body fields are pas')
    assert cut["parsed"] and cut["exploitable"] and cut["score"] == 9
    assert cut["vuln_type"] == "SSJS injection (eval)"


def test_parse_verdict_infers_from_score_alone_and_flags_it():
    hi, lo = parse_verdict('{"score": 9}'), parse_verdict('{"score": 5}')
    assert hi["parsed"] and hi["inferred"] and hi["exploitable"]
    assert lo["parsed"] and lo["inferred"] and not lo["exploitable"]
    assert not parse_verdict("")["parsed"] and not parse_verdict("no verdict here")["parsed"]
    assert parse_verdict('{"exploitable": true, "score": "high"}')["score"] == 0


def test_reasoning_effort_is_sent_and_logged(tmp_path):
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        return httpx.Response(200, json={"model": "m", "choices": [
            {"message": {"content": GOOD}, "finish_reason": "stop"}]})
    s = Settings("k", "https://x.test/v1", "auto", 200, tmp_path)
    nx = Nexus(s, log_path=tmp_path / "r.jsonl", transport=httpx.MockTransport(handler))
    triage(map_sources(EVALS), nx)
    assert seen[0]["reasoning_effort"] == "low"
    assert json.loads((tmp_path / "r.jsonl").read_text().splitlines()[0])["reasoning_effort"] == "low"


def test_dao_path_prompt_excludes_unrelated_risky_calls_in_the_handler():
    files = {
        "r.js": b"""const app = require('express')();
const { Dao } = require('./dao');
function H() {
  const dao = new Dao();
  this.save = (req, res) => {
    const n = eval(req.body.n);
    dao.update(req.session.uid, req.body.name, (err, row) => { eval(row.x); res.json(row); });
  };
}
const h = new H();
app.post('/save', h.save);
""",
        "dao.js": b"""function Dao() { this.update = (uid, name, cb) => { col.update({ _id: uid }, { $set: { name } }, cb); }; }
module.exports = { Dao };
""",
    }
    paths = map_sources(files)
    dao = [p for p in paths if p.via == "dao.update"]
    assert dao, [(p.via, p.sink.call) for p in paths]
    snip = dao[0].snippet
    assert "dao.update(req.session.uid, req.body.name, <callback>)" in snip
    assert "col.update" in snip and "eval(" not in snip
    assert any(p.sink.kind == "eval" and not p.via for p in paths)  # the eval still has its own path


def test_dao_call_in_handler_is_not_reported_twice():
    files = {
        "r.js": b"""const app = require('express')();
const H = require('./h');
const h = new H();
app.post('/memo', h.add);
""",
        "h.js": b"""const { MemoDAO } = require('./dao');
function H() {
  const memosDAO = new MemoDAO();
  this.add = (req, res) => { memosDAO.insert(req.body.memo, (e, r) => res.json(r)); };
}
module.exports = H;
""",
        "dao.js": b"""function MemoDAO() { this.insert = (m, cb) => { col.insert({ m }, cb); }; }
module.exports = { MemoDAO };
""",
    }
    paths = map_sources(files)
    assert [(p.via, p.sink.call, p.sink.file) for p in paths] == [("memosDAO.insert", "col.insert", "dao.js")]


def test_each_finding_is_reported_as_it_is_scored(tmp_path):
    seen = []
    paths = map_sources(EVALS)
    out = triage(paths, nexus(tmp_path, [(GOOD, "stop")] * 5), on_scored=lambda f, n, total: seen.append((f, n, total)))
    assert [n for _, n, _ in seen] == list(range(1, len(out) + 1))
    assert {t for *_, t in seen} == {len(out)}
    assert sorted(f["path"]["id"] for f, *_ in seen) == sorted(f["path"]["id"] for f in out)
