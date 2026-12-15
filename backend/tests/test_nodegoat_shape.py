"""The mapper must handle the NodeGoat style: named handlers in other files, constructor-style
handler classes, DAO hops, Mongo calls and $where. The fixture is written from scratch to mirror
that structure; it is not NodeGoat code."""
import json

import httpx

from proofpatch.cli import audit
from proofpatch.config import Settings
from proofpatch.mapper import map_sources, rank_paths
from proofpatch.nexus import Nexus
from proofpatch.triage import triage

FILES = {
    "app/routes/index.js": b"""
const ItemHandler = require("./items");
const CalcHandler = require("./calc");
module.exports = (app, db) => {
  const items = new ItemHandler(db);
  const calc = new CalcHandler(db);
  const isLoggedIn = (req, res, next) => next();
  app.get("/items/:uid", isLoggedIn, items.show);
  app.post("/calc", calc.run);
  app.get("/static-page", items.noInput);
};
""",
    "app/routes/items.js": b"""
const { ItemDAO } = require("../data/item-dao");
function ItemHandler(db) {
  const dao = new ItemDAO(db);
  this.show = (req, res, next) => {
    dao.search(req.params.uid, req.query.min, (e, rows) => res.json(rows));
  };
  this.noInput = (req, res) => res.send("hi");
}
module.exports = ItemHandler;
""",
    "app/routes/calc.js": b"""
function CalcHandler(db) {
  this.run = (req, res) => { const v = eval(req.body.expr); res.json({ v }); };
}
module.exports = CalcHandler;
""",
    "app/data/item-dao.js": b"""
function ItemDAO(db) {
  const col = db.collection("items");
  this.search = (uid, min, cb) => {
    const q = { $where: `this.uid == ${uid} && this.n > ${min}` };
    col.find(q).toArray(cb);
  };
  this.unrelated = (x) => cipher.update(x, "utf8", "hex");
}
module.exports = { ItemDAO };
""",
}


def test_named_handlers_and_dao_hop_resolve_across_files():
    got = {(p.route, p.sink.kind, p.sink.call, p.sink.file, p.via) for p in map_sources(FILES)}
    assert ("/calc", "eval", "eval", "app/routes/calc.js", "") in got
    assert ("/items/:uid", "nosql", "$where", "app/data/item-dao.js", "dao.search") in got
    assert ("/items/:uid", "nosql", "col.find", "app/data/item-dao.js", "dao.search") in got


def test_where_template_is_dynamic_and_ranks_first_with_eval():
    ranked = rank_paths(map_sources(FILES))
    assert all(p.sink.dynamic for p in ranked[:2])
    assert {ranked[0].sink.kind, ranked[1].sink.kind} <= {"eval", "nosql"}
    assert ranked[0].sink.kind == "eval"


def test_routes_without_user_input_or_unrelated_calls_are_ignored():
    paths = map_sources(FILES)
    assert not any(p.route == "/static-page" for p in paths)
    assert not any("unrelated" in p.snippet and p.sink.call.endswith("update") for p in paths)


def test_array_find_and_function_args_are_not_mongo():
    code = b"app.get('/x',(req,res)=>{ const r = list.find(i => i.id == req.query.id); res.json(r); });"
    assert map_sources({"a.js": code}) == []


def test_triage_is_capped_and_logs_each_call(tmp_path):
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(200, json={"model": "m", "choices": [{"message": {"content": '{"exploitable": false, "score": 1}'}}]})

    s = Settings("k", "https://x.test/v1", "auto", 200, tmp_path)
    nx = Nexus(s, log_path=tmp_path / "r.jsonl", transport=httpx.MockTransport(handler))
    out = triage(map_sources(FILES), nx, limit=2)
    assert len(out) == 2 and len(calls) == 2
    assert len((tmp_path / "r.jsonl").read_text().splitlines()) == 2


def test_audit_reports_candidates_vs_triaged(tmp_path):
    (tmp_path / "src").mkdir()
    for rel, code in FILES.items():
        f = tmp_path / "src" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(code)
    reply = '{"exploitable": true, "vuln_type": "SSJS injection", "score": 9, "reason": "eval"}'
    s = Settings("k", "https://x.test/v1", "auto", 200, tmp_path, max_triage=1)
    nx = Nexus(s, log_path=tmp_path / "r.jsonl", transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"model": "m", "choices": [{"message": {"content": reply}}]})))
    res = audit(str(tmp_path / "src"), s, nexus=nx, run_dir=tmp_path / "run")
    assert res["candidates"] > res["triaged"] == 1
    assert res["findings"][0]["path"]["sink"]["kind"] == "eval"
