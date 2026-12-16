"""Mapper improvements: light taint (does request input reach the risky call?), helper-function
registration across files, and TypeScript / .mjs / .cjs / index module resolution. Offline."""
from proofpatch.mapper import RepoIndex, map_sources, rank_paths
from proofpatch.routes import discover


def one(code: str, route: str):
    paths = [p for p in map_sources({"a.js": code.encode()}) if p.route == route]
    assert len(paths) == 1, paths
    return paths[0]


def test_request_input_building_the_query_is_tainted():
    p = one("""
    app.get('/report', (req, res) => {
      const table = req.query.table;
      const q = "SELECT count(*) FROM " + table;
      db.query(q);
    });
    """, "/report")
    assert p.sink.dynamic and p.sink.tainted  # a dynamic query that request input reaches
    assert "req.query.table" in p.sink.trace and "q" in p.sink.trace


def test_dynamic_query_built_without_request_input_is_not_tainted():
    p = one("""
    app.get('/stats', (req, res) => {
      const limit = req.query.limit;
      const cols = ['id', 'name'];
      db.query("SELECT " + cols.join(', ') + " FROM users");
      res.json({ limit });
    });
    """, "/stats")
    assert p.sink.dynamic and not p.sink.tainted and p.sink.trace == ""


def test_destructured_and_aliased_input_is_traced_to_the_sink():
    code = """
    app.post('/login', (req, res) => {
      const { username } = req.body;
      const payload = req.body;
      const sql = `SELECT * FROM users WHERE name = '${username}' AND pw = '${payload.pw}'`;
      db.prepare(sql).all();
    });
    """
    p = one(code, "/login")
    assert p.sink.dynamic and p.sink.tainted
    assert "username" in p.sink.trace and "sql" in p.sink.trace


def test_parameterized_query_is_neither_dynamic_nor_tainted():
    p = one("""
    app.post('/login', (req, res) => {
      const { username } = req.body;
      const sql = 'SELECT * FROM users WHERE name = ?';
      db.prepare(sql).all(username);
    });
    """, "/login")
    assert not p.sink.dynamic and not p.sink.tainted


def test_taint_crosses_the_data_access_hop():
    files = {
        "routes.js": b"""
        const express = require('express');
        const users = require('./users');
        const app = express();
        app.get('/users/:id', (req, res) => users.show(req.params.id));
        """,
        "users.js": b"""
        function show(id) { return db.query("SELECT * FROM users WHERE id = " + id); }
        module.exports = { show };
        """,
    }
    paths = [p for p in map_sources(files) if p.sink.kind == "sql"]
    assert len(paths) == 1
    p = paths[0]
    assert p.sink.tainted and p.via == "users.show"
    assert "req.params.id (routes.js:5)" in p.sink.trace


def test_tainted_dynamic_ranks_above_untainted_dynamic():
    code = """
    app.get('/a', (req, res) => {
      const limit = req.query.limit;
      const cols = ['x'];
      db.query("SELECT " + cols.join(',') + " FROM t");
      res.json({ limit });
    });
    app.get('/b', (req, res) => { db.query(`SELECT ${req.query.q} FROM t`); });
    """
    ranked = rank_paths(map_sources({"a.js": code.encode()}))
    assert [(p.route, p.sink.tainted) for p in ranked] == [("/b", True), ("/a", False)]


def test_mjs_cjs_and_index_modules_resolve():
    files = {
        "app.mjs": b"""
        import express from 'express';
        import a from './a';
        import b from './b.cjs';
        import c from './lib';
        const app = express();
        app.use('/a', a); app.use('/b', b); app.use('/c', c);
        """,
        "a.mjs": b"import { Router } from 'express'; const r = Router(); r.get('/x', h); export default r;",
        "b.cjs": b"const express = require('express'); const r = express.Router(); r.get('/y', h); module.exports = r;",
        "lib/index.cjs": b"const express = require('express'); const r = express.Router(); r.get('/z', h); module.exports = r;",
    }
    got = {(r.full_path, r.confidence) for r in discover(RepoIndex(files))}
    assert got == {("/a/x", "high"), ("/b/y", "high"), ("/c/z", "high")}


def test_typescript_routes_helpers_and_taint():
    files = {
        "src/app.ts": b"""
        import express from "express";
        import users from "./routes/users";
        const server: express.Application = express();
        server.use("/users", users);
        server.get("/ping", (req: any, res) => { const q = req.query.q; db.query(`SELECT ${q}`); });
        """,
        "src/routes/users.ts": b"""
        import { Router } from "express";
        const publicApi = Router();
        function add(r: Router) { r.get("/me", (req: any, res) => { res.sendFile(req.query.f); }); }
        add(publicApi);
        export default publicApi;
        """,
    }
    got = {(p.route, p.confidence, p.sink.kind, p.sink.tainted) for p in map_sources(files)}
    assert got == {("/ping", "high", "sql", True), ("/users/me", "high", "path", True)}


def test_helper_imported_from_another_file_receives_the_router():
    files = {
        "app.js": b"""
        const express = require('express');
        const { mount } = require('./helpers');
        const app = express();
        mount(app);
        """,
        "helpers.js": b"""
        function mount(target) { target.get('/from-helper', (req, res) => res.send('ok')); }
        module.exports = { mount };
        """,
    }
    assert [(r.full_path, r.confidence) for r in discover(RepoIndex(files))] == [("/from-helper", "high")]
