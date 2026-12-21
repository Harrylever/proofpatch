"""Fastify and Hono: request input reaches sinks, and detect marks both fully supported."""
import json
from pathlib import Path

from proofpatch.detect import detect
from proofpatch.mapper import map_sources


def sink_for(paths, route, kind):
    hits = [p for p in paths if p.route == route and p.sink.kind == kind]
    assert hits, f"no {kind} sink on {route}"
    return hits[0]


def test_fastify_request_input_reaches_sql_and_shell():
    srcs = {
        "server.js": b"""const Fastify = require('fastify');
const app = Fastify({ logger: true });
app.get('/ping', async (request, reply) => {
  const { cmd } = request.query;
  return reply.send(execSync(cmd));
});
app.post('/login', async (request, reply) => {
  const { username } = request.body;
  const sql = `SELECT * FROM users WHERE username = '${username}'`;
  return db.prepare(sql).all();
});
app.register(require('./users'), { prefix: '/users' });
""",
        "users.js": b"""module.exports = async function (fastify, opts) {
  fastify.get('/find', async (request, reply) => {
    const q = request.query.q;
    return db.prepare("SELECT * FROM users WHERE name = '" + q + "'").all();
  });
};
""",
    }
    paths = map_sources(srcs)
    assert sink_for(paths, "/ping", "shell").sink.tainted
    assert sink_for(paths, "/login", "sql").sink.tainted
    assert sink_for(paths, "/users/find", "sql").sink.tainted


def test_hono_request_input_reaches_sql_and_shell():
    srcs = {
        "src/index.ts": b"""import { Hono } from 'hono';
import { users } from './users';
const app = new Hono();
app.get('/ping', (c) => {
  const cmd = c.req.query('cmd');
  return c.text(execSync(cmd).toString());
});
app.post('/login', async (c) => {
  const { username } = await c.req.json();
  const sql = `SELECT * FROM users WHERE username = '${username}'`;
  return c.json(db.prepare(sql).all());
});
app.route('/users', users);
export default app;
""",
        "src/users.ts": b"""import { Hono } from 'hono';
export const users = new Hono();
users.get('/:id', (c) => {
  const id = c.req.param('id');
  return c.json(db.prepare('SELECT * FROM users WHERE id = ' + id).get());
});
""",
    }
    paths = map_sources(srcs)
    assert sink_for(paths, "/ping", "shell").sink.tainted
    assert sink_for(paths, "/login", "sql").sink.tainted
    assert sink_for(paths, "/users/:id", "sql").sink.tainted


def test_fastify_and_hono_are_fully_supported(tmp_path):
    for deps, name in (({"fastify": "^4"}, "Fastify"), ({"hono": "^4"}, "Hono")):
        d = tmp_path / name
        d.mkdir()
        (d / "package.json").write_text(json.dumps({"dependencies": deps}))
        det = detect(d)
        assert det["supported"] and [(a["framework"], a["support"]) for a in det["apps"]] == [(name, "full")]


def test_fastify_and_hono_imports_without_a_manifest(tmp_path):
    f = tmp_path / "f"
    f.mkdir()
    (f / "server.js").write_text("const fastify = require('fastify')();\n")
    assert [(a["framework"], a["support"]) for a in detect(f)["apps"]] == [("Fastify", "full")]
    h = tmp_path / "h"
    h.mkdir()
    (h / "index.ts").write_text("import { Hono } from 'hono';\n")
    assert [(a["framework"], a["support"]) for a in detect(h)["apps"]] == [("Hono", "full")]


def test_hono_basepath_is_not_reapplied_per_route():
    from proofpatch.mapper import RepoIndex
    from proofpatch.routes import discover
    srcs = {"index.ts": b"""import { Hono } from 'hono';
const app = new Hono().basePath('/api');
app.get('/a', (c) => c.text('a'));
app.get('/b', (c) => c.text('b'));
"""}
    assert {(r.method, r.full_path) for r in discover(RepoIndex(srcs))} == {("GET", "/api/a"), ("GET", "/api/b")}


def test_hono_on_accepts_a_string_method():
    from proofpatch.mapper import RepoIndex
    from proofpatch.routes import discover
    srcs = {"index.ts": b"""import { Hono } from 'hono';
const app = new Hono();
app.on('GET', '/run', (c) => c.text('ok'));
"""}
    assert {(r.method, r.full_path) for r in discover(RepoIndex(srcs))} == {("GET", "/run")}


def test_fastify_route_object_shorthand_handler_is_resolved():
    srcs = {"server.js": b"""const fastify = require('fastify')();
function handler(request, reply) {
  const q = request.query.q;
  return db.prepare("SELECT * FROM t WHERE q = '" + q + "'").all();
}
fastify.route({ method: 'GET', url: '/run', handler });
"""}
    paths = map_sources(srcs)
    assert sink_for(paths, "/run", "sql").sink.tainted


def test_fastify_method_style_handler_in_route_object():
    srcs = {"server.js": b"""const fastify = require('fastify')();
fastify.route({ method: 'GET', url: '/run', async handler(request, reply) {
  return reply.send(execSync(request.query.cmd));
} });
"""}
    paths = map_sources(srcs)
    assert sink_for(paths, "/run", "shell").sink.tainted


def test_fastify_imported_shorthand_handler_resolves():
    srcs = {
        "server.js": b"""const fastify = require('fastify')();
const { handler } = require('./handler');
fastify.route({ method: 'GET', url: '/run', handler });
""",
        "handler.js": b"""exports.handler = function (request, reply) {
  return reply.send(execSync(request.query.cmd));
};
""",
    }
    paths = map_sources(srcs)
    assert sink_for(paths, "/run", "shell").sink.tainted
