"""Remix, SvelteKit and Nuxt: file-route handlers map request input to sinks, detect marks them full."""
import json

from proofpatch.detect import detect
from proofpatch.mapper import map_sources


def sink_for(paths, route, kind):
    hits = [p for p in paths if p.route == route and p.sink.kind == kind]
    assert hits, f"no {kind} sink on {route}"
    return hits[0]


def test_sveltekit_search_params_body_and_route_params_are_input():
    srcs = {
        "src/routes/api/ping/+server.ts": b"""import { exec } from 'child_process';
export async function GET(event) {
  const host = event.url.searchParams.get('host') ?? 'localhost';
  return new Response(exec(`echo pinging ${host}`).toString());
}
export const POST = async ({ request, params }) => {
  const { cmd } = await request.json();
  return new Response(exec('echo ' + cmd + params.id).toString());
};
""",
    }
    paths = map_sources(srcs)
    assert sink_for(paths, "/api/ping", "shell").sink.tainted
    post = [p for p in paths if p.method == "POST" and p.sink.kind == "shell"]
    assert post and post[0].sink.tainted and "params.id" in [x.expr for x in post[0].sources]


def test_remix_loader_query_and_action_formdata_are_input():
    srcs = {
        "app/routes/api.ping.ts": b"""import { exec } from 'child_process';
export async function loader({ request, params }) {
  const url = new URL(request.url);
  const host = url.searchParams.get('host') ?? 'localhost';
  return new Response(exec(`echo pinging ${host}`).toString());
}
export async function action({ request }) {
  const form = await request.formData();
  return new Response(exec('echo ' + form.get('cmd')).toString());
}
""",
    }
    paths = map_sources(srcs)
    assert sink_for(paths, "/api/ping", "shell").sink.tainted
    post = [p for p in paths if p.method == "POST" and p.sink.kind == "shell"]
    assert post and post[0].sink.tainted and "formData" in post[0].sink.trace


def test_nuxt_nitro_helpers_are_input():
    srcs = {
        "server/api/ping.get.ts": b"""import { exec } from 'child_process';
export default defineEventHandler((event) => {
  const { host } = getQuery(event);
  return exec(`echo pinging ${host}`).toString();
});
""",
        "server/api/login.post.ts": b"""export default defineEventHandler(async (event) => {
  const { username } = await readBody(event);
  const sql = `SELECT * FROM users WHERE username = '${username}'`;
  return db.prepare(sql).all();
});
""",
        "server/api/users/[id].get.ts": b"""export default defineEventHandler((event) => {
  const id = getRouterParam(event, 'id');
  return db.prepare('SELECT * FROM users WHERE id = ' + id).get();
});
""",
    }
    paths = map_sources(srcs)
    assert sink_for(paths, "/api/ping", "shell").sink.tainted
    assert sink_for(paths, "/api/login", "sql").sink.tainted
    assert sink_for(paths, "/api/users/:id", "sql").sink.tainted


def test_remix_sveltekit_nuxt_are_fully_supported(tmp_path):
    for deps, name in (({"@remix-run/node": "^2"}, "Remix"), ({"@sveltejs/kit": "^2"}, "SvelteKit"),
                       ({"nuxt": "^3"}, "Nuxt")):
        d = tmp_path / name
        d.mkdir()
        (d / "package.json").write_text(json.dumps({"dependencies": deps}))
        det = detect(d)
        assert det["supported"] and [(a["framework"], a["support"]) for a in det["apps"]] == [(name, "full")]


def test_remix_destructured_params_are_a_source():
    srcs = {"app/routes/api.run.ts": b"""import { exec } from 'child_process';
export async function loader({ params }) {
  const { id } = params;
  return new Response(exec('echo ' + id).toString());
}
"""}
    p = sink_for(map_sources(srcs), "/api/run", "shell")
    assert p.sink.tainted and "params" in [s.expr for s in p.sources]


def test_query_osv_collapses_alias_duplicates():
    from proofpatch.suites import osv
    records = {
        "GHSA-qxp5-gwg8-xv66": {"id": "GHSA-qxp5-gwg8-xv66", "aliases": ["GO-2025-3503"], "summary": "x"},
        "GO-2025-3503": {"id": "GO-2025-3503", "aliases": ["GHSA-qxp5-gwg8-xv66"], "summary": "x"},
    }

    def fetch(url, body=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": v} for v in records]}]}
        vid = url.rsplit("/", 1)[-1]
        return records[vid]

    p = osv.LockedPackage("golang.org/x/net", "v0.25.0", "Go", False, "go.mod")
    rows = osv.query_osv([p], fetch=fetch)["Go:golang.org/x/net@v0.25.0"]
    assert [r["id"] for r in rows] == ["GHSA-qxp5-gwg8-xv66"]
    assert "GO-2025-3503" in rows[0]["aliases"]


def test_query_osv_merges_rows_bridged_by_a_later_record():
    from proofpatch.suites import osv
    records = {
        "A": {"id": "A", "aliases": ["X"], "summary": "a"},
        "B": {"id": "B", "aliases": ["X", "Y"], "summary": "b"},
        "C": {"id": "C", "aliases": ["Y"], "summary": "c"},
    }

    def fetch(url, body=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": "A"}, {"id": "C"}, {"id": "B"}]}]}
        return records[url.rsplit("/", 1)[-1]]

    p = osv.LockedPackage("golang.org/x/net", "v0.25.0", "Go", False, "go.mod")
    rows = osv.query_osv([p], fetch=fetch)["Go:golang.org/x/net@v0.25.0"]
    # B bridges the A and C rows through X and Y: one advisory remains
    assert len(rows) == 1 and rows[0]["id"] == "A"
    assert set(rows[0]["aliases"]) >= {"X", "Y", "B", "C"}


def test_query_osv_merge_keeps_an_active_alias_reportable():
    from proofpatch.suites import osv
    records = {
        "A": {"id": "A", "aliases": ["X"], "summary": "a", "withdrawn": "2024-01-01T00:00:00Z"},
        "B": {"id": "B", "aliases": ["X"], "summary": "b"},
    }

    def fetch(url, body=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": "A"}, {"id": "B"}]}]}
        return records[url.rsplit("/", 1)[-1]]

    p = osv.LockedPackage("golang.org/x/net", "v0.25.0", "Go", False, "go.mod")
    rows = osv.query_osv([p], fetch=fetch)["Go:golang.org/x/net@v0.25.0"]
    assert len(rows) == 1 and rows[0]["withdrawn"] is False
    # both withdrawn stays withdrawn
    records["B"]["withdrawn"] = "2024-02-01T00:00:00Z"
    rows = osv.query_osv([p], fetch=fetch)["Go:golang.org/x/net@v0.25.0"]
    assert len(rows) == 1 and rows[0]["withdrawn"] is True
