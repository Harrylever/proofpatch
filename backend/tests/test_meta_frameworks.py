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


def test_search_params_constant_url_is_not_request_input():
    srcs = {"app/api/run/route.ts": b"""import { execSync } from 'child_process';
export async function GET() {
  const url = new URL('https://example.test/?cmd=uptime');
  const cmd = url.searchParams.get('cmd');
  return Response.json({ out: execSync(cmd).toString() });
}
"""}
    assert not [p for p in map_sources(srcs) if p.sink.kind == "shell" and p.sink.tainted]


def test_search_params_request_url_is_input():
    srcs = {"app/api/run/route.ts": b"""import { execSync } from 'child_process';
export async function GET(request) {
  const url = new URL(request.url);
  const cmd = url.searchParams.get('cmd');
  return Response.json({ out: execSync(cmd).toString() });
}
"""}
    p = sink_for(map_sources(srcs), "/api/run", "shell")
    assert p.sink.tainted


def test_remix_params_alias_and_destructuring_are_seeded():
    for sig, body in (("{ params: p }", "exec('echo ' + p.id)"),
                      ("{ params: { id } }", "exec('echo ' + id)")):
        srcs = {"app/routes/api.run.ts": f"""import {{ exec }} from 'child_process';
export async function loader({sig}) {{
  return new Response({body}.toString());
}}
""".encode()}
        assert sink_for(map_sources(srcs), "/api/run", "shell").sink.tainted, sig


def test_remix_folder_route_module_is_discovered():
    from proofpatch.mapper import RepoIndex
    from proofpatch.routes import discover, framework_file
    srcs = {"app/routes/api.ping/route.ts": b"""import { exec } from 'child_process';
export async function loader({ request }) {
  const url = new URL(request.url);
  return new Response(exec('echo ' + url.searchParams.get('host')).toString());
}
"""}
    assert framework_file("app/routes/api.ping/route.ts") == "remix"
    assert framework_file("app/api/ping/route.ts") == "next"
    assert {(r.method, r.full_path) for r in discover(RepoIndex(srcs))} == {("GET", "/api/ping")}
    assert sink_for(map_sources(srcs), "/api/ping", "shell").sink.tainted


def test_nuxt_exported_handler_initializer_is_followed():
    from proofpatch.mapper import RepoIndex
    from proofpatch.routes import discover
    srcs = {"server/api/run.get.ts": b"""import { execSync } from 'child_process';
const handler = defineEventHandler(event => execSync(getQuery(event).cmd).toString());
export default handler;
"""}
    assert {(r.method, r.full_path) for r in discover(RepoIndex(srcs))} == {("GET", "/api/run")}
    assert sink_for(map_sources(srcs), "/api/run", "shell").sink.tainted


def test_query_osv_merge_uses_active_record_details():
    from proofpatch.suites import osv
    records = {
        "A": {"id": "A", "aliases": ["X"], "summary": "withdrawn", "withdrawn": "2024-01-01T00:00:00Z",
              "database_specific": {"severity": "LOW"}},
        "B": {"id": "B", "aliases": ["X"], "summary": "active", "database_specific": {"severity": "HIGH"},
              "severity": [{"type": "CVSS_V3", "score": "8.1"}],
              "affected": [{"package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.33.0"}]}]}]},
    }

    def fetch(url, body=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": "A"}, {"id": "B"}]}]}
        return records[url.rsplit("/", 1)[-1]]

    p = osv.LockedPackage("golang.org/x/net", "v0.25.0", "Go", False, "go.mod")
    row = osv.query_osv([p], fetch=fetch)["Go:golang.org/x/net@v0.25.0"][0]
    assert row["id"] == "A" and row["withdrawn"] is False
    assert row["summary"] == "active" and row["severity"] == "HIGH" and row["cvss"] == 8.1
    assert row["fixed"] == "0.33.0" and row["url"].endswith("/B")


def _shell(paths, route):
    return [p for p in paths if p.route == route and p.sink.kind == "shell"]


def test_sveltekit_destructured_url_and_renamed_event_are_input():
    sk = "src/routes/api/run/+server.ts"
    for sig in ("{ url }", "{ url: u }"):
        var = sig.strip("{} ").split(":")[-1].strip()
        srcs = {sk: f"""import {{ execSync }} from 'child_process';
export async function GET({sig}) {{ return new Response(execSync({var}.searchParams.get('c'))); }}
""".encode()}
        assert _shell(map_sources(srcs), "/api/run")[0].sink.tainted, sig
    srcs = {sk: b"""import { execSync } from 'child_process';
export async function GET(e) { return new Response(execSync(e.url.searchParams.get('c'))); }
"""}
    assert _shell(map_sources(srcs), "/api/run")[0].sink.tainted
    # a constant URL built inside a `{ url }` handler is not input, even with "request" in the text
    srcs = {sk: b"""import { execSync } from 'child_process';
export async function GET({ url }) {
  const u = new URL('https://x.test/request?c=1');
  return new Response(execSync(u.searchParams.get('c')));
}
"""}
    assert not _shell(map_sources(srcs), "/api/run")[0].sink.tainted


def test_next_search_params_gating():
    nx = "app/api/run/route.ts"
    for body, want in (
        (b"export async function GET(request) { const { searchParams } = new URL(request.url); return Response.json({ o: execSync(searchParams.get('c')) }); }", True),
        (b"export async function GET() { const u = new URL('https://x.test/request?c=1'); return Response.json({ o: execSync(u.searchParams.get('c')) }); }", False),
        (b"export async function GET() { return Response.json({ o: execSync(new URL('https://x.test/request?c=1').searchParams.get('c')) }); }", False),
        (b"import { BASE } from './c';\nexport async function GET() { const u = new URL(BASE); return Response.json({ o: execSync(u.searchParams.get('c')) }); }", False),
        (b"export async function GET(request) { const u = new URL(request.url); return Response.json({ o: execSync(u.searchParams.get('c')) }); }", True),
    ):
        srcs = {nx: b"import { execSync } from 'child_process';\n" + body}
        hits = _shell(map_sources(srcs), "/api/run")
        assert bool(hits and hits[0].sink.tainted) is want, body


def test_remix_renamed_and_nested_params_and_args_object():
    rx = "app/routes/api.run.ts"
    for sig, body in (("{ params: p }", "exec('echo ' + p.id)"), ("{ params: { id } }", "exec('echo ' + id)")):
        srcs = {rx: f"""import {{ exec }} from 'child_process';
export async function loader({sig}) {{ return new Response({body}.toString()); }}
""".encode()}
        assert _shell(map_sources(srcs), "/api/run")[0].sink.tainted, sig
    srcs = {rx: b"""import { exec } from 'child_process';
export async function loader(args) { return new Response(exec('echo ' + args.params.id).toString()); }
"""}
    assert _shell(map_sources(srcs), "/api/run")[0].sink.tainted


def test_next_route_handler_under_app_routes_dir_stays_next():
    from proofpatch.mapper import RepoIndex
    from proofpatch.routes import discover, framework_file
    src = {"app/routes/list/route.ts": b"export async function GET(request) { return Response.json({}); }\n"}
    assert framework_file("app/routes/list/route.ts") == "remix"  # the path alone is ambiguous
    assert {(r.method, r.full_path) for r in discover(RepoIndex(src))} == {("GET", "/routes/list")}


def test_query_osv_merge_keeps_the_earliest_active_record_details():
    from proofpatch.suites import osv
    records = {
        "A": {"id": "A", "aliases": ["X"], "summary": "withdrawn", "withdrawn": "2024-01-01T00:00:00Z"},
        "B": {"id": "B", "aliases": ["X"], "summary": "first active", "database_specific": {"severity": "MEDIUM"}},
        "C": {"id": "C", "aliases": ["X"], "summary": "second active", "database_specific": {"severity": "HIGH"}},
    }

    def fetch(url, body=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": "A"}, {"id": "B"}, {"id": "C"}]}]}
        return records[url.rsplit("/", 1)[-1]]

    p = osv.LockedPackage("golang.org/x/net", "v0.25.0", "Go", False, "go.mod")
    row = osv.query_osv([p], fetch=fetch)["Go:golang.org/x/net@v0.25.0"][0]
    assert row["id"] == "A" and row["summary"] == "first active" and row["severity"] == "MEDIUM"


def test_sveltekit_destructured_event_field_is_input():
    sk = "src/routes/api/run/+server.ts"
    srcs = {sk: b"""import { execSync } from 'child_process';
export async function GET(e) { const { url } = e; return new Response(execSync(url.searchParams.get('c'))); }
"""}
    assert _shell(map_sources(srcs), "/api/run")[0].sink.tainted
    srcs = {sk: b"""import { execSync } from 'child_process';
export async function GET(e) {
  const { url } = e;
  const u = new URL('https://x.test/request');
  return new Response(execSync(u.searchParams.get('c')));
}
"""}
    hits = _shell(map_sources(srcs), "/api/run")
    assert not hits or not hits[0].sink.tainted


def test_nuxt_get_request_url_is_input():
    nx = "server/api/run.get.ts"
    srcs = {nx: b"""import { execSync } from 'child_process';
export default defineEventHandler(event => execSync(getRequestURL(event).searchParams.get('c')).toString());
"""}
    assert _shell(map_sources(srcs), "/api/run")[0].sink.tainted
    srcs = {nx: b"""import { execSync } from 'child_process';
export default defineEventHandler(event => {
  const u = new URL('https://x.test/request');
  return execSync(u.searchParams.get('c')).toString();
});
"""}
    hits = _shell(map_sources(srcs), "/api/run")
    assert not hits or not hits[0].sink.tainted


def test_query_osv_merge_picks_earliest_active_record_across_bridge():
    from proofpatch.suites import osv
    records = {
        "A": {"id": "A", "aliases": ["X"], "summary": "withdrawn", "withdrawn": "2024-01-01T00:00:00Z"},
        "B": {"id": "B", "aliases": ["Y"], "summary": "B active"},
        "C": {"id": "C", "aliases": ["X"], "summary": "C active"},
        "D": {"id": "D", "aliases": ["X", "Y"], "summary": "D active"},
    }

    def fetch(url, body=None):
        if url.endswith("/v1/querybatch"):
            return {"results": [{"vulns": [{"id": v} for v in records]}]}
        return records[url.rsplit("/", 1)[-1]]

    p = osv.LockedPackage("golang.org/x/net", "v0.25.0", "Go", False, "go.mod")
    row = osv.query_osv([p], fetch=fetch)["Go:golang.org/x/net@v0.25.0"][0]
    assert row["id"] == "A" and row["summary"] == "B active" and row["withdrawn"] is False
    assert {"B", "C", "D", "X", "Y"} <= set(row["aliases"])
