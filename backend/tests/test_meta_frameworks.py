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
