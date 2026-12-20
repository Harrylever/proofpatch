"""Next.js: App Router route handlers and Pages Router API routes map like any other JS route."""
from pathlib import Path

from proofpatch.detect import detect
from proofpatch.ingest import collect_files
from proofpatch.mapper import RepoIndex, map_repo, map_sources
from proofpatch.routes import discover
from proofpatch.sandbox import detect_spec

TARGET = Path(__file__).resolve().parents[2] / "targets" / "vuln-next"


def routes(files: dict[str, bytes]):
    return {(r.method, r.full_path, r.file) for r in discover(RepoIndex(files))}


def test_app_router_route_handlers_and_url_rules():
    files = {
        "app/api/users/route.ts": b"export async function GET(req: Request) { return new Response('ok') }\n"
                                  b"export const POST = async (req: Request) => new Response('ok')\n",
        "app/(admin)/items/[id]/route.js": b"export async function DELETE(req, { params }) { return 1 }\n",
        "src/app/files/[...path]/route.ts": b"export { GET } from './impl'\nconst GET = async () => 1\nexport { GET }\n",
        "app/route.ts": b"export function PUT() { return 1 }\n",
    }
    got = routes(files)
    assert ("GET", "/api/users", "app/api/users/route.ts") in got
    assert ("POST", "/api/users", "app/api/users/route.ts") in got
    assert ("DELETE", "/items/:id", "app/(admin)/items/[id]/route.js") in got  # route group is not in the URL
    assert ("GET", "/files/*path", "src/app/files/[...path]/route.ts") in got  # catch-all
    assert ("PUT", "/", "app/route.ts") in got
    assert ("GET", "/files/*path", "src/app/files/[...path]/route.ts") in got


def test_pages_api_routes_methods_and_index():
    files = {
        "pages/api/run.ts": b"export default function handler(req, res) {\n"
                            b"  if (req.method !== 'POST') return res.status(405).end();\n"
                            b"  res.end('ok');\n}\n",
        "pages/api/users/[id].js": b"export default async function h(req, res) {\n"
                                   b"  switch (req.method) { case 'GET': return res.end('a'); case 'DELETE': break }\n}\n",
        "pages/api/health.ts": b"export default (req, res) => res.end('ok')\n",
        "pages/index.tsx": b"export default function Home() { return null }\n",
    }
    got = routes(files)
    assert ("POST", "/api/run", "pages/api/run.ts") in got
    assert ("GET", "/api/users/:id", "pages/api/users/[id].js") in got
    assert ("DELETE", "/api/users/:id", "pages/api/users/[id].js") in got
    assert ("ANY", "/api/health", "pages/api/health.ts") in got
    assert not any(r[1] == "/" for r in got)  # a page is not an API route


def test_app_router_inputs_and_route_params_are_tainted():
    src = b"""
import { exec } from 'child_process';
export async function GET(request: Request) {
  const q = request.nextUrl.searchParams.get('q');
  exec('echo ' + q);
  return new Response('ok');
}
export async function POST(request: Request, { params }: { params: { id: string } }) {
  const body = await request.json();
  exec(`echo ${params.id} ${body.cmd}`);
  return new Response('ok');
}
"""
    got = {(p.method, p.route, p.sink.tainted, p.sink.dynamic) for p in map_sources({"app/api/x/route.ts": src})}
    assert ("GET", "/api/x", True, True) in got
    assert ("POST", "/api/x", True, True) in got


def test_safe_literal_next_handler_maps_nothing():
    src = b"export async function GET() { exec('echo fixed'); return new Response('ok') }\n"
    assert map_sources({"app/api/safe/route.ts": src}) == []


def test_vuln_next_target_is_detected_and_mapped():
    d = detect(TARGET)
    assert d["supported"] and [(a["framework"], a["language"], a["support"]) for a in d["apps"]] == [("Next.js", "TypeScript", "full")]
    ing = collect_files(TARGET, 200)
    paths = map_repo(ing.root, ing.files)
    got = {(p.method, p.route, p.sink.kind, p.sink.tainted, p.sink.dynamic, p.lang) for p in paths}
    assert ("GET", "/api/ping", "shell", True, True, "js") in got
    assert ("POST", "/api/run", "shell", True, True, "js") in got
    action = next(p for p in paths if p.route == "app/actions.ts#runCommand")
    assert action.sink.kind == "shell" and action.sink.tainted and not action.provable
    assert any("middleware.ts" in g for p in paths if p.route == "/api/ping" for g in p.guards)
    assert not any(p.guards for p in paths if p.route == "app/actions.ts#runCommand")


def test_server_actions_module_and_function_directives():
    files = {
        "app/actions.ts": b"'use server';\nimport { exec } from 'child_process';\n"
                          b"export async function runCommand(cmd: string) { exec(`echo ${cmd}`); return 1 }\n"
                          b"export const other = async (x: string) => { exec('echo ' + x); return 2 };\n"
                          b"export function notAsync() { return 3 }\n",
        "app/form.tsx": b"'use client';\nimport { exec } from 'child_process';\n"
                        b"export function Form() {\n"
                        b"  async function submit(data: FormData) {\n    'use server';\n"
                        b"    exec('echo ' + data.get('cmd'));\n  }\n"
                        b"  function helper(x: string) { exec('echo ' + x) }\n"
                        b"  return null;\n}\n",
        "lib/util.ts": b"export function plain(x: string) { return x }\n",
    }
    paths = map_sources(files)
    got = {(p.route, p.sink.kind, p.sink.tainted, p.provable) for p in paths}
    assert ("app/actions.ts#runCommand", "shell", True, False) in got
    assert ("app/actions.ts#other", "shell", True, False) in got
    assert ("app/form.tsx#submit", "shell", True, False) in got
    assert not any(r.endswith("#notAsync") or r.endswith("#helper") or r.startswith("lib/") for r, *_ in got)
    action = next(p for p in paths if p.route == "app/actions.ts#runCommand")
    assert action.method == "POST" and any(s.expr == "cmd" for s in action.sources)


def test_middleware_guards_matching_routes_only():
    files = {
        "middleware.ts": b"import { NextResponse } from 'next/server';\n"
                         b"export function middleware() { return NextResponse.next() }\n"
                         b"export const config = { matcher: ['/api/:path*'] };\n",
        "app/api/ping/route.ts": b"import { exec } from 'child_process';\n"
                                 b"export async function GET(req: Request) { exec('echo ' + req.nextUrl.searchParams.get('h')); }\n",
        "app/other/route.ts": b"import { exec } from 'child_process';\n"
                              b"export async function GET(req: Request) { exec('echo ' + req.nextUrl.searchParams.get('h')); }\n",
    }
    paths = map_sources(files)
    ping = next(p for p in paths if p.route == "/api/ping")
    other = next(p for p in paths if p.route == "/other")
    assert any("middleware.ts" in g and "/api/:path*" in g for g in ping.guards)
    assert other.guards == []


def test_middleware_in_a_workspace_app_only_guards_that_app():
    files = {
        "apps/web/middleware.ts": b"export const config = { matcher: ['/admin/:path*'] };\n",
        "apps/web/app/admin/x/route.ts": b"import { exec } from 'child_process';\n"
                                         b"export async function GET(req: Request) { exec('echo ' + req.nextUrl.searchParams.get('h')); }\n",
        "apps/api/app/admin/x/route.ts": b"import { exec } from 'child_process';\n"
                                         b"export async function GET(req: Request) { exec('echo ' + req.nextUrl.searchParams.get('h')); }\n",
    }
    paths = map_sources(files)
    web = next(p for p in paths if p.file.startswith("apps/web/"))
    api = next(p for p in paths if p.file.startswith("apps/api/"))
    assert web.guards and api.guards == []


def test_server_action_findings_are_not_fired_at_the_sandbox(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult

    class FakeSandbox:
        def __init__(self, *a, **k): ...
        def __enter__(self): return self
        def __exit__(self, *a): ...

    def finding(fid, provable):
        return {"path": {"id": fid, "lang": "js", "method": "POST", "route": "app/actions.ts#x", "file": "app/actions.ts",
                         "provable": provable, "sink": {"kind": "shell", "call": "exec", "line": 5, "file": "app/actions.ts"}},
                "exploitable": True, "parsed": True, "score": 9, "vuln_type": "shell"}

    tried = []
    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: tried.append(f["path"]["id"]) or {
        "finding_id": f["path"]["id"], "confirmed": False, "proof": None, "attempts": []})
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    out = pipeline.run_exploits([finding("ACTION", False)], ing, object(), tmp_path / "r", top=1)
    assert tried == [] and "Server Actions" in out["error"]


def test_next_target_sandbox_spec(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "vuln-next", "dependencies": {"next": "14.2.15"}}')
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "page.tsx").write_text("export default function P() { return null }\n")
    spec = detect_spec(tmp_path)
    assert (spec.lang, spec.port) == ("js", 3000)
    assert "Next.js" in spec.notes and spec.env["NODE_ENV"] == "production"
    assert any(t.startswith("/app/.next/cache") for t in spec.tmpfs)


def test_next_repo_only_runs_js_findings_in_the_sandbox(tmp_path, monkeypatch):
    from proofpatch import pipeline
    from proofpatch.ingest import IngestResult

    seen = {}

    class FakeSandbox:
        def __init__(self, src, spec, *a, **k):
            seen["lang"] = spec.lang

        def __enter__(self): return self

        def __exit__(self, *a): ...

    finding = {"path": {"id": "N", "lang": "js", "method": "GET", "route": "/api/ping", "file": "app/api/ping/route.ts",
                        "sink": {"kind": "shell", "call": "exec", "line": 9, "file": "app/api/ping/route.ts"}},
               "exploitable": True, "parsed": True, "score": 9, "vuln_type": "shell"}
    monkeypatch.setattr(pipeline, "Sandbox", FakeSandbox)
    monkeypatch.setattr(pipeline, "copy_source", lambda root, dest: root)
    monkeypatch.setattr(pipeline, "prove", lambda f, *a, **k: {"finding_id": "N", "confirmed": False, "proof": None, "attempts": []})
    ing = IngestResult(root=tmp_path, files=[], truncated=False)
    pipeline.run_exploits([finding], ing, object(), tmp_path / "r", top=1)
    assert seen["lang"] == "js"


def test_review_fixes_body_only_handler_private_folders_and_methods():
    body_only = b"""import { exec } from 'child_process';
export async function POST(request: Request) {
  const body = await request.json();
  exec('echo ' + body.cmd);
  return new Response('ok');
}
"""
    got = {(p.method, p.route, p.sink.tainted) for p in map_sources({"app/api/b/route.ts": body_only})}
    assert ("POST", "/api/b", True) in got  # request.json() is a source even with no route params
    files = {
        "app/_internal/run/route.ts": b"export async function GET() { return new Response('x') }\n",
        "pages/api/refuse.ts": b"export default function h(req, res) {\n"
                               b"  if (req.method === 'POST') return res.status(405).end();\n"
                               b"  res.end(req.query.cmd);\n}\n",
        "pages/api/fall.ts": b"export default function h(req, res) {\n"
                             b"  if (req.method === 'POST') { res.end('a'); return }\n"
                             b"  res.end('b');\n}\n",
        "pages/api/chain.ts": b"export default function h(req, res) {\n"
                              b"  if (req.method === 'GET') { res.end('a') } else { res.status(405).end() }\n}\n",
    }
    got = routes(files)
    assert not any(r[1] == "/run" for r in got)  # a private `_x` folder hides its whole subtree
    assert ("ANY", "/api/refuse", "pages/api/refuse.ts") in got  # `=== 'POST'` refusing POST
    assert ("ANY", "/api/fall", "pages/api/fall.ts") in got  # other methods fall through
    assert ("GET", "/api/chain", "pages/api/chain.ts") in got


def test_review_fixes_actions_and_middleware_exclusions():
    files = {
        "app/actions.ts": b"import { exec } from 'child_process';\n"
                          b"export async function run({ cmd: command }) {\n  /* explain */ 'use server';\n"
                          b"  exec('echo ' + command);\n}\n",
        "middleware.ts": b"export function middleware() {}\n"
                         b"export const config = { matcher: ['/((?!api|_next).*)'] };\n",
        "app/api/ping/route.ts": b"export async function GET() { return new Response('x') }\n",
        "app/admin/route.ts": b"export async function GET() { return new Response('x') }\n",
    }
    paths = map_sources(files)
    action = [p for p in paths if p.route == "app/actions.ts#run"]
    assert action and action[0].sink.tainted and not action[0].provable  # renamed binding, comment first
    found_routes = {r.full_path: r for r in discover(RepoIndex(files))}
    assert found_routes["/api/ping"].guards == []  # excluded by the negative lookahead
    assert found_routes["/admin"].guards


def test_next_spec_keeps_mongo_and_prepared_target_compiles(tmp_path):
    import json

    from proofpatch.targets import ALLOWED
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "14", "mongoose": "8"}}))
    spec = detect_spec(tmp_path)
    assert [s.name for s in spec.services] == ["mongo"] and "MONGODB_URI" in spec.env
    assert spec.env["NODE_ENV"] == "production"
    target = next(t for t in ALLOWED if t.key == "vuln-next")
    assert "next build" in target.prebuilt()["compile"]  # a patched source is rebuilt, not ignored


def test_middleware_matcher_with_catastrophic_backtracking_is_not_evaluated():
    from proofpatch.routes import _matcher_matches
    assert _matcher_matches("/((a+)+$)", "/aaaa") is None
    assert _matcher_matches("/((?!api|_next).*)", "/dashboard") is True
    assert _matcher_matches("/((?!api|_next).*)", "/api/x") is False
    assert _matcher_matches("/api/:path*", "/api/users/1") is True
    assert _matcher_matches("/" + "a" * 300, "/x") is None
    # an over-long route is unknown, never a match on a truncated sample (its /tail would be cut)
    assert _matcher_matches("/:id", "/" + "a" * 199 + "/tail") is None
    assert _matcher_matches("/:id", "/short") is True


def test_mixed_language_note_says_unprovable_not_unexploitable():
    from proofpatch.pipeline import _mixed_note
    note = _mixed_note("js", {"php"}, has_targets=False)
    assert "eligible for sandbox proof" in note and "is exploitable" not in note
