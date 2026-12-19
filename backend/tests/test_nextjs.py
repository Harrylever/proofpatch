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
