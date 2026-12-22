"""Go mapper, detect and Go module lockfiles: offline, no model, no Docker."""
import json
from pathlib import Path

from proofpatch.detect import detect
from proofpatch.gomapper import GoRepo, go_routes, map_go
from proofpatch.suites import lockfiles


def sink_for(paths, route, kind):
    hits = [p for p in paths if p.route == route and p.sink.kind == kind]
    assert hits, f"no {kind} sink on {route}"
    return hits[0]


NETHTTP = {
    "main.go": b'''package main

import (
    "database/sql"
    "fmt"
    "net/http"
    "os/exec"
)

func login(w http.ResponseWriter, r *http.Request) {
    username := r.FormValue("username")
    password := r.FormValue("password")
    query := fmt.Sprintf("SELECT id, username, role FROM users WHERE username = '%s' AND password = '%s'", username, password)
    rows, err := db.Query(query)
    _ = rows
    _ = err
}

func ping(w http.ResponseWriter, r *http.Request) {
    host := r.URL.Query().Get("host")
    out, _ := exec.Command("sh", "-c", "echo pinging "+host).Output()
    fmt.Fprintf(w, "%s", out)
}

func main() {
    mux := http.NewServeMux()
    mux.HandleFunc("/login", login)
    mux.HandleFunc("/ping", ping)
    http.ListenAndServe(":8080", mux)
}
''',
}

GIN = {
    "main.go": b'''package main

import (
    "database/sql"
    "github.com/gin-gonic/gin"
)

func setup(r *gin.Engine) {
    r.POST("/login", loginGin)
    api := r.Group("/api")
    api.GET("/users/:id", getUser)
}

func loginGin(c *gin.Context) {
    var input struct{ Username string `json:"username"` }
    c.ShouldBindJSON(&input)
    sqlq := "SELECT * FROM users WHERE username = '" + input.Username + "'"
    db.Query(sqlq)
}

func getUser(c *gin.Context) {
    id := c.Param("id")
    db.Query("SELECT * FROM users WHERE id = " + id)
}
''',
}


def test_nethttp_routes_and_taint():
    rs = go_routes(GoRepo(NETHTTP))
    assert {(r.method, r.full_path) for r in rs} == {("ANY", "/login"), ("ANY", "/ping")}
    paths = map_go(NETHTTP)
    assert sink_for(paths, "/login", "sql").sink.tainted
    assert sink_for(paths, "/ping", "shell").sink.tainted
    assert all(p.lang == "go" for p in paths)


def test_gin_routes_group_and_taint():
    rs = go_routes(GoRepo(GIN))
    assert {(r.method, r.full_path) for r in rs} == {("POST", "/login"), ("GET", "/api/users/:id")}
    paths = map_go(GIN)
    assert sink_for(paths, "/login", "sql").sink.tainted
    assert sink_for(paths, "/api/users/:id", "sql").sink.tainted


def test_echo_fiber_chi_and_gorilla_routes():
    echo = {"main.go": b'''package main
import "github.com/labstack/echo/v4"
func main() {
    e := echo.New()
    e.GET("/ping", ping)
    g := e.Group("/api")
    g.POST("/items", create)
}
'''}
    fiber = {"main.go": b'''package main
import "github.com/gofiber/fiber/v2"
func main() {
    app := fiber.New()
    app.Get("/ping", ping)
    app.Post("/items", create)
}
'''}
    chi = {"main.go": b'''package main
import "github.com/go-chi/chi/v5"
func main() {
    r := chi.NewRouter()
    r.Get("/ping", ping)
    r.Route("/users", func(r chi.Router) {
        r.Get("/{id}", getUser)
    })
}
'''}
    gorilla = {"main.go": b'''package main
import "github.com/gorilla/mux"
func main() {
    r := mux.NewRouter()
    r.HandleFunc("/ping", ping).Methods("GET")
    r.HandleFunc("/items", create).Methods("POST", "PUT")
}
'''}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(echo))} == {
        ("GET", "/ping"), ("POST", "/api/items")}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(fiber))} == {
        ("GET", "/ping"), ("POST", "/items")}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(chi))} == {
        ("GET", "/ping"), ("GET", "/users/:id")}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(gorilla))} == {
        ("GET", "/ping"), ("POST", "/items"), ("PUT", "/items")}


def test_go_path_ssrf_redirect_and_xss_sinks():
    src = {"main.go": b'''package main
import (
    "net/http"
    "os"
)
func handler(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    data, _ := os.ReadFile("/srv/files/" + name)
    resp, _ := http.Get("http://internal/" + name)
    http.Redirect(w, r, r.URL.Query().Get("next"), 302)
    w.Write(data)
    _ = resp
}
func main() {
    http.HandleFunc("/view", handler)
}
'''}
    paths = map_go(src)
    for kind in ("path", "ssrf", "open_redirect", "xss"):
        assert sink_for(paths, "/view", kind).sink.tainted, kind


def test_go_detect_from_go_mod_and_imports(tmp_path):
    d = tmp_path / "gin"
    d.mkdir()
    (d / "go.mod").write_text("module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n")
    assert [(a["framework"], a["language"], a["support"]) for a in detect(d)["apps"]] == [("Gin", "Go", "full")]
    n = tmp_path / "nethttp"
    n.mkdir()
    (n / "go.mod").write_text("module example.com/app\n\ngo 1.22\n")
    assert [(a["framework"], a["support"]) for a in detect(n)["apps"]] == [("net/http", "full")]
    f = tmp_path / "fiber"
    f.mkdir()
    (f / "main.go").write_text('package main\nimport "github.com/gofiber/fiber/v2"\n')
    assert [(a["framework"], a["support"]) for a in detect(f)["apps"]] == [("Fiber", "full")]


def test_go_mod_and_go_sum_lockfile_parsing(tmp_path):
    root = tmp_path
    (root / "go.mod").write_text(
        "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n"
        "\tgithub.com/old/pkg v1.2.3 // indirect\n)\n\nrequire golang.org/x/net v0.25.0\n")
    (root / "go.sum").write_text(
        "github.com/gin-gonic/gin v1.10.0 h1:abc=\n"
        "github.com/gin-gonic/gin v1.10.0/go.mod h1:def=\n"
        "github.com/transitive/dep v0.1.0 h1:ghi=\n")
    parses = [lockfiles.parse_lockfile(p, root) for p in lockfiles.find_lockfiles(root)]
    pkgs = {(p.name, p.version, p.ecosystem, p.direct) for pr in parses for p in pr.packages}
    assert ("github.com/gin-gonic/gin", "v1.10.0", "Go", True) in pkgs
    assert ("github.com/old/pkg", "v1.2.3", "Go", False) in pkgs
    assert ("golang.org/x/net", "v0.25.0", "Go", True) in pkgs
    assert ("github.com/transitive/dep", "v0.1.0", "Go", False) in pkgs


def test_go_sandbox_spec_and_generated_dockerfile(tmp_path):
    from proofpatch.sandbox import detect_spec, go_spec
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n")
    (tmp_path / "main.go").write_text('package main\nfunc main() { http.ListenAndServe(":9090", nil) }\n')
    spec = detect_spec(tmp_path, lang="go")
    assert spec.lang == "go" and spec.port == 9090 and spec.env["PORT"] == "9090"
    assert go_spec(tmp_path).label == "app"


# --- CodeRabbit follow-ups -------------------------------------------------------------------

def test_go_aliased_imports_resolve_handler_types():
    src = {"main.go": b'''package main
import web "net/http"
func handler(w web.ResponseWriter, r *web.Request) {
    name := r.FormValue("name")
    db.Query("SELECT * FROM t WHERE n = '" + name + "'")
}
func main() {
    mux := web.NewServeMux()
    mux.HandleFunc("GET /view", handler)
}
'''}
    rs = go_routes(GoRepo(src))
    assert {(r.method, r.full_path) for r in rs} == {("GET", "/view")}
    p = sink_for(map_go(src), "/view", "sql")
    assert p.sink.tainted


def test_go_group_bindings_are_lexically_scoped():
    src = {"main.go": b'''package main
import "github.com/gin-gonic/gin"
func setup(r *gin.Engine) {
    {
        api := r.Group("/v1")
        api.GET("/users", h1)
    }
    {
        api := r.Group("/v2")
        api.GET("/users", h2)
    }
}
'''}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(src))} == {
        ("GET", "/v1/users"), ("GET", "/v2/users")}


def test_go_chi_route_callback_param_and_mount_no_recursion():
    src = {"main.go": b'''package main
import "github.com/go-chi/chi/v5"
func main() {
    r := chi.NewRouter()
    r.Route("/api", func(sub chi.Router) {
        sub.Get("/users", h1)
    })
    sub := chi.NewRouter()
    sub.Get("/items", h2)
    r.Mount("/m", sub)
}
'''}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(src))} == {
        ("GET", "/api/users"), ("GET", "/m/items")}


def test_go_servefile_newrequest_fprintf_context_sql_and_client_post():
    src = {"main.go": b'''package main
import (
    "fmt"
    "net/http"
)
func handler(w http.ResponseWriter, r *http.Request) {
    f := r.FormValue("f")
    http.ServeFile(w, r, "/srv/"+f)
    req, _ := http.NewRequestWithContext(r.Context(), "GET", "http://x/"+f, nil)
    _ = req
    fmt.Fprintf(w, "<p>%s</p>", r.FormValue("html"))
    db.QueryContext(r.Context(), "SELECT * FROM t WHERE id = "+f)
    client.Post(r.FormValue("url"), "application/json", nil)
}
func main() { http.HandleFunc("/x", handler) }
'''}
    paths = map_go(src)
    for kind in ("path", "ssrf", "xss" if False else "xss", "sql"):
        assert sink_for(paths, "/x", kind).sink.tainted, kind
    assert len([p for p in paths if p.sink.kind == "ssrf"]) == 2


def test_go_helper_sink_keeps_helper_filename():
    src = {
        "main.go": b'''package main
import "net/http"
func handler(w http.ResponseWriter, r *http.Request) {
    run(r.FormValue("cmd"))
}
func main() { http.HandleFunc("/run", handler) }
''',
        "store.go": b'''package main
import "os/exec"
func run(cmd string) {
    exec.Command("sh", "-c", cmd).Run()
}
''',
    }
    p = sink_for(map_go(src), "/run", "shell")
    assert p.file == "main.go" and p.sink.file == "store.go"


def test_go_metrics_are_recorded():
    stats: dict = {}
    map_go(NETHTTP, stats=stats)
    assert stats["routes"] == 2 and stats["handlers_analysed"] == 2 and stats["analysis_nodes"] > 0


def test_go_port_prefers_listener_and_builds_cmd_main_package(tmp_path):
    from proofpatch.sandbox import _go_dockerfile, _go_port, _go_main_package
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n")
    (tmp_path / "main.go").write_text('package main\nconst database = "localhost:5432"\n'
                                      'func main() { http.ListenAndServe(":9090", nil) }\n')
    assert _go_port(tmp_path) == 9090
    (tmp_path / "main.go").unlink()
    cmd = tmp_path / "cmd" / "server"
    cmd.mkdir(parents=True)
    (cmd / "main.go").write_text('package main\nfunc main() { http.ListenAndServe(":8080", nil) }\n')
    assert _go_main_package(tmp_path) == "./cmd/server"
    assert "go build -o /app/server ./cmd/server" in _go_dockerfile(tmp_path)


def test_go_dependency_stage_rejects_executable_replacement(tmp_path):
    from proofpatch.sandbox import split_dockerfile_for_deps
    (tmp_path / "go.mod").write_text("module example.com/app\n")
    (tmp_path / "go.sum").write_text("")
    bad = "FROM golang:1.22-bookworm\nWORKDIR /app\nCOPY --chmod=755 go.sum /usr/local/go/bin/go\nRUN go mod download\nCOPY . /app\n"
    assert split_dockerfile_for_deps(bad, "deps", tmp_path) is None
    good = "FROM golang:1.22-bookworm\nWORKDIR /app\nCOPY go.mod go.sum ./\nRUN go mod download\nCOPY . /app\n"
    assert split_dockerfile_for_deps(good, "deps", tmp_path) is not None


def test_go_pseudo_versions_and_replace_directives(tmp_path):
    from proofpatch.suites import osv
    assert lockfiles._go_version("v0.0.0-20180306012644-bacd9c7ef1dd")
    assert osv.valid_version("Go", "v0.0.0-20180306012644-bacd9c7ef1dd")
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\nrequire example.com/dep v1.0.0\n"
        "require (\n\texample.com/other v0.1.0\n\texample.com/local v1.0.0\n)\n\n"
        "replace example.com/dep => example.com/dep v1.2.0\n"
        "replace example.com/local => ./vendor/local\n")
    pr = lockfiles.parse_lockfile(tmp_path / "go.mod", tmp_path)
    pkgs = {(p.name, p.version) for p in pr.packages}
    assert ("example.com/dep", "v1.2.0") in pkgs
    assert ("example.com/other", "v0.1.0") in pkgs
    assert not any(n == "example.com/local" for n, _ in pkgs)
    assert any("example.com/local" in s for s in pr.skipped_entries)


def test_go_reachability_matches_imports_only(tmp_path):
    from proofpatch.suites.deps import _patterns
    pat = _patterns("github.com/gin-gonic/gin", "Go")[0]
    assert pat.search('import "github.com/gin-gonic/gin"\n')
    assert pat.search('import (\n\t"github.com/gin-gonic/gin"\n)\n')
    assert not pat.search('// import "github.com/gin-gonic/gin"\n')
    assert not pat.search('var s = "github.com/gin-gonic/gin"\n')


def test_go_targets_are_ready_when_image_exists(monkeypatch):
    from proofpatch import targets
    monkeypatch.setattr(targets, "image_ready", lambda t: True)
    for t in targets.ALLOWED:
        if t.key.startswith("vuln-go-"):
            assert targets.ready(t)


def test_go_fprintf_with_request_controlled_format_string_is_found():
    src = {"main.go": b'''package main
import ("fmt"; "net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    fmt.Fprintf(w, r.FormValue("html"))
}
func main() { http.HandleFunc("/x", handler) }
'''}
    assert sink_for(map_go(src), "/x", "xss").sink.tainted


def test_go_port_ignores_test_files(tmp_path):
    from proofpatch.sandbox import _go_port
    (tmp_path / "main.go").write_text('package main\nconst addr = ":8080"\n'
                                      'func main() { http.ListenAndServe(addr, nil) }\n')
    (tmp_path / "main_test.go").write_text('package main\nfunc TestX(t *testing.T) { '
                                           'http.ListenAndServe(":9090", nil) }\n')
    assert _go_port(tmp_path) == 8080


def test_go_dependency_stage_allows_destinations_under_the_workdir(tmp_path):
    from proofpatch.sandbox import split_dockerfile_for_deps
    (tmp_path / "go.mod").write_text("module example.com/app\n")
    (tmp_path / "go.sum").write_text("")
    ok = ("FROM golang:1.22-bookworm\nWORKDIR /app\nCOPY go.mod /app/go.mod\nRUN go mod download\n"
          "COPY . /app\n")
    assert split_dockerfile_for_deps(ok, "d", tmp_path) is not None
    bad = "FROM golang:1.22-bookworm\nWORKDIR /app\nCOPY go.mod /usr/local/go/bin/go\nRUN go mod download\nCOPY . /app\n"
    assert split_dockerfile_for_deps(bad, "d", tmp_path) is None


def test_go_replace_directive_is_version_specific(tmp_path):
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\nrequire example.com/dep v1.0.0\n"
        "replace example.com/dep v1.1.0 => ../local\n")
    pr = lockfiles.parse_lockfile(tmp_path / "go.mod", tmp_path)
    assert {(p.name, p.version) for p in pr.packages} == {("example.com/dep", "v1.0.0")}
    assert not pr.skipped_entries


def test_go_targets_rebuild_the_binary_offline():
    from proofpatch import targets
    for t in targets.ALLOWED:
        if t.key.startswith("vuln-go-"):
            assert "go build" in (t.compile or "") and t.prebuilt()["compile"] == t.compile


# --- third CodeRabbit round ------------------------------------------------------------------

def test_go_strings_preserve_unicode():
    from proofpatch.gomapper import _PARSER, _strval, _walk
    def sv(lit):
        src = f'package main\nvar x = {lit}\n'.encode()
        root = _PARSER.parse(src).root_node
        node = next(n for n in _walk(root) if n.type == "interpreted_string_literal")
        return _strval(node)
    assert sv('"/café"') == "/café"
    assert sv('"/caf\\u00e9"') == "/café"


def test_go_package_qualified_handler_resolves_in_imported_dir():
    src = {
        "main.go": b'''package main
import (
    "example.com/app/handlers"
    "net/http"
)
func main() {
    http.HandleFunc("/ping", handlers.Ping)
}
''',
        "handlers/ping.go": b'''package handlers
import (
    "net/http"
    "os/exec"
)
func Ping(w http.ResponseWriter, r *http.Request) {
    host := r.FormValue("host")
    exec.Command("sh", "-c", "echo "+host).Run()
}
''',
    }
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(src))} == {("ANY", "/ping")}
    assert sink_for(map_go(src), "/ping", "shell").sink.tainted


def test_gin_router_group_param_keeps_caller_prefix():
    src = {"main.go": b'''package main
import "github.com/gin-gonic/gin"
func setup(g *gin.RouterGroup) {
    g.GET("/x", h)
}
func main() {
    r := gin.Default()
    api := r.Group("/api")
    setup(api)
    r.GET("/root", h)
}
'''}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(src))} == {
        ("GET", "/api/x"), ("GET", "/root")}


def test_gorilla_handlefunc_without_methods_is_any():
    src = {"main.go": b'''package main
import "github.com/gorilla/mux"
func main() {
    r := mux.NewRouter()
    r.HandleFunc("/open", h)
    r.HandleFunc("/gated", h).Methods("POST")
}
'''}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(src))} == {
        ("ANY", "/open"), ("POST", "/gated")}


def test_go_shell_prefers_tainted_operand_and_passes_request_identity():
    src = {"main.go": b'''package main
import (
    "net/http"
    "os/exec"
)
func run(r *http.Request) {
    exec.Command("sh", "-c", r.FormValue("cmd")).Run()
}
func handler(w http.ResponseWriter, r *http.Request) {
    shell := "sh"
    exec.Command(shell, "-c", r.FormValue("cmd")).Run()
    run(r)
}
func main() { http.HandleFunc("/run", handler) }
'''}
    paths = map_go(src)
    hits = [p for p in paths if p.route == "/run" and p.sink.kind == "shell"]
    assert len(hits) == 2 and all(p.sink.tainted for p in hits)


def test_go_local_replace_manifests_are_copied_before_download(tmp_path):
    from proofpatch.sandbox import _go_dockerfile, split_dockerfile_for_deps
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n\nrequire example.com/local v0.0.0\n"
                                     "replace example.com/local => ./local\n")
    (tmp_path / "local").mkdir()
    (tmp_path / "local" / "go.mod").write_text("module example.com/local\n\ngo 1.22\n")
    df = _go_dockerfile(tmp_path)
    assert "COPY local/go.mod local/go.mod" in df
    assert df.index("COPY local/go.mod") < df.index("RUN go mod download")
    assert split_dockerfile_for_deps(df, "d", tmp_path) is not None


def test_go_sum_skips_versions_replaced_in_go_mod(tmp_path):
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\nrequire example.com/dep v1.0.0\n"
        "replace example.com/dep => example.com/dep v1.2.0\n"
        "replace example.com/local => ./local\n")
    (tmp_path / "go.sum").write_text(
        "example.com/dep v1.0.0/go.mod h1:a=\n"
        "example.com/dep v1.2.0 h1:b=\n"
        "example.com/local v1.0.0 h1:c=\n"
        "example.com/transitive v0.1.0 h1:d=\n")
    pr = lockfiles.parse_lockfile(tmp_path / "go.sum", tmp_path)
    assert {(p.name, p.version) for p in pr.packages} == {
        ("example.com/dep", "v1.2.0"), ("example.com/transitive", "v0.1.0")}


def test_guard_maps_go_language():
    from proofpatch.guard import _lang_of
    assert _lang_of({"apps": [{"language": "Go"}]}) == "go"


def test_gin_helper_routes_follow_each_router_argument():
    head = b'package main\nimport "github.com/gin-gonic/gin"\n'
    cases = {
        b'func setup(g *gin.RouterGroup) { v := g.Group("/v1"); v.GET("/x", h) }\nfunc main() { r := gin.Default(); setup(r.Group("/api")) }':
            {("GET", "/api/v1/x")},
        b'func setup(g *gin.RouterGroup) { g.GET("/x", h) }\nfunc main() { r := gin.Default(); setup(r.Group("/a")); setup(r.Group("/b")) }':
            {("GET", "/a/x"), ("GET", "/b/x")},
        b'func inner(g *gin.RouterGroup) { g.GET("/x", h) }\nfunc outer(g *gin.RouterGroup) { inner(g.Group("/in")) }\nfunc main() { r := gin.Default(); outer(r.Group("/api")) }':
            {("GET", "/api/in/x")},
    }
    for body, want in cases.items():
        assert {(r.method, r.full_path) for r in go_routes(GoRepo({"main.go": head + body + b"\n"}))} == want, body


def test_dependency_stage_rejects_paths_escaping_the_manifest_name(tmp_path):
    from proofpatch.sandbox import split_dockerfile_for_deps
    (tmp_path / "go.mod").write_text("module example.com/app\n")
    (tmp_path / "go.sum").write_text("")
    head, tail = "FROM golang:1.22-bookworm\n", "RUN go mod download\nCOPY . /app\n"
    for body in ("WORKDIR /app\nCOPY go.sum ../usr/local/go/bin/go\n",
                 "WORKDIR /app\nCOPY go.sum /app/../usr/local/go/bin/go\n",
                 "WORKDIR /usr/local/go/bin\nCOPY go.sum go\n",
                 "WORKDIR /app\nENV PATH=/app:$PATH\nCOPY go.sum ./go\n",
                 "WORKDIR /\nADD go.sum ./\n",
                 "WORKDIR /app\nCOPY go.sum ../../etc/x\n"):
        assert split_dockerfile_for_deps(head + body + tail, "d", tmp_path) is None, body
    assert split_dockerfile_for_deps(head + "WORKDIR /app\nCOPY package.json /app/package.json\n" + tail, "d", tmp_path) is not None


def test_go_sum_keeps_the_replacement_module_version(tmp_path):
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\nrequire example.com/dep v1.0.0\n"
        "replace example.com/dep => example.com/fork v1.2.0\n")
    (tmp_path / "go.sum").write_text(
        "example.com/dep v1.0.0/go.mod h1:a=\n"
        "example.com/fork v1.2.0 h1:b=\n")
    pr = lockfiles.parse_lockfile(tmp_path / "go.sum", tmp_path)
    assert {(p.name, p.version) for p in pr.packages} == {("example.com/fork", "v1.2.0")}


def test_go_octal_escape_in_route_path():
    from proofpatch.gomapper import _PARSER, _strval, _walk
    root = _PARSER.parse(b'package main\nvar x = "/\\160ing"\n').root_node
    assert _strval(next(n for n in _walk(root) if n.type == "interpreted_string_literal")) == "/ping"
    src = {"main.go": b'''package main
import "net/http"
func main() { http.HandleFunc("/\\160ing", handler) }
'''}
    assert {(r.method, r.full_path) for r in go_routes(GoRepo(src))} == {("ANY", "/ping")}
