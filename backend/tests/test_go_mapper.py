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
