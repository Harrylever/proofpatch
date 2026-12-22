"""Tier 1 route discovery against tests/route_repo (one tiny app per pattern). Offline, no model."""
from pathlib import Path

import pytest

from proofpatch.ingest import collect_files
from proofpatch.mapper import RepoIndex, map_sources
from proofpatch.routes import discover

REPO = Path(__file__).parent / "route_repo"


def load(case: str) -> dict[str, bytes]:
    root = REPO / case
    return {f: (root / f).read_bytes() for f in collect_files(root, 200).files}


def routes(case: str):
    return discover(RepoIndex(load(case)))


def pairs(case: str, confidence: str | None = None) -> set[tuple[str, str]]:
    return {(r.method, r.full_path) for r in routes(case) if confidence in (None, r.confidence)}


def test_01_express_instance_any_variable_name():
    assert pairs("01_express_instance", "high") == {
        ("GET", "/ping"), ("POST", "/items"), ("DELETE", "/other/:id")}


def test_02_router_instance_including_destructured_Router():
    rs = routes("02_router_instance")
    assert {(r.method, r.full_path, r.confidence) for r in rs} == {
        ("GET", "/a", "high"), ("POST", "/b", "high")}
    assert not any(r.mounted for r in rs)  # routers nobody mounted


def test_03_router_alias():
    assert pairs("03_router_alias", "high") == {("GET", "/viaalias"), ("GET", "/al/x")}


def test_04_imported_routers_require_inline_require_and_esm():
    assert pairs("04_imported_router", "high") == {
        ("GET", "/users/list"), ("GET", "/lazy/inline"), ("GET", "/orders/recent")}


def test_05_mounted_routers_nested_and_mounted_twice():
    assert pairs("05_mounted_routers", "high") == {
        ("GET", "/api/v2/ping"), ("GET", "/legacy/ping")}
    assert all(r.mounted for r in routes("05_mounted_routers"))


def test_06_http_and_https_create_server_mark_app_served_and_attribute_routes():
    rs = routes("06_http_server")
    assert {(r.method, r.full_path) for r in rs} == {("GET", "/ping"), ("GET", "/added-in-server")}
    assert all(r.served and r.confidence == "high" for r in rs)


def test_07_chained_route_handlers():
    assert pairs("07_chained_route", "high") == {
        ("GET", "/api/users"), ("POST", "/api/users"), ("DELETE", "/api/users"), ("ALL", "/x")}


def test_08_exported_apps_and_routers_all_export_styles():
    assert pairs("08_exported_apps", "high") == {
        ("GET", "/lib/one"), ("GET", "/lib2/two"), ("GET", "/lib3/three"),
        ("GET", "/exported-app"), ("GET", "/clause")}


def test_10_conditional_routes_keep_their_condition():
    by = {r.full_path: r for r in routes("10_conditional_routes")}
    assert set(by) == {"/debug/env", "/prod-only", "/also-prod", "/dev-only", "/always"}
    assert by["/debug/env"].non_prod and "NODE_ENV" in by["/debug/env"].condition
    assert by["/dev-only"].non_prod
    assert not by["/prod-only"].non_prod and "not (" in by["/prod-only"].condition
    assert not by["/also-prod"].non_prod and by["/also-prod"].condition
    assert by["/always"].condition == "" and not by["/always"].non_prod


def test_10_non_production_route_is_a_finding_on_its_own():
    env = {p.route for p in map_sources(load("10_conditional_routes")) if p.sink.kind == "env_route"}
    assert env == {"/debug/env", "/dev-only"}


def test_12_safety_net_keeps_untraceable_routes_at_low_confidence():
    rs = routes("12_safety_net")
    assert [(r.method, r.full_path, r.confidence) for r in rs] == [("GET", "/mystery", "low")]


# Tier 2: an app or router passed into a helper function. The parameter is bound to the
# object the caller passes, so the route resolves with high confidence and its full mount path,
# and there is no leftover low-confidence copy from the safety net.
@pytest.mark.parametrize("case,path", [
    ("09_dynamic_registration", "/api/dyn"),
    ("11_middleware_generated", "/healthz"),
])
def test_tier2_helper_function_registration_resolves(case, path):
    rs = routes(case)
    assert [(r.method, r.full_path, r.confidence) for r in rs] == [("GET", path, "high")]


# NestJS: routes come from @Controller(prefix) classes and @Get/@Post/... method decorators
# imported from @nestjs/common (named, aliased or namespace), joined with app.setGlobalPrefix.
def test_13_nestjs_decorated_controllers():
    rs = routes("13_nestjs")
    assert {(r.method, r.full_path, r.confidence) for r in rs} == {
        ("GET", "/api/users", "high"), ("GET", "/api/users/search", "high"), ("GET", "/api/users/:id", "high"),
        ("POST", "/api/users", "high"), ("DELETE", "/api/users/:id", "high"),
        ("PATCH", "/api/admin/a", "high"), ("PATCH", "/api/admin/b", "high"),
        ("GET", "/api/healthz", "high")}


def test_13_nestjs_handler_is_the_decorated_method():
    by = {(r.method, r.full_path): r for r in routes("13_nestjs")}
    r = by[("GET", "/api/users/:id")]
    assert r.file == "src/users/users.controller.ts" and r.line == 18
    assert [h.type for h in r.handler_args] == ["method_definition"]
    assert r.handler_args[0].child_by_field_name("name").text == b"find"


def test_20_fastify_routes_plugins_and_route_objects():
    assert pairs("20_fastify", "high") == {
        ("GET", "/ping"), ("POST", "/login"), ("DELETE", "/items/:id"),
        ("GET", "/multi"), ("POST", "/multi"),
        ("GET", "/users/list"), ("GET", "/users/admin/stats"), ("GET", "/v2/inline")}


def test_21_hono_routes_subapps_and_on_methods():
    assert pairs("21_hono", "high") == {
        ("GET", "/ping"), ("POST", "/login"), ("GET", "/multi"), ("POST", "/multi"),
        ("GET", "/users/:id"), ("GET", "/users/search"), ("GET", "/admin/stats")}


def test_22_sveltekit_endpoints():
    assert pairs("22_sveltekit", "high") == {
        ("GET", "/api/ping"), ("POST", "/api/ping"), ("DELETE", "/users/:id"), ("GET", "/health")}


def test_23_remix_flat_routes():
    assert pairs("23_remix", "high") == {
        ("GET", "/api/ping"), ("POST", "/api/ping"), ("GET", "/users/:id"), ("GET", "/")}


def test_24_nuxt_server_routes():
    assert pairs("24_nuxt", "high") == {
        ("GET", "/api/ping"), ("DELETE", "/api/users/:id"), ("ANY", "/health")}
