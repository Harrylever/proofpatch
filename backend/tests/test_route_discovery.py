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


# Tier 2 (Saturday): a router passed into a function. Tier 1 still finds the route, at low
# confidence and without the mount prefix, which is the safety net doing its job.
@pytest.mark.parametrize("case,path,tier1_path", [
    ("09_dynamic_registration", "/api/dyn", "/dyn"),
    ("11_middleware_generated", "/healthz", "/healthz"),
])
def test_tier2_patterns_are_found_but_only_at_low_confidence(case, path, tier1_path):
    assert pairs(case) == {("GET", tier1_path)}
    assert all(r.confidence == "low" for r in routes(case))


@pytest.mark.xfail(strict=True, reason="tier 2 (Saturday): bind call arguments to function parameters")
@pytest.mark.parametrize("case,path", [
    ("09_dynamic_registration", "/api/dyn"),
    ("11_middleware_generated", "/healthz"),
])
def test_tier2_patterns_resolve_with_high_confidence_and_full_path(case, path):
    assert pairs(case, "high") == {("GET", path)}
