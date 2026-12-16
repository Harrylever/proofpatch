"""Mapping NestJS routes: @Body/@Param/@Query params are user input, and `this.service.x()`
calls on constructor-injected services are followed one hop, the way Express DAO calls are."""
from pathlib import Path

from proofpatch.mapper import map_sources

REPO = Path(__file__).parent / "route_repo"


def findings(case: str = "13_nestjs"):
    root = REPO / case
    return map_sources({str(f.relative_to(root)): f.read_bytes() for f in root.rglob("*") if f.is_file()})


def by_route(rs, method, route):
    return [r for r in rs if r.method == method and r.route == route]


def test_param_flows_through_injected_service_into_sql():
    rs = by_route(findings(), "GET", "/api/users/:id")
    assert len(rs) == 1
    p = rs[0]
    assert p.sink.kind == "sql" and p.sink.call == "db.query"
    assert p.sink.file == "src/users/users.service.ts" and p.sink.line == 9
    assert p.via == "this.users.byId"
    assert p.sink.tainted and "@Param('id') id" in p.sink.trace
    assert [s.expr for s in p.sources] == ["@Param('id') id"]


def test_body_object_flows_through_injected_service():
    rs = by_route(findings(), "POST", "/api/users")
    assert len(rs) == 1
    p = rs[0]
    assert p.sink.kind == "sql" and p.sink.tainted and "@Body() body" in p.sink.trace
    assert [s.expr for s in p.sources] == ["@Body() body"]
    assert p.via == "this.users.create"


def test_query_param_flows_through_injected_service():
    rs = by_route(findings(), "GET", "/api/users/search")
    assert len(rs) == 1
    assert rs[0].sink.tainted and "@Query('q') q" in rs[0].sink.trace


def test_named_body_field_is_tainted_in_the_handler_itself():
    rs = by_route(findings(), "PATCH", "/api/admin/a")
    assert len(rs) == 1
    p = rs[0]
    assert p.sink.kind == "sql" and p.sink.tainted and p.via == ""
    assert "@common.Body('role') role" in p.sink.trace
    assert [s.expr for s in p.sources] == ["@common.Body('role') role"]


def test_routes_without_user_input_produce_no_path():
    rs = findings()
    assert by_route(rs, "GET", "/api/users") == []
    assert by_route(rs, "DELETE", "/api/users/:id") == []
    assert by_route(rs, "GET", "/api/healthz") == []


# --- multi-hop chains, token/interface injection, destructured params -------------------------

def deep(case="14_nestjs_services"):
    root = REPO / case
    return map_sources({str(f.relative_to(root)): f.read_bytes() for f in root.rglob("*") if f.is_file()})


def test_token_injected_service_and_interface_injected_repo_are_followed():
    rs = by_route(deep(), "GET", "/users/:id")
    assert len(rs) == 1
    p = rs[0]
    assert p.via == "this.users.byId -> this.repo.findById"
    assert p.sink.kind == "sql" and p.sink.file == "src/users/users.repository.ts" and p.sink.line == 6
    assert p.sink.tainted and "@Param() { id }" in p.sink.trace
    assert [s.expr for s in p.sources] == ["@Param() { id }"]
    assert "this.users.byId(id)" in p.snippet and "this.repo.findById(id)" in p.snippet


def test_three_hops_with_a_this_method_call_in_between():
    rs = by_route(deep(), "GET", "/users/name/:name")
    assert len(rs) == 1
    p = rs[0]
    assert p.via == "this.users.byName -> this.repo.byName -> this.helper"
    assert p.sink.file == "src/users/users.repository.ts" and p.sink.line == 18
    assert p.sink.tainted


def test_fourth_hop_is_not_followed():
    assert by_route(deep(), "GET", "/users/deep/:name") == []


def test_destructured_body_is_tainted_through_service():
    rs = by_route(deep(), "POST", "/users")
    assert len(rs) == 1
    p = rs[0]
    assert p.via == "this.users.byEmail -> this.repo.findByEmail"
    assert p.sink.tainted and "@Body() { email }" in p.sink.trace
    assert [s.expr for s in p.sources] == ["@Body() { email }"]


# --- @Req(), pipes, DTO validators, guards ----------------------------------------------------

def inputs():
    root = REPO / "15_nestjs_inputs"
    return map_sources({str(f.relative_to(root)): f.read_bytes() for f in root.rglob("*") if f.is_file()})


def test_req_parameter_any_name_is_user_input():
    rs = by_route(inputs(), "GET", "/items/owner")
    assert len(rs) == 1
    p = rs[0]
    assert p.sink.tainted and "@Req() request" in p.sink.trace
    assert [s.expr for s in p.sources] == ["@Req() request"]


def test_parse_int_pipe_makes_the_param_safe():
    assert by_route(inputs(), "GET", "/items/:id") == []


def test_use_pipes_parse_bool_makes_the_body_safe():
    assert by_route(inputs(), "POST", "/items/bulk") == []


def test_dto_string_field_stays_tainted_and_int_field_is_safe():
    rs = by_route(inputs(), "POST", "/items")
    assert len(rs) == 1 and rs[0].sink.tainted  # dto.name is @IsString()
    qty = by_route(inputs(), "POST", "/items/qty")
    assert len(qty) == 1 and not qty[0].sink.tainted  # dto.qty is @IsInt()


def test_guarded_route_records_its_guards_and_unguarded_has_none():
    rs = by_route(inputs(), "POST", "/items")
    assert rs[0].guards == ["AuthGuard"]
    assert by_route(inputs(), "GET", "/items/search")[0].guards == []


def test_triage_prompt_shows_guards():
    from proofpatch.triage import _prompt
    guarded = by_route(inputs(), "POST", "/items")[0]
    assert "guarded by AuthGuard" in _prompt(guarded)
    plain = by_route(inputs(), "GET", "/items/search")[0]
    assert "guarded by" not in _prompt(plain)
