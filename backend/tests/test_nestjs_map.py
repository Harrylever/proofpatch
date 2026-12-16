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


def test_dto_validators_do_nothing_without_a_validation_pipe():
    # 15_nestjs_inputs has no ValidationPipe anywhere, so class-validator decorators never run
    rs = by_route(inputs(), "POST", "/items")
    assert len(rs) == 1 and rs[0].sink.tainted
    qty = by_route(inputs(), "POST", "/items/qty")
    assert len(qty) == 1 and qty[0].sink.tainted  # dto.qty is @IsInt() but nothing enforces it


def mapped(case):
    root = REPO / case
    return map_sources({str(f.relative_to(root)): f.read_bytes() for f in root.rglob("*") if f.is_file()})


def test_global_validation_pipe_makes_int_dto_field_safe_and_string_field_tainted():
    rs = mapped("16_nestjs_validation")
    create = by_route(rs, "POST", "/items")
    assert len(create) == 1 and create[0].sink.tainted  # dto.name is @IsString()
    qty = by_route(rs, "POST", "/items/qty")
    assert len(qty) == 1 and not qty[0].sink.tainted  # dto.qty is @IsInt(), ValidationPipe active


def test_validation_pipe_on_method_or_param_also_enables_dto_safety():
    rs = mapped("17_nestjs_pipes")
    assert by_route(rs, "POST", "/items")[0].sink.tainted  # @UsePipes active, but dto.name is @IsString()
    assert not by_route(rs, "POST", "/items/qty-method")[0].sink.tainted  # @UsePipes on the method
    assert not by_route(rs, "POST", "/items/qty")[0].sink.tainted  # ValidationPipe on the parameter
    # no pipe on this handler: the @IsInt() decorator does nothing
    assert by_route(rs, "POST", "/items/raw")[0].sink.tainted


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


# --- shared helpers and DTO safety across hops ------------------------------------------------

def test_shared_helper_is_traced_again_when_a_later_call_carries_user_input():
    files = {
        "src/items.controller.ts": b"""
import { Controller, Get, Inject, Param } from '@nestjs/common';
import { IItemsService } from './items.interface';

@Controller('items')
export class ItemsController {
  constructor(@Inject('ITEMS_SERVICE') private readonly items: IItemsService) {}

  @Get(':id')
  find(@Param('id') id: string) {
    this.items.seed('constant');
    return this.items.lookup(id);
  }
}
""",
        "src/items.interface.ts": b"""
export interface IItemsService { seed(x: string): any; lookup(x: string): any; }
""",
        "src/items.service.ts": b"""
import { Inject, Injectable } from '@nestjs/common';
import { IItemsRepository } from './repository.interface';
import { IItemsService } from './items.interface';

@Injectable()
export class ItemsServiceImpl implements IItemsService {
  constructor(@Inject('ITEMS_REPOSITORY') private readonly repo: IItemsRepository) {}
  seed(x: string) { return this.repo.query(x); }
  lookup(x: string) { return this.repo.query(x); }
}
""",
        "src/repository.interface.ts": b"""
export interface IItemsRepository { query(x: string): any; }
""",
        "src/items.repository.ts": b"""
import { db } from './db';
import { IItemsRepository } from './repository.interface';

export class ItemsRepository implements IItemsRepository {
  query(v: string) { return db.query('SELECT ' + v); }
}
""",
        "src/items.module.ts": b"""
import { Module } from '@nestjs/common';
import { ItemsController } from './items.controller';
import { ItemsServiceImpl } from './items.service';
import { ItemsRepository } from './items.repository';

@Module({
  controllers: [ItemsController],
  providers: [
    { provide: 'ITEMS_SERVICE', useClass: ItemsServiceImpl },
    { provide: 'ITEMS_REPOSITORY', useClass: ItemsRepository },
  ],
})
export class ItemsModule {}
""",
        "src/db.ts": b"export const db: any = {};\n",
    }
    rs = by_route(map_sources(files), "GET", "/items/:id")
    lookup = [p for p in rs if p.via == "this.items.lookup -> this.repo.query"]
    assert len(lookup) == 1  # the shared helper is traced again for the tainted call
    assert lookup[0].sink.tainted and "@Param('id') id" in lookup[0].sink.trace


def test_safe_dto_field_stays_safe_when_the_dto_is_passed_to_a_service():
    rs = by_route(mapped("16_nestjs_validation"), "POST", "/items/svc")
    assert len(rs) == 1
    p = rs[0]
    assert p.via == "this.items.updateQty -> this.repo.setQty"
    assert not p.sink.tainted  # dto.qty is @IsInt() and a global ValidationPipe is active


# --- nice-to-haves: more pipes/validators, input decorators, class @UsePipes, property @Inject ---

def extras():
    return mapped("18_nestjs_extras")


def test_uuid_pipe_and_pipe_only_argument_are_safe():
    rs = extras()
    assert by_route(rs, "GET", "/items/uuid/:id") == []
    assert by_route(rs, "GET", "/items/limit") == []


def test_class_level_use_pipes_parse_int_makes_params_safe():
    assert by_route(extras(), "GET", "/piped/class") == []


def test_comment_between_decorator_and_method_does_not_drop_the_route():
    rs = by_route(extras(), "GET", "/items/commented")
    assert len(rs) == 1 and rs[0].sink.tainted


def test_ip_session_and_uploaded_file_are_user_input():
    rs = extras()
    for method, route, label in [("GET", "/items/ip", "@Ip() ip"), ("GET", "/items/session", "@Session() session"),
                                 ("POST", "/items/upload", "@UploadedFile() file")]:
        found = by_route(rs, method, route)
        assert len(found) == 1 and found[0].sink.tainted, route
        assert [s.expr for s in found[0].sources] == [label]


def test_is_uuid_validator_is_safe_when_a_validation_pipe_is_active():
    found = by_route(extras(), "POST", "/items/search")
    assert len(found) == 1 and not found[0].sink.tainted


def test_inject_on_a_class_property_is_followed():
    found = by_route(extras(), "GET", "/repo/:id")
    assert len(found) == 1
    assert found[0].via == "this.repo.lookup" and found[0].sink.tainted
