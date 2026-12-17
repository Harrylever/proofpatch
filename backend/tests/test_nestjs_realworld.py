"""Real-world NestJS (immich): enum/const route paths, startup-file priority under the file cap,
NoSQL only where MongoDB is used, unresolved injected services, and custom auth decorators."""
import json
from pathlib import Path

from proofpatch.ingest import collect_files
from proofpatch.mapper import RepoIndex, map_repo, map_sources
from proofpatch.routes import discover
from proofpatch.triage import _prompt, triage

REPO = Path(__file__).parent / "route_repo"


def test_enum_members_and_const_strings_resolve_as_route_paths():
    root = REPO / "19_nestjs_enums"
    files = {str(f.relative_to(root)): f.read_bytes() for f in root.rglob("*") if f.is_file()}
    rs = discover(RepoIndex(files))
    assert {(r.method, r.full_path) for r in rs} == {("GET", "/assets/:id"), ("GET", "/users")}


def test_scan_priority_reads_entrypoints_modules_and_controllers_first(tmp_path):
    (tmp_path / "src").mkdir()
    for i in range(250):
        (tmp_path / f"src/util-{i:03d}.ts").write_text(f"export const x{i} = 1;")
    (tmp_path / "src/main.ts").write_text("import '@nestjs/core';")
    (tmp_path / "src/app.module.ts").write_text("export class AppModule {}")
    (tmp_path / "src/users.controller.ts").write_text("export class UsersController {}")
    (tmp_path / "src/users.service.ts").write_text("export class UsersService {}")
    ing = collect_files(tmp_path, 10)
    assert ing.truncated
    assert "src/main.ts" in ing.files and "src/app.module.ts" in ing.files
    assert "src/users.controller.ts" in ing.files and "src/users.service.ts" in ing.files


def test_nosql_requires_a_mongodb_or_mongoose_dependency(tmp_path):
    (tmp_path / "app.js").write_text(
        "const app = require('express')();\n"
        "app.delete('/users/:id', (req, res) => { col.remove({ id: req.params.id }); });\n")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "^4"}}))
    assert map_repo(tmp_path, ["app.js"]) == []
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "^4", "mongoose": "^8"}}))
    assert [p.sink.kind for p in map_repo(tmp_path, ["app.js"])] == ["nosql"]


def test_call_on_an_injected_service_is_not_itself_a_nosql_sink():
    # Postgres-backed immich: this.service.remove(id) was labelled NoSQL only because the service
    # file was never read; an injected service call is a hop, not a database call
    files = {"src/items.controller.ts": b"""
import { Controller, Delete, Param } from '@nestjs/common';
import { ItemsService } from './items.service';

@Controller('items')
export class ItemsController {
  constructor(private readonly items: ItemsService) {}

  @Delete(':id')
  remove(@Param('id') id: string) {
    return this.items.remove(id);
  }
}
"""}
    assert map_sources(files) == []


def test_unresolved_service_call_is_noted_for_triage_and_caps_the_score():
    files = {"src/admin.controller.ts": b"""
import { Controller, Get, Param, Res } from '@nestjs/common';
import { BackupService } from './backup.service';

@Controller('admin')
export class AdminController {
  constructor(private readonly backups: BackupService) {}

  @Get('backups/:filename')
  download(@Param('filename') filename: string, @Res() res: any) {
    const file = this.backups.pathFor(filename);
    return res.sendFile(file);
  }
}
"""}
    paths = map_sources(files)
    assert len(paths) == 1
    p = paths[0]
    assert p.sink.kind == "path"
    assert p.unresolved == ["this.backups.pathFor(filename)"]
    assert "not available" in _prompt(p) and "this.backups.pathFor" in _prompt(p)

    class FakeNexus:
        def chat(self, *a, **k):
            return '{"exploitable": true, "vuln_type": "Path traversal", "score": 9, "reason": "x"}'

    findings = triage(paths, FakeNexus())
    assert findings[0]["score"] == 7  # capped: the deciding service body was never shown


def test_custom_authenticated_decorator_is_recorded_as_a_guard():
    files = {"src/admin.controller.ts": b"""
import { Controller, Get } from '@nestjs/common';
import { Authenticated } from './decorators';

@Controller('admin')
export class AdminController {
  @Authenticated({ admin: true })
  @Get('users')
  list() {
    return [];
  }
}
"""}
    rs = discover(RepoIndex(files))
    assert len(rs) == 1 and rs[0].guards == ["Authenticated({ admin: true })"]


def _f(kind="path", vuln_type="path_traversal", exploitable=False, route_file="src/a.controller.ts",
       file="src/a.controller.ts", guards=None, unresolved=None):
    return {"path": {"id": "P", "method": "GET", "route": "/x", "file": file, "route_file": route_file,
                     "lines": [1], "via": "", "guards": guards or [], "unresolved": unresolved or [],
                     "sink": {"kind": kind, "call": "sendFile", "line": 1, "file": file}},
            "score": 2, "exploitable": exploitable, "parsed": True, "vuln_type": vuln_type, "reason": "r"}


def test_finding_label_comes_from_the_sink_kind_not_the_model_free_text():
    from proofpatch.pipeline import finding_card
    for vt in ("Path traversal", "path traversal", "path_traversal"):
        assert finding_card(_f(vuln_type=vt))["label"] == "Path traversal"
    assert finding_card(_f(kind="nosql", vuln_type="nosql_injection"))["label"] == "NoSQL injection"


def test_finding_card_names_the_app_and_its_auth_and_missing_code():
    from proofpatch.pipeline import finding_card
    c = finding_card(_f(route_file="src/maintenance/maintenance-worker.controller.ts",
                        guards=["Authenticated({ admin: true })"], unresolved=["this.svc.get(id)"]))
    assert c["app"] == "maintenance"
    assert c["guards"] == ["Authenticated({ admin: true })"]
    assert c["unresolved"] == ["this.svc.get(id)"]
    assert finding_card(_f(route_file="src/controllers/a.controller.ts"))["app"] is None


def test_path_alias_imports_with_js_extension_resolve_enum_paths_and_global_prefix():
    # immich: `import { RouteKey } from 'src/enum.js'` (tsconfig baseUrl alias, .js -> .ts) and
    # setGlobalPrefix in app.common.ts, which imports @nestjs/platform-express, not @nestjs/core
    files = {
        "src/enum.ts": b"export enum RouteKey {\n  Asset = 'assets',\n}\n",
        "src/app.common.ts": b"import { NestExpressApplication } from '@nestjs/platform-express';\n"
                             b"export function configure(app: NestExpressApplication) {\n"
                             b"  app.setGlobalPrefix('api', { exclude: [] });\n}\n",
        "src/controllers/asset.controller.ts": b"import { Controller, Get } from '@nestjs/common';\n"
                                               b"import { RouteKey } from 'src/enum.js';\n\n"
                                               b"@Controller(RouteKey.Asset)\nexport class AssetController {\n"
                                               b"  @Get(':id/original')\n  original() { return 1; }\n}\n",
    }
    rs = discover(RepoIndex(files))
    assert [(r.method, r.full_path) for r in rs] == [("GET", "/api/assets/:id/original")]


def test_enum_and_constants_files_are_read_early_under_the_file_cap(tmp_path):
    (tmp_path / "src").mkdir()
    for i in range(50):
        (tmp_path / f"src/aaa-{i:03d}.ts").write_text("export const x = 1;")
    (tmp_path / "src/enum.ts").write_text("export enum RouteKey { Asset = 'assets' }")
    (tmp_path / "src/constants.ts").write_text("export const USERS = 'users';")
    ing = collect_files(tmp_path, 5)
    assert "src/enum.ts" in ing.files and "src/constants.ts" in ing.files


def test_custom_access_decorators_by_name_are_recorded_as_guards():
    files = {"src/maintenance/worker.controller.ts": b"""
import { Controller, Get } from '@nestjs/common';
import { MaintenanceRoute, ApiDoc } from '../decorators';

@Controller()
export class WorkerController {
  @Get('admin/backups')
  @MaintenanceRoute()
  @ApiDoc('list')
  list() {
    return [];
  }
}
"""}
    rs = discover(RepoIndex(files))
    assert len(rs) == 1 and rs[0].guards == ["MaintenanceRoute()"]  # ApiDoc is documentation, not auth


def test_injected_database_clients_keep_their_sinks():
    # an injected DB client is not an application service: its calls are the database calls
    files = {"src/items.controller.ts": b"""
import { Controller, Get, Query } from '@nestjs/common';
import { InjectModel } from '@nestjs/mongoose';
import { DataSource } from 'typeorm';
import { Model } from 'mongoose';
import { ItemsService } from './items.service';

@Controller('items')
export class ItemsController {
  constructor(
    private readonly dataSource: DataSource,
    @InjectModel('Item') private readonly itemModel: Model<any>,
    private readonly items: ItemsService,
  ) {}

  @Get('sql')
  bySql(@Query('id') id: string) {
    return this.dataSource.query('SELECT * FROM items WHERE id = ' + id);
  }

  @Get('mongo')
  byMongo(@Query('name') name: string) {
    return this.itemModel.find({ name: name });
  }

  @Get('svc')
  bySvc(@Query('id') id: string) {
    return this.items.remove(id);
  }
}
"""}
    paths = map_sources(files)
    got = {(p.route, p.sink.kind, p.sink.call) for p in paths}
    assert ("/items/sql", "sql", "this.dataSource.query") in got
    assert ("/items/mongo", "nosql", "this.itemModel.find") in got
    assert not any(p.route == "/items/svc" for p in paths)  # unread app service: a hop, not a sink
    sql = next(p for p in paths if p.route == "/items/sql")
    assert sql.unresolved == []  # a DB client is not a missing service body


def test_unread_calls_inside_reached_methods_are_recorded_for_their_paths():
    # the sink is in BackupService (read); the code deciding the path is in PathService (not read)
    files = {
        "src/backup.controller.ts": b"""
import { Controller, Get, Param } from '@nestjs/common';
import { BackupService } from './backup.service';

@Controller('backups')
export class BackupController {
  constructor(private readonly backups: BackupService) {}

  @Get(':name')
  download(@Param('name') name: string) {
    return this.backups.read(name);
  }
}
""",
        "src/backup.service.ts": b"""
import { readFileSync } from 'fs';
import { PathService } from './path.service';

export class BackupService {
  constructor(private readonly paths: PathService) {}

  read(name: string) {
    const file = this.paths.resolve(name);
    return readFileSync(file);
  }
}
""",
    }
    paths = map_sources(files)
    assert len(paths) == 1
    p = paths[0]
    assert p.via == "this.backups.read" and p.sink.kind == "path"
    assert p.unresolved == ["this.paths.resolve(name)"]


# --- CodeRabbit round on PR #17 ----------------------------------------------------------------

def test_nosql_stays_on_when_a_workspace_app_uses_mongoose(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"private": True, "workspaces": ["apps/*"]}))
    app = tmp_path / "apps" / "api"
    app.mkdir(parents=True)
    (app / "package.json").write_text(json.dumps({"dependencies": {"express": "^4", "mongoose": "^8"}}))
    (app / "app.js").write_text(
        "const app = require('express')();\n"
        "app.delete('/users/:id', (req, res) => { col.remove({ id: req.params.id }); });\n")
    assert [p.sink.kind for p in map_repo(tmp_path, ["apps/api/app.js"])] == ["nosql"]


def test_app_badge_only_comes_from_an_app_boundary():
    from proofpatch.pipeline import _app_of
    assert _app_of("src/users/users.controller.ts") is None              # a feature folder
    assert _app_of("apps/api/src/users/users.controller.ts") == "api"    # a workspace app
    assert _app_of("src/maintenance/maintenance-worker.controller.ts") == "maintenance"
    assert _app_of("src/controllers/asset.controller.ts") is None


def test_swagger_documentation_decorators_are_not_guards():
    files = {"src/a.controller.ts": b"""
import { Controller, Get } from '@nestjs/common';
import { ApiUnauthorizedResponse } from '@nestjs/swagger';

@Controller('a')
export class AController {
  @ApiUnauthorizedResponse()
  @Get()
  list() {
    return [];
  }
}
"""}
    rs = discover(RepoIndex(files))
    assert len(rs) == 1 and rs[0].guards == []


def test_template_paths_with_substitutions_stay_dynamic():
    files = {
        "src/paths.ts": b"const suffix = 'x';\nexport const USERS = `users/${suffix}`;\nexport const PLAIN = `plain`;\n",
        "src/a.controller.ts": b"""
import { Controller, Get } from '@nestjs/common';
import { USERS, PLAIN } from './paths';

@Controller(USERS)
export class AController {
  @Get()
  list() { return []; }
}

@Controller(PLAIN)
export class BController {
  @Get()
  list() { return []; }
}
""",
    }
    paths = {r.full_path for r in discover(RepoIndex(files))}
    assert paths == {"/<dynamic>", "/plain"}


def test_path_constants_resolve_in_module_scope_not_inside_functions():
    files = {"src/a.controller.ts": b"""
import { Controller, Get } from '@nestjs/common';

function helper() {
  const PATH = 'internal';
  return PATH;
}
const PATH = 'users';

@Controller(PATH)
export class AController {
  @Get()
  list() { return []; }
}
"""}
    assert [r.full_path for r in discover(RepoIndex(files))] == ["/users"]
