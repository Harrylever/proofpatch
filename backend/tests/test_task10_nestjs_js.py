"""Task 10: JS/TS and NestJS (brief §5) — app/route-specific validation pipes, the NestJS provider
graph (useFactory/useValue/useExisting, inject arrays, tokens, @Optional, global/imported/re-exported
modules, forwardRef, dynamic modules), ORM receiver provenance, imported/barrel/namespace/CJS
handlers, controller inheritance and versioned routes."""
import pytest

from proofpatch.mapper import RepoIndex, _calls, _injected, map_sources
from proofpatch.routes import discover


def js(files, stats=None):
    return map_sources({k: v.encode() if isinstance(v, str) else v for k, v in files.items()}, stats=stats)


def routes(files):
    ri = RepoIndex({k: v.encode() if isinstance(v, str) else v for k, v in files.items()})
    return {(r.method, r.full_path) for r in discover(ri)}


DTO = """
import { IsInt, IsString } from 'class-validator';
export class ItemDto { @IsString() name: string; @IsInt() qty: number; }
"""


def nest_files(controller_body: str, module_providers: str = "", main_extra: str = "", extra_files=None,
               main_pipe: str = "new ValidationPipe({ transform: true, whitelist: true })",
               module_imports: str = ""):
    files = {
        "src/dto.ts": DTO,
        "src/db.ts": "export const db: any = {};\n",
        "src/items.controller.ts": "import { Body, Controller, Get, Post, Query, UsePipes, ValidationPipe } from '@nestjs/common';\n"
                                   "import { ItemDto } from './dto';\nimport { db } from './db';\n"
                                   "@Controller('items')\nexport class ItemsController {\n" + controller_body + "\n}\n",
        "src/items.module.ts": "import { Module } from '@nestjs/common';\nimport { ItemsController } from './items.controller';\n"
                               "@Module({ controllers: [ItemsController]" + (", providers: [" + module_providers + "]" if module_providers else "")
                               + (", imports: [" + module_imports + "]" if module_imports else "") + " })\nexport class ItemsModule {}\n",
        "src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { ItemsModule } from './items.module';\n"
                             "@Module({ imports: [ItemsModule] })\nexport class AppModule {}\n",
        "src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { ValidationPipe } from '@nestjs/common';\n"
                       "import { AppModule } from './app.module';\nasync function bootstrap() {\n"
                       "  const app = await NestFactory.create(AppModule);\n"
                       + (f"  app.useGlobalPipes({main_pipe});\n" if main_pipe else "") + main_extra +
                       "  await app.listen(3000);\n}\nbootstrap();\n",
    }
    if extra_files:
        files.update(extra_files)
    return files


# ---------- 5.1 app/route-specific validation ----------

def test_global_pipe_on_correct_app_makes_int_field_safe_and_string_tainted():
    files = nest_files("""
  @Post('qty')
  updateQty(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }
  @Post('name')
  create(@Body() dto: ItemDto) { return db.query("INSERT INTO items (name) VALUES ('" + dto.name + "')"); }
""")
    by = {p.route: p for p in js(files)}
    assert not by["/items/qty"].sink.tainted  # @IsInt + ValidationPipe on the app that serves it
    assert by["/items/name"].sink.tainted    # @IsString is not sanitization


def test_pipe_on_a_second_app_does_not_protect_the_other_app():
    files = nest_files(
        """
  @Post('qty')
  updateQty(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }
""",
        main_pipe="",
        extra_files={
            "src/other.controller.ts": "import { Body, Controller, Post } from '@nestjs/common';\nimport { ItemDto } from './dto';\nimport { db } from './db';\n"
                                       "@Controller('other')\nexport class OtherController {\n  @Post('qty')\n  updateQty(@Body() dto: ItemDto) { return db.query('UPDATE other SET qty = ' + dto.qty); }\n}\n",
            "src/other.module.ts": "import { Module } from '@nestjs/common';\nimport { OtherController } from './other.controller';\n"
                                   "@Module({ controllers: [OtherController] })\nexport class OtherModule {}\n",
            "src/other-main.ts": "import { NestFactory } from '@nestjs/core';\nimport { ValidationPipe } from '@nestjs/common';\n"
                                 "import { OtherModule } from './other.module';\nasync function b() {\n"
                                 "  const app = await NestFactory.create(OtherModule);\n  app.useGlobalPipes(new ValidationPipe());\n}\nb();\n",
        })
    by = {p.route: p for p in js(files)}
    assert by["/items/qty"].sink.tainted        # main app has no pipe
    assert not by["/other/qty"].sink.tainted    # the second app's pipe protects its own controller


def test_test_only_bootstrap_pipe_does_not_protect_routes():
    files = nest_files(
        """
  @Post('qty')
  updateQty(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }
""",
        main_pipe="",
        extra_files={
            "src/app.test.ts": "import { NestFactory } from '@nestjs/core';\nimport { ValidationPipe } from '@nestjs/common';\n"
                               "import { AppModule } from './app.module';\nasync function t() {\n"
                               "  const app = await NestFactory.create(AppModule);\n  app.useGlobalPipes(new ValidationPipe());\n}\n",
        })
    by = {p.route: p for p in js(files)}
    assert by["/items/qty"].sink.tainted


def test_controller_method_and_parameter_pipes_and_custom_pipe():
    files = nest_files("""
  @UsePipes(new ValidationPipe())
  @Post('controller')
  controllerPipe(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }

  @UsePipes(new ValidationPipe())
  @Post('method')
  methodPipe(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }

  @Post('param')
  paramPipe(@Body(new ValidationPipe()) dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }

  @UsePipes(new CustomPipe())
  @Post('custom')
  customPipe(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }

  @Post('none')
  noPipe(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }
""", main_pipe="")
    files["src/custom.pipe.ts"] = "export class CustomPipe { transform(v: any) { return v; } }\n"
    files["src/items.controller.ts"] = files["src/items.controller.ts"].replace(
        "import { ItemDto } from './dto';", "import { ItemDto } from './dto';\nimport { CustomPipe } from './custom.pipe';")
    by = {p.route: p for p in js(files)}
    assert not by["/items/controller"].sink.tainted
    assert not by["/items/method"].sink.tainted
    assert not by["/items/param"].sink.tainted
    assert by["/items/custom"].sink.tainted  # a custom pipe is unresolved, not assumed safe
    assert by["/items/none"].sink.tainted


def test_validation_pipe_options_do_not_make_strings_safe():
    files = nest_files(
        """
  @Post('name')
  name(@Body() dto: ItemDto) { db.query("UPDATE items SET name = '" + dto.name + "'"); }
  @Post('qty')
  qty(@Body() dto: ItemDto) { db.query('UPDATE items SET qty = ' + dto.qty); }
""", main_pipe="new ValidationPipe({ transform: true, whitelist: true, forbidNonWhitelisted: true })")
    by = {p.route: p for p in js(files)}
    # whitelist/transform/forbid options do not make @IsString safe; @IsInt is still coerced
    assert by["/items/name"].sink.tainted and not by["/items/qty"].sink.tainted


def test_typescript_types_do_not_sanitize_without_a_pipe():
    files = nest_files("""
  @Get('q')
  q(@Query('q') q: number, @Query('s') s: string) { return db.query('SELECT ' + q + s); }
""", main_pipe="")
    p = js(files)[0]
    assert p.sink.tainted  # `number` is a compile-time type; Nest does not coerce without a pipe


# ---------- 5.2 provider graph ----------

REPO_CLASS = "export class UsersRepository { findById(id: string) { return db.query('SELECT * FROM users WHERE id = ' + id); } }\n"
SERVICE_CLASS = ("import { Inject, Injectable } from '@nestjs/common';\n@Injectable()\nexport class UsersService {\n"
                 "  constructor(@Inject('USER_REPOSITORY') private readonly repo: any) {}\n"
                 "  byId(id: string) { return this.repo.findById(id); }\n}\n")
CONTROLLER_CLASS = ("import { Controller, Get, Inject, Param } from '@nestjs/common';\n@Controller('users')\nexport class UsersController {\n"
                    "  constructor(@Inject('USERS_SERVICE') private readonly users: any) {}\n"
                    "  @Get(':id') find(@Param('id') id: string) { return this.users.byId(id); }\n}\n")


def provider_files(providers: str, imports: str = "", extra_modules: dict | None = None, controller: str = CONTROLLER_CLASS,
                   service: str = SERVICE_CLASS):
    return {
        "src/db.ts": "export const db: any = {};\n",
        "src/users.repository.ts": REPO_CLASS,
        "src/users.service.ts": service,
        "src/users.controller.ts": controller,
        "src/users.module.ts": "import { Module } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
                               "import { UsersService } from './users.service';\nimport { UsersRepository } from './users.repository';\n"
                               "@Module({ controllers: [UsersController], providers: [" + providers + "]"
                               + (", imports: [" + imports + "]" if imports else "") + " })\nexport class UsersModule {}\n",
        "src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { UsersModule } from './users.module';\n"
                             "@Module({ imports: [UsersModule] })\nexport class AppModule {}\n",
        "src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                       "async function b() { const app = await NestFactory.create(AppModule); }\nb();\n",
        **(extra_modules or {}),
    }


def test_use_factory_sync_and_async_with_inject_array_reaches_implementation():
    for factory in ("(db) => new UsersRepository(db)", "async (db) => new UsersRepository(db)"):
        providers = ("{ provide: DATABASE, useFactory: () => new Database(':memory:') }, "
                     "{ provide: 'USERS_SERVICE', useClass: UsersService }, "
                     "{ provide: 'USER_REPOSITORY', useFactory: " + factory + ", inject: [DATABASE] }")
        files = provider_files(providers)
        paths = js(files)
        assert len(paths) == 1, factory
        assert paths[0].via == "this.users.byId -> this.repo.findById" and paths[0].sink.tainted
        ri = RepoIndex({k: v.encode() for k, v in files.items()})
        pdef = ri.resolve_provider(("src/users.module.ts", "UsersModule"), "USER_REPOSITORY")
        assert pdef["kind"] == "useFactory" and pdef["resolved"] and pdef["impl"][2] == "UsersRepository"
        assert pdef["inject"] == ["DATABASE"]


def test_use_value_and_use_existing_and_symbol_tokens():
    providers = ("{ provide: 'USERS_SERVICE', useClass: UsersService }, "
                 "{ provide: 'REPO', useValue: new UsersRepository() }, "
                 "{ provide: 'USER_REPOSITORY', useExisting: 'REPO' }")
    files = provider_files(providers)
    paths = js(files)
    assert len(paths) == 1 and paths[0].sink.tainted and paths[0].via.endswith("this.repo.findById")
    ri = RepoIndex({k: v.encode() for k, v in files.items()})
    pdef = ri.resolve_provider(("src/users.module.ts", "UsersModule"), "USER_REPOSITORY")
    assert pdef["kind"] == "useValue" and pdef["impl"][2] == "UsersRepository"


def test_symbol_inject_token_matches_symbol_provider():
    providers = ("{ provide: TOKEN, useClass: UsersService }, "  # TOKEN is imported from ./token
                 "{ provide: 'USER_REPOSITORY', useClass: UsersRepository }")
    controller = CONTROLLER_CLASS.replace("@Inject('USERS_SERVICE')", "@Inject(TOKEN)")
    controller = "import { TOKEN } from './token';\n" + controller
    files = provider_files(providers, controller=controller, extra_modules={
        "src/token.ts": "export const TOKEN = Symbol('USERS');\n"})
    files["src/users.module.ts"] = files["src/users.module.ts"].replace(
        "import { UsersRepository } from './users.repository';",
        "import { UsersRepository } from './users.repository';\nimport { TOKEN } from './token';")
    paths = js(files)
    assert len(paths) == 1 and paths[0].sink.tainted
    ri = RepoIndex({k: v.encode() for k, v in files.items()})
    pdef = ri.resolve_provider(("src/users.module.ts", "UsersModule"), "TOKEN")
    assert pdef is not None and pdef["impl"][2] == "UsersService"  # resolved through the symbol token


def test_global_module_and_imported_exported_providers_and_reexports():
    # CoreModule is @Global(): FeatureModule uses its exported service without importing it
    files = {
        "src/db.ts": "export const db: any = {};\n",
        "src/users.repository.ts": REPO_CLASS,
        "src/users.service.ts": SERVICE_CLASS.replace("@Inject('USER_REPOSITORY')", "@Inject('REPO')"),
        "src/core.module.ts": "import { Global, Module } from '@nestjs/common';\nimport { UsersService } from './users.service';\n"
                              "import { UsersRepository } from './users.repository';\n"
                              "@Global()\n@Module({ providers: [{ provide: 'REPO', useClass: UsersRepository }, { provide: 'SVC', useClass: UsersService }], exports: ['SVC'] })\n"
                              "export class CoreModule {}\n",
        "src/feature.controller.ts": "import { Controller, Get, Inject, Param } from '@nestjs/common';\n"
                                     "@Controller('feature')\nexport class FeatureController {\n"
                                     "  constructor(@Inject('SVC') private readonly users: any) {}\n"
                                     "  @Get(':id') find(@Param('id') id: string) { return this.users.byId(id); }\n}\n",
        "src/feature.module.ts": "import { Module } from '@nestjs/common';\nimport { FeatureController } from './feature.controller';\n"
                                 "@Module({ controllers: [FeatureController] })\nexport class FeatureModule {}\n",
        "src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { CoreModule } from './core.module';\nimport { FeatureModule } from './feature.module';\n"
                             "@Module({ imports: [CoreModule, FeatureModule] }) export class AppModule {}\n",
        "src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                       "async function b() { const app = await NestFactory.create(AppModule); }\nb();\n",
    }
    paths = js(files)
    assert len(paths) == 1 and paths[0].route == "/feature/:id" and paths[0].sink.tainted


def test_reexported_module_visibility_and_non_exported_provider_not_guessed():
    # UsersModule exports 'SVC'; SharedModule re-exports UsersModule; FeatureModule imports SharedModule
    base = provider_files(
        "{ provide: 'USERS_SERVICE', useClass: UsersService }, { provide: 'USER_REPOSITORY', useClass: UsersRepository }",
        extra_modules={
            "src/users.module.ts": "import { Module } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
                                   "import { UsersService } from './users.service';\nimport { UsersRepository } from './users.repository';\n"
                                   "@Module({ controllers: [], providers: [{ provide: 'USERS_SERVICE', useClass: UsersService }, { provide: 'USER_REPOSITORY', useClass: UsersRepository }], exports: ['USERS_SERVICE'] })\n"
                                   "export class UsersModule {}\n",
            "src/shared.module.ts": "import { Module } from '@nestjs/common';\nimport { UsersModule } from './users.module';\n"
                                    "@Module({ imports: [UsersModule], exports: [UsersModule] }) export class SharedModule {}\n",
            "src/feature.controller.ts": "import { Controller, Get, Inject, Param } from '@nestjs/common';\n@Controller('feature')\nexport class FeatureController {\n"
                                         "  constructor(@Inject('USERS_SERVICE') private readonly users: any) {}\n"
                                         "  @Get(':id') find(@Param('id') id: string) { return this.users.byId(id); }\n}\n",
            "src/feature.module.ts": "import { Module } from '@nestjs/common';\nimport { FeatureController } from './feature.controller';\nimport { SharedModule } from './shared.module';\n"
                                     "@Module({ controllers: [FeatureController], imports: [SharedModule] }) export class FeatureModule {}\n",
        })
    # route the app at FeatureModule instead of UsersModule
    base["src/app.module.ts"] = "import { Module } from '@nestjs/common';\nimport { FeatureModule } from './feature.module';\n" \
                                "@Module({ imports: [FeatureModule] }) export class AppModule {}\n"
    base.pop("src/users.controller.ts", None)
    paths = js(base)
    assert len(paths) == 1 and paths[0].route == "/feature/:id" and paths[0].sink.tainted

    # a provider that is not exported is not visible through an import
    files = provider_files(
        "{ provide: 'USERS_SERVICE', useClass: UsersService }, { provide: 'USER_REPOSITORY', useClass: UsersRepository }",
        extra_modules={
            "src/users.module.ts": "import { Module } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
                                   "import { UsersService } from './users.service';\nimport { UsersRepository } from './users.repository';\n"
                                   "@Module({ controllers: [], providers: [{ provide: 'USERS_SERVICE', useClass: UsersService }, { provide: 'USER_REPOSITORY', useClass: UsersRepository }] })\n"
                                   "export class UsersModule {}\n",
            "src/feature.controller.ts": "import { Controller, Get, Inject, Param } from '@nestjs/common';\n@Controller('feature')\nexport class FeatureController {\n"
                                         "  constructor(@Inject('USERS_SERVICE') private readonly users: any) {}\n"
                                         "  @Get(':id') find(@Param('id') id: string) { return this.users.byId(id); }\n}\n".replace("import { Controller,", "import { Controller,"),
            "src/feature.module.ts": "import { Module } from '@nestjs/common';\nimport { FeatureController } from './feature.controller';\nimport { UsersModule } from './users.module';\n"
                                     "@Module({ controllers: [FeatureController], imports: [UsersModule] }) export class FeatureModule {}\n",
        })
    files["src/feature.controller.ts"] = files["src/feature.controller.ts"].replace("import { Controller, Get", "import { Controller, Get")
    files["src/app.module.ts"] = "import { Module } from '@nestjs/common';\nimport { FeatureModule } from './feature.module';\n" \
                                 "@Module({ imports: [FeatureModule] }) export class AppModule {}\n"
    ri = RepoIndex({k: v.encode() for k, v in files.items()})
    assert ri.resolve_provider(("src/feature.module.ts", "FeatureModule"), "USERS_SERVICE") is None


def test_forward_ref_and_dynamic_module_imports_and_optional_and_dynamic_factory():
    files = provider_files(
        "{ provide: 'USERS_SERVICE', useClass: UsersService }, { provide: 'USER_REPOSITORY', useFactory: (cfg) => cfg.repo, inject: ['CONFIG'] }",
        imports="forwardRef(() => CoreModule)",
        extra_modules={
            "src/core.module.ts": "import { Module } from '@nestjs/common';\n@Module({ providers: [{ provide: 'CONFIG', useValue: {} }], exports: ['CONFIG'] })\nexport class CoreModule {}\n",
        })
    files["src/users.module.ts"] = files["src/users.module.ts"].replace(
        "import { Module } from '@nestjs/common';",
        "import { Module } from '@nestjs/common';\nimport { CoreModule } from './core.module';")
    ri = RepoIndex({k: v.encode() for k, v in files.items()})
    mod = ri.modules[("src/users.module.ts", "UsersModule")]
    assert ("src/core.module.ts", "CoreModule") in mod["imports"]  # forwardRef unwrapped
    pdef = ri.resolve_provider(("src/users.module.ts", "UsersModule"), "USER_REPOSITORY")
    assert pdef["kind"] == "useFactory" and pdef["resolved"] is False  # dynamic factory: unresolved, not guessed
    controller = CONTROLLER_CLASS.replace("constructor(@Inject('USERS_SERVICE') private readonly users: any) {}",
                                          "constructor(@Inject('USERS_SERVICE') private readonly users: any, @Optional() @Inject('MISSING') private readonly maybe?: any) {}")
    controller = "import { Optional } from '@nestjs/common';\n" + controller.replace(
        "return this.users.byId(id);", "this.maybe?.ping(); return this.users.byId(id);")
    files["src/users.controller.ts"] = controller
    ri2 = RepoIndex({k: v.encode() for k, v in files.items()})
    handler = ri2.idx["src/users.controller.ts"].funcs["find"]
    injected = _injected(ri2, "src/users.controller.ts", handler)
    assert injected["users"] == ["src/users.service.ts"] and injected["maybe"] == []
    svc = ri2.idx["src/users.service.ts"].funcs["byId"]
    assert _injected(ri2, "src/users.service.ts", svc)["repo"] == []  # dynamic factory: no candidate


def test_dynamic_factory_is_reported_unresolved_not_followed_to_a_wrong_class():
    files = provider_files(
        "{ provide: 'USERS_SERVICE', useClass: UsersService }, { provide: 'USER_REPOSITORY', useFactory: (cfg) => cfg.repo, inject: ['CONFIG'] }",
        extra_modules={
            "src/core.module.ts": "import { Module } from '@nestjs/common';\n@Module({ providers: [{ provide: 'CONFIG', useValue: {} }], exports: ['CONFIG'] })\nexport class CoreModule {}\n",
        }, imports="CoreModule")
    files["src/users.controller.ts"] = CONTROLLER_CLASS.replace(
        "return this.users.byId(id);", "this.users.byId(id); return db.query('SELECT ' + id);")
    paths = js(files)
    p = next(x for x in paths if x.route == "/users/:id")
    assert p.sink.tainted  # the handler's own sink is still reported
    ri = RepoIndex({k: v.encode() for k, v in files.items()})
    svc = ri.idx["src/users.service.ts"].funcs["byId"]
    unresolved = []
    list(_calls(ri, "src/users.service.ts", svc, unresolved))
    assert "this.repo.findById(id)" in unresolved  # dynamic factory: unresolved, never guessed


def test_database_client_provider_is_a_sink_not_a_service_hop():
    files = {
        "src/db.controller.ts": "import { Controller, Get, Inject, Param } from '@nestjs/common';\n"
                                "const DATABASE = 'DATABASE';\n@Controller('db')\nexport class DbController {\n"
                                "  constructor(@Inject(DATABASE) private readonly db: any) {}\n"
                                "  @Get(':id') find(@Param('id') id: string) { return this.db.query('SELECT * FROM t WHERE id = ' + id); }\n}\n",
        "src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { DbController } from './db.controller';\n"
                             "@Module({ controllers: [DbController], providers: [{ provide: 'DATABASE', useFactory: () => new Database(':memory:') }] })\n"
                             "export class AppModule {}\n",
        "src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
                       "async function b() { const app = await NestFactory.create(AppModule); }\nb();\n",
    }
    paths = js(files)
    assert len(paths) == 1 and paths[0].sink.kind == "sql" and paths[0].sink.tainted
    assert paths[0].sink.sink_confidence == "high" and paths[0].via == ""


# ---------- 5.2 ORM receiver provenance ----------

def test_prisma_unsafe_raw_apis_and_safe_query_raw():
    code = b"""
    import { PrismaClient, Prisma } from '@prisma/client';
    const prisma = new PrismaClient();
    app.get('/a', async (req, res) => { const q = "SELECT * FROM users WHERE id = '" + req.params.id + "'"; await prisma.$queryRawUnsafe(q); });
    app.get('/b', async (req, res) => { const q = "DELETE FROM users WHERE id = " + req.query.id; await prisma.$executeRawUnsafe(q); });
    app.get('/c', (req, res) => { const frag = Prisma.raw(req.query.w); });
    app.get('/safe', async (req, res) => { await prisma.$queryRaw`SELECT * FROM users WHERE id = ${req.params.id}`; });
    """
    got = {(p.route, p.sink.kind, p.sink.tainted) for p in js({"a.js": code})}
    assert ("/a", "sql", True) in got and ("/b", "sql", True) in got and ("/c", "sql", True) in got
    assert not any(r == "/safe" for r, _, _ in got)  # $queryRaw tagged template is parameterised


def test_typeorm_query_and_query_builder_provenance():
    code = b"""
    import { DataSource } from 'typeorm';
    const dataSource = new DataSource({});
    app.get('/raw', async (req, res) => { await dataSource.query('SELECT * FROM users WHERE id = ' + req.params.id); });
    app.get('/qb', async (req, res) => {
      const repo = dataSource.getRepository(User);
      await repo.createQueryBuilder('u').where("u.name = '" + req.query.n + "'").getMany();
    });
    app.get('/qb-safe', async (req, res) => {
      await dataSource.getRepository(User).createQueryBuilder('u').where('u.id = :id', { id: req.query.id }).getMany();
    });
    app.get('/qb-var', async (req, res) => {
      const qb = dataSource.createQueryBuilder();
      const q = req.query.q;
      qb.andWhere(q);
    });
    """
    got = {(p.route, p.sink.kind, p.sink.tainted) for p in js({"a.js": code})}
    assert ("/raw", "sql", True) in got and ("/qb", "sql", True) in got and ("/qb-var", "sql", True) in got
    assert not any(r == "/qb-safe" for r, _, _ in got)  # literal SQL with bound parameters


def test_knex_sequelize_mongoose_and_array_lookalike():
    code = b"""
    import knex from 'knex';
    import { Sequelize } from 'sequelize';
    import mongoose from 'mongoose';
    const db = knex({});
    const sequelize = new Sequelize('sqlite::memory:');
    const User = mongoose.model('User', new mongoose.Schema({}));
    app.get('/knex-raw', (req, res) => { db.raw('SELECT ' + req.query.q); });
    app.get('/knex-builder', (req, res) => { db('users').whereRaw("name = '" + req.query.n + "'"); });
    app.get('/sequelize', (req, res) => { sequelize.query('SELECT ' + req.query.q); });
    app.get('/literal', (req, res) => { sequelize.literal(req.query.q); });
    app.get('/mongoose', (req, res) => { User.find({ name: req.query.n }); });
    app.get('/array', (req, res) => { const items = []; items.find(i => i === req.query.n); });
    """
    got = {(p.route, p.sink.kind, p.sink.tainted, p.sink.sink_confidence) for p in js({"a.js": code})}
    assert ("/knex-raw", "sql", True, "high") in got
    assert ("/knex-builder", "sql", True, "high") in got
    assert ("/sequelize", "sql", True, "high") in got
    assert ("/literal", "sql", True, "high") in got
    assert ("/mongoose", "nosql", True, "high") in got
    assert not any(r == "/array" for r, *_ in got)


# ---------- 5.3 route and handler mapping ----------

def test_esm_barrel_namespace_and_commonjs_handlers_resolve():
    esm = {
        "routes.js": b"import { show } from './handlers';\nconst app = require('express')();\napp.get('/esm', show);\n",
        "handlers/index.js": b"export { show } from './show';\n",
        "handlers/show.js": b"export const show = (req, res) => { db.query('SELECT ' + req.query.q); };\n",
    }
    ns = {
        "routes.js": b"import * as handlers from './handlers';\nconst app = require('express')();\napp.get('/ns', handlers.show);\n",
        "handlers.js": b"export function show(req, res) { db.query('SELECT ' + req.query.q); }\n",
    }
    cjs = {
        "routes.js": b"const { show } = require('./handlers');\nconst app = require('express')();\napp.get('/cjs', show);\n",
        "handlers.js": b"function show(req, res) { db.query('SELECT ' + req.query.q); }\nmodule.exports = { show };\n",
    }
    cjs_member = {
        "routes.js": b"const handlers = require('./handlers');\nconst app = require('express')();\napp.get('/cjs2', handlers.show);\n",
        "handlers.js": b"exports.show = (req, res) => { db.query('SELECT ' + req.query.q); };\n",
    }
    for files in (esm, ns, cjs, cjs_member):
        paths = js(files)
        assert len(paths) == 1 and paths[0].sink.tainted and paths[0].sink.file.endswith(".js"), files


def test_unresolved_handler_route_is_kept_and_recorded():
    files = {"a.js": b"const app = require('express')();\napp.get('/x', externalHandler);\n"}
    ri = RepoIndex(files)
    assert [(r.method, r.full_path) for r in discover(ri)] == [("GET", "/x")]
    stats: dict = {}
    js(files, stats)
    assert stats.get("unresolved_handlers") == ["GET /x"]


def test_controller_base_class_inheritance():
    files = {
        "src/base.controller.ts": b"import { Controller, Get, Query } from '@nestjs/common';\n"
                                  b"export class BaseController {\n  @Get('list')\n  list(@Query('q') q: string) { return db.query('SELECT ' + q); }\n}\n",
        "src/items.controller.ts": b"import { Controller, Get } from '@nestjs/common';\nimport { BaseController } from './base.controller';\n"
                                   b"@Controller('items')\nexport class ItemsController extends BaseController {\n  @Get(':id') find() { return []; }\n}\n",
        "src/app.module.ts": b"import { Module } from '@nestjs/common';\nimport { ItemsController } from './items.controller';\n"
                             b"@Module({ controllers: [ItemsController] }) export class AppModule {}\n",
    }
    got = routes(files)
    assert ("GET", "/items/list") in got and ("GET", "/items/:id") in got
    paths = js(files)
    assert len(paths) == 1 and paths[0].route == "/items/list" and paths[0].sink.tainted
    assert paths[0].sink.file == "src/base.controller.ts"


def test_versioned_routes_with_global_prefix_uri_versioning():
    files = {
        "src/main.ts": b"import { NestFactory } from '@nestjs/core';\nimport { VersioningType } from '@nestjs/common';\n"
                       b"import { AppModule } from './app.module';\nasync function b() {\n  const app = await NestFactory.create(AppModule);\n"
                       b"  app.setGlobalPrefix('api');\n  app.enableVersioning({ type: VersioningType.URI, defaultVersion: '1' });\n}\nb();\n",
        "src/items.controller.ts": b"import { Controller, Get, Version } from '@nestjs/common';\n@Controller('items')\nexport class ItemsController {\n"
                                   b"  @Get('all') all() { return []; }\n  @Version('2')\n  @Get('v2') v2() { return []; }\n"
                                   b"  @Version(['1', '3'])\n  @Get('multi') multi() { return []; }\n}\n",
        "src/app.module.ts": b"import { Module } from '@nestjs/common';\nimport { ItemsController } from './items.controller';\n"
                             b"@Module({ controllers: [ItemsController] }) export class AppModule {}\n",
    }
    got = routes(files)
    assert ("GET", "/api/v1/items/all") in got and ("GET", "/api/v2/items/v2") in got
    assert ("GET", "/api/v1/items/multi") in got and ("GET", "/api/v3/items/multi") in got
    assert not any(p == "/items/all" for _, p in got)


def test_dynamic_module_import_resolution():
    files = provider_files(
        "{ provide: 'USERS_SERVICE', useClass: UsersService }, { provide: 'USER_REPOSITORY', useClass: UsersRepository }",
        imports="CoreModule.register({})",
        extra_modules={
            "src/core.module.ts": "import { Module } from '@nestjs/common';\n@Module({}) export class CoreModule { static register(o: any) { return { module: CoreModule }; } }\n".replace("import {", "import {").replace("import {", "import {"),
        })
    files["src/core.module.ts"] = "import { Module } from '@nestjs/common';\n@Module({}) export class CoreModule { static register(o: any) { return { module: CoreModule }; } }\n"
    files["src/users.module.ts"] = files["src/users.module.ts"].replace("import { Module } from '@nestjs/common';",
        "import { Module } from '@nestjs/common';\nimport { CoreModule } from './core.module';")
    ri = RepoIndex({k: v.encode() for k, v in files.items()})
    mod = ri.modules[("src/users.module.ts", "UsersModule")]
    assert ("src/core.module.ts", "CoreModule") in mod["imports"]


# ---------- CodeRabbit review: per-app, order-independent Nest versioning ----------

VERSIONED = {
    "src/main.ts": b"import { NestFactory } from '@nestjs/core';\nimport { VersioningType } from '@nestjs/common';\n"
                   b"import { AppModule } from './app.module';\nasync function b() {\n  const app = await NestFactory.create(AppModule);\n"
                   b"  app.setGlobalPrefix('api');\n  app.enableVersioning({ type: VersioningType.URI, defaultVersion: '1' });\n}\nb();\n",
    "src/items.controller.ts": b"import { Controller, Get } from '@nestjs/common';\n@Controller('items')\n"
                               b"export class ItemsController {\n  @Get('all') all() { return []; }\n}\n",
    "src/app.module.ts": b"import { Module } from '@nestjs/common';\nimport { ItemsController } from './items.controller';\n"
                         b"@Module({ controllers: [ItemsController] }) export class AppModule {}\n",
}


@pytest.mark.parametrize("order", [
    ["src/main.ts", "src/app.module.ts", "src/items.controller.ts"],
    ["src/items.controller.ts", "src/app.module.ts", "src/main.ts"],  # controller before the bootstrap
])
def test_versioning_does_not_depend_on_file_order(order):
    got = routes({k: VERSIONED[k] for k in order})
    assert ("GET", "/api/v1/items/all") in got and ("GET", "/api/items/all") not in got


def test_versioning_applies_only_to_the_app_that_enables_it():
    files = {
        "a/main.ts": b"import { NestFactory } from '@nestjs/core';\nimport { VersioningType } from '@nestjs/common';\n"
                     b"import { AModule } from './a.module';\nasync function b() {\n  const app = await NestFactory.create(AModule);\n"
                     b"  app.enableVersioning({ type: VersioningType.URI, defaultVersion: '2' });\n}\nb();\n",
        "a/a.controller.ts": b"import { Controller, Get } from '@nestjs/common';\n@Controller('alpha')\n"
                             b"export class AController {\n  @Get('x') x() { return []; }\n}\n",
        "a/a.module.ts": b"import { Module } from '@nestjs/common';\nimport { AController } from './a.controller';\n"
                         b"@Module({ controllers: [AController] }) export class AModule {}\n",
        "b/main.ts": b"import { NestFactory } from '@nestjs/core';\nimport { BModule } from './b.module';\n"
                     b"async function b() {\n  const app = await NestFactory.create(BModule);\n}\nb();\n",
        "b/b.controller.ts": b"import { Controller, Get } from '@nestjs/common';\n@Controller('beta')\n"
                             b"export class BController {\n  @Get('y') y() { return []; }\n}\n",
        "b/b.module.ts": b"import { Module } from '@nestjs/common';\nimport { BController } from './b.controller';\n"
                         b"@Module({ controllers: [BController] }) export class BModule {}\n",
    }
    for order in (sorted(files), sorted(files, reverse=True)):
        got = routes({k: files[k] for k in order})
        assert ("GET", "/v2/alpha/x") in got and ("GET", "/alpha/x") not in got
        assert ("GET", "/beta/y") in got and ("GET", "/v2/beta/y") not in got


def test_a_controller_outside_every_app_graph_is_not_versioned_by_another_app():
    files = dict(VERSIONED)
    files["src/second.main.ts"] = (b"import { NestFactory } from '@nestjs/core';\nimport { OtherModule } from './other.module';\n"
                                   b"async function c() {\n  const app2 = await NestFactory.create(OtherModule);\n}\nc();\n")
    files["src/other.module.ts"] = b"import { Module } from '@nestjs/common';\n@Module({}) export class OtherModule {}\n"
    files["src/orphan.controller.ts"] = (b"import { Controller, Get } from '@nestjs/common';\n@Controller('orphan')\n"
                                         b"export class OrphanController {\n  @Get('z') z() { return []; }\n}\n")
    got = routes(files)
    assert ("GET", "/api/v1/items/all") in got
    assert ("GET", "/api/orphan/z") in got and ("GET", "/api/v1/orphan/z") not in got


def test_class_level_use_pipes_covers_undecorated_methods():
    files = nest_files("""
  @Post('none')
  noPipe(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }
""", main_pipe="")
    files["src/guarded.controller.ts"] = (
        "import { Body, Controller, Post, UsePipes, ValidationPipe } from '@nestjs/common';\n"
        "import { ItemDto } from './dto';\nimport { db } from './db';\n"
        "@UsePipes(new ValidationPipe())\n@Controller('guarded')\nexport class GuardedController {\n"
        "  @Post('plain')\n  plain(@Body() dto: ItemDto) { return db.query('UPDATE items SET qty = ' + dto.qty); }\n}\n")
    files["src/items.module.ts"] = files["src/items.module.ts"].replace(
        "import { ItemsController } from './items.controller';",
        "import { ItemsController } from './items.controller';\nimport { GuardedController } from './guarded.controller';"
    ).replace("controllers: [ItemsController]", "controllers: [ItemsController, GuardedController]")
    by = {p.route: p for p in js(files)}
    assert not by["/guarded/plain"].sink.tainted  # only the class decorator covers this method
    assert by["/items/none"].sink.tainted         # control: no pipe at any level
