# Route discovery test repo

One tiny app per route pattern the map step must handle. Written from scratch for this project.
Each folder is discovered on its own; `tests/test_route_discovery.py` holds the expected routes.

| Folder | Pattern | Tier |
|---|---|---|
| 01_express_instance | any variable initialized with `express()` | 1 |
| 02_router_instance | any variable initialized with `express.Router()` | 1 |
| 03_router_alias | variables referencing an existing app or router | 1 |
| 04_imported_router | routers imported from other files (require and import) | 1 |
| 05_mounted_routers | `app.use()` and nested `router.use()`, incl. one router mounted twice | 1 |
| 06_http_server | `http.createServer(app)` and the HTTPS twin | 1 |
| 07_chained_route | `router.route('/users').get().post()` | 1 |
| 08_exported_apps | apps and routers exported through modules | 1 |
| 09_dynamic_registration | routes registered inside functions | 2 |
| 10_conditional_routes | routes inside environment checks | 1 |
| 11_middleware_generated | routes registered through helper functions | 2 |
| 12_safety_net | untraceable `X.get('/path', fn)` kept at low confidence | 1 |
| 13_nestjs | NestJS `@Controller` classes with `@Get`/`@Post`/... methods (named, aliased, namespace imports), `setGlobalPrefix` | 1 |
| 14_nestjs_services | NestJS `@Inject` token + interface injection via `@Module` providers, 2–3 hop chains (4th hop cut off), destructured `@Param()`/`@Body()` | 1 |
| 15_nestjs_inputs | NestJS `@Req()`, `Parse*Pipe`/`@UsePipes` safe coercions, DTO validators inert without a `ValidationPipe`, `@UseGuards` recorded | 1 |
| 16_nestjs_validation | NestJS global `useGlobalPipes(new ValidationPipe())`: `@IsInt` field safe, `@IsString` tainted, safe field carried across a service hop | 1 |
| 17_nestjs_pipes | NestJS `ValidationPipe` on a method (`@UsePipes`) or parameter; handler without one keeps the DTO tainted | 1 |
| 18_nestjs_extras | NestJS `ParseUUIDPipe`, pipe as only argument, class-level `@UsePipes`, comment above a method, `@Ip`/`@Session`/`@UploadedFile`, `@IsUUID` under a global `ValidationPipe`, `@Inject` on a class property | 1 |
