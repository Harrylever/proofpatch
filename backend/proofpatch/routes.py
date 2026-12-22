"""Tier 1 route discovery: decide what an object is from where it came from, not from its name.

A symbol table tracks each variable's origin (`express()`, `express.Router()`, aliases, local
`require`/`import`, `module.exports`/`export`). Mounts (`app.use`, `router.use`) are joined into
full URL paths, `.route()` chains and `http.createServer(app)` are understood, and routes inside
environment checks keep their condition. A route call on an object that cannot be traced is kept,
marked low confidence. Tier 2: when a helper function is called with an app or router
(`register(router)`), the parameter is bound to that object, so routes registered through helpers
resolve with their mount paths."""
import re
from dataclasses import dataclass, field

from tree_sitter import Node

FUNC_TYPES = {"arrow_function", "function_expression", "function", "function_declaration",
              "generator_function", "method_definition"}
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "all", "head", "options"}
NEST_COMMON = "@nestjs/common"
NEST_METHODS = {m.capitalize() for m in HTTP_METHODS}  # @Get, @Post, ... from @nestjs/common
ENV_RE = re.compile(r"process\.env|NODE_ENV|\.env\b|ENVIRONMENT|get\(['\"]env['\"]\)")
HTTP_CLIENT_RE = re.compile(r"^(req|res|request|axios|http|https|superagent|needle|got|fetch|cache|"
                            r"map|params|headers|\$|jquery|client|api_client)$", re.I)


def _text(n: Node) -> str:
    return n.text.decode("utf8", "replace")


def _walk(n: Node):
    yield n
    for c in n.children:
        yield from _walk(c)


def _line(n: Node) -> int:
    return n.start_point[0] + 1


def _strval(n: Node) -> str:
    return _text(n).strip("'\"`")


def _req(n: Node | None) -> tuple[str | None, str | None]:
    """`require('x')` -> ('x', None); `require('x').p` -> ('x', 'p'); otherwise (None, None)."""
    if n is None:
        return None, None
    if n.type == "member_expression":
        spec, _ = _req(n.child_by_field_name("object"))
        prop = n.child_by_field_name("property")
        return (spec, _text(prop)) if spec and prop is not None else (None, None)
    if n.type == "call_expression":
        fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
        if fn is not None and _text(fn) == "require" and args and args.named_children \
                and args.named_children[0].type == "string":
            return _strval(args.named_children[0]), None
    return None, None


@dataclass(eq=False)
class Obj:
    id: str
    kind: str  # app | router | plugin
    file: str
    line: int
    prefix: str = ""  # fixed path prefix on the object itself (Hono basePath)


@dataclass
class FoundRoute:
    method: str
    full_path: str
    rel_path: str
    file: str
    line: int
    handler_args: list[Node] = field(repr=False)
    call: Node = field(repr=False)
    confidence: str = "high"     # high | low (receiver could not be traced)
    condition: str = ""          # enclosing environment check, if any
    non_prod: bool = False       # the route only exists outside production
    mounted: bool = True         # reached from an app through app.use / router.use
    served: bool = False         # the app is passed to http(s).createServer
    obj_id: str = ""
    guards: list[str] = field(default_factory=list)  # NestJS @UseGuards(...), Next.js middleware
    server_action: bool = False  # Next.js Server Action: no URL of its own, so no HTTP proof


class _Syms:
    """Per-file symbol table."""

    def __init__(self, rel: str, root: Node):
        self.rel, self.root = rel, root
        self.bindings: dict[str, Node] = {}                      # var -> initializer expression
        self.imports: dict[str, tuple[str, str, str | None]] = {}  # var -> (spec, kind, prop)
        self.exports: dict[str, Node | str] = {}                 # export name -> node, or a var name
        self.express_names: set[str] = set()
        self.router_names: set[str] = set()
        self.fastify_names: set[str] = set()   # fastify() instances (default or named import)
        self.hono_names: set[str] = set()      # Hono constructor (`new Hono()`)
        self.funcs: dict[str, Node] = {}                         # name -> function node
        self.enums: dict[str, Node] = {}                         # name -> enum declaration (module level)
        self.module_bindings: dict[str, Node] = {}               # module-level const -> initializer
        for n in _walk(root):
            if n.type == "variable_declarator":
                self._declarator(n)
            elif n.type == "assignment_expression":
                self._assignment(n)
            elif n.type == "function_declaration":
                nm = n.child_by_field_name("name")
                if nm is not None:
                    self.funcs[_text(nm)] = n
            elif n.type == "import_statement":
                self._import(n)
            elif n.type == "export_statement":
                self._export(n)
            elif n.type == "enum_declaration" and _module_level(n):
                nm = n.child_by_field_name("name")
                if nm is not None:
                    self.enums[_text(nm)] = n

    def _bind_import(self, local: str, spec: str, kind: str, prop: str | None) -> None:
        if spec == "express":
            if kind in {"default", "namespace"}:
                self.express_names.add(local)
            elif prop == "Router":
                self.router_names.add(local)
        elif spec == "fastify":
            if kind in {"default", "namespace"} or prop == "fastify":
                self.fastify_names.add(local)
            else:
                self.imports.setdefault(local, (spec, kind, prop))
        elif spec == "hono":
            if prop == "Hono":
                self.hono_names.add(local)
            else:
                self.imports.setdefault(local, (spec, kind, prop))
        else:
            self.imports.setdefault(local, (spec, kind, prop))

    def _declarator(self, n: Node) -> None:
        name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
        if name is None or value is None:
            return
        spec, prop = _req(value)
        if name.type == "identifier":
            nm = _text(name)
            if spec is not None:
                self._bind_import(nm, spec, "named" if prop else "default", prop)
            else:
                self.bindings.setdefault(nm, value)
                if _module_level(n):  # route paths resolve in module scope, never a function-local const
                    self.module_bindings.setdefault(nm, value)
                if value.type in FUNC_TYPES:
                    self.funcs[nm] = value
        elif name.type == "object_pattern" and spec is not None and prop is None:
            for c in name.named_children:
                if c.type == "shorthand_property_identifier_pattern":
                    self._bind_import(_text(c), spec, "named", _text(c))
                elif c.type == "pair_pattern":
                    k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                    if k is not None and v is not None and v.type == "identifier":
                        self._bind_import(_text(v), spec, "named", _text(k))

    def _assignment(self, n: Node) -> None:
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is None or right is None:
            return
        lt = _text(left)
        if left.type == "identifier":
            self.bindings.setdefault(lt, right)
            if right.type in FUNC_TYPES:
                self.funcs.setdefault(lt, right)
        elif lt == "module.exports":
            self.exports["default"] = right
            if right.type == "object":
                for c in right.named_children:
                    if c.type == "shorthand_property_identifier":
                        self.exports[_text(c)] = _text(c)
                    elif c.type == "pair":
                        k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                        if k is not None and v is not None:
                            self.exports[_strval(k)] = v
        else:
            for p in ("module.exports.", "exports."):
                if lt.startswith(p) and "." not in lt[len(p):]:
                    self.exports[lt[len(p):]] = right

    def _import(self, n: Node) -> None:
        src = n.child_by_field_name("source")
        if src is None:
            return
        spec = _strval(src)
        for clause in (c for c in n.children if c.type == "import_clause"):
            for c in clause.children:
                if c.type == "identifier":
                    self._bind_import(_text(c), spec, "default", None)
                elif c.type == "namespace_import":
                    ids = [x for x in c.children if x.type == "identifier"]
                    if ids:
                        self._bind_import(_text(ids[0]), spec, "namespace", None)
                elif c.type == "named_imports":
                    for s in c.named_children:
                        nm, al = s.child_by_field_name("name"), s.child_by_field_name("alias")
                        if nm is not None:
                            self._bind_import(_text(al or nm), spec, "named", _text(nm))

    def _export(self, n: Node) -> None:
        value, decl = n.child_by_field_name("value"), n.child_by_field_name("declaration")
        source = n.child_by_field_name("source") if hasattr(n, "child_by_field_name") else None
        if source is None:
            source = next((c for c in n.named_children if c.type == "string"), None)
        spec = _strval(source) if source is not None else None
        if value is not None:
            self.exports["default"] = value
        if decl is not None:
            if decl.type in FUNC_TYPES:
                nm = decl.child_by_field_name("name")
                if nm is not None:
                    self.exports[_text(nm)] = _text(nm)
                    if _text(n).lstrip().startswith("export default"):
                        self.exports["default"] = _text(nm)
            elif decl.type == "class_declaration":
                nm = decl.child_by_field_name("name")
                if nm is not None:
                    self.exports[_text(nm)] = _text(nm)
            for d in _walk(decl):
                if d.type == "variable_declarator":
                    nm, v = d.child_by_field_name("name"), d.child_by_field_name("value")
                    if nm is not None and v is not None and nm.type == "identifier":
                        self.exports[_text(nm)] = v
        clause = next((c for c in n.children if c.type == "export_clause"), None)
        if spec is not None and clause is None and "*" in _text(n):
            # `export * from './x'`: resolver follows the barrel lazily
            self.exports.setdefault("__star__", []).append(spec)
        for c in n.children:
            if c.type == "export_clause":
                for s in c.named_children:
                    if s.type == "export_specifier":
                        ids = [x for x in s.named_children if x.type == "identifier"]
                        nm = s.child_by_field_name("name") or (ids[0] if ids else None)
                        al = s.child_by_field_name("alias") or (ids[1] if len(ids) > 1 else None)
                    else:
                        nm, al = s.child_by_field_name("name"), s.child_by_field_name("alias")
                    if nm is None:
                        continue
                    exported = _text(al or nm)
                    if spec is not None:
                        # the barrel's lookup key is the alias; what to look up in the SOURCE module is
                        # its own name: `export { register as default }` reads `register`, and
                        # `export { default as foo }` reads the source's default export
                        source_name = _text(nm)
                        self.exports[exported] = ("reexport", spec, source_name,
                                                  "default" if source_name == "default" else "named")
                    else:
                        self.exports[exported] = _text(nm)


def _pattern_names(pat: Node | None) -> set[str]:
    out: set[str] = set()
    if pat is None:
        return out
    if pat.type in {"identifier", "shorthand_property_identifier_pattern"}:
        out.add(_text(pat))
    elif pat.type == "pair_pattern":  # `{ cmd: command }` binds `command`
        out |= _pattern_names(pat.child_by_field_name("value"))
    elif pat.type in {"assignment_pattern", "object_assignment_pattern"}:  # `x = 1`, `{ x = 1 }`
        out |= _pattern_names(pat.child_by_field_name("left"))
    elif pat.type in {"object_pattern", "array_pattern", "rest_pattern"}:
        for c in pat.named_children:
            out |= _pattern_names(c)
    return out


def _param_list(fn: Node) -> list[str | None]:
    """Parameter names in order; None for a parameter that is not a plain name (destructuring)."""
    params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
    if params is None:
        return []
    if params.type == "identifier":
        return [_text(params)]
    out: list[str | None] = []
    for c in params.named_children:
        pat = c
        if c.type in {"required_parameter", "optional_parameter"}:  # TypeScript: `app: Express`
            pat = c.child_by_field_name("pattern")
        elif c.type == "assignment_pattern":
            pat = c.child_by_field_name("left")
        out.append(_text(pat) if pat is not None and pat.type == "identifier" else None)
    return out


def _param_names(fn: Node) -> set[str]:
    out: set[str] = set()
    params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
    if params is not None:
        if params.type == "identifier":
            return {_text(params)}
        for c in params.named_children:
            pat = c
            if c.type in {"required_parameter", "optional_parameter"}:
                pat = c.child_by_field_name("pattern")
            elif c.type == "assignment_pattern":
                pat = c.child_by_field_name("left")
            out |= _pattern_names(pat)
    return out


def _param_owner(node: Node, name: str) -> Node | None:
    """The nearest enclosing function that has `name` as a parameter."""
    p = node.parent
    while p is not None:
        if p.type in FUNC_TYPES and name in _param_names(p):
            return p
        p = p.parent
    return None


def _is_param(node: Node, name: str) -> bool:
    return _param_owner(node, name) is not None


def _branch_non_prod(cond: str, in_consequence: bool) -> bool | None:
    """True: this branch only exists outside production. False: it is the production branch."""
    if re.search(r"!==?\s*['\"]production['\"]|['\"]production['\"]\s*!==?", cond):
        return in_consequence
    if re.search(r"===?\s*['\"]production['\"]|['\"]production['\"]\s*===?", cond):
        return not in_consequence
    nonprod = r"['\"](development|dev|test|local|staging)['\"]"
    if re.search(r"!==?\s*" + nonprod + "|" + nonprod + r"\s*!==?", cond):
        return not in_consequence
    if re.search(r"===?\s*" + nonprod + "|" + nonprod + r"\s*===?", cond):
        return in_consequence
    return None


def _conditions(node: Node) -> tuple[str, bool]:
    """Environment checks that enclose `node` (within the same function)."""
    conds: list[str] = []
    non_prod = False
    child, p = node, node.parent
    while p is not None and p.type not in FUNC_TYPES:
        cond = in_cons = None
        if p.type in {"if_statement", "ternary_expression"}:
            c = p.child_by_field_name("condition")
            cons, alt = p.child_by_field_name("consequence"), p.child_by_field_name("alternative")
            if c is not None and cons is not None and child.id == cons.id:
                cond, in_cons = c, True
            elif c is not None and alt is not None and child.id == alt.id:
                cond, in_cons = c, False
        elif p.type == "binary_expression":
            op = p.child_by_field_name("operator")
            left, right = p.child_by_field_name("left"), p.child_by_field_name("right")
            if op is not None and _text(op) == "&&" and right is not None and child.id == right.id:
                cond, in_cons = left, True
        if cond is not None and ENV_RE.search(_text(cond)):
            txt = _text(cond).strip().strip("()")
            conds.append(txt if in_cons else f"not ({txt})")
            if _branch_non_prod(txt, in_cons):
                non_prod = True
        child, p = p, p.parent
    return " and ".join(reversed(conds)), non_prod


# Custom access-control decorators (not from @nestjs/common), recognised by name:
# immich's @Authenticated({ admin: true }) and @MaintenanceRoute(), @Roles(...), @AdminOnly(), ...
AUTH_NAME_RE = re.compile(r"auth|guard|role|permission|admin|maintenance|protected|login", re.I)


SCOPE_TYPES = FUNC_TYPES | {"class_body", "statement_block"}


def _module_level(n: Node) -> bool:
    """True when `n` is not inside a function, method, class body or block."""
    p = n.parent
    while p is not None:
        if p.type in SCOPE_TYPES:
            return False
        p = p.parent
    return True


def _static_string(n: Node) -> str | None:
    """A string literal, or a template literal with no `${...}` (those are only known at run time)."""
    if n.type == "string":
        return _strval(n)
    if n.type == "template_string" and not any(c.type == "template_substitution" for c in n.named_children):
        return _strval(n)
    return None


DOC_DECORATOR_SPECS = {"@nestjs/swagger"}


def _auth_decorator(d: Node, imports: dict | None = None) -> bool:
    """A custom decorator whose name signals access control; recorded so triage sees the route is
    not open to anyone. It is context, not proof: the decorator's own logic is not evaluated.
    OpenAPI documentation decorators (@ApiUnauthorizedResponse from @nestjs/swagger) only describe
    responses, so they never count."""
    expr = d.named_children[0] if d.named_children else None
    if expr is None:
        return False
    fn = expr.child_by_field_name("function") if expr.type == "call_expression" else expr
    base = fn
    if fn is not None and fn.type == "member_expression":
        base = fn.child_by_field_name("object")
        fn = fn.child_by_field_name("property")
    if fn is None:
        return False
    name = _text(fn)
    imp = (imports or {}).get(_text(base)) if base is not None else None
    if (imp and imp[0] in DOC_DECORATOR_SPECS) or name.startswith("Api"):
        return False
    return bool(AUTH_NAME_RE.search(name))


def _join(*parts_in: str) -> str:
    parts = [x.strip("/") for x in parts_in if x and x.strip("/")]
    return "/" + "/".join(parts) if parts else "/"


def _path_of(arg: Node) -> str | None:
    if arg.type in {"string", "template_string"}:
        return _strval(arg)
    if arg.type == "array":
        for c in arg.named_children:
            if c.type in {"string", "template_string"}:
                return _strval(c)
    return None


class Discovery:
    def __init__(self, ri):
        self.ri = ri
        self.syms = {rel: _Syms(rel, fi.root) for rel, fi in ri.idx.items()}
        self.objs: dict[tuple[str, int], Obj] = {}
        self.mounts: dict[str, list[tuple[str, Obj]]] = {}   # parent id -> [(prefix, child)]
        # (receiver obj or None, method, path, call, handler args, file, condition, non_prod)
        self.routes: list[tuple[Obj | None, str, str, Node, list[Node], str, str, bool]] = []
        self.served: set[str] = set()
        self.nest: list[FoundRoute] = []   # NestJS routes, paths before the global prefix
        self.nest_prefix = ""               # app.setGlobalPrefix('...')
        # app.enableVersioning(...) per Nest app (index into ri.apps), collected before any
        # controller is emitted: {"uri": bool, "defaults": [...]}
        self.nest_versioning: dict[int, dict] = {}
        self.param_objs: dict[tuple[str, int, str], list[Obj]] = {}  # (file, fn start, param) -> objects passed in

    # ----- origin resolution -----
    def _obj(self, rel: str, n: Node, kind: str) -> Obj:
        key = (rel, n.start_byte)
        if key not in self.objs:
            self.objs[key] = Obj(f"{rel}:{_line(n)}:{kind}", kind, rel, _line(n))
        return self.objs[key]

    def _ctor_kind(self, rel: str, call: Node) -> str | None:
        s, fn = self.syms[rel], call.child_by_field_name("function")
        if fn is None:
            return None
        if _req(fn) == ("express", None):  # require('express')()
            return "app"
        if _req(fn) == ("fastify", None):  # require('fastify')({ logger: true })
            return "app"
        if fn.type == "identifier":
            nm = _text(fn)
            if nm in s.express_names or nm == "express":
                return "app"
            if nm in s.fastify_names:
                return "app"
            if nm in s.router_names or nm == "Router":
                return "router"
        elif fn.type == "member_expression":
            o, p = fn.child_by_field_name("object"), fn.child_by_field_name("property")
            if o is not None and p is not None and _text(p) == "Router" \
                    and (_text(o) in s.express_names or _text(o) == "express"
                         or _req(o) == ("express", None)):
                return "router"
        return None

    def _new_kind(self, rel: str, n: Node) -> str | None:
        """`new Hono()` -> 'app'."""
        if n.type != "new_expression":
            return None
        ctor = n.child_by_field_name("constructor")
        if ctor is not None and _text(ctor) in self.syms[rel].hono_names:
            return "app"
        return None

    def _from_module(self, rel: str, spec: str, kind: str, prop: str | None, depth: int) -> Obj | None:
        target = self.ri.resolve_module(rel, spec)
        if target is None:
            return None
        resolver = getattr(self.ri, "resolver", None)
        if resolver is not None:
            hit = resolver.export_of(target, "default" if kind == "default" else (prop or ""),
                                     lambda r: self.syms[r].exports if r in self.syms else {}, kind)
            if hit is None:
                return None
            trel, node = hit
            if isinstance(node, str):
                return self._name(trel, node, depth + 1)
            if node is not None and node.type == "identifier":
                return self._name(trel, _text(node), depth + 1)
            return self._expr(trel, node, depth + 1)
        node = self.syms[target].exports.get("default" if kind == "default" else prop or "")
        if isinstance(node, str):
            return self._name(target, node, depth + 1)
        return self._expr(target, node, depth + 1)

    def _name(self, rel: str, nm: str, depth: int = 0) -> Obj | None:
        if depth > 12:
            return None
        s = self.syms[rel]
        if nm in s.bindings:
            return self._expr(rel, s.bindings[nm], depth + 1)
        if nm in s.imports:
            spec, kind, prop = s.imports[nm]
            return self._from_module(rel, spec, kind, prop, depth + 1)
        return None

    def _expr(self, rel: str, n: Node | None, depth: int = 0) -> Obj | None:
        if n is None or depth > 12:
            return None
        if n.type == "parenthesized_expression" and n.named_children:
            return self._expr(rel, n.named_children[0], depth + 1)
        if n.type == "identifier":
            return self._name(rel, _text(n), depth + 1)
        if n.type == "new_expression":
            return self._obj(rel, n, "app") if self._new_kind(rel, n) else None
        if n.type == "call_expression":
            # Hono: new Hono().basePath('/api')
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "member_expression":
                prop = _text(fn.child_by_field_name("property"))
                inner = fn.child_by_field_name("object")
                if prop == "basePath" and inner is not None and self._new_kind(rel, inner):
                    o = self._obj(rel, inner, "app")
                    args = n.child_by_field_name("arguments")
                    if not o.prefix and args and args.named_children \
                            and _path_of(args.named_children[0]) is not None:
                        o.prefix = _path_of(args.named_children[0]) or ""
                    return o
            kind = self._ctor_kind(rel, n)
            if kind:
                return self._obj(rel, n, kind)
            spec, _ = _req(n)
            return self._from_module(rel, spec, "default", None, depth + 1) if spec else None
        if n.type == "member_expression":
            spec, prop = _req(n)
            if spec:
                return self._from_module(rel, spec, "named", prop, depth + 1)
            o, p = n.child_by_field_name("object"), n.child_by_field_name("property")
            if o is not None and o.type == "identifier" and p is not None:
                imp = self.syms[rel].imports.get(_text(o))
                if imp and imp[1] == "namespace":
                    return self._from_module(rel, imp[0], "named", _text(p), depth + 1)
        return None

    def _resolve_all(self, rel: str, n: Node) -> list[Obj]:
        """Like _expr, but a parameter bound by _bind_params resolves to every object passed to it."""
        if n.type == "identifier":
            owner = _param_owner(n, _text(n))
            if owner is not None:
                return list(self.param_objs.get((rel, owner.start_byte, _text(n)), []))
        o = self._expr(rel, n)
        return [o] if o is not None else []

    def _resolve_at(self, rel: str, n: Node) -> Obj | None:
        objs = self._resolve_all(rel, n)
        return objs[0] if objs else None

    # ----- tier 2: helper functions that receive an app or router -----
    def _callee(self, rel: str, fn: Node) -> tuple[str, Node] | None:
        s = self.syms[rel]
        if fn.type == "identifier":
            nm = _text(fn)
            if nm in s.funcs:
                return rel, s.funcs[nm]
            if nm in s.imports:
                spec, kind, prop = s.imports[nm]
                return self._imported_func(rel, spec, prop if kind == "named" else "default")
            return None
        if fn.type == "member_expression":
            obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
            if obj is None or prop is None:
                return None
            if obj.type == "identifier":
                imp = s.imports.get(_text(obj))
                if imp and imp[1] == "namespace":
                    return self._imported_func(rel, imp[0], _text(prop))
            r = self.ri.lookup_member(rel, _text(obj), _text(prop))
            return (r[0], r[1]) if r else None
        return None

    def _imported_func(self, rel: str, spec: str, name: str) -> tuple[str, Node] | None:
        target = self.ri.resolve_module(rel, spec)
        if target is None:
            return None
        resolver = getattr(self.ri, "resolver", None)
        if resolver is not None:
            kind = "default" if name == "default" else "named"
            hit = resolver.export_of(target, name, lambda r: self.syms[r].exports if r in self.syms else {}, kind)
            if hit is None:
                return None
            trel, exp = hit
            if isinstance(exp, str):
                node = self.syms[trel].funcs.get(exp)
            elif exp is not None and exp.type == "identifier":
                node = self.syms[trel].funcs.get(_text(exp))
            else:
                node = exp if exp is not None and exp.type in FUNC_TYPES else None
            return (trel, node) if node is not None else None
        exp = self.syms[target].exports.get(name)
        if isinstance(exp, str):
            node = self.syms[target].funcs.get(exp)
        else:
            node = exp if exp is not None and exp.type in FUNC_TYPES else None
        return (target, node) if node is not None else None

    def _bind_params(self) -> None:
        """Bind each parameter of a helper function to the app/router objects callers pass in."""
        for _ in range(3):  # a helper calling another helper settles in a pass or two
            changed = False
            for rel, s in self.syms.items():
                for n in _walk(s.root):
                    if n.type != "call_expression":
                        continue
                    fn, args_n = n.child_by_field_name("function"), n.child_by_field_name("arguments")
                    if fn is None or args_n is None:
                        continue
                    callee = self._callee(rel, fn)
                    if callee is None:
                        continue
                    frel, fnode = callee
                    params = _param_list(fnode)
                    for i, a in enumerate(args_n.named_children):
                        if i >= len(params) or not params[i]:
                            continue
                        for o in self._resolve_all(rel, a):
                            lst = self.param_objs.setdefault((frel, fnode.start_byte, params[i]), [])
                            if o not in lst:
                                lst.append(o)
                                changed = True
            if not changed:
                break

    def _plugin_fn(self, rel: str, n: Node | None, depth: int = 0) -> tuple[str, Node] | None:
        """The function a `fastify.register(...)` argument names: inline, local, imported, or the
        default export of `require('./routes')` / `import routes from './routes'`."""
        if n is None or depth > 8:
            return None
        if n.type in FUNC_TYPES:
            return rel, n
        if n.type == "identifier":
            s = self.syms[rel]
            nm = _text(n)
            if nm in s.funcs:
                return rel, s.funcs[nm]
            if nm in s.bindings:
                return self._plugin_fn(rel, s.bindings[nm], depth + 1)
            if nm in s.imports:
                spec, kind, prop = s.imports[nm]
                hit = self._imported_func(rel, spec, prop if kind == "named" else "default")
                if hit is not None:
                    return hit
                if kind == "default":
                    return self._module_default_fn(rel, spec)
            return None
        if n.type == "call_expression":
            spec, _ = _req(n)
            if spec:
                return self._module_default_fn(rel, spec)
            fn = n.child_by_field_name("function")
            if fn is not None:
                return self._callee(rel, fn)
            return None
        if n.type == "member_expression":
            return self._callee(rel, n)
        return None

    def _module_default_fn(self, rel: str, spec: str) -> tuple[str, Node] | None:
        target = self.ri.resolve_module(rel, spec)
        if target is None or target not in self.syms:
            return None
        resolver = getattr(self.ri, "resolver", None)
        if resolver is not None:
            hit = resolver.export_of(target, "default",
                                     lambda r: self.syms[r].exports if r in self.syms else {}, "default")
            if hit is None:
                return None
            trel, exp = hit
        else:
            trel, exp = target, self.syms[target].exports.get("default")
        if isinstance(exp, str):
            node = self.syms[trel].funcs.get(exp)
        elif exp is not None and exp.type == "identifier":
            node = self.syms[trel].funcs.get(_text(exp))
        else:
            node = exp if exp is not None and exp.type in FUNC_TYPES else None
        return (trel, node) if node is not None else None

    def _bind_register_plugins(self) -> None:
        """Fastify plugins: `fastify.register(routes, { prefix: '/api' })` mounts the plugin's
        routes under the prefix, with the plugin's first parameter bound to a child object."""
        for _ in range(4):  # nested registers settle in a pass or two
            changed = False
            for rel, s in self.syms.items():
                for n in _walk(s.root):
                    if n.type != "call_expression":
                        continue
                    fn, args_n = n.child_by_field_name("function"), n.child_by_field_name("arguments")
                    if fn is None or fn.type != "member_expression" or args_n is None:
                        continue
                    if _text(fn.child_by_field_name("property")) != "register":
                        continue
                    recv = fn.child_by_field_name("object")
                    args = args_n.named_children
                    if recv is None or not args:
                        continue
                    parents = self._resolve_all(rel, recv)
                    if not parents:
                        continue
                    plugin = self._plugin_fn(rel, args[0])
                    if plugin is None:
                        continue
                    frel, fnode = plugin
                    params = _param_list(fnode)
                    if not params or not params[0]:
                        continue
                    prefix = ""
                    if len(args) > 1 and args[1].type == "object":
                        for c in args[1].named_children:
                            if c.type == "pair":
                                k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                                if k is not None and _strval(k) == "prefix" and v is not None \
                                        and v.type == "string":
                                    prefix = _strval(v)
                    child = self._obj(frel, fnode, "plugin")
                    bound = self.param_objs.setdefault((frel, fnode.start_byte, params[0]), [])
                    if child not in bound:
                        bound.append(child)
                        changed = True
                    for parent in parents:
                        edge = (prefix, child)
                        if edge not in self.mounts.setdefault(parent.id, []):
                            self.mounts[parent.id].append(edge)
                            changed = True
            if not changed:
                break

    # ----- registration scan -----
    def scan(self) -> None:
        # pass 1: per-app Nest configuration, so no controller is emitted before it is known
        # (file order must not decide whether a route is versioned)
        self._collect_nest_versioning()
        self._bind_register_plugins()
        for rel, s in self.syms.items():
            # setGlobalPrefix is called on the Nest app, wherever it is configured: main.ts imports
            # @nestjs/core, but immich does it in app.common.ts, which imports @nestjs/platform-express
            nest_core = any(spec.startswith("@nestjs/") for spec, _, _ in s.imports.values())
            for n in _walk(s.root):
                if n.type == "call_expression":
                    self._call(rel, n)
                    if nest_core and not self.nest_prefix:
                        self._global_prefix(n)
                elif n.type == "class_declaration":
                    self._nest_controller(rel, n)

    def _collect_nest_versioning(self) -> None:
        """Attribute every `<app>.enableVersioning(...)` to the Nest app it is called on (the
        variable NestFactory.create was assigned to). With a single Nest app in the repo, a call
        on another receiver (an `app` parameter in a shared setup file) belongs to it too."""
        apps = getattr(self.ri, "apps", None) or []
        for rel, s in self.syms.items():
            if not any(spec.startswith("@nestjs/") for spec, _, _ in s.imports.values()):
                continue
            for n in _walk(s.root):
                if n.type != "call_expression":
                    continue
                cfg = self._versioning(n)
                if cfg is None:
                    continue
                fn = n.child_by_field_name("function")
                recv = fn.child_by_field_name("object") if fn is not None else None
                recv_name = _text(recv) if recv is not None and recv.type == "identifier" else None
                owner = next((i for i, a in enumerate(apps) if a.get("file") == rel and a.get("var") == recv_name
                              and recv_name is not None), None)
                if owner is None and len(apps) == 1:
                    owner = 0
                if owner is None:
                    continue  # cannot tell which app: never applied repository-wide
                cur = self.nest_versioning.setdefault(owner, {"uri": False, "defaults": []})
                cur["uri"] = cur["uri"] or cfg["uri"]
                if cfg["defaults"]:
                    cur["defaults"] = cfg["defaults"]

    def _controller_versioning(self, rel: str, cls: Node) -> dict | None:
        """The versioning settings of the Nest app whose module graph contains this controller;
        None (unversioned) when that app cannot be determined or two owners disagree."""
        apps = getattr(self.ri, "apps", None) or []
        if not apps or not self.nest_versioning:
            return None
        nm = cls.child_by_field_name("name")
        owners: list[int] = []
        if nm is not None and hasattr(self.ri, "_module_includes_controller"):
            ckey = (rel, _text(nm))
            owners = [i for i, a in enumerate(apps)
                      if a.get("module_key") and self.ri._module_includes_controller(a["module_key"], ckey, set())]
        if not owners and len(apps) == 1:
            owners = [0]  # one Nest app: every controller is its own
        cfgs = [self.nest_versioning.get(i) for i in owners]
        if not cfgs or any(c != cfgs[0] for c in cfgs):
            return None
        return cfgs[0]

    def _versioning(self, n: Node) -> dict | None:
        """{"uri": bool, "defaults": [...]} for an `enableVersioning({...})` call, else None."""
        fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
        if fn is None or fn.type != "member_expression" or args is None or not args.named_children:
            return None
        if _text(fn.child_by_field_name("property")) != "enableVersioning":
            return None
        opts = args.named_children[0]
        if opts.type != "object":
            return None
        cfg = {"uri": False, "defaults": []}
        for c in opts.named_children:
            if c.type != "pair":
                continue
            k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
            if k is None or v is None:
                continue
            key = _strval(k)
            if key == "type":
                vt = _text(v)
                if "URI" in vt or vt in {"0", "1"}:
                    cfg["uri"] = True
            elif key == "defaultVersion":
                vals = []
                if v.type == "array":
                    vals = [s for s in (_static_string(x) for x in v.named_children) if s]
                else:
                    s = _static_string(v)
                    if s:
                        vals = [s]
                if vals:
                    cfg["defaults"] = vals
        return cfg

    # ----- NestJS: @Controller classes with @Get/@Post/... methods -----
    def _nest_name(self, rel: str, n: Node) -> str | None:
        """The @nestjs/common export a decorator names: `Get`, an alias of it, or `common.Get`."""
        imports = self.syms[rel].imports
        if n.type == "identifier":
            imp = imports.get(_text(n))
            if imp and imp[0] == NEST_COMMON and imp[1] == "named":
                return imp[2]
        elif n.type == "member_expression":
            o, p = n.child_by_field_name("object"), n.child_by_field_name("property")
            if o is not None and p is not None and o.type == "identifier":
                imp = imports.get(_text(o))
                if imp and imp[0] == NEST_COMMON and imp[1] == "namespace":
                    return _text(p)
        return None

    def _nest_decorator(self, rel: str, d: Node) -> tuple[str, list[Node], Node] | None:
        """(export name, arguments, call node) for a decorator imported from @nestjs/common."""
        expr = d.named_children[0] if d.named_children else None
        if expr is None:
            return None
        args: list[Node] = []
        if expr.type == "call_expression":
            a = expr.child_by_field_name("arguments")
            args = a.named_children if a is not None else []
            name = self._nest_name(rel, expr.child_by_field_name("function"))
        else:
            name = self._nest_name(rel, expr)
        return (name, args, expr) if name else None

    def _enum_member(self, rel: str, enum_name: str, member: str, depth: int = 0) -> str | None:
        """`RouteKey.Asset` -> 'asset', for an enum declared here or imported from another file."""
        if depth > 6:
            return None
        s = self.syms[rel]
        enum = s.enums.get(enum_name)
        if enum is None:
            imp = s.imports.get(enum_name)
            if imp is None:
                return None
            spec, _, prop = imp
            target = self.ri.resolve_module(rel, spec)
            if target is None:
                return None
            return self._enum_member(target, prop or enum_name, member, depth + 1)
        body = enum.child_by_field_name("body")
        for c in (body.named_children if body is not None else []):
            nm, val = c.child_by_field_name("name"), c.child_by_field_name("value")
            if nm is not None and val is not None and _strval(nm) == member:
                return _static_string(val)
        return None

    def _path_value(self, rel: str, n: Node, depth: int = 0) -> str | None:
        """A path string from a literal, a const, an enum member, or an import of one.
        `@Controller(RouteKey.Asset)` is the usual NestJS style, so this matters."""
        if depth > 8:
            return None
        if n.type in {"string", "template_string"}:
            return _static_string(n)
        if n.type == "identifier":
            name = _text(n)
            s = self.syms[rel]
            if name in s.module_bindings:
                return self._path_value(rel, s.module_bindings[name], depth + 1)
            imp = s.imports.get(name)
            if imp is not None:
                spec, kind, prop = imp
                target = self.ri.resolve_module(rel, spec)
                if target is None:
                    return None
                key = prop or ("default" if kind == "default" else name)
                exp = self.syms[target].exports.get(key)
                if isinstance(exp, Node):
                    return self._path_value(target, exp, depth + 1)
            return None
        if n.type == "member_expression":
            o, p = n.child_by_field_name("object"), n.child_by_field_name("property")
            if o is not None and p is not None:
                return self._enum_member(rel, _text(o), _text(p), depth + 1)
        return None

    def _nest_paths(self, rel: str, args: list[Node]) -> list[str]:
        """`()` -> [''], `('x')`, `(['a', 'b'])`, `({ path: 'x' })`, or a const/enum/import path;
        anything unresolvable is dynamic."""
        if not args:
            return [""]
        a = args[0]
        if a.type in {"string", "template_string"}:
            v = _static_string(a)
            return [v] if v is not None else ["<dynamic>"]
        if a.type == "array":
            out: list[str] = []
            for c in a.named_children:
                v = self._path_value(rel, c)
                if v is None:
                    return ["<dynamic>"]
                out.append(v)
            return out if out else ["<dynamic>"]
        if a.type == "object":
            for c in a.named_children:
                k = c.child_by_field_name("key") if c.type == "pair" else None
                if k is not None and _strval(k) == "path":
                    return self._nest_paths(rel, [c.child_by_field_name("value")])
            return [""]  # @Controller({ host: ... }) with no path
        v = self._path_value(rel, a)
        return [v] if v is not None else ["<dynamic>"]

    def _class_decos(self, cls: Node) -> list[Node]:
        decos = [c for c in cls.children if c.type == "decorator"]
        if cls.parent is not None and cls.parent.type == "export_statement":
            decos += [c for c in cls.parent.children if c.type == "decorator"]
        return decos

    def _resolve_base_class(self, rel: str, cls: Node):
        for c in cls.children:
            if c.type == "class_heritage":
                ident = next((x for x in _walk(c) if x.type == "identifier"), None)
                if ident is None:
                    return None
                resolver = getattr(self.ri, "resolve_class_ref", None)
                if resolver is not None:
                    hit = resolver(rel, ident)
                    if hit is not None:
                        return hit[0], hit[2], hit[1]
                fi = getattr(self.ri, "idx", {}).get(rel)
                if fi is not None and _text(ident) in fi.classes:
                    return rel, _text(ident), fi.classes[_text(ident)]
        return None

    def _base_class_guards(self, rel: str, cls: Node, seen: set | None = None) -> list[str]:
        seen = set() if seen is None else seen
        key = (rel, cls.start_byte)
        if key in seen:
            return []
        seen.add(key)
        base = self._resolve_base_class(rel, cls)
        if base is None:
            return []
        brel, _bname, bcls = base
        out: list[str] = []
        for d in self._class_decos(bcls):
            nd = self._nest_decorator(brel, d)
            if nd and nd[0] == "UseGuards":
                out += [_text(a) for a in nd[1]]
            elif nd is None and _auth_decorator(d, self.syms[brel].imports):
                out.append(_text(d.named_children[0]))
        return out + self._base_class_guards(brel, bcls, seen)

    def _controller_methods(self, rel: str, cls: Node, seen: set | None = None) -> list[tuple[str, Node, list[Node]]]:
        """(method file, method node, decorators) for a controller class and its base classes;
        a child method overrides a base method with the same name."""
        seen = set() if seen is None else seen
        key = (rel, cls.start_byte)
        if key in seen:
            return []
        seen.add(key)
        body = cls.child_by_field_name("body")
        if body is None:
            return []
        own_names = {_text(c.child_by_field_name("name")) for c in body.children
                     if c.type == "method_definition" and c.child_by_field_name("name") is not None}
        out: list[tuple[str, Node, list[Node]]] = []
        base = self._resolve_base_class(rel, cls)
        if base is not None:
            brel, _bname, bcls = base
            for mrel, mnode, mdecos in self._controller_methods(brel, bcls, seen):
                nm = mnode.child_by_field_name("name")
                if nm is None or _text(nm) not in own_names:
                    out.append((mrel, mnode, mdecos))
        pending: list[Node] = []
        for c in body.children:
            if c.type == "comment":  # a comment between a decorator and its method keeps them paired
                continue
            if c.type == "decorator":
                pending.append(c)
                continue
            if c.type == "method_definition":
                out.append((rel, c, list(pending)))
            pending = []
        return out

    def _versions_from(self, rel: str, decos: list[Node]) -> list[str]:
        for d in decos:
            nd = self._nest_decorator(rel, d)
            if nd and nd[0] == "Version":
                vals: list[str] = []
                for a in nd[1]:
                    if a.type == "array":
                        vals += [s for s in (_static_string(x) for x in a.named_children) if s]
                    else:
                        s = _static_string(a) or self._path_value(rel, a)
                        if s:
                            vals.append(s)
                if vals:
                    return vals
        return []

    def _nest_controller(self, rel: str, cls: Node) -> None:
        decos = self._class_decos(cls)
        prefixes = None
        class_guards: list[str] = []
        class_versions: list[str] = []
        for d in decos:
            nd = self._nest_decorator(rel, d)
            if nd and nd[0] == "Controller":
                prefixes = self._nest_paths(rel, nd[1])
            elif nd and nd[0] == "UseGuards":
                class_guards += [_text(a) for a in nd[1]]
            elif nd and nd[0] == "Version":
                class_versions = self._versions_from(rel, [d])
            elif nd is None and _auth_decorator(d, self.syms[rel].imports):  # custom auth, e.g. immich's @Authenticated({ admin: true })
                class_guards.append(_text(d.named_children[0]))
        body = cls.child_by_field_name("body")
        if prefixes is None or body is None:
            return
        class_guards += [g for g in self._base_class_guards(rel, cls) if g not in class_guards]
        app_cfg = self._controller_versioning(rel, cls) or {"uri": False, "defaults": []}
        for mrel, c, pending in self._controller_methods(rel, cls):
            for d in pending:
                nd = self._nest_decorator(mrel, d)
                if not nd or nd[0] not in NEST_METHODS:
                    continue
                guards = list(class_guards)
                for d2 in pending:
                    nd2 = self._nest_decorator(mrel, d2)
                    if nd2 and nd2[0] == "UseGuards":
                        guards += [g for g in (_text(a) for a in nd2[1]) if g not in guards]
                    elif nd2 is None and _auth_decorator(d2, self.syms[mrel].imports):
                        guards.append(_text(d2.named_children[0]))
                versions = self._versions_from(mrel, pending) or class_versions or app_cfg["defaults"]
                for prefix in prefixes:
                    for path in self._nest_paths(mrel, nd[1]):
                        if app_cfg["uri"] and versions:
                            for v in versions:
                                self.nest.append(FoundRoute(
                                    nd[0].upper(), _join(f"v{v}", prefix, path), path, mrel, _line(nd[2]), [c],
                                    nd[2], obj_id=f"{rel}:{_line(cls)}:controller", guards=list(guards)))
                        else:
                            self.nest.append(FoundRoute(
                                nd[0].upper(), _join(prefix, path), path, mrel, _line(nd[2]), [c], nd[2],
                                obj_id=f"{rel}:{_line(cls)}:controller", guards=list(guards)))

    def _global_prefix(self, n: Node) -> None:
        fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
        if fn is not None and fn.type == "member_expression" and args is not None and args.named_children \
                and _text(fn.child_by_field_name("property")) == "setGlobalPrefix":
            self.nest_prefix = _path_of(args.named_children[0]) or ""

    def _call(self, rel: str, n: Node) -> None:
        fn, args_n = n.child_by_field_name("function"), n.child_by_field_name("arguments")
        if fn is None or args_n is None:
            return
        args = args_n.named_children
        if fn.type == "member_expression":
            prop = _text(fn.child_by_field_name("property"))
            recv = fn.child_by_field_name("object")
            if prop == "use" and recv is not None:
                self._mount(rel, recv, args, n)
                return
            if prop == "route" and recv is not None and len(args) >= 2 and _path_of(args[0]) is not None:
                # Hono: app.route('/users', usersApp) mounts a sub-app
                self._mount(rel, recv, args, n)
                return
            if prop == "route" and recv is not None and args and args[0].type == "object":
                # Fastify: fastify.route({ method: 'GET', url: '/x', handler })
                self._route_object(rel, n, recv, args[0])
                return
            if prop == "on" and recv is not None and len(args) >= 3 \
                    and args[0].type in {"array", "string"}:
                # Hono: app.on(['GET', 'POST'], '/x', handler) or app.on('GET', '/x', handler)
                items = args[0].named_children if args[0].type == "array" else [args[0]]
                for item in items:
                    if item.type == "string":
                        self._route(rel, n, _strval(item).lower(), recv, args[1:])
                return
            if prop in HTTP_METHODS and recv is not None:
                self._route(rel, n, prop, recv, args)
        if _text(fn).endswith("createServer"):
            for a in args:
                o = self._resolve_at(rel, a)
                if o is not None:
                    self.served.add(o.id)

    def _mount(self, rel: str, recv: Node, args: list[Node], call: Node) -> None:
        for parent in self._resolve_all(rel, recv):
            prefix = ""
            rest = args
            if args and _path_of(args[0]) is not None:
                prefix, rest = _path_of(args[0]) or "", args[1:]
            for a in rest:
                for item in (a.named_children if a.type == "array" else [a]):
                    for child in self._resolve_all(rel, item):
                        if child.id != parent.id:
                            self.mounts.setdefault(parent.id, []).append((prefix, child))

    def _route(self, rel: str, n: Node, method: str, recv: Node, args: list[Node]) -> None:
        # chained: X.route('/p').get(h).post(h) -> descend to the .route() call
        root, path_node = recv, None
        while root.type == "call_expression":
            f = root.child_by_field_name("function")
            if f is None or f.type != "member_expression":
                break
            p = _text(f.child_by_field_name("property"))
            if p == "route":
                ra = root.child_by_field_name("arguments")
                path_node = ra.named_children[0] if ra and ra.named_children else None
                root = f.child_by_field_name("object")
                break
            if p in HTTP_METHODS:
                root = f.child_by_field_name("object")
                continue
            break
        if path_node is not None:
            path, handlers = _path_of(path_node), args
        else:
            if len(args) < 2:
                return  # app.get('setting') and friends
            path, handlers = _path_of(args[0]), args[1:]
        if path is None:
            path = "<dynamic>"
        objs = self._resolve_all(rel, root)
        if not objs:
            if not self._safety_net_ok(root, path, handlers):
                return
            objs = [None]
        cond, non_prod = _conditions(n)
        for obj in objs:
            self.routes.append((obj, method, path, n, handlers, rel, cond, non_prod))

    def _route_object(self, rel: str, n: Node, recv: Node, obj_node: Node) -> None:
        """Fastify route options object: `{ method, url, handler }` (method may be a list)."""
        fields: dict[str, Node] = {}
        for c in obj_node.named_children:
            if c.type == "pair":
                k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                if k is not None and v is not None:
                    fields[_strval(k) if k.type in {"string", "property_identifier", "identifier"} else _text(k)] = v
            elif c.type == "shorthand_property_identifier":
                fields[_text(c)] = self.syms[rel].funcs.get(_text(c), c)  # resolve `handler` to its function
            elif c.type == "method_definition":
                nm = c.child_by_field_name("name")
                if nm is not None and _text(nm) == "handler":
                    fields["handler"] = c  # `{ method, url, async handler(req, reply) { ... } }`
        url_n, handler = fields.get("url") or fields.get("path"), fields.get("handler")
        if url_n is None or handler is None:
            return
        path = _path_of(url_n)
        if path is None:
            return
        method_n = fields.get("method")
        methods: list[str] = []
        if method_n is not None:
            if method_n.type == "string":
                methods = [_strval(method_n).lower()]
            elif method_n.type == "array":
                methods = [_strval(i).lower() for i in method_n.named_children if i.type == "string"]
            elif method_n.type == "identifier":
                bound = self.syms[rel].bindings.get(_text(method_n))
                if bound is not None and bound.type == "string":
                    methods = [_strval(bound).lower()]
        if not methods:
            return
        objs = self._resolve_all(rel, recv)
        if not objs:
            if not self._safety_net_ok(recv, path, [handler]):
                return
            objs = [None]
        cond, non_prod = _conditions(n)
        for method in methods:
            for obj in objs:
                self.routes.append((obj, method, path, n, [handler], rel, cond, non_prod))

    @staticmethod
    def _safety_net_ok(recv: Node, path: str, handlers: list[Node]) -> bool:
        if recv.type not in {"identifier", "member_expression", "call_expression"}:
            return False
        if HTTP_CLIENT_RE.match(_text(recv).split(".")[0]) or not path.startswith(("/", "*", "<")):
            return False
        return any(h.type in FUNC_TYPES or h.type in {"identifier", "member_expression"} for h in handlers)

    # ----- assemble full paths -----
    def found(self) -> list[FoundRoute]:
        by_obj: dict[str, list] = {}
        out: list[FoundRoute] = []
        for obj, method, path, call, handlers, rel, cond, non_prod in self.routes:
            if obj is None:
                out.append(FoundRoute(method.upper(), path if path.startswith(("/", "<", "*")) else "/" + path,
                                      path, rel, _line(call), handlers, call, "low", cond, non_prod, False))
            else:
                by_obj.setdefault(obj.id, []).append((obj, method, path, call, handlers, rel, cond, non_prod))
        child_ids = {c.id for ms in self.mounts.values() for _, c in ms}
        all_objs = {o.id: o for o in self.objs.values()}
        for oid, root in all_objs.items():
            if oid in child_ids or (oid not in by_obj and oid not in self.mounts):
                continue
            self._walk_obj(root, root.prefix, {oid}, root.kind == "app", by_obj, out, oid in self.served)
        for r in self.nest:
            r.full_path = _join(self.nest_prefix, r.full_path)
            out.append(r)
        self.nest = []
        return out

    def _walk_obj(self, obj: Obj, prefix: str, seen: set, mounted: bool, by_obj: dict,
                  out: list, served: bool) -> None:
        for _, method, path, call, handlers, rel, cond, non_prod in by_obj.get(obj.id, []):
            out.append(FoundRoute(method.upper(), _join(prefix, path), path, rel, _line(call),
                                  handlers, call, "high", cond, non_prod, mounted, served, obj.id))
        for pfx, child in self.mounts.get(obj.id, []):
            if child.id not in seen:
                self._walk_obj(child, _join(prefix, pfx, child.prefix), seen | {child.id}, True, by_obj, out, served)


# ----- Next.js file-based routes: App Router route handlers and Pages Router API routes -----
NEXT_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
NEXT_APP_ROUTE = re.compile(r"(?:^|/)app/(?:(.+)/)?route\.[cm]?[jt]sx?$")
NEXT_PAGES_API = re.compile(r"(?:^|/)pages/(api(?:/.*)?)\.[cm]?[jt]sx?$")


def is_next_file(rel: str) -> bool:
    return bool(NEXT_APP_ROUTE.search(rel) or NEXT_PAGES_API.search(rel))


def _next_url(segments: list[str], app: bool = False) -> str | None:
    """File-system segments -> URL: route groups `(x)` and parallel slots `@x` are not in the URL;
    `[id]` -> `:id`, `[...slug]` -> `*slug`. None for an App Router file under a private `_x` folder:
    Next.js leaves that whole subtree out of routing."""
    out: list[str] = []
    for s in segments:
        if app and s.startswith("_"):
            return None
        if not s or (s.startswith("(") and s.endswith(")")) or (app and s.startswith("@")):
            continue
        m = re.fullmatch(r"\[\[\.\.\.(.+)\]\]|\[\.\.\.(.+)\]|\[\[(.+)\]\]|\[(.+)\]", s)
        if m:
            name = next(g for g in m.groups() if g)
            out.append("*" + name if ("..." in s or s.startswith("[[")) else ":" + name)
        else:
            out.append(s)
    return "/" + "/".join(out) if out else "/"


def _next_app_handlers(sym: "_Syms", root: Node) -> list[tuple[str, Node, int]]:
    """(METHOD, handler function, line) for each HTTP method a route.ts file exports."""
    out: list[tuple[str, Node, int]] = []
    for n in root.named_children:
        if n.type != "export_statement":
            continue
        decl, value = n.child_by_field_name("declaration"), n.child_by_field_name("value")
        if decl is not None and decl.type == "function_declaration":
            nm = decl.child_by_field_name("name")
            if nm is not None and _text(nm) in NEXT_METHODS:
                out.append((_text(nm), decl, _line(nm)))
        elif decl is not None and decl.type == "lexical_declaration":
            for d in decl.named_children:
                if d.type != "variable_declarator":
                    continue
                nm, v = d.child_by_field_name("name"), d.child_by_field_name("value")
                if nm is None or _text(nm) not in NEXT_METHODS or v is None:
                    continue
                fn = sym.funcs.get(_text(v)) if v.type == "identifier" else (v if v.type in FUNC_TYPES else None)
                if fn is not None:
                    out.append((_text(nm), fn, _line(nm)))
        elif value is not None and value.type == "identifier" and _text(value) in NEXT_METHODS \
                and _text(value) in sym.funcs:
            out.append((_text(value), sym.funcs[_text(value)], _line(value)))
        else:
            for c in n.children:
                if c.type != "export_clause":
                    continue
                for s in c.named_children:
                    nm, al = s.child_by_field_name("name"), s.child_by_field_name("alias")
                    if nm is None:
                        continue
                    exported = _text(al or nm)
                    if exported in NEXT_METHODS and _text(nm) in sym.funcs:
                        out.append((exported, sym.funcs[_text(nm)], _line(s)))
    return out


def _next_page_handler(sym: "_Syms", root: Node) -> Node | None:
    for n in root.named_children:
        if n.type != "export_statement" or not any(c.type == "default" for c in n.children):
            continue
        for c in n.named_children:
            if c.type in FUNC_TYPES:
                return c
            if c.type == "identifier":
                return sym.funcs.get(_text(c))
            if c.type == "lexical_declaration":
                for d in c.named_children:
                    if d.type == "variable_declarator":
                        v = d.child_by_field_name("value")
                        if v is not None and v.type in FUNC_TYPES:
                            return v
    return None


def _exits(n: Node | None) -> bool:
    """Does this branch leave the handler (`return ...`, `throw ...`, a 405 response)?"""
    if n is None:
        return False
    t = _text(n)
    return n.type in {"return_statement", "throw_statement"} or "return" in t or "throw" in t or "405" in t


def _ends_handler(stmt: Node, body: Node) -> bool:
    """Is nothing reachable after `stmt`: it is the handler's last statement, or an if/else-if chain
    that ends in a plain `else`?"""
    rest = [c for c in body.named_children if c.type != "comment"]
    if rest and rest[-1] == stmt:
        return True
    cur = stmt
    while cur is not None and cur.type == "if_statement":
        alt = cur.child_by_field_name("alternative")
        if alt is None:
            return False
        inner = next((c for c in alt.named_children if c.type != "comment"), None)
        if inner is None or inner.type != "if_statement":
            return True  # a final `else { ... }`: every other method lands there
        cur = inner
    return False


def _method_checks(fn: Node, req: str) -> list[str]:
    """HTTP methods a Pages API handler serves, when its method checks say so for certain:
    `if (req.method !== 'POST') return 405`, an if/else-if chain or `switch (req.method)` with
    nothing after it. Empty (= any method) when a method that is not listed can still reach code."""
    found: list[str] = []
    body = fn.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return []

    def add(m: str) -> None:
        if m.upper() in NEXT_METHODS and m.upper() not in found:
            found.append(m.upper())

    def bare(n: Node) -> str:
        t = _text(n).strip()
        while t.startswith("(") and t.endswith(")"):
            t = t[1:-1].strip()
        return t

    def top(n: Node) -> Node | None:  # the handler-body statement that holds `n`
        while n.parent is not None and n.parent != body:
            n = n.parent
        return n if n.parent == body else None

    def enclosing_if(n: Node) -> Node | None:  # the if whose condition is (or holds) `n`
        cur = n
        while cur.parent is not None and cur.parent.type in {"parenthesized_expression", "binary_expression",
                                                             "unary_expression"}:
            cur = cur.parent
        parent = cur.parent
        if parent is not None and parent.type == "if_statement" and parent.child_by_field_name("condition") == cur:
            return parent
        return None

    for n in _walk(fn):
        if n.type == "binary_expression":
            op = n.child_by_field_name("operator")
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if op is None or _text(op) not in {"==", "===", "!=", "!=="} or left is None or right is None:
                continue
            if bare(left) == f"{req}.method" and right.type == "string":
                lit = _strval(right)
            elif bare(right) == f"{req}.method" and left.type == "string":
                lit = _strval(left)
            else:
                continue
            branch = enclosing_if(n)
            if branch is None:
                return []  # a comparison outside an if (a ternary, a flag): no contract
            cons = branch.child_by_field_name("consequence")
            if _text(op) in {"!=", "!=="}:
                if not _exits(cons):
                    return []  # `if (req.method !== 'POST') log()`: other methods still run on
                add(lit)  # the usual guard: anything but `lit` leaves
            else:
                if "405" in _text(cons or branch):
                    return []  # `if (req.method === 'POST') return 405`: the literal is the one refused
                stmt = top(branch)
                if stmt is None or not _ends_handler(stmt, body):
                    return []  # code after the if runs for every other method
                add(lit)
        elif n.type == "switch_statement":
            value = n.child_by_field_name("value")
            if value is not None and bare(value) == f"{req}.method":
                stmt = top(n)
                has_default = any(c.type == "switch_default" for c in _walk(n))
                if not has_default and (stmt is None or not _ends_handler(stmt, body)):
                    return []  # an unlisted method falls through to the code after the switch
                for c in _walk(n):
                    if c.type == "switch_case":
                        v = c.child_by_field_name("value")
                        if v is not None and v.type == "string" and "405" not in _text(c):
                            add(_strval(v))
    return found


# ----- Next.js Server Actions and middleware -----
NEXT_MIDDLEWARE = re.compile(r"(?:^|/)middleware\.[cm]?[jt]s$")
MATCHER_RE = re.compile(r"matcher\s*:\s*(\[[^\]]*\]|'[^']*'|\"[^\"]*\")")


def _directive(n: Node) -> str | None:
    if n.type == "expression_statement" and n.named_children and n.named_children[0].type == "string":
        return _strval(n.named_children[0])
    return None


def _module_use_server(root: Node) -> bool:
    for n in root.named_children:
        d = _directive(n)
        if d is not None:
            if d == "use server":
                return True
            continue
        if n.type == "comment":
            continue
        break
    return False


def _fn_use_server(fn: Node) -> bool:
    body = fn.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return False
    for n in body.named_children:
        if n.type == "comment":
            continue  # a comment does not end the directive prologue
        d = _directive(n)
        if d is not None:
            if d == "use server":
                return True
            continue
        break
    return False


def _next_action_exports(sym: "_Syms", root: Node) -> list[tuple[str, Node, int]]:
    """(name, function, line) for every exported function of a `"use server"` module."""
    out: list[tuple[str, Node, int]] = []
    for n in root.named_children:
        if n.type != "export_statement":
            continue
        decl, value = n.child_by_field_name("declaration"), n.child_by_field_name("value")
        if decl is not None and decl.type == "function_declaration":
            nm = decl.child_by_field_name("name")
            if nm is not None:
                out.append((_text(nm), decl, _line(nm)))
        elif decl is not None and decl.type == "lexical_declaration":
            for d in decl.named_children:
                if d.type != "variable_declarator":
                    continue
                nm, v = d.child_by_field_name("name"), d.child_by_field_name("value")
                if nm is None or v is None:
                    continue
                fn = sym.funcs.get(_text(v)) if v.type == "identifier" else (v if v.type in FUNC_TYPES else None)
                if fn is not None:
                    out.append((_text(nm), fn, _line(nm)))
        elif value is not None:
            if value.type in FUNC_TYPES:
                out.append(("default", value, _line(value)))
            elif value.type == "identifier" and _text(value) in sym.funcs:
                out.append((_text(value), sym.funcs[_text(value)], _line(value)))
        else:
            for c in n.children:
                if c.type != "export_clause":
                    continue
                for s in c.named_children:
                    nm, al = s.child_by_field_name("name"), s.child_by_field_name("alias")
                    if nm is not None and _text(nm) in sym.funcs:
                        out.append((_text(al or nm), sym.funcs[_text(nm)], _line(s)))
    return out


def _next_actions(rel: str, fi) -> list[FoundRoute]:
    """Server Actions: exported async functions of a `"use server"` module, and functions whose own
    body starts with the directive. They are invoked by POSTing to the page with a build-generated
    `Next-Action` id, so there is no URL to fire at: they are mapped and triaged, never proven."""
    sym = _Syms(rel, fi.root)
    out: list[FoundRoute] = []
    seen: set[int] = set()

    def add(name: str, fn: Node, line: int) -> None:
        if fn.start_byte in seen:
            return
        seen.add(fn.start_byte)
        out.append(FoundRoute("POST", f"{rel}#{name}", f"{rel}#{name}", rel, line, [fn], fn,
                              obj_id=f"next-action:{rel}:{name}", server_action=True))

    if _module_use_server(fi.root):
        for name, fn, line in _next_action_exports(sym, fi.root):
            add(name, fn, line)
    for n in _walk(fi.root):
        if n.type in FUNC_TYPES and _fn_use_server(n):
            nm = n.child_by_field_name("name")
            if nm is not None:
                name = _text(nm)
            else:
                name = next((k for k, v in sym.funcs.items() if v.start_byte == n.start_byte), f"action@{_line(n)}")
            add(name, n, _line(n))
    return out


def _next_middlewares(ri) -> list[tuple[str, str, list[str]]]:
    """(directory prefix, label, matchers) for each Next.js middleware file in the repo."""
    out: list[tuple[str, str, list[str]]] = []
    for rel, fi in ri.idx.items():
        if not NEXT_MIDDLEWARE.search(rel):
            continue
        text = fi.root.text.decode("utf8", "replace")
        matchers: list[str] = []
        if m := MATCHER_RE.search(text):
            matchers = [a or b for a, b in re.findall(r"'([^']*)'|\"([^\"]*)\"", m.group(1))]
        base = rel.rsplit("/", 1)[0] if "/" in rel else ""
        label = rel + (f" (matcher: {', '.join(matchers)})" if matchers else "")
        out.append((base + "/" if base else "", label, matchers))
    return out


def _matcher_regex(matcher: str) -> re.Pattern | None:
    """A Next.js (path-to-regexp) matcher as a regex: `:name` is one segment, `:name*` zero or more,
    `:name+` one or more, `:name?` an optional one; a `( ... )` group is raw regex
    (`/((?!api|_next).*)`). None when the matcher is not understood."""
    out, i = "", 0
    while i < len(matcher):
        c = matcher[i]
        if c == "(":
            depth, j = 0, i
            while j < len(matcher):
                if matcher[j] == "\\":
                    j += 2
                    continue
                depth += {"(": 1, ")": -1}.get(matcher[j], 0)
                if depth == 0:
                    break
                j += 1
            if depth != 0:
                return None
            out += matcher[i:j + 1]
            i = j + 1
            if i < len(matcher) and matcher[i] in "*+?":
                out += matcher[i]
                i += 1
        elif c == ":":
            j = i + 1
            while j < len(matcher) and (matcher[j].isalnum() or matcher[j] == "_"):
                j += 1
            mod = matcher[j] if j < len(matcher) and matcher[j] in "*+?" else ""
            if mod in {"*", "?"} and out.endswith("/"):
                out = out[:-1] + ("(?:/[^/]+)*" if mod == "*" else "(?:/[^/]+)?")
            elif mod == "+":
                out += "[^/]+(?:/[^/]+)*"
            else:
                out += "[^/]+"
            i = j + (1 if mod else 0)
        else:
            out += re.escape(c)
            i += 1
    try:
        return re.compile(out)
    except re.error:
        return None


def _regex_is_bounded(pattern: str) -> bool:
    """Conservative check before evaluating a pattern copied from repository source: no
    backreferences, no nested quantifiers (the catastrophic-backtracking shape), and a length cap.
    Returns False for anything the matcher should not evaluate."""
    if len(pattern) > 200 or re.search(r"\\[1-9]", pattern):
        return False
    # a quantified group whose body itself contains a quantifier: `(a+)+`, `(.*)*`, `(x|y+)+`
    for m in re.finditer(r"\((?:\?:|\?=|\?!|\?<=|\?<!|\?>)?", pattern):
        depth, i = 1, m.end()
        while i < len(pattern) and depth:
            if pattern[i] == "\\":
                i += 2
                continue
            depth += {"(": 1, ")": -1}.get(pattern[i], 0)
            i += 1
        if depth:
            return False
        body = pattern[m.end():i - 1]
        if i < len(pattern) and pattern[i] in "*+?{" and re.search(r"(?<!\\)[*+?{]", body):
            return False
    return True


def _matcher_matches(matcher: str, path: str) -> bool | None:
    """Does this Next.js middleware matcher cover the route path? `/` is the home page only,
    `/admin/:path*` its subtree, and `/((?!api|_next).*)` everything except what it excludes.
    None when the matcher is not understood or is not safe to evaluate."""
    rx = _matcher_regex(matcher)
    # check the matcher as written in the repo, not the generated regex: the generated pattern
    # contains our own (safe) quantified groups such as `(?:/[^/]+)*`
    if rx is None or not _regex_is_bounded(matcher):
        return None
    # a sample URL for the route: `:id` and `*slug` placeholders become one plain segment
    sample = re.sub(r"[:*][A-Za-z_][A-Za-z0-9_]*", "x", path)
    if len(sample) > 200:
        return None  # unknown, never a match on a truncated path
    return rx.fullmatch(sample) is not None


def discover_next(ri) -> list[FoundRoute]:
    """Routes Next.js derives from file paths, as FoundRoutes the JS mapper treats like any other."""
    out: list[FoundRoute] = []
    middleware = _next_middlewares(ri)
    for rel, fi in ri.idx.items():
        if not is_next_file(rel):
            out += _next_actions(rel, fi)
            continue
        sym = _Syms(rel, fi.root)
        if m := NEXT_APP_ROUTE.search(rel):
            url = _next_url(m.group(1).split("/") if m.group(1) else [], app=True)
            if url is None:
                continue
            for method, fn, line in _next_app_handlers(sym, fi.root):
                out.append(FoundRoute(method, url, url, rel, line, [fn], fn, obj_id=f"next:{rel}"))
        elif m := NEXT_PAGES_API.search(rel):
            segs = m.group(1).split("/")
            if segs and segs[-1] == "index":
                segs = segs[:-1]
            url = _next_url(segs)
            fn = _next_page_handler(sym, fi.root)
            if fn is None or url is None:
                continue
            params = _param_list(fn)
            req = params[0] if params and params[0] else "req"
            for method in _method_checks(fn, req) or ["ANY"]:
                out.append(FoundRoute(method, url, url, rel, _line(fn), [fn], fn, obj_id=f"next:{rel}"))
    for r in out:
        if r.server_action:
            continue  # an action is invoked on the page URL, not on a route of its own
        for base, label, matchers in middleware:
            if base and not r.file.startswith(base):
                continue  # middleware in apps/web only guards apps/web's routes
            if matchers:
                hits = [_matcher_matches(m, r.full_path) for m in matchers]
                if not any(h is not False for h in hits):
                    continue  # every matcher excludes this route
                if not any(hits):  # only matchers we could not read: say so, don't claim coverage
                    r.guards.append(f"{label} (matcher not understood: may not apply)")
                    continue
            r.guards.append(label)
    return out


# ----- Remix, SvelteKit and Nuxt: file-based server routes ------------------------------------
SVELTEKIT_ROUTE = re.compile(r"(?:^|/)src/routes/(?:(.+)/)?\+server\.[cm]?[jt]sx?$")
REMIX_ROUTE = re.compile(r"(?:^|/)app/routes/(.+?)(?:/route)?\.[cm]?[jt]sx?$")
REMIX_FOLDER_ROUTE = re.compile(r"(?:^|/)app/routes/[^/]+/route\.[cm]?[jt]sx?$")
NUXT_ROUTE = re.compile(r"(?:^|/)server/(api|routes)/(.+)\.[cm]?[jt]s$")
NUXT_METHOD_SUFFIX = re.compile(r"^(.*)\.(get|post|put|patch|delete|head|options)$", re.I)
NEXT_ROUTE_FILE = re.compile(r"(?:^|/)route\.[cm]?[jt]sx?$")


def framework_file(rel: str) -> str | None:
    """Which meta-framework's server-route convention this file follows, if any."""
    if REMIX_FOLDER_ROUTE.search(rel):
        # Remix's folder form; Next.js allows the same path, and discovery tells them apart by what
        # the file exports (loader/action or GET/POST)
        return "remix"
    if NEXT_APP_ROUTE.search(rel) or NEXT_PAGES_API.search(rel):
        return "next"
    if SVELTEKIT_ROUTE.search(rel):
        return "sveltekit"
    if REMIX_ROUTE.search(rel) and not NEXT_ROUTE_FILE.search(rel):
        return "remix"
    if NUXT_ROUTE.search(rel):
        return "nuxt"
    return None


def _exported_named_fns(sym: "_Syms", root: Node, wanted: set[str]) -> list[tuple[str, Node, int]]:
    """(exported name, function node, line) for each top-level export whose name is in `wanted`."""
    out: list[tuple[str, Node, int]] = []
    for n in root.named_children:
        if n.type != "export_statement":
            continue
        decl, value = n.child_by_field_name("declaration"), n.child_by_field_name("value")
        if decl is not None and decl.type == "function_declaration":
            nm = decl.child_by_field_name("name")
            if nm is not None and _text(nm) in wanted:
                out.append((_text(nm), decl, _line(nm)))
        elif decl is not None and decl.type == "lexical_declaration":
            for d in decl.named_children:
                if d.type != "variable_declarator":
                    continue
                nm, v = d.child_by_field_name("name"), d.child_by_field_name("value")
                if nm is None or _text(nm) not in wanted or v is None:
                    continue
                fn = sym.funcs.get(_text(v)) if v.type == "identifier" else (v if v.type in FUNC_TYPES else None)
                if fn is not None:
                    out.append((_text(nm), fn, _line(nm)))
        elif value is not None and value.type == "identifier" and _text(value) in wanted \
                and _text(value) in sym.funcs:
            out.append((_text(value), sym.funcs[_text(value)], _line(value)))
        else:
            for c in n.children:
                if c.type != "export_clause":
                    continue
                for spec in c.named_children:
                    nm, al = spec.child_by_field_name("name"), spec.child_by_field_name("alias")
                    if nm is None:
                        continue
                    exported = _text(al or nm)
                    if exported in wanted and _text(nm) in sym.funcs:
                        out.append((exported, sym.funcs[_text(nm)], _line(spec)))
    return out


_NUXT_WRAPPERS = {"defineEventHandler", "eventHandler", "defineLazyEventHandler", "defineCachedEventHandler"}


def _nuxt_unwrap(sym: "_Syms", node: Node | None, seen: frozenset = frozenset()) -> Node | None:
    """The handler function behind a Nuxt export: a function, an identifier (its function or
    initializer, following the binding once per name), or a `defineEventHandler(...)` wrapper."""
    if node is None or node.type == "identifier":
        if node is None:
            return None
        name = _text(node)
        if name in seen:
            return None
        if name in sym.funcs:
            return sym.funcs[name]
        return _nuxt_unwrap(sym, sym.bindings.get(name), seen | {name})
    if node.type in FUNC_TYPES:
        return node
    if node.type == "call_expression":
        fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if fn is None or _text(fn) not in _NUXT_WRAPPERS or args is None or not args.named_children:
            return None
        return _nuxt_unwrap(sym, args.named_children[0], seen)
    return None


def _nuxt_handler(sym: "_Syms", root: Node) -> Node | None:
    """`export default defineEventHandler(async (event) => ...)`, unwrapped to the handler."""
    for n in root.named_children:
        if n.type != "export_statement" or not any(c.type == "default" for c in n.children):
            continue
        for c in n.named_children:
            fn = _nuxt_unwrap(sym, c)
            if fn is not None:
                return fn
    return None


def discover_sveltekit(ri) -> list[FoundRoute]:
    """SvelteKit endpoints: `src/routes/**/+server.ts` exporting GET/POST/... handlers."""
    out: list[FoundRoute] = []
    for rel in ri.idx:
        m = SVELTEKIT_ROUTE.search(rel)
        if not m:
            continue
        segs = m.group(1).split("/") if m.group(1) else []
        url = _next_url(segs)
        if url is None:
            continue
        sym, root = _Syms(rel, ri.idx[rel].root), ri.idx[rel].root
        for method, fn, line in _exported_named_fns(sym, root, NEXT_METHODS):
            out.append(FoundRoute(method, url, url, rel, line, [fn], fn, obj_id=f"sveltekit:{rel}"))
    return out


def discover_remix(ri) -> list[FoundRoute]:
    """Remix flat routes: `app/routes/api.ping.ts` -> `/api/ping`; `loader` is GET, `action` POST."""
    out: list[FoundRoute] = []
    for rel in ri.idx:
        m = REMIX_ROUTE.search(rel)
        if not m or (NEXT_ROUTE_FILE.search(rel) and not REMIX_FOLDER_ROUTE.search(rel)):
            continue
        parts: list[str] = []
        for seg in m.group(1).split("."):
            if not seg or seg == "_index" or seg.startswith("_"):
                continue  # pathless layout segments and the index marker are not in the URL
            if seg == "$":
                parts.append("*splat")
            elif seg.startswith("$"):
                parts.append(":" + seg[1:])
            else:
                parts.append(seg)
        url = "/" + "/".join(parts) if parts else "/"
        sym, root = _Syms(rel, ri.idx[rel].root), ri.idx[rel].root
        for name, fn, line in _exported_named_fns(sym, root, {"loader", "action"}):
            method = "GET" if name == "loader" else "POST"
            out.append(FoundRoute(method, url, url, rel, line, [fn], fn, obj_id=f"remix:{rel}"))
    return out


def discover_nuxt(ri) -> list[FoundRoute]:
    """Nuxt/Nitro server routes: `server/api/ping.get.ts` -> GET /api/ping."""
    out: list[FoundRoute] = []
    for rel in ri.idx:
        m = NUXT_ROUTE.search(rel)
        if not m:
            continue
        prefix, rest = m.group(1), m.group(2)
        segs = rest.split("/")
        method = "ANY"
        sm = NUXT_METHOD_SUFFIX.match(segs[-1])
        if sm:
            segs[-1], method = sm.group(1), sm.group(2).upper()
        if segs and segs[-1] == "index":
            segs = segs[:-1]
        url = _next_url(segs)
        if url is None:
            continue
        url = _join("/api", url) if prefix == "api" else url
        sym, root = _Syms(rel, ri.idx[rel].root), ri.idx[rel].root
        fn = _nuxt_handler(sym, root)
        if fn is None:
            continue
        out.append(FoundRoute(method, url, url, rel, _line(fn), [fn], fn, obj_id=f"nuxt:{rel}"))
    return out


def discover(ri) -> list[FoundRoute]:
    d = Discovery(ri)
    d._bind_params()
    d.scan()
    return d.found() + discover_next(ri) + discover_sveltekit(ri) + discover_remix(ri) + discover_nuxt(ri)
