"""Step 2 for PHP: Tree-sitter map of Laravel apps into the same candidate paths the JavaScript
mapper produces, so triage, the report and the page work unchanged.

Routes come from `Route::get/post/put/patch/delete/any/match(...)`, `Route::resource` /
`apiResource(...)` and `->prefix(...)->middleware(...)->group(...)` blocks in the route files.
Handlers are closures, `[Controller::class, 'method']` arrays, `'Controller@method'` strings, or
controller classes resolved through `use` imports and the `app/Http/Controllers` convention.
Request input is `$request->input/get/query/post/all/json/header/cookie/route(...)`, the
`request(...)` helper, PHP superglobals (`$_GET`, `$_POST`, ...) and route parameters. Risky calls
are raw SQL (`DB::raw/select/statement/unprepared`, `->whereRaw/selectRaw/orderByRaw/...`), shell
functions (`exec`, `shell_exec`, `system`, ...), `eval`/`unserialize`, `Blade::render` and file
functions. PHP findings carry `lang="php"` and are proven in the PHP sandbox."""
import re
from typing import NamedTuple

import tree_sitter_php as tsphp
from tree_sitter import Language, Node, Parser

PHP = Parser(Language(tsphp.language_php()))
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "any"}
REQUEST_METHODS = {"input", "get", "query", "post", "all", "json", "string", "str", "header", "cookie",
                   "route", "file", "only", "except"}
SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES", "$_SERVER"}
SQL_FACADE_METHODS = {"raw", "select", "statement", "unprepared", "insert", "update", "delete"}
RAW_METHODS = {"whereRaw", "orWhereRaw", "selectRaw", "orderByRaw", "havingRaw", "groupByRaw",
               "fromRaw", "joinRaw", "statement", "unprepared"}
SHELL_FUNCS = {"exec", "shell_exec", "system", "passthru", "popen", "proc_open", "pcntl_exec"}
EVAL_FUNCS = {"eval", "assert", "unserialize"}
PATH_FUNCS = {"file_get_contents", "file_put_contents", "fopen", "readfile", "unlink"}
RESOURCE_ACTIONS = [("index", "GET", ""), ("create", "GET", "/create"), ("store", "POST", ""),
                    ("show", "GET", "/{id}"), ("edit", "GET", "/{id}/edit"), ("update", "PUT", "/{id}"),
                    ("update", "PATCH", "/{id}"), ("destroy", "DELETE", "/{id}")]
API_RESOURCE_ACTIONS = [("index", "GET", ""), ("store", "POST", ""), ("show", "GET", "/{id}"),
                        ("update", "PUT", "/{id}"), ("update", "PATCH", "/{id}"), ("destroy", "DELETE", "/{id}")]
REQUEST_TYPES = {"Request", "FormRequest"}


def _t(n: Node) -> str:
    return n.text.decode("utf8", "replace")


def _walk(n: Node):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _line(n: Node) -> int:
    return n.start_point[0] + 1


def _str(n: Node | None) -> str | None:
    """A string literal's value: single-quoted, or double-quoted without interpolation."""
    if n is None:
        return None
    if n.type == "string":
        return "".join(_t(c) for c in n.named_children if c.type == "string_content")
    if n.type == "encapsed_string" and all(c.type in {"string_content", "escape_sequence"} for c in n.named_children):
        return "".join(_t(c) for c in n.named_children if c.type == "string_content")
    return None


def _args(call: Node) -> list[Node]:
    a = call.child_by_field_name("arguments")
    return [c.named_children[0] for c in (a.named_children if a is not None else [])
            if c.type == "argument" and c.named_children]


def _join(*parts: str) -> str:
    segs = [p.strip("/") for p in parts if p and p.strip("/")]
    return "/" + "/".join(segs) if segs else "/"


class _File:
    def __init__(self, rel: str, code: bytes):
        self.rel, self.root = rel, PHP.parse(code).root_node
        self.uses: dict[str, str] = {}   # local alias -> FQCN without leading backslash
        self.classes: dict[str, Node] = {}
        for n in _walk(self.root):
            if n.type == "namespace_use_declaration":
                self._uses(n)
            elif n.type == "class_declaration":
                nm = n.child_by_field_name("name")
                if nm is not None:
                    self.classes[_t(nm)] = n

    def _uses(self, n: Node) -> None:
        for c in n.named_children:
            if c.type != "namespace_use_clause":
                continue
            names = [x for x in c.named_children if x.type in {"qualified_name", "name"}]
            if not names:
                continue
            fq = _t(names[0]).lstrip("\\")
            alias = _t(names[-1]) if len(names) > 1 else fq.split("\\")[-1]
            self.uses[alias] = fq


class _Repo:
    def __init__(self, sources: dict[str, bytes]):
        self.files = {rel: _File(rel, code) for rel, code in sources.items() if rel.endswith(".php")}

    def class_file(self, rel: str, ref: str) -> tuple[str, Node] | None:
        """(file, class node) for a class reference: short name (same file or a use import),
        fully qualified, or a controller name under app/Http/Controllers."""
        f = self.files[rel]
        name = ref.lstrip("\\")
        if "\\" in name:
            fq = name
        elif name in f.classes:
            return rel, f.classes[name]
        elif name in f.uses:
            fq = f.uses[name]
        else:
            fq = "App\\Http\\Controllers\\" + name
        parts = fq.split("\\")
        cand = ("app/" + "/".join(parts[1:]) if parts[0] == "App" else "/".join(parts)) + ".php"
        suffix = "/".join(parts[-2:]) + ".php"
        cands = [cand] + [r for r in self.files if r.lower().endswith(suffix.lower()) and r != cand]
        for c in cands:
            if c in self.files:
                node = self.files[c].classes.get(parts[-1])
                if node is not None:
                    return c, node
        return None

    def method(self, cls: Node, name: str) -> Node | None:
        body = cls.child_by_field_name("body")
        for c in (body.named_children if body is not None else []):
            if c.type == "method_declaration" and _t(c.child_by_field_name("name")) == name:
                return c
        return None


# ---------- routes ----------

class _Route(NamedTuple):
    method: str
    full: str
    path: str
    rel: str
    line: int
    handler_file: str
    handler: Node | None
    guards: tuple[str, ...]


def _class_ref(n: Node | None) -> str | None:
    """`UserController::class` -> 'UserController'; `\\App\\...\\X::class` -> fully qualified."""
    if n is None:
        return None
    if n.type == "class_constant_access_expression" and n.named_children:
        return _t(n.named_children[0])
    if n.type in {"qualified_name", "name"}:
        return _t(n)
    return None


def _chain(expr: Node) -> tuple[Node | None, list[tuple[str, list[Node], Node]]]:
    """A call chain `Route::prefix('a')->middleware('auth')->get(...)`: (base scoped call,
    [(method name, args, call node)] base first)."""
    out: list[tuple[str, list[Node], Node]] = []
    cur = expr
    while cur is not None:
        if cur.type == "member_call_expression":
            out.append((_t(cur.child_by_field_name("name")), _args(cur), cur))
            cur = cur.child_by_field_name("object")
        elif cur.type == "scoped_call_expression":
            out.append((_t(cur.child_by_field_name("name")), _args(cur), cur))
            return cur, list(reversed(out))
        elif cur.type == "member_access_expression":
            cur = cur.child_by_field_name("object")
        else:
            return None, []
    return None, []


def _strings_in(args: list[Node]) -> list[str]:
    out: list[str] = []
    for a in args:
        if a.type == "array_creation_expression":
            for e in a.named_children:
                if e.named_children and (s := _str(e.named_children[0])):
                    out.append(s)
        elif (s := _str(a)):
            out.append(s)
    return out


def _resolve_handler(repo: _Repo, rel: str, handler: Node | None) -> tuple[str, Node] | None:
    if handler is None:
        return None
    if handler.type in {"anonymous_function", "arrow_function"}:
        return rel, handler
    if handler.type == "array_creation_expression":
        elems = [e.named_children[0] for e in handler.named_children
                 if e.type == "array_element_initializer" and e.named_children]
        if len(elems) >= 2:
            cref, mname = _class_ref(elems[0]), _str(elems[1])
        elif len(elems) == 1:
            cref, mname = _class_ref(elems[0]), "__invoke"
        else:
            return None
        if cref and mname:
            cls = repo.class_file(rel, cref)
            if cls:
                m = repo.method(cls[1], mname)
                if m is not None:
                    return cls[0], m
        return None
    if handler.type == "string":
        s = _str(handler) or ""
        if "@" in s:
            cname, mname = s.split("@", 1)
            cls = repo.class_file(rel, cname)
            if cls:
                m = repo.method(cls[1], mname)
                if m is not None:
                    return cls[0], m
    return None


def _scan_expr(repo: _Repo, rel: str, expr: Node, prefix: str, guards: tuple[str, ...],
               out: list[_Route]) -> None:
    f = repo.files[rel]
    base, chain = _chain(expr)
    if base is None or not chain:
        return
    scope = base.child_by_field_name("scope")
    scope_name = _t(scope) if scope is not None else ""
    if scope_name != "Route" and not f.uses.get(scope_name, "").endswith("Facades\\Route"):
        return
    names = [c[0] for c in chain]
    if "group" in names:
        pfx, grd = prefix, list(guards)
        for name, args, _ in chain:
            if name == "prefix" and args:
                pfx = _join(pfx, _str(args[0]) or "")
            elif name == "middleware":
                grd += _strings_in(args)
        for a in next(args for name, args, _ in chain if name == "group"):
            if a.type in {"anonymous_function", "arrow_function"}:
                body = a.child_by_field_name("body")
                if body is None:
                    continue
                if body.type == "compound_statement":
                    _scan_block(repo, rel, body, pfx, tuple(grd), out)
                else:
                    _scan_expr(repo, rel, body, pfx, tuple(grd), out)
        return
    name, args = chain[0][0], chain[0][1]
    if name not in HTTP_METHODS and name not in {"match", "resource", "apiResource"}:
        return
    grd = list(guards)
    for n, a, _ in chain[1:]:
        if n == "middleware":
            grd += _strings_in(a)

    def add(method: str, route: str, handler: Node | None, line: int) -> None:
        full = _join(prefix, route)
        if handler is not None:
            resolved = _resolve_handler(repo, rel, handler)
            hfile, hnode = resolved if resolved else ("", None)
        else:
            hfile, hnode = "", None
        out.append(_Route(method, full, route, rel, line, hfile, hnode, tuple(grd)))

    if name in {"resource", "apiResource"}:
        if len(args) < 2:
            return
        res = (_str(args[0]) or "").strip("/")
        actions = API_RESOURCE_ACTIONS if name == "apiResource" else RESOURCE_ACTIONS
        cls = repo.class_file(rel, _class_ref(args[1]) or _str(args[1]) or "")
        for action, verb, suffix in actions:
            if suffix in {"/create", "/{id}/edit"}:
                continue  # form-only actions have no controller method to read
            m = repo.method(cls[1], action) if cls else None
            if m is not None and cls is not None:
                out.append(_Route(verb, _join(prefix, res + suffix), res + suffix, rel,
                                  _line(chain[0][2]), cls[0], m, tuple(grd)))
        return
    if name == "match":
        if len(args) < 3 or args[0].type != "array_creation_expression":
            return
        methods = [_str(e.named_children[0]) for e in args[0].named_children if e.named_children]
        for m in methods:
            if m:
                add(m.upper(), _str(args[1]) or "", args[2], _line(chain[0][2]))
        return
    if len(args) < 2:
        return
    method = "ANY" if name == "any" else name.upper()
    add(method, _str(args[0]) or "", args[1], _line(chain[0][2]))


def _scan_block(repo: _Repo, rel: str, block: Node, prefix: str, guards: tuple[str, ...],
                out: list[_Route]) -> None:
    for stmt in block.named_children:
        expr = stmt.named_children[0] if stmt.type == "expression_statement" and stmt.named_children else stmt
        if expr.type in {"compound_statement", "declaration_list", "program"}:
            _scan_block(repo, rel, expr, prefix, guards, out)
        elif expr.type in {"scoped_call_expression", "member_call_expression"}:
            _scan_expr(repo, rel, expr, prefix, guards, out)


def _api_prefix(repo: _Repo) -> str:
    """Laravel serves routes/api.php under /api: `withRouting(api: ...)` in bootstrap/app.php
    (Laravel 11+) or the RouteServiceProvider convention of older versions. `apiPrefix:` overrides."""
    for f in repo.files.values():
        text = _t(f.root)
        if re.search(r"withRouting\s*\([^)]*\bapi\s*:", text):
            m = re.search(r"apiPrefix\s*:\s*['\"]([^'\"]+)['\"]", text)
            return m.group(1).strip("/") if m else "api"
    return "api"


def _routes(repo: _Repo) -> list[_Route]:
    out: list[_Route] = []
    api = _api_prefix(repo)
    for rel, f in repo.files.items():
        prefix = api if rel.endswith("routes/api.php") else ""
        _scan_block(repo, rel, f.root, prefix, (), out)
    return out


# ---------- request input and taint ----------

def _params(fn: Node) -> list[tuple[str, str | None]]:
    ps = fn.child_by_field_name("parameters")
    out: list[tuple[str, str | None]] = []
    for p in (ps.named_children if ps is not None else []):
        if p.type == "simple_parameter":
            name, typ = p.child_by_field_name("name"), p.child_by_field_name("type")
            out.append((_t(name) if name is not None else "", _t(typ) if typ is not None else None))
    return out


def _handler_inputs(fn: Node, rel: str) -> tuple[dict[str, str], set[str]]:
    """(tainted parameter -> label, request-object parameter names)."""
    tainted: dict[str, str] = {}
    req_objs: set[str] = set()
    for name, typ in _params(fn):
        short = typ.split("\\")[-1] if typ else None
        if name == "$request" or short in REQUEST_TYPES:
            req_objs.add(name)
        elif typ is None and name != "$this":
            tainted[name] = f"route parameter {name} ({rel}:{_line(fn)})"
    return tainted, req_objs


def _expr_taint(n: Node | None, tainted: dict[str, str], req_objs: set[str], where: str) -> str | None:
    """Where request input enters `n`, or None. Iterative so deep expressions cannot recurse."""
    stack = [n] if n is not None else []
    while stack:
        cur = stack.pop()
        if cur.type == "variable_name":
            if _t(cur) in tainted:
                return tainted[_t(cur)]
            continue
        if cur.type == "member_call_expression":
            obj, name = cur.child_by_field_name("object"), _t(cur.child_by_field_name("name"))
            if name in REQUEST_METHODS and obj is not None:
                ot = _t(obj)
                if ot in req_objs or ot == "request()":
                    return f"{ot}->{name}() ({where}:{_line(cur)})"
                if ot in tainted:
                    return tainted[ot]
        if cur.type == "subscript_expression":
            obj = cur.named_children[0] if cur.named_children else None  # no named fields in this grammar
            if obj is not None:
                ot = _t(obj)
                if ot in req_objs or ot in SUPERGLOBALS:
                    return f"{ot}[...] ({where}:{_line(cur)})"
                if ot in tainted:
                    return tainted[ot]
        if cur.type == "function_call_expression":
            fn = cur.child_by_field_name("function")
            if fn is not None and _t(fn) == "request" and _args(cur):
                return f"request() ({where}:{_line(cur)})"
        if cur.type in {"string", "integer", "float", "name", "boolean", "null"}:
            continue
        stack.extend(reversed(cur.named_children))
    return None


def _taint(fn: Node, initial: dict[str, str], req_objs: set[str], where: str) -> dict[str, str]:
    out = dict(initial)
    for _ in range(4):
        before = dict(out)
        for n in _walk(fn):
            if n.type != "assignment_expression":
                continue
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is None or left.type != "variable_name":
                continue
            hit = _expr_taint(right, out, req_objs, where)
            if hit:
                out.setdefault(_t(left), f"{hit} -> {_t(left)} ({where}:{_line(n)})")
        if out == before:
            break
    return out


# ---------- risky calls ----------

def _dynamic(n: Node | None, fn: Node, seen: set[str] | None = None) -> bool:
    """Interpolated string, `.` concatenation, or a variable assigned one (alias cycles stop)."""
    if n is None:
        return False
    for c in _walk(n):
        if c.type == "encapsed_string" and any(x.type not in {"string_content", "escape_sequence"}
                                               for x in c.named_children):
            return True
        if c.type == "binary_expression" and any(ch.type == "." for ch in c.children):
            return True
    if n.type == "variable_name":
        seen = set() if seen is None else seen
        if _t(n) in seen:
            return False
        seen.add(_t(n))
        for a in _walk(fn):
            if a.type == "assignment_expression" and _t(a.child_by_field_name("left")) == _t(n) \
                    and _dynamic(a.child_by_field_name("right"), fn, seen):
                return True
    return False


def _classify(call: Node) -> tuple[str, str, Node | None] | None:
    """(kind, label, the argument that forms the query/command/path)."""
    args = _args(call)
    first = args[0] if args else None
    if call.type == "scoped_call_expression":
        scope = _t(call.child_by_field_name("scope")) if call.child_by_field_name("scope") is not None else ""
        name = _t(call.child_by_field_name("name"))
        if scope.lstrip("\\").split("\\")[-1] == "DB" and name in SQL_FACADE_METHODS:
            return "sql", f"{scope}::{name}", first
        if scope.lstrip("\\").split("\\")[-1] == "Blade" and name == "render":
            return "eval", f"{scope}::render", first
        return None
    if call.type == "member_call_expression":
        name = _t(call.child_by_field_name("name"))
        if name in RAW_METHODS:
            obj = call.child_by_field_name("object")
            return "sql", f"{_t(obj)[:40] if obj is not None else ''}->{name}", first
        return None
    if call.type == "function_call_expression":
        fn = call.child_by_field_name("function")
        name = _t(fn) if fn is not None else ""
        short = name.lstrip("\\").split("\\")[-1]
        if short in SHELL_FUNCS:
            return "shell", name, first
        if short in EVAL_FUNCS:
            return "eval", name, first
        if short in PATH_FUNCS:
            return "path", name, first
    return None


def _sinks(fn: Node, rel: str, tainted: dict[str, str], req_objs: set[str]):
    from .mapper import Sink
    out = []
    for n in _walk(fn):
        if n.type not in {"scoped_call_expression", "member_call_expression", "function_call_expression"}:
            continue
        cls = _classify(n)
        if not cls:
            continue
        kind, label, payload = cls
        hit = _expr_taint(payload, tainted, req_objs, rel)
        dynamic = _dynamic(payload, fn)
        if not dynamic and not hit:
            continue  # a literal query with bound parameters, a fixed command or path: nothing to inject
        out.append(Sink(kind, label, _line(n), dynamic, rel, tainted=bool(hit), trace=hit or ""))
    return out


# ---------- mapping ----------

class PhpRoute(NamedTuple):
    method: str
    full_path: str
    file: str
    line: int


def php_routes(sources: dict[str, bytes]) -> list[PhpRoute]:
    """Every Laravel route, with its full path, for the exploit context."""
    repo = _Repo(sources)
    return [PhpRoute(r.method, r.full, r.handler_file or r.rel, r.line) for r in _routes(repo)]


def map_php(sources: dict[str, bytes]) -> list:
    from .ir import fingerprint_path
    from .mapper import Path_, Source
    repo = _Repo(sources)
    paths: list = []
    for r in _routes(repo):
        if r.handler is None:
            continue
        tainted_in, req_objs = _handler_inputs(r.handler, r.handler_file)
        tainted = _taint(r.handler, tainted_in, req_objs, r.handler_file)
        sources = [Source(label.split(" (")[0], _line(r.handler)) for label in tainted_in.values()]
        seen_req: dict[str, Source] = {}
        for c in _walk(r.handler):
            if c.type == "member_call_expression":
                obj, name = c.child_by_field_name("object"), _t(c.child_by_field_name("name"))
                if obj is not None and _t(obj) in req_objs and name in REQUEST_METHODS:
                    seen_req.setdefault(f"{_t(obj)}->{name}", Source(f"{_t(obj)}->{name}()", _line(c)))
            elif c.type == "subscript_expression":
                obj = c.named_children[0] if c.named_children else None
                if obj is not None and _t(obj) in SUPERGLOBALS:
                    seen_req.setdefault(_t(obj), Source(f"{_t(obj)}[...]", _line(c)))
            elif c.type == "function_call_expression":
                fn = c.child_by_field_name("function")
                if fn is not None and _t(fn) == "request":
                    seen_req.setdefault("request()", Source("request()", _line(c)))
        sources += sorted(seen_req.values(), key=lambda s: s.line)
        sources += [Source(f"{name} (request)", _line(r.handler)) for name in sorted(req_objs)
                    if not any(s.expr.startswith(name) for s in seen_req.values())]
        if not sources:
            continue
        snippet = _t(r.handler)
        for i, s in enumerate(_sinks(r.handler, r.handler_file, tainted, req_objs)):
            p = Path_(id=f"{r.method} {r.full}:{r.handler_file}:{s.line}:{i}", file=r.handler_file,
                      route=r.full, method=r.method, handler_line=_line(r.handler), sources=sources,
                      sink=s, route_file=r.rel, guards=list(r.guards), snippet=snippet, lang="php")
            # like the JS and Python mappers: the stable fingerprint the evidence contract expects
            p.fingerprint = fingerprint_path(p.to_dict())
            paths.append(p)
    return paths
