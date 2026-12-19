"""Step 2 for Python: Tree-sitter map of FastAPI and Flask apps into the same candidate paths the
JavaScript mapper produces, so triage, the report and the page work unchanged.

Routes come from decorators on an app or router whose origin is known (`FastAPI()`,
`APIRouter(prefix=...)`, `Flask(__name__)`, `Blueprint(..., url_prefix=...)`), joined with
`include_router(..., prefix=...)` / `register_blueprint(..., url_prefix=...)`. Request input is
FastAPI handler parameters (typed int/float/bool/UUID/date are coerced by FastAPI, so they are safe,
like NestJS's ParseIntPipe), `Request` objects, Flask's `request.args/form/json/...` and view
arguments (`<int:id>` is coerced). Risky calls are SQL `execute`/`text()`, `os.system` and
`subprocess` with a command string, `eval`/`exec`, file paths (`open`, `FileResponse`,
`send_file`) and Mongo `$where`. One hop into a function in the same file or an imported module is
followed, because that is where `crud.get_user(db, x)` queries live. Python apps are mapped and
triaged; the sandbox only runs Node apps, so their findings stay "found, not yet proven".
"""
import posixpath
from dataclasses import dataclass, field
from typing import NamedTuple

import tree_sitter_python as tspy
from tree_sitter import Language, Node, Parser

from .dataflow import (SCHEMA_VERSION, ANALYSIS_BUDGET, MAX_CALL_DEPTH, MAX_CALL_EDGES,
                       MAX_CONTEXTS_PER_FUNCTION, MAX_HOPS, MAX_LOOP_ITERATIONS, ProgramState, Val, SAFE,
                       assign_step, bound_val, combine, flow_confidence, join, merge_steps,
                       mitigation_confidence, source_val, transform)

PY = Parser(Language(tspy.language()))
ROUTE_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}
SAFE_TYPES = {"int", "float", "bool", "UUID", "uuid.UUID", "date", "datetime", "Decimal", "EmailStr"}
NOT_INPUT_TYPES = {"Request", "Response", "BackgroundTasks", "WebSocket", "HTTPConnection"}
SAFE_CONVERTERS = {"int", "float", "uuid"}  # Flask <int:id>
FLASK_INPUT = ("request.args", "request.form", "request.values", "request.json", "request.get_json",
               "request.data", "request.cookies", "request.headers", "request.files")
SHELL_CALLS = {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen",
               "subprocess.check_output", "subprocess.check_call", "commands.getoutput"}
PATH_CALLS = {"open", "FileResponse", "send_file", "os.remove", "os.unlink", "shutil.rmtree"}
SQL_METHODS = {"execute", "executescript", "executemany", "raw"}

# Database packages/constructors for receiver provenance (brief §6.1): `.execute()` on a known
# DB handle is a SQL sink; `.text()` on an HTTP response is not; sqlalchemy's `text()` is.
PY_DB_PACKAGES = ("sqlite3", "psycopg2", "psycopg", "pymysql", "MySQLdb", "mysql", "sqlalchemy",
                  "flask_sqlalchemy", "sqlmodel", "databases", "asyncpg", "aiomysql", "aiosqlite",
                  "pymongo", "motor", "peewee", "tortoise", "mongoengine", "duckdb")
PY_DB_CTORS = {"connect", "create_connection", "create_engine", "Session", "sessionmaker",
               "SQLAlchemy", "create_pool", "ClientSession", "Client", "MongoClient", "Pool",
               "Database", "cursor", "begin", "Connection", "Engine"}
PY_DB_TYPES = {"Session", "AsyncSession", "Connection", "Cursor", "Engine", "Database", "Client",
               "Pool", "SQLAlchemy", "AsyncConnection", "scoped_session"}
PY_DB_NAME = __import__("re").compile(
    r"(^|_)(db|conn|connection|cursor|cur|session|engine|pool|database|sqlite|psycopg|sqlalchemy)"
    r"(_|$)", __import__("re").I)
PY_SAFE_FUNCS = {"str", "int", "float", "bool", "len", "list", "dict", "tuple", "set", "sorted",
                 "repr", "isinstance", "range", "enumerate", "zip", "min", "max", "abs", "round",
                 "sum", "any", "all", "print", "open", "type", "hasattr", "getattr", "hash", "id",
                 "chr", "ord", "hex", "oct", "bin", "format", "bytes", "bytearray", "frozenset",
                 "reversed", "map", "filter", "super", "object"}
PY_SAFE_METHODS = {"get", "join", "format", "strip", "lstrip", "rstrip", "lower", "upper", "title",
                   "capitalize", "replace", "split", "rsplit", "splitlines", "encode", "decode",
                   "append", "extend", "insert", "remove", "pop", "items", "keys", "values",
                   "getlist", "get_json", "resolve", "basename", "dirname", "abspath", "realpath",
                   "normpath", "exists", "isdir", "isfile", "startswith", "endswith", "isdigit",
                   "isalnum", "zfill", "count", "index", "find", "update", "copy", "setdefault",
                   "fetchall", "fetchone", "fetchmany", "cursor", "close", "commit", "rollback"}


def _t(n: Node) -> str:
    return n.text.decode("utf8", "replace")


def _walk(n: Node):
    """Pre-order traversal with an explicit stack: deeply nested code must not hit the recursion limit."""
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def _line(n: Node) -> int:
    return n.start_point[0] + 1


def _is_inline_callback(fn: Node) -> bool:
    """A lambda passed straight to a call (`sorted(xs, key=lambda v: ...)`): it runs under that
    call. A nested `def` or a lambda stored in a variable is a separate function (brief §2.2)."""
    p = fn.parent
    return p is not None and p.type in {"argument_list", "keyword_argument"}


def _body_walk(n: Node, _root: Node | None = None):
    """Function-body traversal for Python: walks the current function but stops at nested
    function/class/lambda boundaries (inline-callback lambdas excepted). Iterative: deeply
    nested code must not hit the recursion limit."""
    root = _root or n
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        for c in reversed(cur.children):
            if c is not root:
                if c.type in {"function_definition", "class_definition", "decorated_definition"}:
                    continue
                if c.type == "lambda" and not _is_inline_callback(c):
                    continue
            stack.append(c)


def _str(n: Node | None) -> str | None:
    """A plain string literal's value; None for f-strings with interpolation or anything else."""
    if n is None or n.type != "string" or any(c.type == "interpolation" for c in n.children):
        return None
    return "".join(_t(c) for c in n.children if c.type == "string_content")


def _kwarg(call: Node, name: str) -> Node | None:
    args = call.child_by_field_name("arguments")
    for a in (args.named_children if args is not None else []):
        if a.type == "keyword_argument" and _t(a.child_by_field_name("name")) == name:
            return a.child_by_field_name("value")
    return None


def _pos(call: Node, i: int = 0) -> Node | None:
    args = call.child_by_field_name("arguments")
    pos = [a for a in (args.named_children if args is not None else []) if a.type != "keyword_argument"]
    return pos[i] if len(pos) > i else None


def _join(*parts: str) -> str:
    segs = [p.strip("/") for p in parts if p and p.strip("/")]
    return "/" + "/".join(segs) if segs else "/"


class _File:
    def __init__(self, rel: str, code: bytes):
        self.rel, self.root = rel, PY.parse(code).root_node
        self.modules: dict[str, str] = {}               # local name -> dotted module ("crud" -> "app.crud")
        self.from_names: dict[str, tuple[str, str]] = {}  # local name -> (module, name)
        self.funcs: dict[str, Node] = {}                # module-level function name -> def
        self.classes: dict[str, Node] = {}              # module-level class name -> class_definition
        self.objs: dict[str, tuple[str, str]] = {}      # var -> (kind, own prefix)  kind: fastapi|router|flask|blueprint
        for n in self.root.named_children:
            if n.type == "import_statement":
                for d in n.named_children:
                    if d.type == "dotted_name":
                        self.modules[_t(d).split(".")[0]] = _t(d).split(".")[0]
                    elif d.type == "aliased_import":
                        self.modules[_t(d.child_by_field_name("alias"))] = _t(d.child_by_field_name("name"))
            elif n.type == "import_from_statement":
                mod = n.child_by_field_name("module_name")
                base = self._absolute(_t(mod)) if mod is not None else ""
                for d in n.named_children[1:]:
                    nm, alias = (d, d) if d.type == "dotted_name" else (
                        d.child_by_field_name("name"), d.child_by_field_name("alias"))
                    if nm is None:
                        continue
                    local = _t(alias)
                    # `from app import crud` may import a module or a name: record both readings
                    self.from_names[local] = (base, _t(nm))
                    self.modules.setdefault(local, f"{base}.{_t(nm)}".strip("."))
            elif n.type == "function_definition":
                self.funcs[_t(n.child_by_field_name("name"))] = n
            elif n.type == "decorated_definition":
                d = n.child_by_field_name("definition")
                if d is not None and d.type == "function_definition":
                    self.funcs[_t(d.child_by_field_name("name"))] = d
                elif d is not None and d.type == "class_definition":
                    self.classes[_t(d.child_by_field_name("name"))] = d
            elif n.type == "class_definition":
                nm = n.child_by_field_name("name")
                if nm is not None:
                    self.classes[_t(nm)] = n
            elif n.type == "expression_statement" and n.named_children and n.named_children[0].type == "assignment":
                a = n.named_children[0]
                left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier" and right.type == "call":
                    ctor = _t(right.child_by_field_name("function")).split(".")[-1]
                    if ctor == "FastAPI":
                        self.objs[_t(left)] = ("fastapi", "")
                    elif ctor == "APIRouter":
                        self.objs[_t(left)] = ("router", _str(_kwarg(right, "prefix")) or "")
                    elif ctor == "Flask":
                        self.objs[_t(left)] = ("flask", "")
                    elif ctor == "Blueprint":
                        self.objs[_t(left)] = ("blueprint", _str(_kwarg(right, "url_prefix")) or "")

    def _absolute(self, mod: str) -> str:
        """`.crud` from app/routers/items.py -> app.routers.crud; `..x` goes one package up."""
        if not mod.startswith("."):
            return mod
        dots = len(mod) - len(mod.lstrip("."))
        pkg = posixpath.dirname(self.rel).split("/") if posixpath.dirname(self.rel) else []
        pkg = pkg[: len(pkg) - (dots - 1)] if dots > 1 else pkg
        rest = mod.lstrip(".")
        return ".".join([p for p in pkg if p] + ([rest] if rest else []))


def _py_module_is(f: _File, node: Node | None, packages: tuple[str, ...] | str) -> bool:
    """Does this expression name a module imported from one of `packages` (import / from-import)?"""
    pkgs = (packages,) if isinstance(packages, str) else packages
    if node is None:
        return False
    if node.type == "identifier":
        nm = _t(node)
        mods = []
        if nm in f.modules:
            mods.append(f.modules[nm])
        if nm in f.from_names:
            mods.append(f.from_names[nm][0])
        return any(m == p or m.startswith(p + ".") for m in mods for p in pkgs)
    if node.type == "attribute":
        return _py_module_is(f, node.child_by_field_name("object"), pkgs)
    return False


def _py_call_is_db(expr: Node | None, f: _File, known: set[str]) -> bool:
    """Does this expression construct/open a database handle (sqlite3.connect, create_engine,
    Session(), conn.cursor(), ...)?"""
    if expr is None or expr.type != "call":
        return False
    fn = expr.child_by_field_name("function")
    if fn is None:
        return False
    if fn.type == "attribute":
        obj = fn.child_by_field_name("object")
        attr = _t(fn.child_by_field_name("attribute"))
        if obj is not None and obj.type == "identifier" and _t(obj) in known \
                and attr in {"cursor", "execute", "begin", "connect", "raw_connection", "session"}:
            return True
        if _py_module_is(f, obj, PY_DB_PACKAGES):
            return True
        return False
    if fn.type == "identifier":
        name = _t(fn)
        if name in f.from_names:
            mod, real = f.from_names[name]
            if any(mod == p or mod.startswith(p + ".") for p in PY_DB_PACKAGES) and real in PY_DB_CTORS:
                return True
    return False


def _enclosing_class(fn: Node | None) -> Node | None:
    cur = fn.parent if fn is not None else None
    while cur is not None:
        if cur.type == "class_definition":
            return cur
        cur = cur.parent
    return None


def _class_method_node(cls: Node, name: str) -> Node | None:
    body = cls.child_by_field_name("body")
    for c in (body.named_children if body is not None else []):
        if c.type == "function_definition":
            nm = c.child_by_field_name("name")
            if nm is not None and _t(nm) == name:
                return c
        elif c.type == "decorated_definition":
            d = c.child_by_field_name("definition")
            if d is not None and d.type == "function_definition":
                nm = d.child_by_field_name("name")
                if nm is not None and _t(nm) == name:
                    return d
    return None


def _py_param_specs(fn: Node) -> list[dict]:
    """Parameter metadata for call binding: name (or list of names for a tuple pattern),
    kind (pos | kwonly | varargs | kwargs) and default node."""
    params = fn.child_by_field_name("parameters")
    specs: list[dict] = []
    kw_only = False
    for p in (params.named_children if params is not None else []):
        if p.type == "keyword_separator":
            kw_only = True
            continue
        if p.type == "positional_separator":
            continue
        if p.type == "list_splat_pattern":
            ids = [x for x in _walk(p) if x.type == "identifier"]
            if ids:
                specs.append({"name": _t(ids[0]), "kind": "varargs", "default": None})
            kw_only = True
        elif p.type == "dictionary_splat_pattern":
            ids = [x for x in _walk(p) if x.type == "identifier"]
            if ids:
                specs.append({"name": _t(ids[0]), "kind": "kwargs", "default": None})
        elif p.type in {"identifier", "typed_parameter", "default_parameter", "typed_default_parameter"}:
            nodes = _param_name_nodes(p)
            names = [_t(x) for x in nodes for x in _walk(x) if x.type == "identifier"]
            if not names:
                continue
            default = p.child_by_field_name("value") if p.type in {"default_parameter",
                                                                    "typed_default_parameter"} else None
            specs.append({"name": names[0], "kind": "kwonly" if kw_only else "pos", "default": default})
        elif p.type in {"tuple_pattern", "list_pattern"}:
            names = [_t(x) for x in _walk(p) if x.type == "identifier"]
            if names:
                specs.append({"name": names, "kind": "kwonly" if kw_only else "pos", "default": None})
    return specs


class _Repo:
    def __init__(self, sources: dict[str, bytes]):
        self.files = {rel: _File(rel, code) for rel, code in sources.items() if rel.endswith(".py")}
        # string constants by name, from module level and class bodies (FastAPI keeps route prefixes in
        # a Settings class: `API_V1_STR: str = "/api/v1"`); a name with two different values is ambiguous
        found: dict[str, set[str]] = {}
        self.file_consts: dict[str, dict[str, str]] = {}
        for rel, f in self.files.items():
            local: dict[str, str] = {}
            for n in _walk(f.root):
                if n.type != "assignment":
                    continue
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                val = _str(right)
                if left is not None and left.type == "identifier" and val is not None:
                    local.setdefault(_t(left), val)
                    found.setdefault(_t(left), set()).add(val)
            self.file_consts[rel] = local
        self.consts = {k: next(iter(v)) for k, v in found.items() if len(v) == 1}  # unambiguous fallback
        # interprocedural analysis state (brief §3.1): context-sensitive cache + bounds
        self.stats: dict = {}
        self._callee_cache: dict = {}
        self._callee_contexts: dict = {}
        self._active_calls: set = set()
        self._call_edges = 0
        # names bound to database handles (conn = sqlite3.connect(...), engine = create_engine(...))
        self.db_vars: dict[str, set[str]] = {rel: set() for rel in self.files}
        for rel, f in self.files.items():
            known = self.db_vars[rel]
            for n in _walk(f.root):
                if n.type == "assignment":
                    left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                    if left is not None and left.type == "identifier" and right is not None \
                            and _py_call_is_db(right, f, known):
                        known.add(_t(left))
                elif n.type == "with_item":
                    asp = next((c for c in n.named_children if c.type == "as_pattern"), None)
                    if asp is not None and asp.named_children:
                        val = asp.named_children[0]
                        tgt = next((c for c in asp.named_children[1:] if c.type == "as_pattern_target"), None)
                        if tgt is not None and _py_call_is_db(val, f, known):
                            known.update(_t(x) for x in _walk(tgt) if x.type == "identifier")

    def _const_in(self, dotted: str, name: str) -> str | None:
        target = self.module_file(dotted)
        return self.file_consts.get(target, {}).get(name) if target else None

    def string(self, rel: str, n: Node | None) -> str | None:
        """A literal, or a constant it names, looked up where the name comes from: this module, the
        module it was imported from (`from app.config import PREFIX`), or the module an attribute's
        base names (`settings.API_V1_STR`); a repo-wide name is used only when it is unambiguous."""
        if n is None:
            return None
        lit = _str(n)
        if lit is not None:
            return lit
        f = self.files[rel]
        if n.type == "identifier":
            name = _t(n)
            if name in self.file_consts.get(rel, {}):
                return self.file_consts[rel][name]
            if name in f.from_names:
                mod, real = f.from_names[name]
                hit = self._const_in(mod, real)
                if hit is not None:
                    return hit
            return self.consts.get(name)
        if n.type == "attribute":
            base, attr = n.child_by_field_name("object"), _t(n.child_by_field_name("attribute"))
            if base is not None and base.type == "identifier":
                b = _t(base)
                for mod in ([f.from_names[b][0]] if b in f.from_names else []) + (
                        [f.modules[b]] if b in f.modules else []):
                    hit = self._const_in(mod, attr)
                    if hit is not None:
                        return hit
            return self.consts.get(attr)
        return None

    def module_file(self, dotted: str) -> str | None:
        path = dotted.replace(".", "/")
        for cand in (f"{path}.py", f"{path}/__init__.py"):
            if cand in self.files:
                return cand
        return None

    def obj(self, rel: str, expr: Node) -> tuple[str, str] | None:
        """(file, var) of an app/router an expression names: `router`, `items.router`."""
        f = self.files[rel]
        if expr.type == "identifier":
            name = _t(expr)
            if name in f.objs:
                return rel, name
            if name in f.from_names:
                mod, real = f.from_names[name]
                target = self.module_file(mod)
                if target and real in self.files[target].objs:
                    return target, real
            return None
        if expr.type == "attribute":
            base, attr = expr.child_by_field_name("object"), _t(expr.child_by_field_name("attribute"))
            if base is not None and base.type == "identifier" and _t(base) in f.modules:
                target = self.module_file(f.modules[_t(base)])
                if target and attr in self.files[target].objs:
                    return target, attr
        return None

    def func(self, rel: str, callee: Node) -> tuple[str, Node, str] | None:
        """(file, def, label) for `helper(...)`, `crud.get_user(...)` or an imported function."""
        f = self.files[rel]
        if callee.type == "identifier":
            name = _t(callee)
            if name in f.funcs:
                return rel, f.funcs[name], name
            if name in f.from_names:
                mod, real = f.from_names[name]
                target = self.module_file(mod)
                if target and real in self.files[target].funcs:
                    return target, self.files[target].funcs[real], name
        elif callee.type == "attribute":
            base, attr = callee.child_by_field_name("object"), _t(callee.child_by_field_name("attribute"))
            if base is not None and base.type == "identifier" and _t(base) in f.modules:
                target = self.module_file(f.modules[_t(base)])
                if target and attr in self.files[target].funcs:
                    return target, self.files[target].funcs[attr], f"{_t(base)}.{attr}"
        return None

    def _resolve_class_name(self, rel: str, name: str) -> tuple[str, Node] | None:
        f = self.files[rel]
        if name in f.classes:
            return rel, f.classes[name]
        if name in f.from_names:
            mod, real = f.from_names[name]
            target = self.module_file(mod)
            if target and real in self.files[target].classes:
                return target, self.files[target].classes[real]
        if name in f.modules:
            target = self.module_file(f.modules[name])
            if target and name in self.files[target].classes:
                return target, self.files[target].classes[name]
        return None

    def _class_of_object(self, rel: str, name: str, enclosing_fn: Node | None) -> tuple[str, Node] | None:
        """Resolve `obj.method(...)`: obj is `obj = ClassName(...)` in the module/function, or a
        parameter annotated with ClassName."""
        f = self.files[rel]
        scopes = [enclosing_fn] if enclosing_fn is not None else []
        scopes.append(f.root)
        for scope in scopes:
            for n in _walk(scope):
                if n.type == "assignment":
                    left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                    if left is None or right is None or left.type != "identifier" or _t(left) != name \
                            or right.type != "call":
                        continue
                    fn = right.child_by_field_name("function")
                    if fn is None:
                        continue
                    cname = _t(fn).split(".")[-1]
                    hit = self._resolve_class_name(rel, cname)
                    if hit is not None:
                        return hit
        if enclosing_fn is not None:
            for pname, typ, _default, _node in _params(enclosing_fn):
                if pname == name and typ:
                    hit = self._resolve_class_name(rel, typ.split(".")[-1].split("[")[0])
                    if hit is not None:
                        return hit
        return None

    def resolve_call(self, rel: str, callee: Node | None, call: Node,
                     enclosing_fn: Node | None) -> tuple[str, Node, str] | None:
        """(file, def, label) for a Python call that resolves to a repo function/method:
        same-file/imported function, `mod.func`, `self.method`, `obj.method` on a class instance."""
        if callee is None:
            return None
        r = self.func(rel, callee)
        if r is not None:
            return r
        if callee.type != "attribute":
            return None
        base = callee.child_by_field_name("object")
        attr_node = callee.child_by_field_name("attribute")
        if base is None or attr_node is None:
            return None
        attr = _t(attr_node)
        if _t(base) == "self":
            cls = _enclosing_class(enclosing_fn)
            if cls is not None:
                m = _class_method_node(cls, attr)
                if m is not None and m is not enclosing_fn:
                    return rel, m, f"self.{attr}"
            return None
        if base.type == "identifier":
            hit = self._class_of_object(rel, _t(base), enclosing_fn)
            if hit is not None:
                cfile, cls = hit
                m = _class_method_node(cls, attr)
                if m is not None:
                    return cfile, m, f"{_t(base)}.{attr}"
        return None

    def mounts(self) -> dict[tuple[str, str], list[tuple[tuple[str, str] | None, str, bool]]]:
        """child -> [(parent, prefix, replaces own prefix)], one per include (a router can be mounted
        twice). include_router prepends its prefix; register_blueprint's url_prefix replaces the
        blueprint's own."""
        out: dict = {}
        for rel, f in self.files.items():
            for n in _walk(f.root):
                if n.type != "call":
                    continue
                fn = n.child_by_field_name("function")
                if fn is None or fn.type != "attribute":
                    continue
                method = _t(fn.child_by_field_name("attribute"))
                if method not in {"include_router", "register_blueprint"}:
                    continue
                child_expr = _pos(n, 0)
                child = self.obj(rel, child_expr) if child_expr is not None else None
                parent = self.obj(rel, fn.child_by_field_name("object"))
                if child is None:
                    continue
                key = "prefix" if method == "include_router" else "url_prefix"
                out.setdefault(child, []).append(
                    (parent, self.string(rel, _kwarg(n, key)) or "",
                     method == "register_blueprint" and _kwarg(n, key) is not None))
        return out

    def full_prefixes(self, obj: tuple[str, str], mounts: dict, depth: int = 0) -> list[str]:
        """Every URL prefix the object is reachable under."""
        own = self.files[obj[0]].objs[obj[1]][1]
        if obj not in mounts or depth > 8:
            return [own]
        out: list[str] = []
        for parent, prefix, replaces in mounts[obj]:
            ups = self.full_prefixes(parent, mounts, depth + 1) if parent is not None else [""]
            out += [_join(up, prefix) if replaces else _join(up, prefix, own) for up in ups]
        return list(dict.fromkeys(out))


# ---------- request input and taint ----------

def _params(fn: Node) -> list[tuple[str, str | None, Node | None, Node]]:
    """(name, type, default, node) for each parameter."""
    out = []
    params = fn.child_by_field_name("parameters")
    for p in (params.named_children if params is not None else []):
        if p.type == "identifier":
            out.append((_t(p), None, None, p))
        elif p.type in {"typed_parameter", "typed_default_parameter", "default_parameter"}:
            name = p.child_by_field_name("name") or next((c for c in p.named_children if c.type == "identifier"), None)
            typ = p.child_by_field_name("type")
            out.append((_t(name) if name is not None else "", _t(typ) if typ is not None else None,
                        p.child_by_field_name("value"), p))
    return out


def _flask_view_args(path: str) -> dict[str, bool]:
    """`/x/<int:id>/<name>` -> {'id': safe, 'name': tainted}."""
    out = {}
    for seg in path.split("<")[1:]:
        inner = seg.split(">", 1)[0]
        conv, _, name = inner.rpartition(":")
        out[name] = conv in SAFE_CONVERTERS
    return out


def _handler_inputs(fn: Node, rel: str, framework: str, path: str) -> tuple[dict[str, str], set[str]]:
    """(tainted names -> origin label, request-object names)."""
    tainted: dict[str, str] = {}
    req_objs: set[str] = set()
    view = _flask_view_args(path) if framework in {"flask", "blueprint"} else {}
    for name, typ, default, node in _params(fn):
        if name in {"self", "cls"}:
            continue
        if typ in NOT_INPUT_TYPES or (typ and typ.split(".")[-1] in NOT_INPUT_TYPES):
            if typ and typ.split(".")[-1] in {"Request", "WebSocket", "HTTPConnection"}:
                req_objs.add(name)
            continue
        if default is not None and default.type == "call" and _t(default.child_by_field_name("function")) == "Depends":
            continue  # a dependency (db session, current user), not request input
        if framework in {"flask", "blueprint"}:
            if name in view and not view[name]:
                tainted[name] = f"<{name}> path argument ({rel}:{_line(node)})"
            continue
        if typ and (typ in SAFE_TYPES or typ.split("[")[0] in {"Literal"}):
            continue  # FastAPI converts and validates: a number or bool cannot carry a payload
        tainted[name] = f"{name}{': ' + typ if typ else ''} parameter ({rel}:{_line(node)})"
    return tainted, req_objs


def _expr_taint(n: Node | None, tainted: dict[str, str], req_objs: set[str], where: str) -> str | None:
    """Where request input enters `n`, or None. Iterative (an explicit stack, children left to right),
    so deeply nested expressions cannot hit the recursion limit."""
    stack = [n] if n is not None else []
    while stack:
        cur = stack.pop()
        if cur.type == "identifier":
            if tainted.get(_t(cur)):
                return tainted[_t(cur)]
            continue
        text = _t(cur)
        if cur.type in {"attribute", "call", "subscript", "await"}:
            for p in FLASK_INPUT:
                if text == p or text.startswith((p + ".", p + "(", p + "[")):
                    return f"{p} ({where}:{_line(cur)})"
            base = cur
            while base.type in {"attribute", "call", "subscript", "await"}:
                nxt = (base.child_by_field_name("object") or base.child_by_field_name("function")
                       or base.child_by_field_name("value")
                       or (base.named_children[0] if base.named_children else None))
                if nxt is None or nxt is base:
                    break
                base = nxt
            if base.type == "identifier" and _t(base) in req_objs:
                return f"{text.split('(')[0]} ({where}:{_line(cur)})"
            if base.type == "identifier" and _t(base) in tainted and cur.type != "call":
                return tainted[_t(base)]
        if cur.type in {"string", "integer", "float", "true", "false", "none"} and not any(
                c.type == "interpolation" for c in cur.children):
            continue
        stack.extend(reversed(cur.named_children))
    return None


# ---------- statement-ordered, scope-keyed taint analysis (brief §2.1, §2.3) ----------

class _PyScope:
    __slots__ = ("sid", "kind", "parent", "decls")

    def __init__(self, sid, kind: str, parent: "_PyScope | None"):
        self.sid, self.kind, self.parent = sid, kind, parent
        self.decls: set[str] = set()

    def declare(self, name: str) -> tuple:
        self.decls.add(name)
        return (self.sid, name)

    def resolve(self, name: str) -> tuple | None:
        s: _PyScope | None = self
        while s is not None:
            if name in s.decls:
                return (s.sid, name)
            s = s.parent
        return None


def _param_name_nodes(p: Node) -> list[Node]:
    if p.type == "identifier":
        return [p]
    if p.type in {"typed_parameter", "typed_default_parameter", "default_parameter"}:
        nm = p.child_by_field_name("name")
        if nm is not None:
            return [nm]
        for c in p.named_children:
            if c.type in {"identifier", "tuple_pattern", "list_pattern"}:
                return [c]
        return []
    if p.type in {"list_splat_pattern", "dictionary_splat_pattern", "tuple_pattern", "list_pattern"}:
        return [x for x in _walk(p) if x.type == "identifier"]
    return []


def _all_param_names(fn: Node) -> list[str]:
    params = fn.child_by_field_name("parameters")
    out: list[str] = []
    for p in (params.named_children if params is not None else []):
        for nm in _param_name_nodes(p):
            out += [_t(x) for x in _walk(nm) if x.type == "identifier"]
    return out


def _target_names(node: Node | None, out: set[str]) -> None:
    if node is None:
        return
    if node.type == "identifier":
        out.add(_t(node))
    elif node.type in {"attribute", "subscript"}:
        pass
    elif node.type in {"pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern",
                       "dictionary_splat_pattern", "parenthesized_expression", "as_pattern_target"}:
        for c in node.named_children:
            _target_names(c, out)


def _py_collect_locals(fn: Node) -> tuple[set[str], set[str], set[str]]:
    """(locals, globals, nonlocals) bound in this function. Python locals are function-scoped;
    comprehension targets are not locals of the function (they get their own scope)."""
    names: set[str] = set(_all_param_names(fn))
    globs: set[str] = set()
    nonlocals: set[str] = set()
    for n in _body_walk(fn):
        t = n.type
        if t == "global_statement":
            globs.update(_t(c) for c in n.named_children if c.type == "identifier")
        elif t == "nonlocal_statement":
            nonlocals.update(_t(c) for c in n.named_children if c.type == "identifier")
        elif t == "assignment":
            _target_names(n.child_by_field_name("left"), names)
        elif t == "augmented_assignment":
            _target_names(n.child_by_field_name("left"), names)
        elif t == "for_statement":
            _target_names(n.child_by_field_name("left"), names)
        elif t == "named_expression":
            first = n.named_children[0] if n.named_children else None
            _target_names(first, names)
        elif t == "as_pattern":
            for c in n.named_children:
                if c.type == "as_pattern_target":
                    _target_names(c, names)
        elif t == "import_statement":
            for d in n.named_children:
                if d.type == "dotted_name":
                    names.add(_t(d).split(".")[0])
                elif d.type == "aliased_import":
                    names.add(_t(d.child_by_field_name("alias")))
        elif t == "import_from_statement":
            for d in n.named_children[1:]:
                if d.type == "dotted_name":
                    names.add(_t(d))
                elif d.type == "aliased_import":
                    al = d.child_by_field_name("alias")
                    if al is not None:
                        names.add(_t(al))
    return names, globs, nonlocals


def _py_base_ident(n: Node | None) -> str | None:
    while n is not None:
        if n.type == "identifier":
            return _t(n)
        if n.type in {"attribute", "call", "subscript", "await"}:
            n = (n.child_by_field_name("object") or n.child_by_field_name("function")
                 or n.child_by_field_name("value")
                 or (n.named_children[0] if n.named_children else None))
            continue
        if n.type == "parenthesized_expression" and n.named_children:
            n = n.named_children[0]
            continue
        return None
    return None


def _py_flask_prefix(text: str) -> bool:
    return any(text == p or text.startswith((p + ".", p + "(", p + "[")) for p in FLASK_INPUT)


def _match_pattern_names(pat: Node | None) -> list[str]:
    """Names bound by a `match` case pattern (`case [a, b]`, `case {"k": v}`, `case x`)."""
    if pat is None:
        return []
    out: list[str] = []
    for n in _walk(pat):
        if n.type == "dotted_name":
            ids = [c for c in n.named_children if c.type == "identifier"]
            if len(ids) == 1 and _t(ids[0]) != "_":
                out.append(_t(ids[0]))
        elif n.type == "identifier":
            if n.parent is not None and n.parent.type == "dotted_name":
                continue
            if _t(n) != "_":
                out.append(_t(n))
    return list(dict.fromkeys(out))


@dataclass
class _PyResult:
    flat: dict
    sinks: list
    return_val: Val = SAFE
    call_sites: dict = field(default_factory=dict)    # call id -> [(kw name or None, Val, is_request_obj)]
    call_fields: dict = field(default_factory=dict)   # call id -> arg index -> field map
    object_fields: dict = field(default_factory=dict)  # dict literal id -> key -> Val
    sources_seen: list = field(default_factory=list)
    info: dict = field(default_factory=dict)


class _PyAnalyzer:
    """Statement-ordered abstract interpretation of one Python function: last write wins, safe
    constants kill taint, unresolved calls record `unknown`, symbols are (scope, name)."""

    def __init__(self, fn: Node, initial: dict[str, str], req_objs: set[str], where: str,
                 repo: "_Repo | None" = None, rel: str = "", initial_vals: dict[str, Val] | None = None,
                 initial_fields: dict[str, dict[str, Val]] | None = None, call_depth: int = 0):
        self.fn = fn
        self.where = where
        self.file = rel or where
        self.rel = rel or where
        self.repo = repo
        self.call_depth = call_depth
        self.req_objs = set(req_objs or ())
        self.initial = dict(initial or {})
        self.initial_vals = dict(initial_vals or {})
        self.initial_fields = dict(initial_fields or {})
        self.call_sites: dict[int, list] = {}
        self.call_fields: dict[int, dict[int, dict[str, Val]]] = {}
        self.object_fields: dict[int, dict[str, Val]] = {}
        self.return_val: Val = SAFE
        self.state = ProgramState()
        self.sinks: list = []
        self.arg_vals: dict[int, Val] = {}
        self.scopes: dict[int, _PyScope] = {}
        self.safe_fields: set[str] = set()
        self.nodes = 0
        self.nested_funcs: dict[str, tuple[Node, _PyScope]] = {}  # name -> (def, defining scope)
        self.return_stack: list[list[Val]] = []
        self.active_nested: set[int] = set()
        self.sources_seen: list[tuple[str, int]] = []  # request reads here and in called nested functions
        # control flow + bounded worklist (Task 7)
        self.exit_kind: str | None = None
        self.break_stack: list[list[ProgramState]] = []
        self.continue_stack: list[list[ProgramState]] = []
        self.blocks_visited = 0
        self.transfer_ops = 0
        self.loop_iterations = 0
        self.partial = False
        self.partial_reasons: list[str] = []
        self._budget_hit = False
        self.fn_scope = _PyScope(fn.id, "function", None)
        self.scopes[fn.id] = self.fn_scope
        locals_, self.globals, self.nonlocals = _py_collect_locals(fn)
        for name in locals_:
            self.fn_scope.declare(name)
        # local database-handle hints: `cur = conn.cursor()`, `engine = create_engine(...)`
        self.db_hints: set[str] = set()
        if repo is not None and rel in repo.files:
            self.db_hints |= set(repo.db_vars.get(rel, ()))
            f = repo.files[rel]
            for n in _body_walk(fn):
                if n.type == "assignment":
                    left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                    if left is not None and left.type == "identifier" and right is not None \
                            and _py_call_is_db(right, f, self.db_hints):
                        self.db_hints.add(_t(left))
        # parameter type annotations from database packages / DB types
        params = fn.child_by_field_name("parameters")
        f = repo.files.get(rel) if repo is not None else None
        for p in (params.named_children if params is not None else []):
            if p.type in {"typed_parameter", "typed_default_parameter"}:
                typ = p.child_by_field_name("type")
                names = _param_name_nodes(p)
                if typ is not None and names:
                    ttext = _t(typ).split("[")[0].split(".")[-1]
                    from_db = f is not None and any(
                        _py_module_is(f, typ, pkg) for pkg in PY_DB_PACKAGES)
                    if ttext in PY_DB_TYPES or from_db:
                        self.db_hints.add(_t(names[0]))
        self._seed()

    def _seed(self) -> None:
        for key, trace in self.initial.items():
            if "." in key:
                base, field_name = key.split(".", 1)
                sym = self._resolve_sym(base) or self.fn_scope.declare(base)
                val = bound_val(trace, self.where, 0, base, detail=trace) if trace else SAFE
                self.state.set_field(sym, field_name, val)
                self.state.sym_names.setdefault(sym, base)
                if not trace:
                    self.safe_fields.add(key)
            else:
                sym = self._resolve_sym(key) or self.fn_scope.declare(key)
                val = bound_val(trace, self.where, 0, key, detail=trace) if trace else SAFE
                self.state.set(sym, val, key)
        for name, val in self.initial_vals.items():
            sym = self._resolve_sym(name) or self.fn_scope.declare(name)
            self.state.set(sym, val, name)
        for base, fmap in self.initial_fields.items():
            sym = self._resolve_sym(base) or self.fn_scope.declare(base)
            self.state.sym_names.setdefault(sym, base)
            for field_name, val in fmap.items():
                self.state.set_field(sym, field_name, val)

    def _resolve_sym(self, name: str, scope: _PyScope | None = None) -> tuple | None:
        if name in self.globals:
            return ("global", name)
        if name in self.nonlocals:
            return ("nonlocal", name)
        if scope is not None and scope is not self.fn_scope:
            sym = scope.resolve(name)
            if sym is not None:
                return sym
        return self.fn_scope.resolve(name)

    def _declare(self, name: str, scope: _PyScope | None = None) -> tuple:
        if name in self.globals:
            self.state.sym_names.setdefault(("global", name), name)
            return ("global", name)
        if name in self.nonlocals:
            self.state.sym_names.setdefault(("nonlocal", name), name)
            return ("nonlocal", name)
        if scope is not None and scope is not self.fn_scope:
            sym = scope.resolve(name)
            if sym is not None:
                return sym
        return self.fn_scope.declare(name)

    def _scope_for(self, node: Node, kind: str, parent: _PyScope) -> _PyScope:
        sc = self.scopes.get(node.id)
        if sc is None:
            sc = _PyScope(node.id, kind, parent)
            self.scopes[node.id] = sc
        return sc

    # --- statements ---------------------------------------------------------------------
    def run(self) -> tuple[dict, list]:
        body = self.fn.child_by_field_name("body")
        if body is None:
            return {}, []
        self.return_stack.append([])
        try:
            self._exec_block(body, self.fn_scope)
            rets = self.return_stack.pop()
        except Exception:
            self.return_stack.pop()
            raise
        if rets:
            rv = rets[0]
            for r in rets[1:]:
                rv = join(rv, r)
            self.return_val = rv
        return self.state.flatten(self.safe_fields), _dedupe_py_sinks(self.sinks)

    def _exec_block(self, node: Node | None, scope: _PyScope) -> None:
        if node is None:
            return
        self.blocks_visited += 1
        for c in node.named_children:
            if self.exit_kind is not None:
                break  # unreachable after return / raise / break / continue
            self._exec_stmt(c, scope)

    def _mark_budget(self) -> None:
        if not self._budget_hit:
            self._budget_hit = True
            self.partial = True
            self.partial_reasons.append(
                f"analysis budget of {ANALYSIS_BUDGET} transfer operations exhausted")
            if self.exit_kind is None:
                self.exit_kind = "budget"

    def _charge(self) -> bool:
        self.transfer_ops += 1
        if self.transfer_ops > ANALYSIS_BUDGET:
            self._mark_budget()
            return False
        return True

    def _run_loop(self, iteration, may_skip: bool = True) -> None:
        """Bounded fixed point over a loop body (brief §2.1, Task 7): repeat the body with the
        joined state until the abstract state stops changing; non-convergence or budget exhaustion
        marks the function partially analysed instead of being silently treated as converged."""
        entry = self.state.copy()
        loop_input = entry.copy()
        exit_state = entry.copy()
        self.break_stack.append([])
        self.continue_stack.append([])
        converged = False
        last_exit: str | None = None
        for _ in range(max(1, MAX_LOOP_ITERATIONS)):
            self.loop_iterations += 1
            self.state = loop_input.copy()
            self.exit_kind = None
            iteration()
            last_exit = self.exit_kind
            self.exit_kind = None
            after = self.state
            next_input = loop_input.join_with(after)
            for cs in self.continue_stack[-1]:
                next_input = next_input.join_with(cs)
            self.continue_stack[-1].clear()
            exit_state = after
            if next_input.abstract_equal(loop_input):
                converged = True
                break
            loop_input = next_input
            if self._budget_hit or last_exit in {"return", "throw", "raise", "budget"}:
                break
        if not converged and not self._budget_hit:
            self.partial = True
            self.partial_reasons.append(
                f"loop fixed point did not converge within {MAX_LOOP_ITERATIONS} iterations")
        breaks = self.break_stack.pop()
        self.continue_stack.pop()
        out = exit_state if not may_skip else entry.join_with(exit_state)
        for bs in breaks:
            out = out.join_with(bs)
        self.state = out
        self.exit_kind = "budget" if self._budget_hit else None

    def _exec_stmt(self, n: Node, scope: _PyScope) -> None:
        if not self._charge():
            return
        if self.exit_kind is not None:
            return
        self.nodes += 1
        t = n.type
        if t == "expression_statement":
            for c in n.named_children:
                if c.type == "assignment":
                    self._exec_assignment(c, scope)
                else:
                    self.eval(c, scope)
        elif t == "assignment":
            self._exec_assignment(n, scope)
        elif t == "augmented_assignment":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            lv = self._eval_target_value(left, scope)
            rv = self.eval(right, scope)
            op = _t(n.child_by_field_name("operator")) if n.child_by_field_name("operator") is not None else "+"
            numeric = lv.numeric and rv.numeric
            val = combine([lv, rv], self.file, _line(n), detail=f"augmented `{op}`",
                          dynamic=(op in {"+", "%"} and not numeric), numeric=numeric and op in {"+", "-", "*", "/", "//", "%", "**"})
            self._bind_target(left, val, scope, _line(n), "assignment")
        elif t == "if_statement":
            self.eval(n.child_by_field_name("condition"), scope)
            before = self.state.copy()
            self.exit_kind = None
            self._exec_block(n.child_by_field_name("consequence"), scope)
            cons_exit, after_cons = self.exit_kind, self.state
            self.exit_kind = None
            self.state = before.copy()
            alt = n.child_by_field_name("alternative")
            if alt is not None:
                self._exec_alt(alt, scope)
            alt_exit, after_alt = self.exit_kind, self.state
            self.exit_kind = None
            if cons_exit and alt_exit:
                self.state = after_cons.join_with(after_alt)
                self.exit_kind = cons_exit if cons_exit == alt_exit else (
                    "return" if {cons_exit, alt_exit} & {"return", "raise"} else cons_exit)
            elif cons_exit:
                self.state = after_alt
            elif alt_exit:
                self.state = after_cons
            else:
                self.state = after_cons.join_with(after_alt)
        elif t in {"for_statement", "while_statement"}:
            self._exec_loop(n, scope)
        elif t == "try_statement":
            self._exec_try(n, scope)
        elif t == "match_statement":
            self._exec_match(n, scope)
        elif t == "with_statement":
            for c in n.named_children:
                if c.type == "with_clause":
                    for item in c.named_children:
                        if item.type != "with_item":
                            continue
                        asp = next((x for x in item.named_children if x.type == "as_pattern"), None)
                        if asp is not None and asp.named_children:
                            val_node = asp.named_children[0]
                            val = self.eval(val_node, scope)
                            tgt = next((x for x in asp.named_children[1:] if x.type == "as_pattern_target"), None)
                            if tgt is not None:
                                self._bind_target(tgt, val, scope, _line(item), "assignment")
                                fn = val_node.child_by_field_name("function") if val_node.type == "call" else None
                                if fn is not None and fn.type == "attribute":
                                    attr = _t(fn.child_by_field_name("attribute"))
                                    base = _py_base_ident(fn.child_by_field_name("object"))
                                    if attr in {"cursor", "session", "connect", "begin"} or base in self.db_hints:
                                        self.db_hints.update(_t(x) for x in _walk(tgt) if x.type == "identifier")
                        else:
                            self.eval(item, scope)
                elif c.type == "block":
                    self._exec_block(c, scope)
        elif t == "return_statement":
            rv = SAFE
            for c in n.named_children:
                rv = self.eval(c, scope)
            if self.return_stack:
                self.return_stack[-1].append(rv)
            self.exit_kind = "return"
        elif t == "raise_statement":
            for c in n.named_children:
                self.eval(c, scope)
            self.exit_kind = "raise"
        elif t == "break_statement":
            if self.break_stack:
                self.break_stack[-1].append(self.state.copy())
            self.exit_kind = "break"
        elif t == "continue_statement":
            if self.continue_stack:
                self.continue_stack[-1].append(self.state.copy())
            self.exit_kind = "continue"
        elif t in {"global_statement", "nonlocal_statement", "pass_statement",
                   "import_statement", "import_from_statement",
                   "delete_statement", "assert_statement", "comment", "type_alias_statement"}:
            if t == "assert_statement":
                for c in n.named_children:
                    self.eval(c, scope)
        elif t == "function_definition":
            # nested definition: analysed independently, connected only through a resolved call
            name = n.child_by_field_name("name")
            if name is not None:
                self.fn_scope.declare(_t(name))
                self.nested_funcs[_t(name)] = (n, scope)
        elif t in {"decorated_definition", "class_definition"}:
            pass  # nested class/decorated definitions stay independent
        elif t == "block":
            self._exec_block(n, scope)
        else:
            self.eval(n, scope)

    def _exec_alt(self, alt: Node, scope: _PyScope) -> None:
        """else / elif / nested if branch of an if_statement."""
        if alt.type == "block":
            self._exec_block(alt, scope)
        elif alt.type == "elif_clause":
            seen_block = False
            for c in alt.named_children:
                if c.type == "block" and not seen_block:
                    seen_block = True
                    self._exec_block(c, scope)
                elif c.type in {"elif_clause", "else_clause", "if_statement"}:
                    self._exec_alt(c, scope)
                elif not seen_block:
                    self.eval(c, scope)
        elif alt.type == "else_clause":
            for c in alt.named_children:
                if c.type == "block":
                    self._exec_block(c, scope)
                else:
                    self._exec_stmt(c, scope)
        else:
            self._exec_stmt(alt, scope)

    def _exec_loop(self, n: Node, scope: _PyScope) -> None:
        t = n.type
        if t == "for_statement":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            rv = self.eval(right, scope)
            elem = Val(rv.tainted, rv.trace, rv.steps, unknown=rv.unknown and not rv.tainted,
                       dynamic=rv.dynamic) if (rv.tainted or rv.unknown) else SAFE
            body = n.child_by_field_name("body")

            def iteration() -> None:
                self._bind_target(left, elem, scope, _line(n), "assignment")
                self._exec_block(body, scope)
            self._run_loop(iteration, may_skip=True)
        else:
            cond = n.child_by_field_name("condition")
            body = n.child_by_field_name("body")

            def iteration() -> None:
                self.eval(cond, scope)
                self._exec_block(body, scope)
            self._run_loop(iteration, may_skip=True)
        alt = n.child_by_field_name("alternative")
        if alt is not None and not self._budget_hit:
            # loop `else`: runs when the loop finishes without `break`; conservative join is in state
            self.exit_kind = None
            self._exec_block(alt, scope)

    def _exec_try(self, n: Node, scope: _PyScope) -> None:
        before = self.state.copy()
        body = next((c for c in n.named_children if c.type == "block"), None)
        self.exit_kind = None
        self._exec_block(body, scope)
        after_try, exit_try = self.state, self.exit_kind
        handlers = [c for c in n.named_children if c.type == "except_clause"]
        else_c = next((c for c in n.named_children if c.type == "else_clause"), None)
        fin_c = next((c for c in n.named_children if c.type == "finally_clause"), None)
        fallthrough: list[ProgramState] = []
        if exit_try is None:
            fallthrough.append(after_try)
        for h in handlers:
            # an exception can be raised before, during or after the try body's assignments
            self.state = before.join_with(after_try)
            self.exit_kind = None
            for cc in h.named_children:
                if cc.type == "as_pattern":
                    tgt = next((x for x in cc.named_children if x.type == "as_pattern_target"), None)
                    if tgt is not None:
                        self._bind_target(tgt, SAFE, scope, _line(cc), "assignment")
                elif cc.type == "block":
                    self._exec_block(cc, scope)
            if self.exit_kind is None:
                fallthrough.append(self.state)
        if else_c is not None and exit_try is None:
            self.state = after_try.copy()
            self.exit_kind = None
            self._exec_block(else_c, scope)
            if self.exit_kind is None:
                fallthrough.append(self.state)
        if fallthrough:
            st = fallthrough[0].copy()
            for s in fallthrough[1:]:
                st = st.join_with(s)
            self.state, self.exit_kind = st, None
        else:
            self.state, self.exit_kind = after_try, "return"
        if fin_c is not None:
            saved_exit = self.exit_kind
            self.exit_kind = None
            for c in fin_c.named_children:
                if self.exit_kind is not None:
                    break
                if c.type == "block":
                    self._exec_block(c, scope)
                else:
                    self._exec_stmt(c, scope)
            if self.exit_kind is None:
                self.exit_kind = saved_exit
        if self._budget_hit:
            self.exit_kind = "budget"

    def _exec_match(self, n: Node, scope: _PyScope) -> None:
        """Python `match`: each case runs from the state before the match, pattern variables bind
        from the subject, and the case outcomes (plus the no-match path) are joined."""
        subject = n.named_children[0] if n.named_children else None
        sv = self.eval(subject, scope)
        entry = self.state.copy()
        block = next((c for c in n.named_children if c.type == "block"), None)
        if block is None:
            return
        acc: ProgramState | None = None
        has_default = False
        for case in block.named_children:
            if case.type != "case_clause":
                continue
            pat = case.named_children[0] if case.named_children else None
            body = next((c for c in case.named_children if c.type == "block"), None)
            self.state = entry.copy()
            self.exit_kind = None
            names = _match_pattern_names(pat)
            if pat is not None and _t(pat).strip() == "_":
                has_default = True
            for guard in (c for c in case.named_children if c.type in {"if_clause", "guard"}):
                for g in guard.named_children:
                    self.eval(g, scope)
            val = Val(sv.tainted, sv.trace, sv.steps, unknown=sv.unknown and not sv.tainted,
                      dynamic=sv.dynamic) if (sv.tainted or sv.unknown) else SAFE
            for nm in names:
                sym = self._declare(nm, scope)
                self.state.set(sym, assign_step(val, nm, self.file, _line(case), "argument_binding"), nm)
            self._exec_block(body, scope)
            ex = self.exit_kind
            self.exit_kind = None
            if ex is None:
                acc = self.state.copy() if acc is None else acc.join_with(self.state)
        if acc is None:
            acc = entry.copy()
        if not has_default:
            acc = acc.join_with(entry)
        self.state = acc
        self.exit_kind = "budget" if self._budget_hit else None

    def _eval_target_value(self, left: Node | None, scope: _PyScope) -> Val:
        if left is None:
            return SAFE
        if left.type == "identifier":
            sym = self._resolve_sym(_t(left), scope)
            return self.state.get(sym) if sym is not None else SAFE
        if left.type == "attribute":
            obj, attr = left.child_by_field_name("object"), _t(left.child_by_field_name("attribute"))
            if obj is not None and obj.type == "identifier":
                sym = self._resolve_sym(_t(obj), scope)
                if sym is not None:
                    fv = self.state.get_field(sym, attr)
                    if fv is not None:
                        return fv
            return self.eval(left, scope)
        if left.type == "subscript":
            obj = left.child_by_field_name("value") or left.child_by_field_name("object")
            if obj is not None and obj.type == "identifier":
                sym = self._resolve_sym(_t(obj), scope)
                if sym is not None:
                    key = _str(left.named_children[-1]) if len(left.named_children) > 1 else None
                    fv = self.state.get_field(sym, key or "*")
                    if fv is not None:
                        return fv
            return self.eval(left, scope)
        return self.eval(left, scope)

    def _exec_assignment(self, n: Node, scope: _PyScope) -> None:
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is None or right is None:
            return
        # chained assignment `a = b = expr`: right may be another assignment
        if right.type == "assignment":
            self._exec_assignment(right, scope)
            right = right.child_by_field_name("left")
        val = self.eval(right, scope)
        self._bind_target(left, val, scope, _line(n), "assignment")

    def _bind_target(self, target: Node | None, val: Val, scope: _PyScope, line: int,
                     kind: str = "assignment") -> Val:
        if target is None:
            return val
        t = target.type
        if t == "identifier":
            name = _t(target)
            sym = self._declare(name, scope)
            v = assign_step(val, name, self.file, line, kind)
            self.state.set(sym, v, name)
            return v
        if t == "attribute":
            obj, attr = target.child_by_field_name("object"), target.child_by_field_name("attribute")
            if obj is not None and obj.type == "identifier" and attr is not None:
                base = _t(obj)
                sym = self._declare(base, scope)
                self.state.sym_names.setdefault(sym, base)
                prop = _t(attr)
                v = transform(val, f"property write {base}.{prop}", self.file, line, "property_access")
                if v.tainted:
                    v = Val(True, f"{v.trace} -> {base}.{prop} ({self.file}:{line})", v.steps)
                self.state.set_field(sym, prop, v)
            return val
        if t == "subscript":
            obj = target.child_by_field_name("value") or target.child_by_field_name("object")
            if obj is not None and obj.type == "identifier":
                base = _t(obj)
                sym = self._declare(base, scope)
                self.state.sym_names.setdefault(sym, base)
                key = _str(target.named_children[-1]) if len(target.named_children) > 1 else None
                self.state.set_field(sym, key or "*", val)
            return val
        if t in {"pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern",
                 "dictionary_splat_pattern", "parenthesized_expression", "as_pattern_target"}:
            for c in target.named_children:
                if c.type in {"attribute", "subscript"}:
                    self._bind_target(c, val, scope, line, "destructuring")
                elif c.type == "identifier":
                    self._bind_target(c, val, scope, line, "destructuring")
                else:
                    self._bind_target(c, val, scope, line, "destructuring")
            return val
        return val

    # --- expressions --------------------------------------------------------------------
    def eval(self, n: Node | None, scope: _PyScope) -> Val:
        if n is None:
            return SAFE
        self.transfer_ops += 1
        if self.transfer_ops > ANALYSIS_BUDGET:
            self._mark_budget()
            return Val(unknown=True)
        self.nodes += 1
        t = n.type
        if t == "identifier":
            sym = self._resolve_sym(_t(n), scope)
            v = self.state.get(sym) if sym is not None else SAFE
            self.arg_vals[n.id] = v
            return v
        if t == "string":
            interps = []
            for c in n.named_children:
                if c.type == "interpolation":
                    for e in c.named_children:
                        interps.append(self.eval(e, scope))
            if interps:
                v = combine(interps, self.file, _line(n), detail="f-string interpolation", dynamic=True)
                self.arg_vals[n.id] = v
                return v
            return SAFE
        if t == "concatenated_string":
            vals = [self.eval(c, scope) for c in n.named_children]
            v = combine(vals, self.file, _line(n), detail="string concatenation", dynamic=any(x.tainted for x in vals))
            self.arg_vals[n.id] = v
            return v
        if t in {"integer", "float"}:
            v = Val(numeric=True)
            self.arg_vals[n.id] = v
            return v
        if t in {"true", "false", "none", "ellipsis"}:
            return SAFE
        if t == "attribute":
            return self._eval_attribute(n, scope)
        if t == "subscript":
            return self._eval_subscript(n, scope)
        if t == "call":
            return self._eval_call(n, scope)
        if t == "binary_operator":
            return self._eval_binary(n, scope)
        if t == "unary_operator":
            arg = self.eval(n.named_children[-1] if n.named_children else None, scope)
            op = _t(n.named_children[0]) if n.named_children and n.named_children[0].type == "not_operator" else ""
            return Val(arg.tainted, arg.trace, arg.steps, arg.unknown, arg.dynamic,
                       numeric=arg.numeric and op != "not")
        if t in {"boolean_operator", "comparison_operator", "not_operator"}:
            vals = [self.eval(c, scope) for c in n.named_children]
            return combine(vals, self.file, _line(n), detail=f"operator `{t}`", dynamic=False)
        if t in {"await", "parenthesized_expression"}:
            cur = n
            while cur is not None and cur.type in {"await", "parenthesized_expression"}:
                cur = cur.named_children[0] if cur.named_children else None
            return self.eval(cur, scope)
        if t == "conditional_expression":
            ch = n.named_children
            if len(ch) >= 3:
                self.eval(ch[1], scope)
                before = self.state.copy()
                a = self.eval(ch[0], scope)
                after_a = self.state
                self.state = before.copy()
                b = self.eval(ch[2], scope)
                self.state = after_a.join_with(self.state)
                return join(a, b)
            return SAFE
        if t == "named_expression":
            name_node, value_node = (n.named_children + [None, None])[:2]
            val = self.eval(value_node, scope)
            if name_node is not None and name_node.type == "identifier":
                name = _t(name_node)
                sym = self._declare(name, None)
                v = assign_step(val, name, self.file, _line(n), "assignment")
                self.state.set(sym, v, name)
                return v
            return val
        if t == "assignment":
            self._exec_assignment(n, scope)
            left = n.child_by_field_name("left")
            return self._eval_target_value(left, scope)
        if t == "augmented_assignment":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            lv = self._eval_target_value(left, scope)
            rv = self.eval(right, scope)
            numeric = lv.numeric and rv.numeric
            val = combine([lv, rv], self.file, _line(n), detail="augmented assignment",
                          dynamic=not numeric, numeric=numeric)
            self._bind_target(left, val, scope, _line(n), "assignment")
            return val
        if t == "dictionary":
            vals = []
            fields_map: dict[str, Val] = {}
            for c in n.named_children:
                if c.type == "pair":
                    key, value = c.named_children[0], c.named_children[-1]
                    self.eval(key, scope)
                    vv = self.eval(value, scope)
                    vals.append(vv)
                    kstr = _str(key)
                    if kstr is not None:
                        fields_map[kstr] = vv
                    if _str(key) == "$where" or (_t(key).strip("'\"") == "$where"):
                        self._record_where(c, vv)
                else:
                    vals.append(self.eval(c, scope))
            if fields_map:
                self.object_fields[n.id] = fields_map
            return combine(vals, self.file, _line(n))
        if t == "pair":
            key, value = n.named_children[0], n.named_children[-1]
            return self.eval(value, scope)
        if t in {"list", "tuple", "set", "list_pattern"}:
            vals = [self.eval(c, scope) for c in n.named_children]
            return combine(vals, self.file, _line(n))
        if t in {"list_comprehension", "set_comprehension", "dictionary_comprehension",
                 "generator_expression"}:
            return self._eval_comprehension(n, scope)
        if t == "lambda":
            if _is_inline_callback(n):
                csc = _PyScope(n.id, "function", scope)
                self.scopes[n.id] = csc
                for name in _all_param_names(n):
                    csc.declare(name)
                body = n.child_by_field_name("body") or (n.named_children[-1] if n.named_children else None)
                if body is not None and body.type != "lambda_parameters":
                    return self.eval(body, csc)
            return SAFE
        if t in {"function_definition", "class_definition", "decorated_definition"}:
            return SAFE
        if t == "as_pattern":
            val = SAFE
            for c in n.named_children:
                if c.type != "as_pattern_target":
                    val = self.eval(c, scope)
            return val
        if t == "as_pattern_target":
            return SAFE
        if t in {"keyword_argument"}:
            return self.eval(n.child_by_field_name("value"), scope)
        if t in {"list_splat", "dictionary_splat", "starred_expression"}:
            return self.eval(n.named_children[0] if n.named_children else None, scope)
        if t in {"type", "generic_type", "union_type"}:
            return SAFE
        # default: combine the values of the named children
        return combine([self.eval(c, scope) for c in n.named_children], self.file, _line(n))

    def _eval_attribute(self, n: Node, scope: _PyScope) -> Val:
        obj, attr = n.child_by_field_name("object"), n.child_by_field_name("attribute")
        text = _t(n)
        if _py_flask_prefix(text):
            self.sources_seen.append((text, _line(n)))
            v = source_val(text, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        base_id = _py_base_ident(n)
        if base_id is not None and base_id in self.req_objs:
            self.sources_seen.append((text, _line(n)))
            v = source_val(text, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        prop = _t(attr) if attr is not None else ""
        if obj is not None and obj.type == "identifier":
            sym = self._resolve_sym(_t(obj), scope)
            if sym is not None:
                fv = self.state.get_field(sym, prop)
                if fv is not None:
                    self.arg_vals[n.id] = fv
                    return fv
                bv = self.state.get(sym)
                if bv.tainted:
                    v = transform(bv, f"property access .{prop}", self.file, _line(n), "property_access")
                    self.arg_vals[n.id] = v
                    return v
                if bv.unknown:
                    v = transform(bv, f"property access .{prop} on unresolved value", self.file, _line(n),
                                  "property_access")
                    self.arg_vals[n.id] = v
                    return v
                if any(k[0] == sym and v2.tainted for k, v2 in self.state.fields.items()):
                    steps = merge_steps(({"kind": "property_access",
                                          "detail": f"property access .{prop} on object with tainted fields",
                                          "file": self.file, "line": _line(n), "confidence": "medium"},))
                    v = Val(True, f"{_t(obj)}.{prop} ({self.file}:{_line(n)})", steps)
                    self.arg_vals[n.id] = v
                    return v
                self.arg_vals[n.id] = SAFE
                return SAFE
        bv = self.eval(obj, scope) if obj is not None else SAFE
        if bv.tainted:
            v = transform(bv, f"property access .{prop}", self.file, _line(n), "property_access")
        elif bv.unknown:
            v = transform(bv, f"property access .{prop} on unresolved value", self.file, _line(n), "property_access")
        else:
            v = SAFE
        self.arg_vals[n.id] = v
        return v

    def _eval_subscript(self, n: Node, scope: _PyScope) -> Val:
        obj = n.child_by_field_name("value") or n.child_by_field_name("object")
        text = _t(n)
        if _py_flask_prefix(text):
            self.sources_seen.append((text, _line(n)))
            v = source_val(text, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        base_id = _py_base_ident(obj)
        if base_id is not None and base_id in self.req_objs:
            self.sources_seen.append((text, _line(n)))
            v = source_val(text, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        if obj is not None and obj.type == "identifier":
            sym = self._resolve_sym(_t(obj), scope)
            if sym is not None:
                idx = n.named_children[-1] if len(n.named_children) > 1 else None
                key = _str(idx) if idx is not None else None
                fv = self.state.get_field(sym, key or "*")
                if fv is not None:
                    self.arg_vals[n.id] = fv
                    return fv
                bv = self.state.get(sym)
                if bv.tainted:
                    v = transform(bv, "index access", self.file, _line(n), "property_access")
                    self.arg_vals[n.id] = v
                    return v
        vals = [self.eval(c, scope) for c in n.named_children]
        v = combine(vals, self.file, _line(n), detail="index access")
        self.arg_vals[n.id] = v
        return v

    def _eval_binary(self, n: Node, scope: _PyScope) -> Val:
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        op = n.child_by_field_name("operator")
        op_text = _t(op) if op is not None else ""
        lv = self.eval(left, scope)
        rv = self.eval(right, scope)
        if op_text in {"+", "%"}:
            numeric = lv.numeric and rv.numeric
            return combine([lv, rv], self.file, _line(n),
                           detail="numeric arithmetic" if numeric else
                           ("string concatenation" if op_text == "+" else "string formatting"),
                           dynamic=not numeric, numeric=numeric)
        if op_text in {"-", "*", "/", "//", "**"}:
            numeric = lv.numeric and rv.numeric
            return combine([lv, rv], self.file, _line(n), detail=f"arithmetic `{op_text}`",
                           dynamic=False, numeric=numeric)
        return combine([lv, rv], self.file, _line(n), detail=f"operator `{op_text}`", dynamic=False)

    def _eval_comprehension(self, n: Node, scope: _PyScope) -> Val:
        csc = self._scope_for(n, "comprehension", scope)
        first = True
        element_nodes: list[Node] = []
        for c in n.named_children:
            if c.type == "for_in_clause":
                left, right = c.child_by_field_name("left"), c.child_by_field_name("right")
                rv = self.eval(right, csc if not first else scope)
                for name in [x for x in _walk(left) if x.type == "identifier"]:
                    csc.declare(_t(name))
                elem = Val(rv.tainted, rv.trace, rv.steps, unknown=rv.unknown and not rv.tainted,
                           dynamic=rv.dynamic) if (rv.tainted or rv.unknown) else SAFE
                self._bind_target(left, elem, csc, _line(c), "assignment")
                first = False
            elif c.type == "if_clause":
                for e in c.named_children:
                    self.eval(e, csc)
            elif first:
                element_nodes.append(c)
            else:
                element_nodes.append(c)
        vals = [self.eval(e, csc) for e in element_nodes]
        return combine(vals, self.file, _line(n))

    def _eval_call(self, n: Node, scope: _PyScope) -> Val:
        fn = n.child_by_field_name("function")
        args_node = n.child_by_field_name("arguments")
        arg_nodes = list(args_node.named_children) if args_node is not None else []
        fn_text = _t(fn) if fn is not None else ""
        # Flask request input accessed through a method: request.args.get('q'), request.get_json()
        if fn is not None and (fn.type == "attribute" or fn.type == "call"):
            base_id = _py_base_ident(fn)
            if _py_flask_prefix(fn_text) or (base_id is not None and base_id in self.req_objs):
                self.sources_seen.append((fn_text, _line(n)))
                arg_vals = []
                for a in arg_nodes:
                    v = self.eval(a, scope)
                    self.arg_vals[a.id] = v
                    arg_vals.append(v)
                cls = _classify(n, self.repo, self.rel)
                if cls:
                    self._record_sink(n, cls, arg_nodes)
                v = source_val(fn_text, self.file, _line(n))
                v = combine([v, *arg_vals], self.file, _line(n), dynamic=v.dynamic)
                self.arg_vals[n.id] = v
                return v
        arg_vals = []
        for a in arg_nodes:
            v = self.eval(a, scope)
            self.arg_vals[a.id] = v
            arg_vals.append(v)
        records = []
        fmap_args: dict[int, dict[str, Val]] = {}
        for i, (a, v) in enumerate(zip(arg_nodes, arg_vals)):
            if a.type == "keyword_argument":
                kname = a.child_by_field_name("name")
                nm = _t(kname) if kname is not None else None
                val_node = a.child_by_field_name("value")
            else:
                nm = None
                val_node = a
            is_req = bool(val_node is not None and val_node.type == "identifier"
                          and _t(val_node) in self.req_objs)
            records.append((nm, v, is_req))
            if val_node is not None and val_node.type == "identifier":
                sym = self._resolve_sym(_t(val_node), scope)
                if sym is not None:
                    fm = {k[1]: fv for k, fv in self.state.fields.items() if k[0] == sym}
                    if fm:
                        fmap_args[i] = fm
            elif val_node is not None and val_node.id in self.object_fields:
                fmap_args[i] = self.object_fields[val_node.id]
        self.call_sites[n.id] = records
        if fmap_args:
            self.call_fields[n.id] = fmap_args
        fn_obj_val = SAFE
        if fn is not None and fn.type == "attribute":
            obj = fn.child_by_field_name("object")
            if obj is not None and obj.type not in {"identifier"}:
                fn_obj_val = self.eval(obj, scope)
        if fn is not None and fn.type == "identifier" and _t(fn) in self.nested_funcs:
            def_node, def_scope = self.nested_funcs[_t(fn)]
            v = self._call_nested(def_node, def_scope, arg_nodes, arg_vals)
            self.arg_vals[n.id] = v
            return v
        if self.repo is not None and fn is not None:
            resolved = self.repo.resolve_call(self.rel, fn, n, self.fn)
            if resolved is not None:
                tfile, tdef, _label = resolved
                vals, fields, reqs = _bind_py_call_args(tdef, records, fmap_args, self.file, _line(n), tfile)
                cres, reason = _analyze_callee_py(self.repo, tfile, tdef, vals, fields, reqs,
                                                  self.file, _line(n), self.call_depth + 1)
                if cres is None:
                    if reason != "recursion":
                        self._mark_call_limit(reason)
                    v = Val(unknown=True)
                else:
                    if cres.info.get("partial"):
                        self.partial = True
                        for r in cres.info.get("partial_reasons", []):
                            if r not in self.partial_reasons:
                                self.partial_reasons.append(r)
                    v = cres.return_val
                self.arg_vals[n.id] = v
                return v
        cls = _classify(n, self.repo, self.rel)
        if cls:
            self._record_sink(n, cls, arg_nodes)
        base = combine([*arg_vals, *([fn_obj_val] if fn_obj_val.tainted else [])], self.file, _line(n),
                       detail=f"call {fn_text[:40]}" if arg_vals else "", dynamic=any(v.dynamic for v in arg_vals))
        if base.tainted:
            self.arg_vals[n.id] = base
            return base
        if fn is None:
            v = Val(unknown=True, dynamic=base.dynamic)
            self.arg_vals[n.id] = v
            return v
        if fn.type == "identifier":
            name = _t(fn)
            if name in PY_SAFE_FUNCS:
                v = Val(unknown=False, dynamic=base.dynamic,
                        numeric=name in {"int", "float", "len", "round", "abs", "sum", "ord", "hash"})
            else:
                v = Val(unknown=True, dynamic=base.dynamic)
            self.arg_vals[n.id] = v
            return v
        if fn.type == "attribute":
            obj = fn.child_by_field_name("object")
            prop = _t(fn.child_by_field_name("attribute")) if fn.child_by_field_name("attribute") is not None else ""
            if fn_obj_val.tainted:
                v = fn_obj_val
            elif fn_obj_val.unknown:
                v = Val(unknown=True, dynamic=base.dynamic)
            elif obj is not None and obj.type == "identifier" and self._resolve_sym(_t(obj), scope) is None:
                # a module/global object (os, json, flask, request, db, ...)
                if prop in PY_SAFE_METHODS:
                    v = Val(unknown=False, dynamic=base.dynamic)
                else:
                    v = Val(unknown=True, dynamic=base.dynamic)
            else:
                # method on a resolved local value: transform of the receiver and args
                recv = self.state.get(self._resolve_sym(_text_of(obj), scope)) if obj is not None and obj.type == "identifier" else SAFE
                v = Val(recv.tainted, recv.trace, recv.steps, recv.unknown, dynamic=base.dynamic)
            self.arg_vals[n.id] = v
            return v
        v = Val(unknown=True, dynamic=base.dynamic)
        self.arg_vals[n.id] = v
        return v

    def _mark_call_limit(self, reason: str) -> None:
        msg = {
            "depth": f"call depth budget (MAX_CALL_DEPTH={MAX_CALL_DEPTH}) reached",
            "context_cap": f"context budget ({MAX_CONTEXTS_PER_FUNCTION} per function) reached",
            "edge_cap": f"call edge budget ({MAX_CALL_EDGES}) reached",
        }.get(reason, f"call analysis limit reached ({reason})")
        self.partial = True
        if msg not in self.partial_reasons:
            self.partial_reasons.append(msg)

    def _call_nested(self, fn_node: Node, def_scope: _PyScope, arg_nodes: list[Node],
                     arg_vals: list[Val]) -> Val:
        """Analyse a nested function that is called by name: parameters bound from the call
        arguments, outer symbols visible through the defining scope (closure capture). An uncalled
        nested function is never visited."""
        if fn_node.id in self.active_nested:
            return Val(unknown=True)
        csc = _PyScope(fn_node.id, "function", def_scope)
        self.scopes[fn_node.id] = csc
        locals_, _, _ = _py_collect_locals(fn_node)
        for name in locals_:
            csc.declare(name)
        params = _all_param_names(fn_node)
        pos_i = 0
        for a, v in zip(arg_nodes, arg_vals):
            if a.type == "keyword_argument":
                kname = a.child_by_field_name("name")
                if kname is not None:
                    sym = csc.resolve(_t(kname))
                    if sym is not None:
                        self.state.set(sym, assign_step(v, _t(kname), self.file, _line(a), "argument_binding"),
                                       _t(kname))
                continue
            if pos_i < len(params):
                pname = params[pos_i]
                sym = csc.resolve(pname)
                if sym is not None:
                    self.state.set(sym, assign_step(v, pname, self.file, _line(fn_node), "argument_binding"), pname)
            pos_i += 1
        body = fn_node.child_by_field_name("body")
        if body is None:
            return SAFE
        self.active_nested.add(fn_node.id)
        saved_exit, self.exit_kind = self.exit_kind, None
        try:
            self.return_stack.append([])
            self._exec_block(body, csc)
            rets = self.return_stack.pop()
            if not rets:
                return SAFE
            out = rets[0]
            for r in rets[1:]:
                out = join(out, r)
            return out
        finally:
            self.exit_kind = saved_exit
            self.active_nested.discard(fn_node.id)

    def _record_sink(self, call: Node, cls: tuple, _arg_nodes: list[Node]) -> None:
        from .mapper import Sink
        kind, label, payload_node, conf, rule = cls
        vals = []
        if payload_node is not None:
            v = self.arg_vals.get(payload_node.id)
            if v is None:
                v = SAFE
            vals.append(v)
        payload = combine(vals, self.file, _line(call), dynamic=any(x.dynamic for x in vals)) if vals else SAFE
        dynamic = payload.dynamic
        if kind == "eval" and payload_node is not None and payload_node.type != "string":
            dynamic = True
        tainted = payload.tainted
        unknown = payload.unknown and not tainted
        if not (dynamic or tainted or unknown):
            return  # a literal query with bound parameters, a fixed command or path: nothing to inject
        steps = merge_steps(payload.steps, ({"kind": "sink_argument", "detail": f"argument to {label}",
                                             "file": self.file, "line": _line(call), "confidence": "high"},)) \
            if (tainted or unknown) else ()
        self.sinks.append(Sink(
            kind, label, _line(call), dynamic, self.file, tainted=tainted, trace=payload.trace,
            schema_version=SCHEMA_VERSION, provenance=list(steps),
            taint_certainty="tainted" if tainted else ("unknown" if unknown else "untainted"),
            sink_confidence=conf, rule=rule))

    def _record_where(self, pair: Node, payload: Val) -> None:
        from .mapper import Sink
        tainted = payload.tainted
        unknown = payload.unknown and not tainted
        steps = merge_steps(payload.steps, ({"kind": "sink_argument", "detail": "value of $where",
                                             "file": self.file, "line": _line(pair), "confidence": "high"},)) \
            if (tainted or unknown) else ()
        self.sinks.append(Sink(
            "nosql", "$where", _line(pair), payload.dynamic, self.file, tainted=tainted, trace=payload.trace,
            schema_version=SCHEMA_VERSION, provenance=list(steps),
            taint_certainty="tainted" if tainted else ("unknown" if unknown else "untainted"),
            sink_confidence="medium", rule="MongoDB $where server-side JavaScript"))


def _text_of(n: Node | None) -> str:
    return _t(n) if n is not None else ""


def _dedupe_py_sinks(out: list) -> list:
    best: dict[tuple[str, int], object] = {}
    for s in out:
        k = (s.kind, s.line)
        b = best.get(k)
        if b is None:
            best[k] = s
        elif s.dynamic and not b.dynamic:
            if not s.provenance:
                s.provenance = b.provenance
            if b.tainted and not s.tainted:
                s.taint_certainty = b.taint_certainty
            s.tainted, s.trace = s.tainted or b.tainted, s.trace or b.trace
            best[k] = s
        else:
            if not b.provenance:
                b.provenance = s.provenance
            if s.tainted and not b.tainted:
                b.taint_certainty = s.taint_certainty
            b.tainted, b.trace = b.tainted or s.tainted, b.trace or s.trace
    return sorted(best.values(), key=lambda s: s.line)


def _bind_py_call_args(fdef: Node, records, field_maps, call_file: str, call_line: int,
                       callee_file: str) -> tuple[dict[str, Val], dict[str, dict[str, Val]], set[str]]:
    """Map call arguments to Python parameters: positional, keyword, defaults (static -> safe),
    `*args`/`**kwargs` (remaining arguments combined) and tuple-pattern parameters. Request-object
    arguments are passed through as request objects, not as tainted values. Returns
    (param values, param field maps, request-object parameter names)."""
    from .mapper import _binding_val
    specs = _py_param_specs(fdef)
    vals: dict[str, Val] = {}
    fields: dict[str, dict[str, Val]] = {}
    reqs: set[str] = set()
    pos_specs = [s for s in specs if s["kind"] == "pos"]
    if pos_specs and pos_specs[0]["name"] in {"self", "cls"}:
        pos_specs = pos_specs[1:]  # bound method: the receiver is implicit
    by_name = {s["name"]: s for s in specs
               if isinstance(s["name"], str) and s["kind"] not in {"varargs", "kwargs"}
               and s["name"] not in {"self", "cls"}}
    varargs = next((s for s in specs if s["kind"] == "varargs"), None)
    kwargs = next((s for s in specs if s["kind"] == "kwargs"), None)
    pos_i = 0
    for idx, rec in enumerate(records or []):
        name, val = rec[0], rec[1]
        is_req = bool(rec[2]) if len(rec) > 2 else False
        fmap = (field_maps or {}).get(idx)
        spec = by_name.get(name) if name is not None else (
            pos_specs[pos_i] if pos_i < len(pos_specs) else None)
        if name is None and spec is not None:
            pos_i += 1
        if spec is not None:
            if is_req and isinstance(spec["name"], str):
                reqs.add(spec["name"])
                continue
            pname = spec["name"]
            if isinstance(pname, list):
                for nm in pname:
                    vals[nm] = _binding_val(val, nm, call_file, call_line)
            else:
                vals[pname] = _binding_val(val, pname, call_file, call_line)
                if fmap:
                    fields[pname] = dict(fmap)
        elif name is None and varargs is not None:
            nm = varargs["name"]
            vals[nm] = join(vals.get(nm, SAFE), _binding_val(val, nm, call_file, call_line))
        elif name is not None and kwargs is not None:
            nm = kwargs["name"]
            vals[nm] = join(vals.get(nm, SAFE), _binding_val(val, nm, call_file, call_line))
    return vals, fields, reqs


def _py_val_sig(vals: dict[str, Val], fields: dict[str, dict[str, Val]], reqs: set[str]):
    parts = []
    for name in sorted(vals or {}):
        v = vals[name]
        parts.append((name, v.tainted, v.trace, v.unknown, v.dynamic, v.numeric))
    fparts = []
    for base in sorted(fields or {}):
        for f in sorted(fields[base]):
            v = fields[base][f]
            fparts.append((base, f, v.tainted, v.trace, v.unknown, v.dynamic, v.numeric))
    return (tuple(parts), tuple(fparts), tuple(sorted(reqs or ())))


def _analyze_full_py(fn: Node, tainted: dict[str, str] | None = None, req_objs: set[str] | None = None,
                     where: str = "", repo: "_Repo | None" = None, rel: str = "",
                     sources_out: list | None = None, info_out: dict | None = None,
                     initial_vals: dict[str, Val] | None = None,
                     initial_fields: dict[str, dict[str, Val]] | None = None,
                     call_depth: int = 0) -> _PyResult:
    key = ((rel or where), fn.start_byte)
    manage = repo is not None
    if manage:
        repo._active_calls.add(key)
    try:
        analyzer = _PyAnalyzer(fn, tainted or {}, req_objs or set(), where, repo, rel,
                               initial_vals=initial_vals, initial_fields=initial_fields,
                               call_depth=call_depth)
        flat, sinks = analyzer.run()
    finally:
        if manage:
            repo._active_calls.discard(key)
    info = {
        "blocks_visited": analyzer.blocks_visited,
        "transfer_ops": analyzer.transfer_ops,
        "loop_iterations": analyzer.loop_iterations,
        "partial": analyzer.partial,
        "partial_reasons": list(analyzer.partial_reasons),
        "budget_exhausted": analyzer._budget_hit,
    }
    if sources_out is not None:
        sources_out.extend(analyzer.sources_seen)
    if info_out is not None:
        info_out.update(info)
    if analyzer.partial:
        for s in sinks:
            s.analysis_partial = True
            s.partial_reasons = list(analyzer.partial_reasons)
    return _PyResult(flat, sinks, analyzer.return_val, analyzer.call_sites, analyzer.call_fields,
                     analyzer.object_fields, list(analyzer.sources_seen), info)


def _analyze(fn: Node, tainted: dict[str, str], req_objs: set[str], where: str,
             repo: "_Repo | None" = None, rel: str = "",
             sources_out: list | None = None,
             info_out: dict | None = None) -> tuple[dict[str, str], list]:
    res = _analyze_full_py(fn, tainted, req_objs, where, repo, rel, sources_out=sources_out, info_out=info_out)
    return res.flat, res.sinks


def _analyze_callee_py(repo: "_Repo | None", tfile: str, tdef: Node, vals: dict[str, Val],
                       fields: dict[str, dict[str, Val]], reqs: set[str], call_file: str, call_line: int,
                       depth: int) -> tuple[_PyResult | None, str]:
    """Analyze a Python callee in the caller's argument context (context-sensitive cache on the
    repo; bounded by MAX_CALL_DEPTH, MAX_CALL_EDGES and MAX_CONTEXTS_PER_FUNCTION)."""
    if repo is None or tfile not in repo.files:
        return None, "missing"
    fkey = (tfile, tdef.start_byte)
    if fkey in repo._active_calls:
        return None, "recursion"
    if depth > MAX_CALL_DEPTH:
        repo.stats["call_depth_hits"] = repo.stats.get("call_depth_hits", 0) + 1
        return None, "depth"
    if repo._call_edges >= MAX_CALL_EDGES:
        repo.stats["call_edge_cap_hits"] = repo.stats.get("call_edge_cap_hits", 0) + 1
        return None, "edge_cap"
    sig = _py_val_sig(vals, fields, reqs)
    key = (tfile, tdef.start_byte, sig)
    if key in repo._callee_cache:
        return repo._callee_cache[key], "ok"
    if repo._callee_contexts.get(fkey, 0) >= MAX_CONTEXTS_PER_FUNCTION:
        repo.stats["context_cap_hits"] = repo.stats.get("context_cap_hits", 0) + 1
        return None, "context_cap"
    repo._callee_contexts[fkey] = repo._callee_contexts.get(fkey, 0) + 1
    repo._call_edges += 1
    res = _analyze_full_py(tdef, req_objs=reqs, where=tfile, repo=repo, rel=tfile,
                           initial_vals=vals, initial_fields=fields, call_depth=depth)
    repo._callee_cache[key] = res
    _merge_analysis_info(repo.stats, res.info)
    return res, "ok"


def _merge_analysis_info(stats: dict, info: dict) -> None:
    for key in ("blocks_visited", "transfer_ops", "loop_iterations"):
        stats[key] = stats.get(key, 0) + int(info.get(key, 0) or 0)
    if info.get("budget_exhausted"):
        stats["analysis_budget_exhausted"] = True
    if info.get("partial"):
        stats["analysis_partial_functions"] = stats.get("analysis_partial_functions", 0) + 1
        reasons = stats.setdefault("partial_reasons", [])
        for reason in info.get("partial_reasons") or []:
            if reason not in reasons:
                reasons.append(reason)


def _taint(fn: Node, tainted: dict[str, str], req_objs: set[str], where: str) -> dict[str, str]:
    """Compatibility wrapper: flattened `name -> trace` view of the analyzed function state."""
    return _analyze(fn, tainted, req_objs, where)[0]


# ---------- risky calls ----------

def _dynamic(n: Node | None, fn: Node, seen: set[str] | None = None) -> bool:
    """Legacy dynamic-expression test kept for compatibility. Numeric `+`/`%` no longer count:
    the analyzer tracks a `dynamic` flag on values instead (brief §6.1)."""
    if n is None:
        return False
    for c in _walk(n):
        if c.type == "interpolation":
            return True
        if c.type == "binary_operator" and any(ch.type in {"+", "%"} for ch in c.children):
            if not (_numeric_literal(c.child_by_field_name("left")) and _numeric_literal(c.child_by_field_name("right"))):
                return True
        if c.type == "call" and _t(c.child_by_field_name("function")).endswith(".format"):
            return True
    return False


def _numeric_literal(n: Node | None) -> bool:
    if n is None:
        return False
    if n.type in {"integer", "float"}:
        return True
    if n.type == "unary_operator" and n.named_children:
        return _numeric_literal(n.named_children[-1])
    if n.type == "parenthesized_expression" and n.named_children:
        return _numeric_literal(n.named_children[0])
    if n.type == "binary_operator":
        op = n.child_by_field_name("operator")
        return (op is not None and _t(op) in {"+", "-", "*", "/", "//", "%", "**"}
                and _numeric_literal(n.child_by_field_name("left"))
                and _numeric_literal(n.child_by_field_name("right")))
    return False


def _py_receiver_is_db(base: Node | None, repo: "_Repo | None", rel: str) -> tuple[bool, str, str]:
    """(is_database_receiver, confidence, rule) for a SQL method call."""
    text = _t(base) if base is not None else ""
    if PY_DB_NAME.search(text):
        return True, "medium", "receiver name matches a database-handle pattern"
    if repo is None or rel not in repo.files:
        return False, "low", ""
    root = _py_base_ident(base)
    if root and root in repo.db_vars.get(rel, set()):
        return True, "high", "receiver constructed from a database package"
    if root and PY_DB_NAME.search(root):
        return True, "medium", "receiver name matches a database-handle pattern"
    return False, "low", ""


def _py_is_sqlalchemy_text(fn: Node, repo: "_Repo | None", rel: str) -> bool:
    if repo is None or rel not in repo.files:
        return False
    f = repo.files[rel]
    if fn.type == "attribute":
        base = fn.child_by_field_name("object")
        return _t(fn.child_by_field_name("attribute")) == "text" and _py_module_is(f, base, "sqlalchemy")
    if fn.type == "identifier":
        name = _t(fn)
        if name in f.from_names:
            mod, real = f.from_names[name]
            return real == "text" and (mod == "sqlalchemy" or mod.startswith("sqlalchemy."))
        if name in f.modules and f.modules[name] == "sqlalchemy":
            return True
    return False


def _classify(call: Node, repo: "_Repo | None" = None, rel: str = "") -> tuple[str, str, Node | None, str, str] | None:
    """(kind, label, payload argument, sink_confidence, rule) or None. `.text()` and SQL method
    names are gated by receiver provenance (brief §6.1): `response.text()` is not SQL;
    `sqlalchemy.text(...)` and `cursor.execute(...)` are."""
    fn = call.child_by_field_name("function")
    if fn is None:
        return None
    name = _t(fn)
    first = _pos(call, 0)
    if name in SHELL_CALLS:
        if name.startswith("subprocess.") and first is not None and first.type == "list" \
                and _t(_kwarg(call, "shell") or call).strip() != "True":
            return None  # an argument list without shell=True is not a shell string
        return "shell", name, first, "high", f"command execution API `{name}`"
    if name in {"eval", "exec"}:
        return "eval", name, first, "high", "dynamic code evaluation"
    if name in PATH_CALLS or name.split(".")[-1] in {"FileResponse", "send_file"}:
        return "path", name, first or _kwarg(call, "path"), "medium", f"filesystem/path API `{name}`"
    if _py_is_sqlalchemy_text(fn, repo, rel) and first is not None:
        return "sql", name, first, "high", "sqlalchemy.text() constructs SQL query text"
    if fn.type == "attribute" and _t(fn.child_by_field_name("attribute")) in SQL_METHODS:
        attr = _t(fn.child_by_field_name("attribute"))
        base = fn.child_by_field_name("object")
        label = name if len(name) < 40 else attr
        if attr == "raw":
            base_text = _t(base) if base is not None else ""
            if base_text.endswith("objects") or base_text == "objects":
                return "sql", label, first, "medium", "Django QuerySet.raw() executes raw SQL"
            is_db, conf, rule = _py_receiver_is_db(base, repo, rel)
            if is_db:
                return "sql", label, first, conf, f"{rule}; method `{attr}` is a SQL API"
            return None
        is_db, conf, rule = _py_receiver_is_db(base, repo, rel)
        if not is_db:
            return None
        return "sql", label, first, conf, f"{rule}; method `{attr}` is a SQL API"
    return None


def _sinks(fn: Node, rel: str, tainted: dict[str, str], req_objs: set[str], repo: "_Repo | None" = None):
    """Compatibility wrapper: analyze with `tainted` as the initial parameter state."""
    return _analyze(fn, tainted, req_objs, rel, repo=repo, rel=rel)[1]


# ---------- routes and paths ----------

class PyRoute(NamedTuple):
    method: str
    full_path: str
    file: str
    line: int


def _iter_routes(repo: _Repo):
    """Yield (rel, fn, kind, path, full_path, methods) for every decorated route on a known app,
    router or blueprint (safe ones included: the exploit context lists them all)."""
    mounts = repo.mounts()
    for rel, f in repo.files.items():
        for n in _walk(f.root):
            if n.type != "decorated_definition":
                continue
            fn = n.child_by_field_name("definition")
            if fn is None or fn.type != "function_definition":
                continue
            for d in (c for c in n.children if c.type == "decorator"):
                call = d.named_children[0] if d.named_children else None
                if call is None or call.type != "call":
                    continue
                target = call.child_by_field_name("function")
                if target is None or target.type != "attribute":
                    continue
                verb = _t(target.child_by_field_name("attribute"))
                obj = repo.obj(rel, target.child_by_field_name("object"))
                if obj is None or (verb not in ROUTE_METHODS and verb != "route"):
                    continue
                kind = repo.files[obj[0]].objs[obj[1]][0]
                path = _str(_pos(call, 0)) or _str(_kwarg(call, "path")) or "<dynamic>"
                if verb == "route":
                    methods_node = _kwarg(call, "methods")
                    methods = [_str(m) for m in methods_node.named_children] if methods_node is not None \
                        and methods_node.type == "list" else ["GET"]
                    methods = [m.upper() for m in methods if m]
                else:
                    methods = [verb.upper()]
                for prefix in repo.full_prefixes(obj, mounts):
                    yield rel, fn, kind, path, _join(prefix, path), methods


def map_python(sources: dict[str, bytes], stats: dict | None = None) -> list:
    from .mapper import Path_, Source
    stats = stats if stats is not None else {}
    repo = _Repo(sources)
    repo.stats = stats
    stats["nodes_visited"] = stats.get("nodes_visited", 0) + sum(
        sum(1 for _ in _walk(f.root)) for f in repo.files.values())
    paths: list = []
    for rel, fn, kind, path, full, methods in _iter_routes(repo):
        stats["routes"] = stats.get("routes", 0) + 1
        paths += _paths_for(repo, rel, fn, kind, path, full, methods, Path_, Source, stats)
    return paths


def python_routes(sources: dict[str, bytes]) -> list[PyRoute]:
    """Every route FastAPI/Flask decorators register, with its full path, for the exploit context."""
    repo = _Repo(sources)
    return [PyRoute(m, full, rel, _line(fn)) for rel, fn, _, _, full, methods in _iter_routes(repo) for m in methods]


def _py_dimensions(sink, via: str, safe_fields: bool) -> dict:
    certainty = sink.taint_certainty or ("tainted" if sink.tainted else "untainted")
    mit = mitigation_confidence(sink.kind, sink.dynamic, sink.tainted, certainty, safe_fields)
    mitigations: list[dict] = []
    if mit == "high":
        mitigations.append({"kind": "query_parameterisation", "families": ["sql"], "confidence": "high",
                            "detail": "SQL text is a literal; values are bound separately as parameters"})
    partial = bool(getattr(sink, "analysis_partial", False))
    return {
        "discovery_confidence": "high",
        "flow_confidence": flow_confidence(sink.tainted, certainty, bool(via) or partial, True),
        "sink_confidence": sink.sink_confidence or "medium",
        "mitigation_confidence": mit,
        "mitigations": mitigations,
        "provenance": list(sink.provenance),
        "analysis_partial": partial,
        "partial_reasons": list(getattr(sink, "partial_reasons", []) or []),
    }


def _paths_for(repo: _Repo, rel: str, fn: Node, kind: str, path: str, full: str, methods: list[str],
               Path_, Source, stats: dict | None = None) -> list:
    stats = stats if stats is not None else {}
    inputs, req_objs = _handler_inputs(fn, rel, kind, path)
    if not inputs and not req_objs and not any(p in _t(fn) for p in FLASK_INPUT):
        return []  # no request input can reach this handler; nothing to analyze
    hres = _analyze_full_py(fn, inputs, req_objs, rel, repo=repo, rel=rel)
    _merge_analysis_info(stats, hres.info)
    stats["handlers_analysed"] = stats.get("handlers_analysed", 0) + 1
    seen_sources, sinks = hres.sources_seen, hres.sinks
    sources = [Source(label.split(" (")[0], _line(fn)) for label in inputs.values()]
    if req_objs or any(_expr_taint(c, {}, set(), rel) for c in _body_walk(fn) if c.type in {"attribute", "call"}):
        sources += [Source(f"{name} (request)", _line(fn)) for name in sorted(req_objs)]
        if kind in {"flask", "blueprint"}:
            sources += [Source(p, _line(fn)) for p in FLASK_INPUT if p in _t(fn)]
    known_sources = {s.expr for s in sources}
    for expr, line in seen_sources:
        if expr not in known_sources:
            known_sources.add(expr)
            sources.append(Source(expr, line))
    if not sources:
        return []
    snippet = _t(fn)
    candidates = [("", rel, s, snippet) for s in sinks]
    hop_out, truncated = _trace_hops_py(repo, rel, fn, hres, stats)
    if truncated:
        reason = f"call chain truncated (MAX_HOPS={MAX_HOPS} / call budget); deeper calls were not analysed"
        stats["hop_truncated_routes"] = stats.get("hop_truncated_routes", 0) + 1
        reasons = stats.setdefault("partial_reasons", [])
        if reason not in reasons:
            reasons.append(reason)
    for steps, hfile, hdef, dres in hop_out:
        via = " -> ".join(step[0] for step in steps)
        hsnip = _py_hop_snippet(rel, steps, hfile, hdef)
        candidates += [(via, hfile, s, hsnip) for s in dres.sinks]
    if truncated:
        reason = f"call chain truncated (MAX_HOPS={MAX_HOPS} / call budget); deeper calls were not analysed"
        for _via, _sfile, s, _snip in candidates:
            if not s.analysis_partial:
                s.analysis_partial = True
            if reason not in s.partial_reasons:
                s.partial_reasons.append(reason)
    out = []
    for method in methods:
        for i, (via, sfile, s, snip) in enumerate(candidates):
            out.append(Path_(id=f"{method} {full}:{sfile}:{s.line}:{i}", file=rel, route=full, method=method,
                             handler_line=_line(fn), sources=sources, sink=s, route_file=rel, via=via,
                             snippet=snip, lang="python", **_py_dimensions(s, via, False)))
    return out


def _py_hop_snippet(rel: str, steps: list, hfile: str, hdef: Node) -> str:
    if len(steps) == 1:
        label, call, _cf, _df = steps[0]
        return f"# route handler ({rel}) calls:\n{_t(call)}\n\n# --- {label} is defined in {hfile} ---\n{_t(hdef)}"
    from itertools import pairwise
    s = f"# route handler ({rel}) calls:\n{_t(steps[0][1])}\n"
    for prev, cur in pairwise(steps):
        s += f"\n# {prev[0]} (in {prev[3]}) calls:\n{_t(cur[1])}\n"
    s += f"\n# --- {steps[-1][0]} is defined in {hfile} ---\n{_t(hdef)}"
    return s


def _legacy_py_bind(hdef: Node, call: Node, tainted: dict[str, str], req_objs: set[str], rel: str, hfile: str):
    """Fallback argument binding from the flattened name map for a call the analyzer did not
    evaluate (e.g. unreachable code)."""
    vals: dict[str, Val] = {}
    fields: dict[str, dict[str, Val]] = {}
    reqs: set[str] = set()
    params = [p[0] for p in _params(hdef) if p[0] not in {"self", "cls"}]
    args = call.child_by_field_name("arguments")
    pos = [a for a in (args.named_children if args is not None else []) if a.type != "keyword_argument"]
    bound = [(params[i], a) for i, a in enumerate(pos) if i < len(params)]
    for a in (args.named_children if args is not None else []):
        if a.type == "keyword_argument":
            name, value = _t(a.child_by_field_name("name")), a.child_by_field_name("value")
            if name in params and value is not None:
                bound.append((name, value))
    for pname, a in bound:
        if a.type == "identifier" and _t(a) in req_objs:
            reqs.add(pname)
            continue
        hit = _expr_taint(a, tainted, req_objs, rel)
        if hit:
            vals[pname] = bound_val(f"{hit} -> {pname} ({rel}:{_line(call)})", rel, _line(call), pname)
    return vals, fields, reqs


def _trace_hops_py(repo: _Repo, rel: str, fn: Node, result: _PyResult, stats: dict):
    """Follow Python calls up to MAX_HOPS deep with the analyzer's call-site argument values and
    context-sensitive callee analysis (cycle-safe via the ancestor set and the active-call guard)."""
    out: list = []
    done: set = set()
    truncated = False

    def rec(file: str, node: Node, res: _PyResult, steps: list, depth: int, ancestors: frozenset) -> None:
        nonlocal truncated
        for c in _body_walk(node):
            if c.type != "call":
                continue
            callee = c.child_by_field_name("function")
            hop = repo.resolve_call(file, callee, c, node)
            if hop is None or hop[1] is node:
                continue
            hfile, hdef, label = hop
            if depth > MAX_HOPS:
                stats["hop_cap_hits"] = stats.get("hop_cap_hits", 0) + 1
                truncated = True
                continue
            key = (hfile, hdef.start_byte)
            if key in ancestors:
                continue
            records = res.call_sites.get(c.id) if res is not None else None
            if records is not None:
                vals, fields, reqs = _bind_py_call_args(hdef, records, res.call_fields.get(c.id, {}),
                                                        file, _line(c), hfile)
            else:
                vals, fields, reqs = _legacy_py_bind(hdef, c, res.flat if res is not None else {},
                                                     set(), file, hfile)
            dres, reason = _analyze_callee_py(repo, hfile, hdef, vals, fields, reqs, file, _line(c), depth)
            if dres is None:
                if reason in {"depth", "context_cap", "edge_cap"}:
                    truncated = True
                continue
            stats["handlers_analysed"] = stats.get("handlers_analysed", 0) + 1
            dkey = (hfile, hdef.start_byte, _py_val_sig(vals, fields, reqs))
            if dkey in done:
                continue
            done.add(dkey)
            stats["hops_traversed"] = stats.get("hops_traversed", 0) + 1
            nsteps = steps + [(label, c, file, hfile)]
            out.append((nsteps, hfile, hdef, dres))
            rec(hfile, hdef, dres, nsteps, depth + 1, ancestors | {key})

    rec(rel, fn, result, [], 1, frozenset({(rel, fn.start_byte)}))
    return out, truncated
