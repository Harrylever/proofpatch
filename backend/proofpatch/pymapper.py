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
import copy
import posixpath
import re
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
SQL_METHODS = {"execute", "executescript", "executemany", "raw", "extra"}
# Django and DRF read the same request object through different attributes
DJANGO_INPUT = ("request.GET", "request.POST", "request.body", "request.headers", "request.COOKIES",
                "request.FILES", "request.META", "request.query_params", "request.data")
REQUEST_INPUT = FLASK_INPUT + DJANGO_INPUT
DJANGO_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
VIEWSET_ACTIONS = {"list": ("GET", ""), "create": ("POST", ""), "retrieve": ("GET", "<pk>"),
                   "update": ("PUT", "<pk>"), "partial_update": ("PATCH", "<pk>"), "destroy": ("DELETE", "<pk>")}
URL_ROUTE_RE = re.compile(r"\(\?P<(\w+)>[^)]*\)")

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


FLASK_INPUT_ATTRS = ("args", "form", "values", "json", "get_json", "data", "cookies", "headers", "files")
FASTAPI_EXTRACTORS = {"Body", "Query", "Path", "Header", "Cookie", "Form", "File"}
FASTAPI_DEP_CALLS = {"Depends", "Security"}
FRAMEWORK_MODULES = ("fastapi", "starlette", "flask", "fastapi.param_functions", "fastapi.security",
                     "fastapi.routing", "flask.views", "flask.blueprints", "typing", "typing_extensions")
AUTH_PRINCIPAL_HINTS = ("user", "auth", "current", "principal", "token", "oauth", "session_user", "identity")
AUTHZ_HINTS = ("permission", "role", "admin", "authorize", "can_", "has_access", "policy")
DB_DEP_HINTS = ("db", "session", "database", "engine", "get_db", "conn", "connection")


def _origin(f: "_File", node: Node | None) -> tuple[str | None, str]:
    """(module, original name) of an imported/aliased symbol (`Request as R` -> fastapi.Request;
    `fl.Request` -> fastapi.Request; `Flask(...)` call -> flask.Flask)."""
    if node is None:
        return None, ""
    if node.type == "call":
        return _origin(f, node.child_by_field_name("function"))
    if node.type == "identifier":
        name = _t(node)
        if name in f.from_names:
            mod, real = f.from_names[name]
            return mod, real
        if name in f.modules:
            return f.modules[name], ""
        return None, name
    if node.type == "attribute":
        base, attr = node.child_by_field_name("object"), node.child_by_field_name("attribute")
        attr_t = _t(attr) if attr is not None else ""
        if base is not None and base.type == "identifier":
            b = _t(base)
            if b in f.modules:
                return f.modules[b], attr_t
            if b in f.from_names:
                return f.from_names[b][0], attr_t
        if base is not None and base.type == "attribute":
            mod, _ = _origin(f, base)
            if mod:
                return mod, attr_t
        return None, attr_t
    return None, _t(node).split(".")[-1]


def _unwrap_type_node(node: Node | None) -> Node | None:
    cur = node
    while cur is not None and cur.type == "type" and len(cur.named_children) == 1:
        cur = cur.named_children[0]
    return cur


def _canonical_type_name(f: "_File", typ: Node | None) -> str:
    """Canonical name of a type annotation: import aliases resolved (`IncomingRequest` ->
    `Request`, `fa.Request` -> `Request`), generic wrappers unwrapped to their inner type."""
    typ = _unwrap_type_node(typ)
    if typ is None:
        return ""
    if typ.type == "generic_type":
        name = typ.named_children[0] if typ.named_children else None
        base = _canonical_type_name(f, name)
        if base in {"Optional", "Union"}:
            for c in _walk(typ):
                if c.type == "type" and c.named_children:
                    inner = _canonical_type_name(f, c.named_children[0])
                    if inner and inner not in {"None", "NoneType"}:
                        return inner
        if base == "Annotated":
            parts = _annotated_parts(f, typ)
            return _canonical_type_name(f, parts[0]) if parts else base
        return base
    if typ.type in {"identifier", "dotted_name"}:
        mod, real = _origin(f, typ)
        if real:
            return real
        return _t(typ).split(".")[-1]
    if typ.type == "attribute":
        mod, real = _origin(f, typ)
        return real or _t(typ).split(".")[-1]
    text = _t(typ).strip()
    return text.split(".")[-1].split("[")[0]


def _annotated_parts(f: "_File", typ: Node | None) -> list[Node] | None:
    """For `Annotated[T, Depends(...), ...]`: [T, metadata...] (type wrappers unwrapped), else None."""
    typ = _unwrap_type_node(typ)
    if typ is None or typ.type != "generic_type":
        return None
    name = typ.named_children[0] if typ.named_children else None
    if _canonical_type_name(f, name) != "Annotated":
        return None
    tp = next((c for c in typ.named_children if c.type == "type_parameter"), None)
    if tp is None:
        return None
    out = []
    for c in tp.named_children:
        out.append(_unwrap_type_node(c) or c)
    return out or None


def _fastapi_dep_kind(f: "_File", node: Node | None) -> str | None:
    """'Depends' / 'Security' when `node` is a call to FastAPI's Depends/Security (aliases
    resolved through imports); else None."""
    if node is None:
        return None
    node = _unwrap_type_node(node)
    if node is None or node.type != "call":
        return None
    fn = node.child_by_field_name("function")
    mod, real = _origin(f, fn)
    if real in FASTAPI_DEP_CALLS and (mod is None or mod.startswith("fastapi")):
        return real
    return None


def _dep_list(f: "_File", node: Node | None) -> list[Node]:
    """Dependency call nodes in a `dependencies=[Depends(a), ...]` argument."""
    if node is None:
        return []
    if node.type in {"list", "tuple", "set"}:
        return [c for c in node.named_children if _fastapi_dep_kind(f, c)]
    return [node] if _fastapi_dep_kind(f, node) else []


def _extract_dependency(f: "_File", default: Node | None, typ: Node | None) -> tuple[str, Node | None, Node | None] | None:
    """(Depends|Security, target node, call node) from a parameter default or Annotated metadata."""
    kind = _fastapi_dep_kind(f, default)
    if kind is not None:
        args = default.child_by_field_name("arguments") if default is not None else None
        target = args.named_children[0] if args is not None and args.named_children else None
        return kind, target, default
    parts = _annotated_parts(f, typ)
    if parts:
        for meta in parts[1:]:
            k = _fastapi_dep_kind(f, meta)
            if k is not None:
                args = meta.child_by_field_name("arguments")
                target = args.named_children[0] if args is not None and args.named_children else None
                return k, target, meta
    return None


def _is_flask_request_node(node: Node, req_names: set[str], mod_names: set[str]) -> bool:
    if node.type == "identifier":
        return _t(node) in req_names
    if node.type == "attribute":
        base = node.child_by_field_name("object")
        attr = node.child_by_field_name("attribute")
        if base is not None and base.type == "identifier" and attr is not None:
            return _t(attr) == "request" and _t(base) in mod_names
    return False


def _update_flask_provenance(n: Node, req_names: set[str], mod_names: set[str]) -> None:
    """Apply one import/assignment statement to the Flask request alias sets."""
    if n.type == "expression_statement" and n.named_children:
        n = n.named_children[0]
    if n.type == "import_statement":
        for d in n.named_children:
            if d.type == "dotted_name":
                if _t(d) == "flask" or _t(d).startswith("flask."):
                    mod_names.add(_t(d).split(".")[0])
            elif d.type == "aliased_import":
                nm = _t(d.child_by_field_name("name"))
                if nm == "flask" or nm.startswith("flask."):
                    mod_names.add(_t(d.child_by_field_name("alias")))
    elif n.type == "import_from_statement":
        mod = n.child_by_field_name("module_name")
        base = _t(mod) if mod is not None else ""
        if base != "flask" and not base.startswith("flask."):
            return
        for d in n.named_children[1:]:
            nm, alias = (d, d) if d.type == "dotted_name" else (
                d.child_by_field_name("name"), d.child_by_field_name("alias"))
            if nm is not None and _t(nm) == "request":
                req_names.add(_t(alias))
    elif n.type == "assignment":
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is None or left.type != "identifier" or right is None:
            return
        name = _t(left)
        if _is_flask_request_node(right, req_names, mod_names):
            req_names.add(name)
        elif right.type == "identifier" and _t(right) in mod_names:
            mod_names.add(name)
        else:
            req_names.discard(name)


class _File:
    def __init__(self, rel: str, code: bytes):
        self.rel, self.root = rel, PY.parse(code).root_node
        self.modules: dict[str, str] = {}               # local name -> dotted module ("crud" -> "app.crud")
        self.from_names: dict[str, tuple[str, str]] = {}  # local name -> (module, name)
        self.funcs: dict[str, Node] = {}                # module-level function name -> def
        self.classes: dict[str, Node] = {}              # module-level class name -> class_definition
        # var -> (kind, own prefix, constructor dependency call nodes)
        # kind: fastapi|router|flask|blueprint
        self.objs: dict[str, tuple[str, str, list]] = {}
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
        # app / router / Flask / Blueprint objects: module-level and inside app factories. Constructor
        # origin is resolved through imports/aliases (`from fastapi import FastAPI as FA`).
        for n in _walk(self.root):
            if n.type != "assignment":
                continue
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is None or right is None or left.type != "identifier" or right.type != "call":
                continue
            mod, ctor = _origin(self, right.child_by_field_name("function"))
            if ctor not in {"FastAPI", "APIRouter", "Flask", "Blueprint"}:
                continue
            if mod is not None and not (mod.startswith("fastapi") or mod == "flask"):
                continue
            deps = _dep_list(self, _kwarg(right, "dependencies"))
            if ctor == "FastAPI":
                self.objs.setdefault(_t(left), ("fastapi", "", deps))
            elif ctor == "APIRouter":
                self.objs.setdefault(_t(left), ("router", _str(_kwarg(right, "prefix")) or "", deps))
            elif ctor == "Flask":
                self.objs.setdefault(_t(left), ("flask", "", deps))
            elif ctor == "Blueprint":
                self.objs.setdefault(_t(left), ("blueprint", _str(_kwarg(right, "url_prefix")) or "", deps))
        self.flask_request_names: set[str] = set()
        self.flask_module_names: set[str] = set()
        self._compute_flask_provenance(self.root)

    def _compute_flask_provenance(self, body: Node) -> None:
        """Module-level names that refer to Flask's `request` object (import aliases, module
        aliases, assignment aliases), in source order so a shadowing assignment removes an alias."""
        for n in body.named_children:
            _update_flask_provenance(n, self.flask_request_names, self.flask_module_names)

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
                specs.append({"name": _t(ids[0]), "kind": "varargs", "default": None, "typ": None, "node": p})
            kw_only = True
        elif p.type == "dictionary_splat_pattern":
            ids = [x for x in _walk(p) if x.type == "identifier"]
            if ids:
                specs.append({"name": _t(ids[0]), "kind": "kwargs", "default": None, "typ": None, "node": p})
        elif p.type in {"identifier", "typed_parameter", "default_parameter", "typed_default_parameter"}:
            nodes = _param_name_nodes(p)
            names = [_t(x) for x in nodes for x in _walk(x) if x.type == "identifier"]
            if not names:
                continue
            default = p.child_by_field_name("value") if p.type in {"default_parameter",
                                                                    "typed_default_parameter"} else None
            typ = p.child_by_field_name("type") if p.type in {"typed_parameter",
                                                               "typed_default_parameter"} else None
            specs.append({"name": names[0], "kind": "kwonly" if kw_only else "pos", "default": default,
                          "typ": typ, "node": p})
        elif p.type in {"tuple_pattern", "list_pattern"}:
            names = [_t(x) for x in _walk(p) if x.type == "identifier"]
            if names:
                specs.append({"name": names, "kind": "kwonly" if kw_only else "pos", "default": None,
                              "typ": None, "node": p})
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
        # directories a Django project runs from (`backend/manage.py`): its modules import as
        # `users.urls`, not `backend.users.urls`
        self.roots = sorted({rel.rsplit("/", 1)[0] + "/" for rel in self.files
                             if rel.endswith("/manage.py")}, key=len)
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
        # Flask request re-exports: `myflask.py: from flask import request`; `from myflask import request`
        for _ in range(4):
            changed = False
            for rel, f in self.files.items():
                for local, (mod, real) in f.from_names.items():
                    if local in f.flask_request_names:
                        continue
                    target = self.module_file(mod)
                    if target and real in self.files[target].flask_request_names:
                        f.flask_request_names.add(local)
                        changed = True
            if not changed:
                break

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
        for root in ["", *getattr(self, "roots", [])]:
            for cand in (f"{root}{path}.py", f"{root}{path}/__init__.py"):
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

    def resolve_symbol(self, rel: str, node: Node | None) -> tuple[str, Node, str] | None:
        """(file, node, label) for a dependency target: local/imported function, module function
        or class (class callables are handled by the caller)."""
        node = _unwrap_type_node(node)
        if node is None:
            return None
        if node.type == "call":
            node = node.child_by_field_name("function")
        if node is None:
            return None
        f = self.files.get(rel)
        if f is None:
            return None
        if node.type == "identifier":
            name = _t(node)
            if name in f.funcs:
                return rel, f.funcs[name], name
            if name in f.classes:
                return rel, f.classes[name], name
            if name in f.from_names:
                mod, real = f.from_names[name]
                target = self.module_file(mod)
                if target:
                    if real in self.files[target].funcs:
                        return target, self.files[target].funcs[real], name
                    if real in self.files[target].classes:
                        return target, self.files[target].classes[real], name
            if name in f.modules:
                target = self.module_file(f.modules[name])
                if target and name in self.files[target].funcs:
                    return target, self.files[target].funcs[name], name
            return None
        if node.type == "attribute":
            base, attr_node = node.child_by_field_name("object"), node.child_by_field_name("attribute")
            attr = _t(attr_node) if attr_node is not None else ""
            mod = None
            if base is not None and base.type == "identifier":
                b = _t(base)
                if b in f.modules:
                    mod = f.modules[b]
                elif b in f.from_names:
                    mod = f.from_names[b][0]
            if mod:
                target = self.module_file(mod)
                if target:
                    if attr in self.files[target].funcs:
                        return target, self.files[target].funcs[attr], f"{_t(base)}.{attr}"
                    if attr in self.files[target].classes:
                        return target, self.files[target].classes[attr], f"{_t(base)}.{attr}"
        return None

    def analyze_dependency(self, rel: str, target_node: Node | None, name_hint: str,
                           security: bool = False, stack: frozenset = frozenset(),
                           depth: int = 0) -> dict:
        """Resolve one FastAPI dependency (function or callable class), recursively resolving its
        own Depends/Security parameters, and analyse its body for request-derived returns and
        sinks. Returns {name, resolved, kind, val, fields, sinks, params, reason?}."""
        display = name_hint or "unresolved"
        if depth > 8:
            return {"name": display, "resolved": True, "kind": "unresolved", "val": Val(unknown=True),
                    "fields": {}, "sinks": [], "reason": "dependency depth exceeded"}
        resolved = self.resolve_symbol(rel, target_node) if target_node is not None else None
        if resolved is None:
            step = {"kind": "dependency", "detail": f"unresolved dependency {display}",
                    "file": rel, "line": 0, "confidence": "low"}
            return {"name": display, "resolved": False, "kind": "unresolved",
                    "val": Val(unknown=True, steps=(step,)), "fields": {}, "sinks": [],
                    "reason": "dependency target not found in the repository"}
        tfile, node, label = resolved
        key = (tfile, node.start_byte, security)
        if key in stack:
            step = {"kind": "dependency", "detail": f"dependency cycle through {label}",
                    "file": tfile, "line": _line(node), "confidence": "low"}
            return {"name": label, "resolved": True, "kind": "unresolved",
                    "val": Val(unknown=True, steps=(step,)), "fields": {}, "sinks": [],
                    "reason": "dependency cycle"}
        callable_class = node.type == "class_definition"
        call_m = _class_method_node(node, "__call__") if callable_class else None
        init_m = _class_method_node(node, "__init__") if callable_class else None
        dep_fn = call_m or init_m if callable_class else node
        if dep_fn is None:
            return {"name": label, "resolved": True, "kind": "service_object", "val": SAFE,
                    "fields": {}, "sinks": [], "params": []}
        dname = f"{label}.{_t(dep_fn.child_by_field_name('name'))}" if callable_class else label
        params = _analyze_params_for_function(self, tfile, dep_fn, "fastapi", "",
                                              stack=stack | {key}, depth=depth + 1)
        res = _analyze_full_py(dep_fn, req_objs=params["req_objs"], where=tfile, repo=self, rel=tfile,
                               initial_vals=params["initial_vals"], initial_fields=params["initial_fields"])
        _merge_analysis_info(self.stats, res.info)
        sinks = list(params["dep_sinks"]) + [(dname, tfile, s, _t(dep_fn)) for s in res.sinks]
        self_fields = res.state_fields.get("self", {}) if callable_class else {}
        if callable_class:
            val = res.return_val if call_m is not None else SAFE
            fields = self_fields
        else:
            val = res.return_val
            fields = {}
        kind = _classify_dependency(dname, security, val, fields, callable_class)
        return {"name": dname, "resolved": True, "kind": kind, "val": val, "fields": fields,
                "sinks": sinks, "params": params["deps"]}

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
                deps = _dep_list(f, _kwarg(n, "dependencies")) if method == "include_router" else []
                # deps are declared HERE (the file with the include call), not in the child's file
                out.setdefault(child, []).append(
                    (parent, self.string(rel, _kwarg(n, key)) or "",
                     method == "register_blueprint" and _kwarg(n, key) is not None, [(rel, d) for d in deps]))
        return out

    def full_prefixes(self, obj: tuple[str, str], mounts: dict, depth: int = 0) -> list[str]:
        """Every URL prefix the object is reachable under."""
        own = self.files[obj[0]].objs[obj[1]][1]
        if obj not in mounts or depth > 8:
            return [own]
        out: list[str] = []
        for parent, prefix, replaces, _deps in mounts[obj]:
            ups = self.full_prefixes(parent, mounts, depth + 1) if parent is not None else [""]
            out += [_join(up, prefix) if replaces else _join(up, prefix, own) for up in ups]
        return list(dict.fromkeys(out))

    def obj_dependencies(self, obj: tuple[str, str] | None, mounts: dict, depth: int = 0) -> list[tuple[str, Node]]:
        """Every app/router-level dependency of an object over all its mounts, each with the file
        that declares it. Prefer `prefixed_dependencies`, which keeps each mount's own chain."""
        out: list[tuple[str, Node]] = []
        for _prefix, deps in self.prefixed_dependencies(obj, mounts, depth):
            out += [d for d in deps if d not in out]
        return out

    def prefixed_dependencies(self, obj: tuple[str, str] | None, mounts: dict,
                              depth: int = 0) -> list[tuple[str, list[tuple[str, Node]]]]:
        """[(full prefix, [(declaring file, dependency node)])]: the prefix and the dependency chain
        come from the SAME traversal, so a dependency added by one mount (`include_router(r,
        prefix='/a', dependencies=[...])`) applies only under that mount's prefix. Router
        constructor dependencies apply to every mount."""
        if obj is None or depth > 8:
            return [("", [])]
        f = self.files[obj[0]]
        info = f.objs.get(obj[1])
        own = info[1] if info is not None else ""
        own_deps = [(obj[0], d) for d in info[2]] if info is not None and len(info) > 2 else []
        if obj not in mounts:
            return [(own, own_deps)]
        merged: dict[str, list] = {}
        for parent, prefix, replaces, mdeps in mounts[obj]:
            ups = self.prefixed_dependencies(parent, mounts, depth + 1) if parent is not None else [("", [])]
            for up, up_deps in ups:
                full = _join(up, prefix) if replaces else _join(up, prefix, own)
                chain = merged.setdefault(full, [])
                for d in own_deps + list(mdeps) + up_deps:
                    if d not in chain:
                        chain.append(d)
        return list(merged.items())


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
    view = _flask_view_args(path) if framework in {"flask", "blueprint", "django"} else {}
    for name, typ, default, node in _params(fn):
        if name in {"self", "cls"}:
            if framework == "django" and name == "self":
                req_objs.add("self.request")  # a class-based view: Django sets self.request
            continue
        if framework == "django":
            short = typ.split(".")[-1] if typ else None
            if name in {"request", "req"} or short in {"HttpRequest", "Request", "WSGIRequest"}:
                req_objs.add(name)
            elif name in view and not view[name]:
                tainted[name] = f"<{name}> path argument ({rel}:{_line(node)})"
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


def _classify_dependency(name: str, security: bool, val: Val, fields: dict, callable_class: bool) -> str:
    """Semantic kind of a dependency result (brief §4.1): request-derived value, authenticated
    principal, authorization decision, database/session/service object, or unknown."""
    if val.tainted or any(v.tainted for v in (fields or {}).values()):
        return "request_derived"
    lname = name.lower()
    if any(h in lname for h in AUTHZ_HINTS):
        return "authorization_decision"
    if security or any(h in lname for h in AUTH_PRINCIPAL_HINTS):
        return "authenticated_principal"
    if any(h in lname for h in DB_DEP_HINTS):
        return "database_session"
    if callable_class:
        return "service_object"
    return "unknown_dependency_result"


def _analyze_params_for_function(repo: _Repo, rel: str, fn: Node, framework: str, path: str,
                                 stack: frozenset = frozenset(), depth: int = 0) -> dict:
    """Classify a FastAPI/Flask handler's (or dependency function's) parameters: request input,
    framework objects, FastAPI Depends/Security metadata (resolved recursively), safe coercions.
    Returns initial_vals/initial_fields/req_objs/tainted (legacy traces)/deps/dep_sinks/sources."""
    f = repo.files[rel]
    out: dict = {"initial_vals": {}, "initial_fields": {}, "req_objs": set(), "tainted": {},
                 "deps": [], "dep_sinks": [], "sources": []}
    view = _flask_view_args(path) if framework in {"flask", "blueprint", "django"} else {}
    for spec in _py_param_specs(fn):
        name = spec["name"]
        if not isinstance(name, str):
            continue
        if name in {"self", "cls"}:
            if framework == "django" and name == "self":
                out["req_objs"].add("self.request")  # a class-based view: Django sets self.request
            continue
        if framework == "django":
            pnode, typ = spec.get("node"), spec.get("typ")
            short = _t(typ).split(".")[-1] if typ is not None else None
            if name in {"request", "req"} or short in {"HttpRequest", "Request", "WSGIRequest"}:
                out["req_objs"].add(name)
            elif name in view and not view[name]:
                line = _line(pnode) if pnode is not None else 0
                trace = f"<{name}> path argument ({rel}:{line})"
                out["tainted"][name] = trace
                out["initial_vals"][name] = bound_val(trace, rel, line, name)
                out["sources"].append((f"<{name}> path argument", line))
            continue
        default, typ, pnode = spec.get("default"), spec.get("typ"), spec.get("node")
        dep = _extract_dependency(f, default, typ)
        if dep is not None:
            dep_kind, target_node, _dep_call = dep
            security = dep_kind == "Security"
            if target_node is None:
                parts = _annotated_parts(f, typ)
                target_node = parts[0] if parts else _unwrap_type_node(typ)
            name_hint = _t(target_node) if target_node is not None else "unresolved"
            dinfo = repo.analyze_dependency(rel, target_node, name_hint, security=security,
                                            stack=stack, depth=depth)
            desc = {"parameter": name, "dependency": dinfo["name"], "kind": dinfo["kind"],
                    "resolved": dinfo["resolved"], "security": security}
            if dinfo.get("reason"):
                desc["reason"] = dinfo["reason"]
            if dinfo.get("params"):
                desc["dependencies"] = dinfo["params"]
            out["deps"].append(desc)
            out["dep_sinks"].extend(dinfo.get("sinks", []))
            val = dinfo["val"]
            if val.tainted or val.unknown:
                step = {"kind": "dependency",
                        "detail": f"{name} <- {dinfo['name']}() [{dinfo['kind']}]", "symbol": name,
                        "file": rel, "line": _line(pnode) if pnode is not None else 0, "confidence": "high"}
                val = Val(val.tainted, val.trace, merge_steps(val.steps, (step,)), val.unknown,
                          val.dynamic, val.numeric)
                out["initial_vals"][name] = val
                if val.tainted:
                    out["tainted"][name] = val.trace
                    out["sources"].append((val.trace or name, _line(pnode) if pnode is not None else 0))
                elif val.unknown:
                    out["sources"].append((f"{name} (dependency {dinfo['name']})",
                                           _line(pnode) if pnode is not None else 0))
            if dinfo.get("fields"):
                out["initial_fields"][name] = dinfo["fields"]
                if any(v.tainted or v.unknown for v in dinfo["fields"].values()):
                    out["sources"].append((f"{name} (dependency {dinfo['name']})",
                                           _line(pnode) if pnode is not None else 0))
            continue
        ctype = _canonical_type_name(f, typ)
        if ctype in NOT_INPUT_TYPES or ctype in {"BackgroundTasks", "Response"}:
            if ctype in {"Request", "WebSocket", "HTTPConnection"}:
                out["req_objs"].add(name)
            continue
        if framework in {"flask", "blueprint"}:
            if name in view and not view[name]:
                trace = f"<{name}> path argument ({rel}:{_line(pnode) if pnode is not None else 0})"
                out["tainted"][name] = trace
                out["initial_vals"][name] = bound_val(trace, rel, _line(pnode) if pnode is not None else 0, name)
                out["sources"].append((f"<{name}> path argument", _line(pnode) if pnode is not None else 0))
            continue
        if ctype in SAFE_TYPES or ctype == "Literal" or (typ is not None and _t(typ).strip().startswith("Literal[")):
            continue
        # FastAPI: Body/Query/Path/Header/Cookie/Form/File params, Pydantic models and untyped
        # params are request input (type/field validation is not universal sanitization).
        trace = f"{name}{': ' + _t(typ) if typ is not None else ''} parameter ({rel}:{_line(pnode) if pnode is not None else 0})"
        out["tainted"][name] = trace
        out["initial_vals"][name] = bound_val(trace, rel, _line(pnode) if pnode is not None else 0, name)
        out["sources"].append((trace, _line(pnode) if pnode is not None else 0))
    return out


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
            for p in REQUEST_INPUT:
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
    state_fields: dict = field(default_factory=dict)  # base name -> property -> Val (e.g. self.x)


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
        self._active_nonlocals: set[str] = set()  # nonlocal/global declarations of the nested fn being analysed
        self._active_globals: set[str] = set()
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
        # Flask `request` provenance: module aliases/import aliases + function-local aliases;
        # parameters and local reassignments shadow the imported request object.
        file_obj = repo.files.get(rel) if repo is not None else None
        self.flask_request_names: set[str] = set(getattr(file_obj, "flask_request_names", ()))
        self.flask_module_names: set[str] = set(getattr(file_obj, "flask_module_names", ()))
        for pname in _all_param_names(fn):
            self.flask_request_names.discard(pname)
        for n in _body_walk(fn):
            if n is fn:
                continue
            if n.type in {"import_statement", "import_from_statement", "assignment"}:
                _update_flask_provenance(n, self.flask_request_names, self.flask_module_names)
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

    def _flask_input(self, node: Node | None) -> str | None:
        """Canonical `request.<attr>...` text when `node` reads a Flask request input through a
        provenance-resolved request alias (`request`, `req`, `fl.request`, ...), else None."""
        if node is None:
            return None
        text = _t(node)
        for alias in self.flask_request_names:
            for attr in FLASK_INPUT_ATTRS:
                prefix = f"{alias}.{attr}"
                if text == prefix or text.startswith((prefix + ".", prefix + "(", prefix + "[")):
                    return "request" + text[len(alias):]
        for mod in self.flask_module_names:
            base = f"{mod}.request"
            for attr in FLASK_INPUT_ATTRS:
                prefix = f"{base}.{attr}"
                if text == prefix or text.startswith((prefix + ".", prefix + "(", prefix + "[")):
                    return "request" + text[len(base):]
        return None

    def _resolve_sym(self, name: str, scope: _PyScope | None = None) -> tuple | None:
        if name in self.globals or name in self._active_globals:
            return ("global", name)
        if name in self.nonlocals or name in self._active_nonlocals:
            return self.fn_scope.resolve(name) or self.fn_scope.declare(name)
        if scope is not None and scope is not self.fn_scope:
            sym = scope.resolve(name)
            if sym is not None:
                return sym
        return self.fn_scope.resolve(name)

    def _declare(self, name: str, scope: _PyScope | None = None) -> tuple:
        if name in self.globals or name in self._active_globals:
            self.state.sym_names.setdefault(("global", name), name)
            return ("global", name)
        if name in self.nonlocals or name in self._active_nonlocals:
            return self.fn_scope.resolve(name) or self.fn_scope.declare(name)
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
        if self._flask_input(n) is not None:
            self.sources_seen.append((text, _line(n)))
            v = source_val(text, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        base_id = _py_base_ident(n)
        if (base_id is not None and base_id in self.req_objs) or any("." in r and (text == r or text.startswith((r + ".", r + "[", r + "("))) for r in self.req_objs):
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
        if self._flask_input(n) is not None:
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
            v = combine([lv, rv], self.file, _line(n),
                        detail="numeric arithmetic" if numeric else
                        ("string concatenation" if op_text == "+" else "string formatting"),
                        dynamic=not numeric, numeric=numeric)
        elif op_text in {"-", "*", "/", "//", "**"}:
            numeric = lv.numeric and rv.numeric
            v = combine([lv, rv], self.file, _line(n), detail=f"arithmetic `{op_text}`",
                        dynamic=False, numeric=numeric)
        else:
            v = combine([lv, rv], self.file, _line(n), detail=f"operator `{op_text}`", dynamic=False)
        self.arg_vals[n.id] = v
        return v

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
            if self._flask_input(fn) is not None or (base_id is not None and base_id in self.req_objs):
                self.sources_seen.append((fn_text, _line(n)))
                arg_vals = []
                for a in arg_nodes:
                    v = self.eval(a, scope)
                    self.arg_vals[a.id] = v
                    arg_vals.append(v)
                cls = _classify(n, self.repo, self.rel, self.fn)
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
            elif a.type == "dictionary_splat":
                nm = "**"
                val_node = a.named_children[0] if a.named_children else a
            elif a.type in {"list_splat", "starred_expression"}:
                nm = "*"
                val_node = a.named_children[0] if a.named_children else a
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
        cls = _classify(n, self.repo, self.rel, self.fn)
        if cls:
            self._record_sink(n, cls, arg_nodes)
        base = combine([*arg_vals, *([fn_obj_val] if fn_obj_val.tainted else [])], self.file, _line(n),
                       detail=f"call {fn_text[:40]}" if arg_vals else "", dynamic=any(v.dynamic for v in arg_vals))
        if fn is not None and fn.type == "attribute" \
                and _t(fn.child_by_field_name("attribute") or fn).endswith("format"):
            # str.format builds a new string: a propagation (dynamic) step, not itself a vuln
            base = Val(base.tainted, base.trace, base.steps, base.unknown, dynamic=True, numeric=False)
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
        locals_, nglob, nnonloc = _py_collect_locals(fn_node)
        for name in locals_:
            if name not in nnonloc and name not in nglob:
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
        saved_nonloc, saved_glob = self._active_nonlocals, self._active_globals
        self._active_nonlocals, self._active_globals = nnonloc, nglob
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
            self._active_nonlocals, self._active_globals = saved_nonloc, saved_glob
            self.exit_kind = saved_exit
            self.active_nested.discard(fn_node.id)

    def _record_sink(self, call: Node, cls: tuple, _arg_nodes: list[Node]) -> None:
        from .mapper import Sink
        kind, label, payload_node, conf, rule = cls
        vals = []
        if payload_node is not None:
            v = self.arg_vals.get(payload_node.id)
            if v is None:
                # payload is nested (e.g. the first element of a command list): use the enclosing
                # evaluated expression, else the evaluated children
                cur = payload_node.parent
                while cur is not None and v is None:
                    v = self.arg_vals.get(cur.id)
                    cur = cur.parent
            if v is None:
                child_vals = [self.arg_vals[c.id] for c in _walk(payload_node) if c.id in self.arg_vals]
                v = combine(child_vals, self.file, _line(call), dynamic=any(x.dynamic for x in child_vals)) \
                    if child_vals else SAFE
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
        if name == "**":
            if fmap:
                for k, fv in fmap.items():
                    spec_k = by_name.get(k)
                    if spec_k is not None and isinstance(spec_k["name"], str):
                        pname = spec_k["name"]
                        vals[pname] = _binding_val(fv, pname, call_file, call_line)
                    elif kwargs is not None:
                        nm = kwargs["name"]
                        vals[nm] = join(vals.get(nm, SAFE), _binding_val(fv, nm, call_file, call_line))
            elif kwargs is not None:
                nm = kwargs["name"]
                vals[nm] = join(vals.get(nm, SAFE), _binding_val(val, nm, call_file, call_line))
            continue
        if name == "*":
            if varargs is not None:
                nm = varargs["name"]
                vals[nm] = join(vals.get(nm, SAFE), _binding_val(val, nm, call_file, call_line))
            continue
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
    state_fields: dict[str, dict[str, Val]] = {}
    for (sym, prop), val in analyzer.state.fields.items():
        base = analyzer.state.sym_names.get(sym)
        if base:
            state_fields.setdefault(base, {})[prop] = val
    return _PyResult(flat, sinks, analyzer.return_val, analyzer.call_sites, analyzer.call_fields,
                     analyzer.object_fields, list(analyzer.sources_seen), info, state_fields)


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
    # a handle opened inline: `sqlite3.connect(...).execute(...)`, `psycopg2.connect(...).cursor().execute(...)`
    known = repo.db_vars.get(rel, set())
    cur = base
    while cur is not None and cur.type == "call":
        if _py_call_is_db(cur, repo.files[rel], known):
            return True, "high", "receiver is a handle opened from a database package"
        fn = cur.child_by_field_name("function")
        cur = fn.child_by_field_name("object") if fn is not None and fn.type == "attribute" else None
    root = _py_base_ident(base)
    if root and root in known:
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


def _canonical_call_name(repo: "_Repo | None", rel: str, fn: Node) -> str:
    """Call target with import aliases resolved (`import subprocess as sp; sp.run` ->
    `subprocess.run`, `from flask import send_file as sf` -> `flask.send_file`)."""
    if repo is not None and rel in repo.files:
        mod, real = _origin(repo.files[rel], fn)
        if mod and real:
            return f"{mod}.{real}"
    return _t(fn)


SSRF_PY_MODULES = ("requests", "httpx", "urllib", "urllib2", "urllib3", "aiohttp")
SSRF_PY_METHODS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}
SSRF_PY_CLIENTS = ("requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient",
                   "aiohttp.ClientSession")
DESER_PY_CALLS = {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads", "cPickle.load",
                  "cPickle.loads", "dill.load", "dill.loads", "marshal.loads", "jsonpickle.decode",
                  "yaml.unsafe_load", "yaml.full_load", "yaml.load"}
SSTI_PY_CALLS = {"flask.render_template_string", "jinja2.Template", "jinja2.Environment.from_string",
                 "jinja2.environment.Template", "mako.template.Template"}
XSS_PY_CALLS = {"flask.Markup", "markupsafe.Markup", "flask.make_response",
                "fastapi.responses.HTMLResponse", "starlette.responses.HTMLResponse"}
REDIRECT_PY_CALLS = {"flask.redirect", "fastapi.responses.RedirectResponse",
                     "starlette.responses.RedirectResponse", "werkzeug.utils.redirect"}


def _py_ssrf_receiver(fn: Node, repo: "_Repo | None", rel: str, enclosing_fn: Node | None) -> bool:
    """Is this call an HTTP client request (requests/httpx/urllib/urllib3/aiohttp, module function
    or a Client/Session variable constructed from one of those packages)?"""
    text = _t(fn)
    if any(text == f"{m}.{meth}" for m in SSRF_PY_MODULES for meth in SSRF_PY_METHODS):
        return True
    if text in {"urllib.request.urlopen", "urllib2.urlopen"} or text.endswith(".urlopen"):
        return True
    if fn.type == "attribute":
        attr = _t(fn.child_by_field_name("attribute"))
        base = fn.child_by_field_name("object")
        if attr not in SSRF_PY_METHODS or base is None:
            return False
        if base.type == "call":
            return any(client in _t(base) for client in SSRF_PY_CLIENTS)
        if base.type == "identifier" and repo is not None and rel in repo.files:
            name = _t(base)
            scopes = [enclosing_fn] if enclosing_fn is not None else []
            scopes.append(repo.files[rel].root)
            for scope in scopes:
                if scope is None:
                    continue
                for n in _walk(scope):
                    if n.type == "assignment":
                        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                        if left is not None and left.type == "identifier" and _t(left) == name \
                                and right is not None and any(c in _t(right) for c in SSRF_PY_CLIENTS):
                            return True
                    elif n.type == "as_pattern" and n.named_children:
                        # `with httpx.Client() as client:` / `async with aiohttp.ClientSession() as s:`
                        value, target = n.named_children[0], n.named_children[-1]
                        if _t(target).strip() == name and any(c in _t(value) for c in SSRF_PY_CLIENTS):
                            return True
    return False


# QuerySet.extra(select, where, params, tables, order_by, select_params): the raw SQL arguments, by
# position and keyword. `params` and `select_params` are bound values, never raw SQL.
EXTRA_SQL_ARGS = (("select", 0), ("where", 1), ("tables", 3), ("order_by", 4))


def _extra_sql_args(call: Node) -> list[Node]:
    out = []
    for kw, i in EXTRA_SQL_ARGS:
        node = _kwarg(call, kw) or _pos(call, i)
        if node is not None:
            out.append(node)
    return out


def _classify(call: Node, repo: "_Repo | None" = None, rel: str = "",
              enclosing_fn: Node | None = None) -> tuple[str, str, Node | None, str, str] | None:
    """(kind, label, payload argument, sink_confidence, rule) or None. `.text()` and SQL method
    names are gated by receiver provenance (brief §6.1): `response.text()` is not SQL;
    `sqlalchemy.text(...)` and `cursor.execute(...)` are. Shell semantics (brief §4.6): an
    argument vector without shell=True is not shell injection; a string command with shell
    disabled is not passed through a shell; subprocess with shell=True is."""
    fn = call.child_by_field_name("function")
    if fn is None:
        return None
    name = _t(fn)
    first = _pos(call, 0)
    canon = _canonical_call_name(repo, rel, fn)
    if canon in SHELL_CALLS:
        if canon.startswith("subprocess."):
            shell_node = _kwarg(call, "shell")
            shell_on = shell_node is not None and _t(shell_node).strip() == "True"
            if first is not None and first.type in {"list", "tuple"}:
                if not shell_on:
                    return None  # argument vector with shell disabled: not shell injection
                elem = first.named_children[0] if first.named_children else first
                return "shell", name, elem, "high", f"`{canon}` with shell=True and a command list"
            if not shell_on:
                return None  # string command with shell disabled is exec'd directly, not via a shell
            return "shell", name, first, "high", f"`{canon}` with shell=True"
        return "shell", name, first, "high", f"command execution API `{canon}`"
    if canon in {"eval", "exec"} or name in {"eval", "exec"}:
        return "eval", name, first, "high", "dynamic code evaluation"
    if canon in PATH_CALLS or canon.split(".")[-1] in {"FileResponse", "send_file"}:
        return "path", name, first or _kwarg(call, "path"), "medium", f"filesystem/path API `{canon}`"
    # ---- Task 12 families ----
    if _py_ssrf_receiver(fn, repo, rel, enclosing_fn):
        return "ssrf", name, first or _kwarg(call, "url"), "high", f"HTTP client request `{canon}`"
    if canon in REDIRECT_PY_CALLS:
        return "open_redirect", name, first or _kwarg(call, "location") or _kwarg(call, "url"), "high", \
            f"redirect via `{canon}`"
    if canon in XSS_PY_CALLS:
        return "xss", name, first, "high", f"raw HTML response via `{canon}`"
    if canon.split(".")[-1] == "Response" and canon.startswith(("fastapi", "starlette")):
        mt = _kwarg(call, "media_type")
        if mt is not None and "html" in _t(mt).lower():
            return "xss", name, first, "high", f"`{canon}` with a text/html media type"
    if canon in SSTI_PY_CALLS or (fn.type == "attribute"
                                  and _t(fn.child_by_field_name("attribute")) == "from_string"
                                  and "Environment" in _t(fn.child_by_field_name("object"))):
        return "ssti", name, first, "high", f"template source compiled from request input via `{canon}`"
    if canon in DESER_PY_CALLS:
        if canon == "yaml.load":
            loader = _kwarg(call, "Loader")
            if loader is not None and any(s in _t(loader) for s in ("Safe", "Base")):
                return None  # explicit safe loader
        return "deserialization", name, first, "high", f"unsafe deserialization via `{canon}`"
    if name.split(".")[-1] == "RawSQL" and first is not None:
        return "sql", "RawSQL", first, "medium", "Django RawSQL() expression is raw SQL text"
    if _py_is_sqlalchemy_text(fn, repo, rel) and first is not None:
        return "sql", name, first, "high", "sqlalchemy.text() constructs SQL query text"
    if fn.type == "attribute" and _t(fn.child_by_field_name("attribute")) in SQL_METHODS:
        attr = _t(fn.child_by_field_name("attribute"))
        base = fn.child_by_field_name("object")
        label = name if len(name) < 40 else attr
        if attr == "extra":
            # QuerySet.extra(select, where, params, tables, order_by, select_params): the raw SQL
            # arguments by position and keyword; `params`/`select_params` are bound values
            base_text = _t(base) if base is not None else ""
            if "objects" not in base_text:
                return None
            args = _extra_sql_args(call)
            payload = next((a for a in args if a.type not in {"string", "list", "dictionary"} or
                            any(c.type != "string" for c in a.named_children)), args[0] if args else None)
            if payload is None:
                return None
            return "sql", label, payload, "medium", "Django QuerySet.extra() splices raw SQL"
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


def _route_methods(repo: _Repo, rel: str, call: Node, default=("GET",)) -> list[str]:
    node = _kwarg(call, "methods")
    if node is None:
        return list(default)
    vals: list[str] = []
    if node.type in {"list", "tuple", "set"}:
        for m in node.named_children:
            s = repo.string(rel, m) or _str(m)
            if s:
                vals.append(s.upper())
    else:
        s = repo.string(rel, node) or _str(node)
        if s:
            vals.append(s.upper())
    return vals or list(default)


def _resolve_view_func(repo: _Repo, rel: str, node: Node | None) -> tuple[str, Node, str] | None:
    """(file, function/lambda node, label) for an endpoint/view expression."""
    if node is None:
        return None
    if node.type == "lambda":
        return rel, node, "<lambda>"
    if node.type in {"identifier", "attribute"}:
        hit = repo.resolve_symbol(rel, node)
        if hit is not None and hit[1].type in {"function_definition", "lambda"}:
            return hit
    return None


def _resolve_class(repo: _Repo, rel: str, node: Node | None) -> tuple[str, Node, str] | None:
    node = _unwrap_type_node(node)
    if node is None:
        return None
    if node.type == "call":
        node = node.child_by_field_name("function")
    if node is None:
        return None
    hit = repo.resolve_symbol(rel, node)
    if hit is not None and hit[1].type == "class_definition":
        return hit
    f = repo.files[rel]
    if node.type == "identifier":
        name = _t(node)
        if name in f.classes:
            return rel, f.classes[name], name
        if name in f.from_names:
            mod, real = f.from_names[name]
            target = repo.module_file(mod)
            if target and real in repo.files[target].classes:
                return target, repo.files[target].classes[real], name
    return None


def _flask_class_view(repo: _Repo, rel: str, node: Node | None, depth: int = 0) -> tuple[str, Node, str] | None:
    """Resolve `MyView.as_view('name')` (directly or through an assignment alias) to its class."""
    if node is None or depth > 4:
        return None
    if node.type == "call":
        fn = node.child_by_field_name("function")
        if fn is not None and fn.type == "attribute" \
                and _t(fn.child_by_field_name("attribute")) == "as_view":
            return _resolve_class(repo, rel, fn.child_by_field_name("object"))
        return None
    if node.type == "identifier":
        name = _t(node)
        for n in _walk(repo.files[rel].root):
            if n.type == "assignment":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and left.type == "identifier" and _t(left) == name and right is not None:
                    hit = _flask_class_view(repo, rel, right, depth + 1)
                    if hit is not None:
                        return hit
    return None


def _class_view_methods(cls: Node) -> list[tuple[str, Node]]:
    body = cls.child_by_field_name("body")
    out: list[tuple[str, Node]] = []
    for c in (body.named_children if body is not None else []):
        fn = c
        if c.type == "decorated_definition":
            fn = c.child_by_field_name("definition")
        if fn is None or fn.type != "function_definition":
            continue
        nm = fn.child_by_field_name("name")
        if nm is not None and _t(nm) in ROUTE_METHODS:
            out.append((_t(nm).upper(), fn))
    return out


# ---------- Django URLconf ----------

def _django_patterns(f: _File) -> list[Node]:
    """The pattern calls listed in `urlpatterns = [...]` and `urlpatterns += [...]`."""
    out: list[Node] = []

    def add(n: Node | None) -> None:
        if n is None:
            return
        if n.type == "list":
            out.extend(n.named_children)
        elif n.type == "binary_operator":
            add(n.child_by_field_name("left"))
            add(n.child_by_field_name("right"))
        elif n.type == "parenthesized_expression" and n.named_children:
            add(n.named_children[0])

    for n in _walk(f.root):
        if n.type in {"assignment", "augmented_assignment"}:
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is not None and _t(left) == "urlpatterns":
                add(right)
    return [c for c in out if c.type == "call"]


def _django_module(repo: _Repo, rel: str, name: str) -> str | None:
    """File of a module a urlconf names: `app.views` (dotted) or an imported local name (`views`)."""
    f = repo.files[rel]
    dotted = f.modules.get(name, name)
    if name in f.from_names and name not in f.modules:
        mod, real = f.from_names[name]
        dotted = f"{mod}.{real}" if mod else real
    if dotted.startswith("."):
        dotted = f._absolute(dotted)
    return repo.module_file(dotted)


def _class_methods(cls: Node) -> dict[str, Node]:
    body = cls.child_by_field_name("body")
    out: dict[str, Node] = {}
    for c in (body.named_children if body is not None else []):
        if c.type == "decorated_definition":  # `@method_decorator(csrf_exempt) def get(...)`
            c = c.child_by_field_name("definition") or c
        if c.type == "function_definition" and c.child_by_field_name("name") is not None:
            out[_t(c.child_by_field_name("name"))] = c
    return out


def _django_class(repo: _Repo, rel: str, ref: Node | None) -> tuple[str, Node] | None:
    f = repo.files[rel]
    if ref is None:
        return None
    if ref.type == "identifier":
        if _t(ref) in f.classes:
            return rel, f.classes[_t(ref)]
        if _t(ref) in f.from_names:
            mod, real = f.from_names[_t(ref)]
            target = repo.module_file(mod)
            if target and real in repo.files[target].classes:
                return target, repo.files[target].classes[real]
    elif ref.type == "attribute":
        base, attr = ref.child_by_field_name("object"), _t(ref.child_by_field_name("attribute"))
        if base is not None and base.type == "identifier":
            target = _django_module(repo, rel, _t(base))
            if target and attr in repo.files[target].classes:
                return target, repo.files[target].classes[attr]
    return None


def _django_methods(fn: Node) -> list[str]:
    """HTTP methods a view function declares: `@api_view(['GET'])`, `@require_POST`, else ANY."""
    parent = fn.parent
    if parent is None or parent.type != "decorated_definition":
        return ["ANY"]
    for d in parent.children:
        if d.type != "decorator" or not d.named_children:
            continue
        e = d.named_children[0]
        name = _t(e.child_by_field_name("function") if e.type == "call" else e).split(".")[-1]
        if name == "require_GET":
            return ["GET"]
        if name == "require_POST":
            return ["POST"]
        if name == "require_safe":
            return ["GET", "HEAD"]
        if name in {"require_http_methods", "api_view"} and e.type == "call":
            lst = _pos(e, 0)
            if lst is not None and lst.type == "list":
                found = [_str(m).upper() for m in lst.named_children if _str(m)]
                if found:
                    return found
    return ["ANY"]


def _django_view_funcs(repo: _Repo, rel: str, expr: Node) -> list[tuple[str, Node, str]]:
    """[(handler file, handler function, method)] for a URLconf view: function view, `Class.as_view()`
    with or without a method map, or a DRF viewset method."""
    f = repo.files[rel]
    if expr.type == "call":
        fn = expr.child_by_field_name("function")
        if fn is None or fn.type != "attribute" or _t(fn.child_by_field_name("attribute")) != "as_view":
            return []
        cls = _django_class(repo, rel, fn.child_by_field_name("object"))
        if cls is None:
            return []
        crel, cnode = cls
        methods = _class_methods(cnode)
        mapping = _pos(expr, 0)
        out: list[tuple[str, Node, str]] = []
        if mapping is not None and mapping.type == "dictionary":
            for p in mapping.named_children:
                if p.type != "pair":
                    continue
                verb, mname = _str(p.child_by_field_name("key")), _str(p.child_by_field_name("value"))
                if verb and mname and mname in methods:
                    out.append((crel, methods[mname], verb.upper()))
            return out
        return [(crel, m, verb.upper()) for verb, m in methods.items() if verb in DJANGO_METHODS]
    if expr.type == "attribute":
        base, attr = expr.child_by_field_name("object"), _t(expr.child_by_field_name("attribute"))
        if base is not None and base.type == "identifier":
            target = _django_module(repo, rel, _t(base))
            if target and attr in repo.files[target].funcs:
                fn = repo.files[target].funcs[attr]
                return [(target, fn, m) for m in _django_methods(fn)]
        return []
    if expr.type == "identifier":
        name = _t(expr)
        if name in f.funcs:
            return [(rel, f.funcs[name], m) for m in _django_methods(f.funcs[name])]
        if name in f.from_names:
            mod, real = f.from_names[name]
            target = repo.module_file(mod)
            if target and real in repo.files[target].funcs:
                fn = repo.files[target].funcs[real]
                return [(target, fn, m) for m in _django_methods(fn)]
    return []


def _django_router_routes(repo: _Repo, rel: str, var: str) -> list[tuple[str, Node, str, str]]:
    """[(handler file, method function, pattern, method)] for `router.register(prefix, ViewSet)`."""
    out: list[tuple[str, Node, str, str]] = []
    f = repo.files[rel]
    if var not in _django_router_vars(f) and var in f.from_names:
        # `router` was imported: the register calls live in the module that defines it, under the
        # name it has there (`from app.routes import router as api_router`)
        mod, real = f.from_names[var]
        if mod.startswith("."):
            mod = f._absolute(mod)
        target = repo.module_file(mod)
        if target:
            rel, var = target, real
    for n in _walk(repo.files[rel].root):
        if n.type != "call":
            continue
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "attribute" or _t(fn.child_by_field_name("object")) != var \
                or _t(fn.child_by_field_name("attribute")) != "register":
            continue
        prefix, vs = _str(_pos(n, 0)), _pos(n, 1)
        cls = _django_class(repo, rel, vs) if vs is not None else None
        if prefix is None or cls is None:
            continue
        crel, cnode = cls
        methods = _class_methods(cnode)
        for action, (verb, suffix) in VIEWSET_ACTIONS.items():
            if action in methods:
                pattern = prefix.strip("/") + ("/" + suffix.lstrip("/") if suffix else "") + "/"
                out.append((crel, methods[action], pattern, verb))
    return out


def _django_router_vars(f: _File) -> set[str]:
    """Variables created as `DefaultRouter()` / `SimpleRouter()` in this file."""
    out: set[str] = set()
    for n in _walk(f.root):
        if n.type == "assignment":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None and right.type == "call":
                ctor = _t(right.child_by_field_name("function")).split(".")[-1]
                if ctor in {"DefaultRouter", "SimpleRouter"}:
                    out.add(_t(left))
    return out


def _django_included(repo: _Repo, patterns_files: list[str]) -> set[str]:
    """URLconf modules that another URLconf includes, so they are not also treated as roots."""
    out: set[str] = set()
    for rel in patterns_files:
        for call in _django_patterns(repo.files[rel]):
            view = _pos(call, 1)
            if view is None or view.type != "call" \
                    or _t(view.child_by_field_name("function")).split(".")[-1] != "include":
                continue
            inc = _pos(view, 0)
            mod = repo.string(rel, inc)
            if mod is None and inc is not None and inc.type == "tuple" and inc.named_children:
                mod = repo.string(rel, inc.named_children[0])
            target = repo.module_file(mod) if mod else None
            if target and target != rel:
                out.add(target)
    return out


def _pattern_join(prefix: str, route: str) -> str:
    """Raw Django patterns joined as Django does (plain concatenation, one `/` between)."""
    if not prefix:
        return route
    return prefix if not route else prefix.rstrip("/") + "/" + route.lstrip("/")


def _regex_route(route: str) -> str:
    """`^run/(?P<cmd>[^/]+)/$` -> `run/<cmd>/`: the trailing slash stays, Django requires it."""
    r = route.strip("^$").replace(r"\/", "/")
    return URL_ROUTE_RE.sub(lambda m: f"<{m.group(1)}>", r).lstrip("/")


def _django_routes(repo: _Repo):
    """Yield (rel, fn, "django", pattern, full_path, methods) for every Django URLconf route,
    following `include(...)` prefixes and DRF `router.register(...)` viewsets."""
    patterns_files = [rel for rel, f in repo.files.items() if _django_patterns(f)]
    included: set[str] = set()

    def walk(rel: str, prefix: str, slash: bool, seen: frozenset):
        """`prefix`: the raw Django pattern of the includes so far (`tenant/<slug:t>/`); `slash`:
        whether the include boundary ends in `/`, which an empty child route (`path('', v)`) keeps."""
        for call in _django_patterns(repo.files[rel]):
            name = _t(call.child_by_field_name("function")).split(".")[-1]
            if name not in {"path", "re_path", "url"}:
                continue
            route = repo.string(rel, _pos(call, 0))
            if route is None:
                route = "<dynamic>"
            if name in {"re_path", "url"}:
                route = _regex_route(route)
            view = _pos(call, 1)
            if view is None:
                continue
            pattern = _pattern_join(prefix, route)  # parent path parameters reach the view too
            ends = route.endswith("/") if route else slash
            if view.type == "call" and _t(view.child_by_field_name("function")).split(".")[-1] == "include":
                inc = _pos(view, 0)
                if inc is not None and inc.type == "attribute" \
                        and _t(inc.child_by_field_name("attribute")) == "urls":
                    base = inc.child_by_field_name("object")
                    if base is not None and base.type == "identifier":
                        # (router routes keep the trailing slash Django gives them: APPEND_SLASH
                        # redirects a request without it, and the probe does not follow redirects)
                        for crel, fn, rpattern, verb in _django_router_routes(repo, rel, _t(base)):
                            yield (crel, fn, "django", _pattern_join(pattern, rpattern),
                                   _join(pattern, rpattern) + "/", [verb])
                    continue
                mod = repo.string(rel, inc)
                if mod is None and inc is not None and inc.type == "tuple" and inc.named_children:
                    mod = repo.string(rel, inc.named_children[0])
                target = repo.module_file(mod) if mod else None
                if target and target not in seen:
                    included.add(target)
                    yield from walk(target, pattern, ends, seen | {target})
                continue
            full = _join(pattern)
            if ends and full != "/" and not full.endswith("/"):
                full += "/"  # Django's APPEND_SLASH redirects the slash-less URL; the probe won't follow it
            for trel, fn, method in _django_view_funcs(repo, rel, view):
                yield trel, fn, "django", pattern, full, [method]

    roots = [rel for rel in patterns_files if rel not in _django_included(repo, patterns_files)] or patterns_files
    for rel in roots:
        yield from walk(rel, "", False, frozenset({rel}))


def _iter_routes(repo: _Repo):
    """Yield (rel, fn, kind, path, full_path, methods, route_deps, dynamic_path) for every route
    on a known app/router/blueprint: decorators (incl. WebSocket), `add_api_route`,
    `add_url_rule`, Flask `MethodView.as_view`, blueprints, app factories and include_router /
    register_blueprint prefixes and dependencies."""
    mounts = repo.mounts()
    for rel, f in repo.files.items():
        # --- decorator routes ---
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
                if obj is None or (verb not in ROUTE_METHODS and verb not in {"route", "websocket"}):
                    continue
                kind = repo.files[obj[0]].objs[obj[1]][0]
                path_node = _pos(call, 0) or _kwarg(call, "path")
                path_s = repo.string(rel, path_node) or _str(path_node)
                dynamic = path_s is None
                path = path_s or "<dynamic>"
                if verb == "route":
                    methods = _route_methods(repo, rel, call, ("GET",))
                elif verb == "websocket":
                    methods = ["WEBSOCKET"]
                else:
                    methods = [verb.upper()]
                route_own = [(rel, d) for d in _dep_list(f, _kwarg(call, "dependencies"))]
                for prefix, chain in repo.prefixed_dependencies(obj, mounts):
                    yield rel, fn, kind, path, _join(prefix, path), methods, route_own + chain, dynamic
        # --- explicit registrations: add_api_route / add_url_rule ---
        for n in _walk(f.root):
            if n.type != "call":
                continue
            fn_node = n.child_by_field_name("function")
            if fn_node is None or fn_node.type != "attribute":
                continue
            method = _t(fn_node.child_by_field_name("attribute"))
            if method not in {"add_api_route", "add_url_rule"}:
                continue
            obj = repo.obj(rel, fn_node.child_by_field_name("object"))
            if obj is None:
                continue
            kind = repo.files[obj[0]].objs[obj[1]][0]
            if method == "add_api_route" and kind not in {"fastapi", "router"}:
                continue
            if method == "add_url_rule" and kind not in {"flask", "blueprint"}:
                continue
            path_node = _pos(n, 0) or _kwarg(n, "path") or _kwarg(n, "rule")
            path_s = repo.string(rel, path_node) or _str(path_node)
            dynamic = path_s is None
            path = path_s or "<dynamic>"
            if method == "add_api_route":
                endpoint = _pos(n, 1) or _kwarg(n, "endpoint")
                resolved = _resolve_view_func(repo, rel, endpoint)
                if resolved is None:
                    continue
                hrel, hfn, _label = resolved
                methods = _route_methods(repo, rel, n, ("GET",))
                # dependencies are declared in the registration file, the endpoint may live elsewhere
                route_own = [(rel, d) for d in _dep_list(f, _kwarg(n, "dependencies"))]
                for prefix, chain in repo.prefixed_dependencies(obj, mounts):
                    yield hrel, hfn, kind, path, _join(prefix, path), methods, route_own + chain, dynamic
            else:  # add_url_rule
                view_node = _kwarg(n, "view_func") or _pos(n, 2)
                if view_node is None:
                    endpoint = _kwarg(n, "endpoint") or _pos(n, 1)
                    if endpoint is not None and endpoint.type == "identifier":
                        view_node = endpoint
                if view_node is None:
                    continue
                cls_hit = _flask_class_view(repo, rel, view_node)
                if cls_hit is not None:
                    crel, cls, _clabel = cls_hit
                    methods_req = _kwarg(n, "methods")
                    defined = _class_view_methods(cls)
                    if methods_req is not None:
                        wanted = _route_methods(repo, rel, n, ())
                        defined = [(m, fn) for m, fn in defined if m in wanted]
                    for m, mfn in defined:
                        for prefix in repo.full_prefixes(obj, mounts):
                            yield crel, mfn, kind, path, _join(prefix, path), [m], [], dynamic
                    continue
                resolved = _resolve_view_func(repo, rel, view_node)
                if resolved is None:
                    continue
                hrel, hfn, _label = resolved
                methods = _route_methods(repo, rel, n, ("GET",))
                for prefix in repo.full_prefixes(obj, mounts):
                    yield hrel, hfn, kind, path, _join(prefix, path), methods, [], dynamic
    # --- Django URLconf routes (no route-level dependencies; patterns are literal) ---
    for drel, dfn, dkind, dpattern, dfull, dmethods in _django_routes(repo):
        # an unresolved pattern stays marked dynamic, so the report does not claim high confidence
        yield drel, dfn, dkind, dpattern, dfull, dmethods, [], "<dynamic>" in dpattern


def map_python(sources: dict[str, bytes], stats: dict | None = None) -> list:
    from .mapper import Path_, Source
    stats = stats if stats is not None else {}
    repo = _Repo(sources)
    repo.stats = stats
    stats["nodes_visited"] = stats.get("nodes_visited", 0) + sum(
        sum(1 for _ in _walk(f.root)) for f in repo.files.values())
    paths: list = []
    for rel, fn, kind, path, full, methods, deps, dynamic in _iter_routes(repo):
        stats["routes"] = stats.get("routes", 0) + 1
        paths += _paths_for(repo, rel, fn, kind, path, full, methods, Path_, Source, stats, deps, dynamic)
    return paths


def python_routes(sources: dict[str, bytes]) -> list[PyRoute]:
    """Every route FastAPI/Flask registers (decorators, add_api_route, add_url_rule, class views),
    with its full path, for the exploit context."""
    repo = _Repo(sources)
    return [PyRoute(m, full, rel, _line(fn))
            for rel, fn, _k, _p, full, methods, _d, _dyn in _iter_routes(repo) for m in methods]


def _py_dimensions(sink, via: str, safe_fields: bool, dynamic_path: bool = False) -> dict:
    certainty = sink.taint_certainty or ("tainted" if sink.tainted else "untainted")
    mit = mitigation_confidence(sink.kind, sink.dynamic, sink.tainted, certainty, safe_fields)
    mitigations: list[dict] = []
    if mit == "high":
        mitigations.append({"kind": "query_parameterisation", "families": ["sql"], "confidence": "high",
                            "detail": "SQL query text resolves to a literal (no request input reaches it); any values are passed separately"})
    partial = bool(getattr(sink, "analysis_partial", False))
    return {
        "discovery_confidence": "low" if dynamic_path else "high",
        "flow_confidence": flow_confidence(sink.tainted, certainty, bool(via) or partial, not dynamic_path),
        "sink_confidence": sink.sink_confidence or "medium",
        "mitigation_confidence": mit,
        "mitigations": mitigations,
        "provenance": list(sink.provenance),
        "analysis_partial": partial,
        "partial_reasons": list(getattr(sink, "partial_reasons", []) or []),
    }


def _paths_for(repo: _Repo, rel: str, fn: Node, kind: str, path: str, full: str, methods: list[str],
               Path_, Source, stats: dict | None = None, route_deps: list | None = None,
               dynamic_path: bool = False) -> list:
    stats = stats if stats is not None else {}
    f = repo.files[rel]
    hparams = _analyze_params_for_function(repo, rel, fn, kind, path)
    hres = _analyze_full_py(fn, req_objs=hparams["req_objs"], where=rel, repo=repo, rel=rel,
                            initial_vals=hparams["initial_vals"], initial_fields=hparams["initial_fields"])
    _merge_analysis_info(stats, hres.info)
    stats["handlers_analysed"] = stats.get("handlers_analysed", 0) + 1
    seen_sources, sinks = hres.sources_seen, hres.sinks
    deps = list(hparams["deps"])
    dep_sinks = list(hparams["dep_sinks"])
    # route-level / app-level / router-level dependencies (no parameter binding, still analysed)
    for dep in route_deps or []:
        # (declaring file, Depends(...) node); a bare node is from the handler's own file
        dfile, dep_call = dep if isinstance(dep, tuple) else (rel, dep)
        dep_kind = _fastapi_dep_kind(repo.files.get(dfile, f), dep_call) or "Depends"
        args = dep_call.child_by_field_name("arguments")
        target = args.named_children[0] if args is not None and args.named_children else None
        name_hint = _t(target) if target is not None else "unresolved"
        dinfo = repo.analyze_dependency(dfile, target, name_hint, security=dep_kind == "Security")
        desc = {"parameter": None, "scope": "route", "dependency": dinfo["name"], "kind": dinfo["kind"],
                "resolved": dinfo["resolved"], "security": dep_kind == "Security"}
        if dinfo.get("reason"):
            desc["reason"] = dinfo["reason"]
        if not any(d.get("dependency") == desc["dependency"] and d.get("kind") == desc["kind"]
                   and d.get("parameter") == desc["parameter"] for d in deps):
            deps.append(desc)
        dep_sinks.extend(dinfo.get("sinks", []))
    # one path per dependency sink (the same dependency can be registered at several levels)
    uniq: dict = {}
    for lbl, sfile, s, src in dep_sinks:
        uniq.setdefault((sfile, s.kind, s.line, lbl), (lbl, sfile, s, src))
    dep_sinks = list(uniq.values())
    sources = [Source(label.split(" (")[0], _line(fn)) for label in hparams["tainted"].values()]
    known_sources = {s.expr for s in sources}
    for expr, line in hparams["sources"]:
        key = expr.split(" (")[0]
        if key not in known_sources:
            known_sources.add(key)
            sources.append(Source(key, line or _line(fn)))
    for name in sorted(hparams["req_objs"]):
        key = f"{name} (request)"
        if key not in known_sources:
            known_sources.add(key)
            sources.append(Source(key, _line(fn)))
    for expr, line in seen_sources:
        key = expr.split(" (")[0]
        if key not in known_sources:
            known_sources.add(key)
            sources.append(Source(key, line))
    if not sources and dep_sinks:
        for _lbl, _sf, s, _src in dep_sinks[:1]:
            sources.append(Source(s.trace.split(" (")[0] if s.trace else "dependency", s.line))
    if not sources:
        return []
    snippet = _t(fn)
    candidates = [("", rel, s, snippet) for s in sinks]
    for lbl, sfile, s, dep_src in dep_sinks:
        candidates.append((lbl, sfile, s, dep_src))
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
        # on a COPY: callee sinks come from the context cache and other routes reuse them
        reason = f"call chain truncated (MAX_HOPS={MAX_HOPS} / call budget); deeper calls were not analysed"
        marked = []
        for via, sfile, s, snip in candidates:
            s = copy.copy(s)
            s.partial_reasons = list(s.partial_reasons or [])  # the callee's own reasons are kept
            s.analysis_partial = True
            if reason not in s.partial_reasons:
                s.partial_reasons.append(reason)
            marked.append((via, sfile, s, snip))
        candidates = marked
    unres = ["dynamic route path (not a literal)"] if dynamic_path else []
    from .ir import fingerprint_path
    out = []
    for method in methods:
        for i, (via, sfile, s, snip) in enumerate(candidates):
            p = Path_(id=f"{method} {full}:{sfile}:{s.line}:{i}", file=rel, route=full, method=method,
                      handler_line=_line(fn), sources=sources, sink=s, route_file=rel, via=via,
                      snippet=snip, lang="python", unresolved=list(unres), dependencies=list(deps),
                      confidence="low" if dynamic_path else "high",
                      **_py_dimensions(s, via, False, dynamic_path))
            p.fingerprint = fingerprint_path(p.to_dict())
            out.append(p)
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
            elif res is not None:
                # never reached by the analyzer (an earlier return/raise, or a budget stop): not an
                # observed hop. A stopped analysis keeps the route partial instead of guessing.
                if (res.info or {}).get("partial"):
                    truncated = True
                continue
            else:
                vals, fields, reqs = _legacy_py_bind(hdef, c, {}, set(), file, hfile)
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
