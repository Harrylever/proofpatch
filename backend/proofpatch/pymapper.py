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
import re
from typing import NamedTuple

import tree_sitter_python as tspy
from tree_sitter import Language, Node, Parser

PY = Parser(Language(tspy.language()))
ROUTE_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}
SAFE_TYPES = {"int", "float", "bool", "UUID", "uuid.UUID", "date", "datetime", "Decimal", "EmailStr"}
NOT_INPUT_TYPES = {"Request", "Response", "BackgroundTasks", "WebSocket", "HTTPConnection"}
SAFE_CONVERTERS = {"int", "float", "uuid"}  # Flask <int:id>
FLASK_INPUT = ("request.args", "request.form", "request.values", "request.json", "request.get_json",
               "request.data", "request.cookies", "request.headers", "request.files")
# Django and DRF read the same request object through different attributes
DJANGO_INPUT = ("request.GET", "request.POST", "request.body", "request.headers", "request.COOKIES",
                "request.FILES", "request.META", "request.query_params", "request.data")
REQUEST_INPUT = FLASK_INPUT + DJANGO_INPUT
SHELL_CALLS = {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen",
               "subprocess.check_output", "subprocess.check_call", "commands.getoutput"}
PATH_CALLS = {"open", "FileResponse", "send_file", "os.remove", "os.unlink", "shutil.rmtree"}
SQL_METHODS = {"execute", "executescript", "executemany", "raw", "extra"}
DJANGO_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
VIEWSET_ACTIONS = {"list": ("GET", ""), "create": ("POST", ""), "retrieve": ("GET", "<pk>"),
                   "update": ("PUT", "<pk>"), "partial_update": ("PATCH", "<pk>"), "destroy": ("DELETE", "<pk>")}
URL_ROUTE_RE = re.compile(r"\(\?P<(\w+)>[^)]*\)")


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
                self.classes[_t(n.child_by_field_name("name"))] = n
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
        for root in ["", *self.roots]:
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
                if base.type == "attribute" and _t(base) in req_objs:  # `self.request.GET[...]`
                    return f"{text.split('(')[0]} ({where}:{_line(cur)})"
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


def _taint(fn: Node, tainted: dict[str, str], req_objs: set[str], where: str) -> dict[str, str]:
    out = dict(tainted)
    for _ in range(4):
        before = dict(out)
        for n in _walk(fn):
            if n.type != "assignment":
                continue
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            hit = _expr_taint(right, out, req_objs, where)
            if not hit or left is None:
                continue
            names = [left] if left.type == "identifier" else [c for c in _walk(left) if c.type == "identifier"]
            for nm in names:
                out.setdefault(_t(nm), f"{hit} -> {_t(nm)} ({where}:{_line(n)})")
        if out == before:
            break
    return out


# ---------- risky calls ----------

def _dynamic(n: Node | None, fn: Node, seen: set[str] | None = None) -> bool:
    """f-string with an interpolation, `+`/`%` building, `.format(...)`, or a name assigned one.
    `seen` stops alias cycles (`a = b`, `b = a`)."""
    if n is None:
        return False
    for c in _walk(n):
        if c.type == "interpolation":
            return True
        if c.type == "binary_operator" and any(ch.type in {"+", "%"} for ch in c.children):
            return True
        if c.type == "call" and _t(c.child_by_field_name("function")).endswith(".format"):
            return True
    if n.type == "identifier":
        seen = set() if seen is None else seen
        if _t(n) in seen:
            return False
        seen.add(_t(n))
        for a in _walk(fn):
            if a.type == "assignment" and _t(a.child_by_field_name("left")) == _t(n) and \
                    _dynamic(a.child_by_field_name("right"), fn, seen):
                return True
    return False


def _classify(call: Node) -> tuple[str, str, Node | None] | None:
    """(kind, label, the argument that forms the query/command/path)."""
    fn = call.child_by_field_name("function")
    if fn is None:
        return None
    name = _t(fn)
    first = _pos(call, 0)
    if name in SHELL_CALLS:
        if name.startswith("subprocess.") and first is not None and first.type == "list" \
                and _t(_kwarg(call, "shell") or call).strip() != "True":
            return None  # an argument list without shell=True is not a shell string
        return "shell", name, first
    if name in {"eval", "exec"}:
        return "eval", name, first
    if name in PATH_CALLS or name.split(".")[-1] in {"FileResponse", "send_file"}:
        return "path", name, first or _kwarg(call, "path")
    if name.split(".")[-1] == "text" and first is not None:
        return "sql", name, first
    if name.split(".")[-1] == "RawSQL" and first is not None:
        return "sql", "RawSQL", first
    if fn.type == "attribute" and _t(fn.child_by_field_name("attribute")) in SQL_METHODS:
        label = name if len(name) < 40 else _t(fn.child_by_field_name("attribute"))
        return "sql", label, first
    return None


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


def _sinks(fn: Node, rel: str, tainted: dict[str, str], req_objs: set[str]):
    from .mapper import Sink  # the same Sink the JS mapper uses
    out = []
    for n in _walk(fn):
        if n.type == "pair" and _str(n.child_by_field_name("key")) == "$where":
            val = n.child_by_field_name("value")
            hit = _expr_taint(val, tainted, req_objs, rel)
            out.append(Sink("nosql", "$where", _line(n), _dynamic(val, fn), rel, tainted=bool(hit), trace=hit or ""))
            continue
        if n.type != "call":
            continue
        cls = _classify(n)
        if not cls:
            continue
        kind, label, payload = cls
        if kind == "sql" and label.split(".")[-1] == "extra":
            args = _extra_sql_args(n)  # the first raw SQL argument that carries input, else any dynamic one
            payload = next((a for a in args if _expr_taint(a, tainted, req_objs, rel)), None) \
                or next((a for a in args if _dynamic(a, fn)), None)
        hit = _expr_taint(payload, tainted, req_objs, rel)
        dynamic = _dynamic(payload, fn) or (kind == "eval" and payload is not None and payload.type != "string")
        if not dynamic and not hit:
            continue  # a literal query with bound parameters, a fixed command or path: nothing to inject
        out.append(Sink(kind, label, _line(n), dynamic, rel, tainted=bool(hit), trace=hit or ""))
    return out


# ---------- routes and paths ----------

class PyRoute(NamedTuple):
    method: str
    full_path: str
    file: str
    line: int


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
    yield from _django_routes(repo)


def map_python(sources: dict[str, bytes]) -> list:
    from .mapper import Path_, Source
    repo = _Repo(sources)
    paths: list = []
    for rel, fn, kind, path, full, methods in _iter_routes(repo):
        paths += _paths_for(repo, rel, fn, kind, path, full, methods, Path_, Source)
    return paths


def python_routes(sources: dict[str, bytes]) -> list[PyRoute]:
    """Every route FastAPI/Flask decorators register, with its full path, for the exploit context."""
    repo = _Repo(sources)
    return [PyRoute(m, full, rel, _line(fn)) for rel, fn, _, _, full, methods in _iter_routes(repo) for m in methods]


def _paths_for(repo: _Repo, rel: str, fn: Node, kind: str, path: str, full: str, methods: list[str],
               Path_, Source) -> list:
    inputs, req_objs = _handler_inputs(fn, rel, kind, path)
    tainted = _taint(fn, inputs, req_objs, rel)
    sources = [Source(label.split(" (")[0], _line(fn)) for label in inputs.values()]
    if req_objs or any(_expr_taint(c, {}, set(), rel) for c in _walk(fn) if c.type in {"attribute", "call"}):
        sources += [Source(f"{name} (request)", _line(fn)) for name in sorted(req_objs)]
        if kind in {"flask", "blueprint"}:
            sources += [Source(p, _line(fn)) for p in FLASK_INPUT if p in _t(fn)]
        elif kind == "django":
            sources += [Source(p, _line(fn)) for p in DJANGO_INPUT if p in _t(fn)]
    if not sources:
        return []
    snippet = _t(fn)
    candidates = [("", rel, s, snippet) for s in _sinks(fn, rel, tainted, req_objs)]
    # one hop: a function in this file or an imported module (crud.find_items(q))
    for c in _walk(fn):
        if c.type != "call":
            continue
        callee = c.child_by_field_name("function")
        hop = repo.func(rel, callee) if callee is not None else None
        if hop is None or hop[1] is fn:
            continue
        hfile, hdef, label = hop
        initial: dict[str, str] = {}
        hop_reqs: set[str] = set()
        params = [p[0] for p in _params(hdef) if p[0] not in {"self", "cls"}]
        args = c.child_by_field_name("arguments")
        bound: list[tuple[str, Node]] = []  # (callee parameter, argument) for positional and keyword args
        pos = [a for a in (args.named_children if args is not None else []) if a.type != "keyword_argument"]
        bound += [(params[i], a) for i, a in enumerate(pos) if i < len(params)]
        for a in (args.named_children if args is not None else []):
            if a.type == "keyword_argument":
                name, value = _t(a.child_by_field_name("name")), a.child_by_field_name("value")
                if name in params and value is not None:
                    bound.append((name, value))
        for pname, a in bound:
            if a.type == "identifier" and _t(a) in req_objs:
                hop_reqs.add(pname)  # the Request object itself crosses the hop
                continue
            hit = _expr_taint(a, tainted, req_objs, rel)
            if hit:
                initial[pname] = f"{hit} -> {pname} ({rel}:{_line(c)})"
        htaint = _taint(hdef, initial, hop_reqs, hfile)
        hsnip = f"# route handler ({rel}) calls:\n{_t(c)}\n\n# --- {label} is defined in {hfile} ---\n{_t(hdef)}"
        candidates += [(label, hfile, s, hsnip) for s in _sinks(hdef, hfile, htaint, hop_reqs)]
    out = []
    for method in methods:
        for i, (via, sfile, s, snip) in enumerate(candidates):
            out.append(Path_(id=f"{method} {full}:{sfile}:{s.line}:{i}", file=rel, route=full, method=method,
                             handler_line=_line(fn), sources=sources, sink=s, route_file=rel, via=via,
                             snippet=snip, lang="python"))
    return out
