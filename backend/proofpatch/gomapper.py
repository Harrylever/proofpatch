"""Go mapper: routes, request-input taint and risky calls, with the same Path_ shape as the JS,
Python and PHP mappers.

Routes: net/http (`http.HandleFunc`, `ServeMux.HandleFunc`), Gin (`r.GET`, `r.Group`), Echo
(`e.GET`, `e.Group`), Fiber (`app.Get`, `app.Group`), Chi (`r.Get`, `r.Route`) and gorilla/mux
(`r.HandleFunc(...).Methods(...)`, `PathPrefix(...).Subrouter()`).

Sinks: database/sql and GORM raw queries (`sql`, `nosql` is not modelled for Go), `os/exec`
(`shell`), file functions (`path`), `http.Get`/client requests (`ssrf`), `http.Redirect`
(`open_redirect`), raw writes to the response or `template.HTML` (`xss`).

Taint: `net/http` request methods (`r.URL.Query().Get`, `r.FormValue`, `r.Header.Get`,
`r.PathValue`, `json.NewDecoder(r.Body).Decode`), Gin/Echo/Fiber context accessors (`c.Query`,
`c.Param`, `c.ShouldBindJSON`, `c.BodyParser`, ...) and gorilla `mux.Vars`. Taint is
statement-ordered inside the handler, follows string concatenation, `fmt.Sprintf`, conversions
and one hop into local functions and methods.
"""
from __future__ import annotations

import posixpath
import re

import tree_sitter_go as tsgo
from tree_sitter import Language, Node, Parser

_PARSER = Parser(Language(tsgo.language()))

HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"}
FUNC_TYPES = {"function_declaration", "method_declaration", "func_literal"}
SQL_METHODS = {"Query", "QueryRow", "Exec", "QueryContext", "QueryRowContext", "ExecContext",
               "Prepare", "PrepareContext"}
ORM_METHODS = {"Raw", "Exec", "Where", "Select", "Order", "Having", "Group", "Joins", "Not",
               "Or", "Table", "Model"}
SHELL_FUNCS = {"Command", "CommandContext"}
PATH_FUNCS = {"Open", "OpenFile", "ReadFile", "Create", "WriteFile", "Remove", "RemoveAll", "Stat",
              "ServeFile"}
SSRF_FUNCS = {"Get", "Post", "Head", "NewRequest", "NewRequestWithContext"}
REDIRECT_FUNCS = {"Redirect"}
CTX_INPUT_METHODS = {"Query", "Param", "Params", "DefaultQuery", "PostForm", "FormValue",
                     "ShouldBind", "ShouldBindJSON", "ShouldBindQuery", "Bind", "BindJSON",
                     "GetRawData", "QueryArray", "QueryMap", "FormFile", "QueryParam",
                     "BodyParser", "GetHeader", "Header", "Cookie", "Cookies", "PathValue"}
REQ_INPUT_METHODS = {"FormValue", "PostFormValue", "PathValue"}
VALUE_WRAPPERS = {"Sprintf", "Join", "TrimSpace", "Trim", "TrimLeft", "TrimRight", "ToLower",
                  "ToUpper", "Replace", "ReplaceAll", "Split", "Fields", "Title", "ToTitle"}


def _text(n: Node) -> str:
    return n.text.decode("utf8", "replace")


def _line(n: Node) -> int:
    return n.start_point[0] + 1


def _walk(n: Node):
    yield n
    for c in n.children:
        yield from _walk(c)


_GO_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'",
                      "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def _go_unescape(t: str) -> str:
    """Decode Go escape sequences in an interpreted string without reinterpreting existing UTF-8
    bytes (`"/café"` stays `/café`; `"\\u00e9"` becomes `é`)."""
    out: list[str] = []
    i = 0
    while i < len(t):
        c = t[i]
        if c != "\\" or i + 1 >= len(t):
            out.append(c)
            i += 1
            continue
        n = t[i + 1]
        if n in _GO_SIMPLE_ESCAPES:
            out.append(_GO_SIMPLE_ESCAPES[n])
            i += 2
        elif n in "01234567" and i + 3 < len(t) and re.fullmatch(r"[0-7]{3}", t[i + 1:i + 4]):
            out.append(chr(int(t[i + 1:i + 4], 8)))  # `\160` -> 'p'
            i += 4
        elif n == "x" and i + 3 < len(t) and re.fullmatch(r"[0-9a-fA-F]{2}", t[i + 2:i + 4]):
            out.append(chr(int(t[i + 2:i + 4], 16)))
            i += 4
        elif n == "u" and i + 5 < len(t) and re.fullmatch(r"[0-9a-fA-F]{4}", t[i + 2:i + 6]):
            out.append(chr(int(t[i + 2:i + 6], 16)))
            i += 6
        elif n == "U" and i + 9 < len(t) and re.fullmatch(r"[0-9a-fA-F]{8}", t[i + 2:i + 10]):
            cp = int(t[i + 2:i + 10], 16)
            out.append(chr(cp) if cp <= 0x10FFFF else "\ufffd")
            i += 10
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _strval(n: Node | None) -> str | None:
    if n is None or n.type not in {"interpreted_string_literal", "raw_string_literal"}:
        return None
    t = _text(n)
    if n.type == "raw_string_literal":
        return t[1:-1]
    return _go_unescape(t[1:-1])


def _path_norm(p: str) -> str:
    """`/users/{id}` (Chi, gorilla) -> `/users/:id`, the shape the exploit prompts and probes use."""
    p = re.sub(r"\{([A-Za-z_][\w]*)(?::[^}]*)?\}", r":\1", p)
    return p if p.startswith("/") else "/" + p


def _join(*parts: str) -> str:
    out = ""
    for p in parts:
        if not p:
            continue
        if not out:
            out = p
        else:
            out = out.rstrip("/") + "/" + p.lstrip("/")
    return out or "/"


class GoRepo:
    def __init__(self, sources: dict[str, bytes]):
        self.sources = sources
        self.trees: dict[str, Node] = {}
        self.imports: dict[str, dict[str, str]] = {}   # file -> local name -> import path
        self.funcs: dict[tuple[str, str], tuple[str, Node]] = {}     # (dir, name) -> (file, node)
        self.methods: dict[tuple[str, str, str], tuple[str, Node]] = {}  # (dir, recv, name)
        for rel, src in sources.items():
            if not rel.endswith(".go"):
                continue
            tree = _PARSER.parse(src)
            self.trees[rel] = tree.root_node
            self.imports[rel] = self._imports(tree.root_node)
            for n in tree.root_node.named_children:
                d = posixpath.dirname(rel)
                if n.type == "function_declaration":
                    nm = n.child_by_field_name("name")
                    if nm is not None:
                        self.funcs[(d, _text(nm))] = (rel, n)
                elif n.type == "method_declaration":
                    nm, recv = n.child_by_field_name("name"), n.child_by_field_name("receiver")
                    rt = _recv_type(recv)
                    if nm is not None and rt:
                        self.methods[(d, rt, _text(nm))] = (rel, n)

    @staticmethod
    def _imports(root: Node) -> dict[str, str]:
        out: dict[str, str] = {}
        for n in _walk(root):
            if n.type == "import_spec":
                path = _strval(n.child_by_field_name("path"))
                if not path:
                    continue
                alias = n.child_by_field_name("name")
                segs = path.rstrip("/").split("/")
                if len(segs) > 1 and re.fullmatch(r"v\d+", segs[-1]):
                    segs = segs[:-1]  # github.com/labstack/echo/v4 imports as `echo`
                local = _text(alias) if alias is not None else segs[-1]
                if local in {"_", "."}:
                    continue
                out[local] = path
        return out

    def pkg_of(self, rel: str, local: str) -> str:
        return self.imports.get(rel, {}).get(local, "")

    def package_dir(self, import_path: str) -> str | None:
        """The collected source directory for an import path: the longest trailing path suffix
        that is a directory of Go files in this repo."""
        dirs = {posixpath.dirname(r) for r in self.trees}
        segs = import_path.strip("/").split("/")
        for k in range(len(segs), 0, -1):
            cand = "/".join(segs[-k:])
            if cand in dirs:
                return cand
        return None

    def resolve_handler(self, rel: str, expr: Node | None, depth: int = 0) -> tuple[str, Node] | None:
        if expr is None or depth > 4:
            return None
        if expr.type == "func_literal":
            return rel, expr
        if expr.type == "parenthesized_expression" and expr.named_children:
            return self.resolve_handler(rel, expr.named_children[0], depth + 1)
        d = posixpath.dirname(rel)
        if expr.type == "identifier":
            hit = self.funcs.get((d, _text(expr)))
            if hit:
                return hit
            return None
        if expr.type == "selector_expression":
            op, fld = expr.child_by_field_name("operand"), expr.child_by_field_name("field")
            if op is None or fld is None:
                return None
            recv_type = _recv_var_type(op)
            if recv_type:
                hit = self.methods.get((d, recv_type, _text(fld)))
                if hit:
                    return hit
            # package-qualified handler: `handlers.Ping` lives in the imported package's directory
            if op.type == "identifier" and _text(op) in self.imports.get(rel, {}):
                pdir = self.package_dir(self.imports[rel][_text(op)])
                hit = self.funcs.get((pdir, _text(fld))) if pdir is not None else None
                return hit  # never a same-named function of the importing package
            if op.type == "identifier":
                for key, val in self.methods.items():
                    if key[0] == d and key[2] == _text(fld):
                        return val
        if expr.type == "call_expression":
            fn = expr.child_by_field_name("function")
            args = expr.child_by_field_name("arguments")
            # http.HandlerFunc(h) / gin.WrapF(h) / echo.HandlerFunc(h)
            if fn is not None and args is not None and args.named_children:
                return self.resolve_handler(rel, args.named_children[-1], depth + 1)
        return None


def _recv_type(recv: Node | None) -> str | None:
    if recv is None:
        return None
    for n in _walk(recv):
        if n.type in {"type_identifier", "qualified_type"}:
            return _text(n).split(".")[-1]
    return None


def _recv_var_type(op: Node) -> str | None:
    """`srv.handle` -> 'Server' when the receiver variable is named after the type (`s *Server`)."""
    if op.type == "identifier":
        nm = _text(op)
        return nm[:1].upper() + nm[1:] if nm else None
    return None


def _func_params(fn: Node) -> list[tuple[str | None, str]]:
    """(name, type text) for each parameter of a function declaration or literal."""
    out: list[tuple[str | None, str]] = []
    params = fn.child_by_field_name("parameters")
    if params is None:
        return out
    for p in params.named_children:
        if p.type == "parameter_declaration":
            names = [c for c in p.named_children if c.type == "identifier"]
            ty = p.child_by_field_name("type")
            ty_text = _text(ty) if ty is not None else ""
            if names:
                out += [(_text(x), ty_text) for x in names]
            else:
                out.append((None, ty_text))
        elif p.type == "variadic_parameter_declaration":
            nm = p.child_by_field_name("name")
            ty = p.child_by_field_name("type")
            out.append((_text(nm) if nm is not None else None, _text(ty) if ty is not None else ""))
    return out


def _norm_type(ty: str, imports: dict[str, str]) -> str:
    """`web.Request` with `web "net/http"` -> `http.Request`, so aliased imports resolve."""
    def rep(m: re.Match) -> str:
        q, rest = m.group(1), m.group(2)
        path = imports.get(q)
        if not path:
            return m.group(0)
        segs = path.rstrip("/").split("/")
        if len(segs) > 1 and re.fullmatch(r"v\d+", segs[-1]):
            segs = segs[:-1]
        return f"{segs[-1]}.{rest}"
    return re.sub(r"\b([A-Za-z_]\w*)\.([A-Z]\w*)", rep, ty)


def _handler_kind(fn: Node, imports: dict[str, str] | None = None) -> tuple[str, str | None]:
    """('nethttp', request var) | ('gin'|'echo'|'fiber', context var) | ('', None)."""
    imports = imports or {}
    params = [(name, _norm_type(ty, imports)) for name, ty in _func_params(fn)]
    for name, ty in params:
        if ty.lstrip("*").endswith("http.Request"):
            return "nethttp", name
        if ty.lstrip("*").endswith("gin.Context"):
            return "gin", name
        if ty.lstrip("*").endswith("echo.Context"):
            return "echo", name
        if ty.lstrip("*").endswith("fiber.Ctx"):
            return "fiber", name
    return "", None


# ---------- route discovery ----------

class GoRoute:
    def __init__(self, method: str, full_path: str, rel_path: str, file: str, line: int,
                 handler: tuple[str, Node] | None, confidence: str = "high"):
        self.method, self.full_path, self.rel_path = method, full_path, rel_path
        self.file, self.line, self.handler, self.confidence = file, line, handler, confidence


def _router_ctor(repo: GoRepo, rel: str, n: Node) -> str | None:
    """Which router constructor `n` is: gin | echo | fiber | chi | mux | nethttp."""
    if n.type != "call_expression":
        return None
    fn = n.child_by_field_name("function")
    if fn is None or fn.type != "selector_expression":
        return None
    op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
    if op is None or fld is None or op.type != "identifier":
        return None
    pkg, name = repo.pkg_of(rel, _text(op)), _text(fld)
    if pkg == "github.com/gin-gonic/gin" and name in {"Default", "New"}:
        return "gin"
    if pkg == "github.com/labstack/echo/v4" or pkg.endswith("/echo/v4"):
        return "echo" if name == "New" else None
    if pkg == "github.com/gofiber/fiber/v2" and name == "New":
        return "fiber"
    if pkg == "github.com/go-chi/chi/v5" or pkg.endswith("/chi/v5"):
        return "chi" if name in {"NewRouter"} else None
    if pkg == "github.com/gorilla/mux" and name == "NewRouter":
        return "mux"
    if pkg == "net/http" and name == "NewServeMux":
        return "nethttp"
    return None


def _is_nethttp_default(repo: GoRepo, rel: str, n: Node) -> bool:
    if n.type != "selector_expression":
        return False
    op, fld = n.child_by_field_name("operand"), n.child_by_field_name("field")
    return (op is not None and fld is not None and op.type == "identifier"
            and repo.pkg_of(rel, _text(op)) == "net/http" and _text(fld) == "DefaultServeMux")


ROUTER_TYPES = {"gin.Engine": "gin", "gin.RouterGroup": "gin", "echo.Echo": "echo", "echo.Group": "echo",
                "fiber.App": "fiber", "fiber.Group": "fiber", "chi.Router": "chi", "mux.Router": "mux",
                "http.ServeMux": "nethttp"}


def _param_router_kind(ty: str, imports: dict[str, str] | None = None) -> str | None:
    t = _norm_type(ty, imports or {}).lstrip("*").strip()
    for suffix, kind in ROUTER_TYPES.items():
        if t.endswith(suffix):
            return kind
    return None


def _binding(node: Node) -> tuple[str, Node | None] | None:
    """(variable name, right-hand expression) for a simple one-variable declaration or assignment."""
    if node.type in {"short_var_declaration", "assignment_statement"}:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is not None and right is not None and len(left.named_children) == 1:
            rhs = right.named_children[0] if right.named_children else None
            return _text(left.named_children[0]), rhs
    if node.type == "var_spec":
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        vals = list(value.named_children) if value is not None else []
        if name is not None and name.type == "identifier":
            return _text(name), (vals[0] if vals else None)
    return None


def _base_kind(n: Node, lookup) -> tuple[str, str] | None:
    if n.type == "identifier":
        return lookup(n, _text(n))
    return None


def _group_binding(repo: GoRepo, rel: str, rhs: Node, lookup):
    if rhs.type != "call_expression":
        return None
    fn = rhs.child_by_field_name("function")
    if fn is None or fn.type != "selector_expression":
        return None
    op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
    if op is None or fld is None:
        return None
    name = _text(fld)
    if name == "Group":
        base = _base_kind(op, lookup)
        args = rhs.child_by_field_name("arguments")
        if base and args and args.named_children:
            p = _strval(args.named_children[0])
            if p is not None:
                return base[0], _join(base[1], p)
    if name == "Subrouter":
        inner = op
        if inner.type == "call_expression":
            ifn = inner.child_by_field_name("function")
            if ifn is not None and ifn.type == "selector_expression" \
                    and _text(ifn.child_by_field_name("field")) == "PathPrefix":
                base = _base_kind(ifn.child_by_field_name("operand"), lookup)
                args = inner.child_by_field_name("arguments")
                if base and args and args.named_children:
                    p = _strval(args.named_children[0])
                    if p is not None:
                        return base[0], _join(base[1], p)
        return _base_kind(op, lookup)
    return None


def _resolve_binding(repo: GoRepo, rel: str, rhs: Node, lookup):
    kind = _router_ctor(repo, rel, rhs)
    if kind:
        return kind, ""
    if _is_nethttp_default(repo, rel, rhs):
        return "nethttp", ""
    g = _group_binding(repo, rel, rhs, lookup)
    if g:
        return g
    if rhs.type == "identifier":
        return lookup(rhs, _text(rhs))
    return None


def _lookup(scopes: dict[int, dict[str, tuple[str, str]]], extra: dict[int, dict[str, tuple[str, str]]],
            node: Node, name: str):
    """An explicit override (a callback's bound parameter) outranks any enclosing scope."""
    cur: Node | None = node
    while cur is not None:
        if cur.id in extra and name in extra[cur.id]:
            return extra[cur.id][name]
        cur = cur.parent
    cur = node
    while cur is not None:
        if cur.id in scopes and name in scopes[cur.id]:
            return scopes[cur.id][name]
        cur = cur.parent
    return None


def _apply_mounts(repo: GoRepo, rel: str, node: Node, env: dict[str, tuple[str, str]]) -> None:
    """`r.Mount("/api", sub)`: later registrations on `sub` resolve under the mount prefix."""
    for n in _walk(node):
        if n.type != "call_expression":
            continue
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "selector_expression" or _text(fn.child_by_field_name("field")) != "Mount":
            continue
        op = fn.child_by_field_name("operand")
        args = n.child_by_field_name("arguments")
        an = list(args.named_children) if args is not None else []
        if op is None or len(an) != 2 or op.type != "identifier" or an[1].type != "identifier":
            continue
        base, sub_name, p = env.get(_text(op)), _text(an[1]), _strval(an[0])
        if base and sub_name in env and p is not None:
            env[sub_name] = (base[0], _join(base[1], p))


def _build_scopes(repo: GoRepo, rel: str, node: Node, env: dict[str, tuple[str, str]],
                  scopes: dict[int, dict[str, tuple[str, str]]],
                  bound: dict[str, tuple[str, str]] | None = None) -> None:
    """Walk one lexical scope in declaration order, recording each block's visible router bindings.
    `bound` is what one call site passes for a function's router parameters."""
    imports = repo.imports.get(rel, {})
    local = dict(env)
    if node.type in FUNC_TYPES:
        for name, ty in _func_params(node):
            kind = _param_router_kind(ty, imports)
            if name and kind:
                local[name] = (kind, "")
        local.update(bound or {})
        body = node.child_by_field_name("body")
        if body is not None and body.type == "block":
            _build_scopes(repo, rel, body, local, scopes)
        return
    if node.type == "block":
        for child in node.named_children:
            _build_stmt(repo, rel, child, local, scopes, node)
        scopes[node.id] = dict(local)
        return
    for child in node.named_children:
        _build_stmt(repo, rel, child, local, scopes, None)
    scopes[node.id] = dict(local)  # package-level routers


def _build_stmt(repo: GoRepo, rel: str, child: Node, local: dict[str, tuple[str, str]],
                scopes: dict[int, dict[str, tuple[str, str]]], scope_node: Node | None) -> None:
    if child.type == "statement_list":
        for st in child.named_children:
            _build_stmt(repo, rel, st, local, scopes, scope_node)
        return
    if child.type == "block" or child.type in FUNC_TYPES:
        _build_scopes(repo, rel, child, local, scopes)
        return
    b = _binding(child)
    if b is not None:
        v, rhs = b
        if rhs is not None:
            val = _resolve_binding(repo, rel, rhs, lambda n, name: local.get(name))
            if val:
                local[v] = val
        _apply_mounts(repo, rel, child, local)
        if scope_node is not None:
            scopes.setdefault(scope_node.id, {}).update(local)
        # nested blocks / func literals inside the right-hand side (e.g. chi Route callbacks)
        for c in child.named_children:
            if c.type in {"block", "statement_list"} or c.type in FUNC_TYPES:
                _build_stmt(repo, rel, c, local, scopes, scope_node)
            else:
                for sub in c.named_children:
                    if sub.type in {"block", "statement_list"} or sub.type in FUNC_TYPES:
                        _build_stmt(repo, rel, sub, local, scopes, scope_node)
        return
    _apply_mounts(repo, rel, child, local)
    if scope_node is not None:
        scopes.setdefault(scope_node.id, {}).update(local)
    for c in child.named_children:
        _build_stmt(repo, rel, c, local, scopes, scope_node)


def _walk_skip(n: Node, skip: set[int]):
    yield n
    for c in n.children:
        if c.id in skip:
            continue
        yield from _walk_skip(c, skip)


_MUX_METHOD = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\s+(.+)$")


def _mux_pattern(pat: str) -> tuple[str, str]:
    """Go 1.22 ServeMux pattern `"GET /view"` or `"example.com/view"` -> (method, path)."""
    method, rest = "ANY", pat
    m = _MUX_METHOD.match(pat)
    if m:
        method, rest = m.group(1), m.group(2)
    if not rest.startswith("/"):
        i = rest.find("/")
        rest = rest[i:] if i >= 0 else "/" + rest
    return method, rest


MAX_ROUTER_CONTEXTS = 500  # (helper, router arguments) pairs scanned per repo


def _router_call(repo: GoRepo, rel: str, n: Node, lookup) -> tuple[str, Node, dict[str, tuple[str, str]]] | None:
    """`setup(r.Group("/api"))` -> (file, `setup`, {its parameter: router kind and prefix})."""
    fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
    if fn is None or args is None or fn.type not in {"identifier", "selector_expression"}:
        return None
    vals = [_resolve_binding(repo, rel, a, lookup) for a in args.named_children]
    if not any(vals):
        return None
    callee = repo.resolve_handler(rel, fn)
    if callee is None:
        return None
    bound = {name: val for (name, _), val in zip(_func_params(callee[1]), vals) if name and val}
    return (*callee, bound) if bound else None


def go_routes(repo: GoRepo) -> list[GoRoute]:
    """Routes of every function. A helper that is handed a router is scanned once per distinct
    router it receives, so `setup(r.Group("/a"))` and `setup(r.Group("/b"))` both register."""
    scopes: dict[int, dict[str, tuple[str, str]]] = {}
    file_env: dict[str, dict[str, tuple[str, str]]] = {}
    tops: list[tuple[str, Node]] = []
    for rel, root in repo.trees.items():
        _build_scopes(repo, rel, root, {}, scopes)
        file_env[rel] = scopes[root.id]
        tops += [(rel, c) for c in root.named_children]
    first: dict[int, tuple[list[GoRoute], list]] = {}
    for rel, node in tops:
        first[node.id] = ([], [])
        _scan_routes(repo, rel, node, scopes, *first[node.id])
    helpers = {callee.id for _, calls in first.values() for _, callee, _ in calls}
    out: list[GoRoute] = []
    seen: set[tuple] = set()
    reached: set[int] = set()

    def follow(calls: list) -> None:
        todo = list(calls)
        while todo and len(seen) < MAX_ROUTER_CONTEXTS:
            crel, callee, bound = todo.pop(0)
            key = (callee.id, tuple(sorted(bound.items())))
            if key in seen:
                continue
            seen.add(key)
            reached.add(callee.id)
            local_scopes: dict[int, dict[str, tuple[str, str]]] = {}
            _build_scopes(repo, crel, callee, file_env[crel], local_scopes, bound)
            _scan_routes(repo, crel, callee, local_scopes, out, todo)

    for _, node in tops:
        if node.id not in helpers:
            out += first[node.id][0]
            follow(first[node.id][1])
    for _, node in tops:  # helpers that only call each other: keep their routes, prefix unknown
        if node.id in helpers and node.id not in reached:
            out += first[node.id][0]
    return out


def _scan_routes(repo: GoRepo, rel: str, node: Node, scopes: dict[int, dict[str, tuple[str, str]]],
                 out: list[GoRoute], calls: list,
                 extra: dict[int, dict[str, tuple[str, str]]] | None = None) -> None:
    """Append the routes registered in `node`, and to `calls` each call that passes a router on."""
    extra = extra or {}
    # a `r.Route("/x", func(r chi.Router) { ... })` body is scanned once, under its prefix
    skip: set[int] = set()
    for n in _walk(node):
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            args = n.child_by_field_name("arguments")
            if fn is not None and fn.type == "selector_expression" and args is not None \
                    and _text(fn.child_by_field_name("field")) == "Route":
                an = args.named_children
                if len(an) == 2 and an[1].type == "func_literal":
                    skip.add(an[1].id)
            if fn is not None and fn.type == "selector_expression" \
                    and _text(fn.child_by_field_name("field")) == "Methods":
                obj = fn.child_by_field_name("operand")
                if obj is not None and obj.type == "call_expression":
                    skip.add(obj.id)  # handled by the Methods branch with its method list
    lookup = lambda n, name: _lookup(scopes, extra, n, name)
    for n in _walk_skip(node, skip):
        if n.type != "call_expression":
            continue
        handed = _router_call(repo, rel, n, lookup)
        if handed is not None:
            calls.append(handed)
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "selector_expression":
            continue
        op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
        if op is None or fld is None:
            continue
        name = _text(fld)
        args = n.child_by_field_name("arguments")
        arg_nodes = list(args.named_children) if args is not None else []

        # chi: r.Route("/users", func(sub chi.Router) { sub.Get(...) })
        if name == "Route" and len(arg_nodes) == 2 and arg_nodes[1].type == "func_literal":
            base = _base_kind(op, lookup)
            p = _strval(arg_nodes[0])
            if base and p is not None:
                cb = arg_nodes[1]
                cb_params = _func_params(cb)
                inner_extra = dict(extra)
                if cb_params and cb_params[0][0]:
                    inner_extra[cb.id] = {**inner_extra.get(cb.id, {}),
                                          cb_params[0][0]: (base[0], _join(base[1], p))}
                _scan_routes(repo, rel, cb, scopes, out, calls, inner_extra)
            continue
        # mounts are folded into router bindings by _apply_mounts
        if name == "Mount":
            continue
        # net/http: http.HandleFunc("/x", h) / mux.HandleFunc / http.Handle("/x", h)
        pkg = repo.pkg_of(rel, _text(op)) if op.type == "identifier" else ""
        if pkg == "net/http" and name in {"HandleFunc", "Handle"} and len(arg_nodes) >= 2:
            pat = _strval(arg_nodes[0])
            if pat is not None:
                method, p = _mux_pattern(pat)
                h = repo.resolve_handler(rel, arg_nodes[-1])
                out.append(GoRoute(method, _path_norm(p), rel, rel, _line(n), h))
            continue
        base = _base_kind(op, lookup)
        if name in {"HandleFunc", "Handle"} and base and base[0] == "nethttp" and len(arg_nodes) >= 2:
            pat = _strval(arg_nodes[0])
            if pat is not None:
                method, p = _mux_pattern(pat)
                h = repo.resolve_handler(rel, arg_nodes[-1])
                out.append(GoRoute(method, _path_norm(_join(base[1], p)), rel, rel, _line(n), h))
            continue

        # gorilla without Methods: r.HandleFunc("/x", h) matches every method
        if name == "HandleFunc" and base and base[0] == "mux" and len(arg_nodes) >= 2:
            p = _strval(arg_nodes[0])
            if p is not None:
                h = repo.resolve_handler(rel, arg_nodes[-1])
                out.append(GoRoute("ANY", _path_norm(_join(base[1], p)), rel, rel, _line(n), h))
            continue

        # gorilla: r.HandleFunc("/x", h).Methods("GET", "POST")
        if name == "Methods" and op.type == "call_expression":
            inner_fn = op.child_by_field_name("function")
            if inner_fn is not None and inner_fn.type == "selector_expression" \
                    and _text(inner_fn.child_by_field_name("field")) == "HandleFunc":
                recv = inner_fn.child_by_field_name("operand")
                base = _base_kind(recv, lookup)
                iargs = op.child_by_field_name("arguments")
                ia = list(iargs.named_children) if iargs is not None else []
                p = _strval(ia[0]) if ia else None
                if base and p is not None and len(ia) >= 2:
                    h = repo.resolve_handler(rel, ia[-1])
                    methods = [_strval(a) for a in arg_nodes if a.type == "interpreted_string_literal"]
                    methods = [m.upper() for m in methods if m]
                    if not methods:
                        methods = ["ANY"]
                    for m in methods:
                        out.append(GoRoute(m, _path_norm(_join(base[1], p)), rel, rel, _line(n), h))
            continue

        # method-style routes: r.GET("/x", h), app.Post(...), e.Any(...)
        method = name.upper()
        if method == "ALL":
            method = "ANY"
        if method not in HTTP_METHODS and method != "ANY":
            continue
        if not base or len(arg_nodes) < 2:
            continue
        p = _strval(arg_nodes[0])
        if p is None:
            continue
        if base[0] in {"gin", "echo", "chi", "fiber", "mux"}:
            h = repo.resolve_handler(rel, arg_nodes[-1])
            out.append(GoRoute(method, _path_norm(_join(base[1], p)), rel, rel, _line(n), h))


# ---------- taint + sinks ----------

class _Ctx:
    def __init__(self, repo: GoRepo, rel: str, kind: str, var: str | None):
        self.repo, self.rel, self.kind, self.var = repo, rel, kind, var
        self.env: dict[str, str] = {}
        self.sources: dict[str, int] = {}

    def source(self, label: str, line: int) -> str:
        trace = f"{label} ({self.rel}:{line})"
        self.sources.setdefault(trace, line)
        return trace

    def is_ctx(self, n: Node) -> bool:
        return self.var is not None and n.type == "identifier" and _text(n) == self.var


def _taint_of(ctx: _Ctx, n: Node | None, depth: int = 0) -> str | None:
    if n is None or depth > 12:
        return None
    if n.type in {"interpreted_string_literal", "raw_string_literal", "int_literal",
                  "float_literal", "true", "false", "nil"}:
        return None
    if n.type == "identifier":
        return ctx.env.get(_text(n))
    if n.type == "parenthesized_expression" and n.named_children:
        return _taint_of(ctx, n.named_children[0], depth + 1)
    if n.type == "binary_expression":
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        return _taint_of(ctx, left, depth + 1) or _taint_of(ctx, right, depth + 1)
    if n.type == "unary_expression" and n.named_children:
        return _taint_of(ctx, n.named_children[-1], depth + 1)
    if n.type == "selector_expression":
        hit = _source_of_selector(ctx, n)
        if hit:
            return hit
        op = n.child_by_field_name("operand")
        if op is not None and op.type == "identifier":
            return ctx.env.get(_text(op))
        return None
    if n.type == "index_expression":
        obj = n.child_by_field_name("operand")
        return _taint_of(ctx, obj, depth + 1)
    if n.type == "call_expression":
        return _taint_of_call(ctx, n, depth)
    if n.type == "type_conversion_expression":
        return _taint_of(ctx, n.named_children[-1], depth + 1) if n.named_children else None
    return None


def _source_of_selector(ctx: _Ctx, n: Node) -> str | None:
    """`r.Body`, `r.URL`, `r.Form`, `r.Header`, `r.URL.Path`, `r.URL.RawQuery` on the request var."""
    if ctx.kind != "nethttp" or ctx.var is None:
        return None
    op, fld = n.child_by_field_name("operand"), n.child_by_field_name("field")
    if op is None or fld is None:
        return None
    t = _text(n)
    if op.type == "identifier" and _text(op) == ctx.var and _text(fld) in {"Body", "URL", "Form", "PostForm", "Header"}:
        return ctx.source(t, _line(n))
    if op.type == "selector_expression" and _text(op) == f"{ctx.var}.URL" and _text(fld) in {"Path", "RawQuery", "Query"}:
        return ctx.source(t, _line(n))
    return None


def _taint_of_call(ctx: _Ctx, n: Node, depth: int) -> str | None:
    fn = n.child_by_field_name("function")
    args = n.child_by_field_name("arguments")
    arg_nodes = list(args.named_children) if args is not None else []
    if fn is None:
        return None
    # request input: r.URL.Query().Get("x"), r.FormValue("x"), r.Header.Get("x"), c.Query("x")
    src = _request_call(ctx, n)
    if src is not None:
        return src
    if fn.type == "selector_expression":
        op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
        name = _text(fld) if fld is not None else ""
        if name in {"Sprintf", "Errorf"} or name in VALUE_WRAPPERS:
            for a in arg_nodes:
                hit = _taint_of(ctx, a, depth + 1)
                if hit:
                    return hit
            return None
        if name in {"ReadAll", "ReadString", "ReadBytes"} and arg_nodes:
            return _taint_of(ctx, arg_nodes[0], depth + 1)
        if name == "Vars" and ctx.repo.pkg_of(ctx.rel, _text(op)) == "github.com/gorilla/mux":
            return ctx.source(_text(n), _line(n))
        if name == "Atoi" or name == "ParseInt" or name == "ParseFloat":
            return None  # a numeric conversion cannot carry a string payload
        # a call on a request object (`r.URL.Query()`): the returned map is input
        if op is not None and _text(op).endswith(".URL") and name == "Query":
            return ctx.source(_text(n), _line(n))
        # propagate through local function calls (one hop is handled by the caller)
        for a in arg_nodes:
            hit = _taint_of(ctx, a, depth + 1)
            if hit:
                return hit
        return None
    if fn.type == "identifier":
        name = _text(fn)
        if name in {"string", "byte", "rune"} or name in VALUE_WRAPPERS:
            for a in arg_nodes:
                hit = _taint_of(ctx, a, depth + 1)
                if hit:
                    return hit
        # a local function called with tainted args: assume the result carries the taint
        for a in arg_nodes:
            hit = _taint_of(ctx, a, depth + 1)
            if hit:
                return hit
    return None


def _request_call(ctx: _Ctx, n: Node) -> str | None:
    """Calls that read request input directly (net/http, Gin, Echo, Fiber, gorilla)."""
    fn = n.child_by_field_name("function")
    if fn is None or fn.type != "selector_expression":
        return None
    op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
    if op is None or fld is None:
        return None
    name = _text(fld)
    text = _text(n)
    if ctx.kind == "nethttp" and ctx.var is not None:
        # r.FormValue("x"), r.PostFormValue("x"), r.PathValue("x")
        if op.type == "identifier" and _text(op) == ctx.var and name in REQ_INPUT_METHODS:
            return ctx.source(text, _line(n))
        # r.Header.Get("x")
        if op.type == "selector_expression" and _text(op) == f"{ctx.var}.Header" and name == "Get":
            return ctx.source(text, _line(n))
        # r.URL.Query().Get("x"), r.URL.Query().Has("x"), r.URL.Query()["x"]
        if op.type == "call_expression":
            ifn = op.child_by_field_name("function")
            if ifn is not None and ifn.type == "selector_expression" \
                    and _text(ifn) in {f"{ctx.var}.URL.Query"} and name in {"Get", "GetAll", "Has"}:
                return ctx.source(text, _line(n))
    if ctx.kind in {"gin", "echo", "fiber"} and ctx.var is not None:
        if op.type == "identifier" and _text(op) == ctx.var and name in CTX_INPUT_METHODS:
            return ctx.source(text, _line(n))
        if op.type == "selector_expression" and _text(op) == f"{ctx.var}.Request" and name == "FormValue":
            return ctx.source(text, _line(n))
    return None


def _is_dynamic(ctx: _Ctx, n: Node | None, depth: int = 0) -> bool:
    """True when the argument is not a plain literal: concatenation, Sprintf, a variable, a call."""
    if n is None:
        return False
    if n.type in {"interpreted_string_literal", "raw_string_literal", "int_literal"}:
        return False
    if n.type == "binary_expression":
        return True
    if n.type == "identifier":
        return True
    if n.type == "call_expression":
        fn = n.child_by_field_name("function")
        if fn is not None and fn.type == "selector_expression":
            if _text(fn.child_by_field_name("field")) in {"Sprintf", "Errorf", "Join", "string"}:
                return True
        if fn is not None and fn.type == "identifier" and _text(fn) == "string":
            return True
        return False
    return n.type not in {"interpreted_string_literal", "raw_string_literal"}


def _classify_call(ctx: _Ctx, n: Node) -> tuple[str, str, Node | None] | None:
    """(kind, call label, payload argument) for a risky Go call, else None."""
    fn = n.child_by_field_name("function")
    args = n.child_by_field_name("arguments")
    arg_nodes = list(args.named_children) if args is not None else []
    if fn is None or not arg_nodes:
        return None
    repo = ctx.repo
    if fn.type == "selector_expression":
        op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
        if op is None or fld is None:
            return None
        name = _text(fld)
        pkg = repo.pkg_of(ctx.rel, _text(op)) if op.type == "identifier" else ""
        label = f"{_text(op)}.{name}"
        if pkg == "os/exec" and name in SHELL_FUNCS:
            rest = arg_nodes[1:] if name == "CommandContext" else arg_nodes  # skip ctx
            for a in rest:  # a request-derived operand outranks a merely dynamic one (e.g. a variable)
                if _taint_of(ctx, a):
                    return "shell", label, a
            for a in rest:
                if _is_dynamic(ctx, a):
                    return "shell", label, a
            return None
        if pkg == "os" and name in PATH_FUNCS:
            return "path", label, arg_nodes[0]
        if pkg == "net/http" and name == "ServeFile" and len(arg_nodes) >= 3:
            return "path", label, arg_nodes[2]
        if pkg in {"io/ioutil"} and name in {"ReadFile", "WriteFile"}:
            return "path", label, arg_nodes[0]
        if pkg == "net/http" and name in SSRF_FUNCS:
            if name == "NewRequestWithContext":
                payload = arg_nodes[2] if len(arg_nodes) > 2 else None
            elif name == "NewRequest":
                payload = arg_nodes[1] if len(arg_nodes) > 1 else None
            else:
                payload = arg_nodes[0]
            return ("ssrf", label, payload) if payload is not None else None
        if pkg == "net/http" and name in REDIRECT_FUNCS and len(arg_nodes) >= 3:
            return "open_redirect", label, arg_nodes[2]
        if pkg == "fmt" and name in {"Fprintf", "Fprint", "Fprintln"} and len(arg_nodes) >= 2:
            # the format string can itself be request-controlled (`fmt.Fprintf(w, tainted)` with no
            # operands), and so can every rendered operand after it
            operands = [arg_nodes[1], *arg_nodes[2:]] if name == "Fprintf" else arg_nodes[1:]
            for a in operands:
                if _taint_of(ctx, a) or _is_dynamic(ctx, a):
                    return "xss", label, a
            return None
        if pkg == "html/template" and name == "HTML":
            return "xss", label, arg_nodes[0]
        # database/sql and GORM: receiver-based, no import needed
        if name in SQL_METHODS:
            payload = arg_nodes[1] if name.endswith("Context") and len(arg_nodes) > 1 else arg_nodes[0]
            return "sql", label, payload
        if name in ORM_METHODS and _looks_like_db(op):
            return "sql", label, arg_nodes[0]
        if name == "Query" and _looks_like_db(op):
            return "sql", label, arg_nodes[0]
        if name in {"Get", "Post", "Do"} and _looks_like_http_client(op) and pkg == "":
            return "ssrf", label, arg_nodes[0]  # url is the first argument for Get, Post and Do
        if name in {"Write"} and op is not None and _looks_like_response(op):
            return "xss", label, arg_nodes[0]
        return None
    if fn.type == "identifier":
        name = _text(fn)
        if name in {"print", "println"}:
            return None
        return None
    return None


def _looks_like_db(n: Node) -> bool:
    t = _text(n).lower()
    return bool(re.search(r"\b(db|tx|conn|stmt|sql|orm|gorm|database|repo)\b|\.db\b|\.tx\b", t)) or \
        any(x in t for x in ("db", "tx", "conn", "stmt", "gorm"))


def _looks_like_http_client(n: Node) -> bool:
    t = _text(n).lower()
    return any(x in t for x in ("client", "http"))


def _looks_like_response(n: Node) -> bool:
    t = _text(n)
    return t in {"w", "c.Writer"} or t.endswith("Writer") or t.endswith(".Writer")


def _scan_body(ctx: _Ctx, body: Node | None, out: list, depth: int = 0) -> None:
    """Statement-ordered taint and sink scan of a handler or helper body."""
    if body is None or depth > 2:
        return
    for n in _walk(body):
        if n.type in {"short_var_declaration", "assignment_statement"}:
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is None or right is None:
                continue
            lhs = list(left.named_children)
            rhs = list(right.named_children)
            # bind/decoder calls that fill a struct pointer: `c.ShouldBindJSON(&input)`, `json.NewDecoder(r.Body).Decode(&input)`
            for r in rhs:
                for target in _decode_targets(ctx, r):
                    ctx.env[target] = ctx.source(_text(r), _line(r))
            for i, l in enumerate(lhs):
                if l.type != "identifier":
                    continue
                r = rhs[i] if i < len(rhs) else (rhs[0] if len(rhs) == 1 else None)
                if r is None:
                    continue
                hit = _taint_of(ctx, r)
                if hit:
                    ctx.env[_text(l)] = hit
                else:
                    ctx.env.pop(_text(l), None)
        elif n.type == "var_spec":
            name = n.child_by_field_name("name")
            value = n.child_by_field_name("value")
            if name is None:
                continue
            vals = list(value.named_children) if value is not None else []
            for i, nm in enumerate(n.named_children):
                if nm.type != "identifier":
                    continue
                r = vals[i] if i < len(vals) else None
                hit = _taint_of(ctx, r) if r is not None else None
                if hit:
                    ctx.env[_text(nm)] = hit
        elif n.type == "call_expression":
            for target in _decode_targets(ctx, n):
                ctx.env[target] = ctx.source(_text(n), _line(n))
            cls = _classify_call(ctx, n)
            if cls:
                kind, label, payload = cls
                hit = _taint_of(ctx, payload)
                dynamic = _is_dynamic(ctx, payload)
                if not dynamic and not hit:
                    continue
                out.append((kind, label, n, payload, hit or "", dynamic, ctx.rel))
            # one hop into local functions/methods called with tainted arguments
            _scan_callee(ctx, n, out, depth)


def _decode_targets(ctx: _Ctx, n: Node) -> list[str]:
    """Variables filled from the request body by a decode/bind call."""
    if n.type != "call_expression":
        return []
    fn = n.child_by_field_name("function")
    args = n.child_by_field_name("arguments")
    if fn is None or args is None:
        return []
    text = _text(fn)
    if not (text.endswith(".Decode") or text.endswith(".ShouldBindJSON") or text.endswith(".ShouldBind")
            or text.endswith(".BindJSON") or text.endswith(".Bind") or text.endswith(".BodyParser")):
        return []
    out: list[str] = []
    for a in args.named_children:
        if a.type == "unary_expression":
            for c in a.named_children:
                if c.type == "identifier":
                    out.append(_text(c))
        elif a.type == "identifier":
            out.append(_text(a))
    return out


def _scan_callee(ctx: _Ctx, n: Node, out: list, depth: int) -> None:
    fn = n.child_by_field_name("function")
    args = n.child_by_field_name("arguments")
    if fn is None or args is None:
        return
    arg_nodes = list(args.named_children)
    tainted_args = [(i, _taint_of(ctx, a)) for i, a in enumerate(arg_nodes)]
    tainted_args = [(i, h) for i, h in tainted_args if h]
    # the request/context object itself passed to a helper (`run(r)`) keeps its identity
    req_args = [i for i, a in enumerate(arg_nodes)
                if ctx.var is not None and a.type == "identifier" and _text(a) == ctx.var]
    if not tainted_args and not req_args:
        return
    rel, node = ctx.rel, fn
    if fn.type == "identifier":
        hit = ctx.repo.funcs.get((posixpath.dirname(ctx.rel), _text(fn)))
        if not hit:
            return
        rel, node = hit
    elif fn.type == "selector_expression":
        op, fld = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
        if op is None or fld is None or op.type != "identifier":
            return
        hit = ctx.repo.methods.get((posixpath.dirname(ctx.rel), _recv_var_type(op) or "", _text(fld)))
        if not hit:
            hit = ctx.repo.methods.get((posixpath.dirname(ctx.rel), _text(op), _text(fld)))
        if not hit:
            return
        rel, node = hit
    else:
        return
    params = _func_params(node)
    sub = _Ctx(ctx.repo, rel, "", None)
    for i, trace in tainted_args:
        if i < len(params) and params[i][0]:
            sub.env[params[i][0]] = trace
    for i in req_args:
        if i < len(params) and params[i][0]:
            sub.kind, sub.var = ctx.kind, params[i][0]
            break
    _scan_body(sub, node.child_by_field_name("body"), out, depth + 1)
    ctx.sources.update(sub.sources)


def map_go(sources: dict[str, bytes], stats: dict | None = None) -> list:
    """Map every Go route to its risky calls, as Path_ records (`lang="go"`)."""
    from .ir import fingerprint_path
    from .mapper import Path_, Sink, Source
    repo = GoRepo(sources)
    paths: list = []
    routes = go_routes(repo)
    if stats is not None:
        stats["routes"] = stats.get("routes", 0) + len(routes)
        stats["analysis_nodes"] = stats.get("analysis_nodes", 0) + sum(
            1 for root in repo.trees.values() for _ in _walk(root))
    for r in routes:
        if r.handler is None:
            continue
        hrel, hnode = r.handler
        if stats is not None:
            stats["handlers_analysed"] = stats.get("handlers_analysed", 0) + 1
        kind, var = _handler_kind(hnode, repo.imports.get(hrel, {}))
        ctx = _Ctx(repo, hrel, kind, var)
        found: list = []
        _scan_body(ctx, hnode.child_by_field_name("body"), found)
        if not found:
            continue
        # request parameters are sources even if no accessor was read (e.g. a bind-only handler)
        if not ctx.sources and var is not None:
            ctx.sources[ctx.source(var, _line(hnode))] = _line(hnode)
        srcs = [Source(expr, line) for expr, line in sorted(ctx.sources.items(), key=lambda x: x[1])]
        snippet = _text(hnode)
        for i, (sink_kind, label, call, payload, trace, dynamic, sink_rel) in enumerate(found):
            s = Sink(sink_kind, label, _line(call), dynamic, sink_rel, tainted=bool(trace), trace=trace)
            p = Path_(id=f"{r.method} {r.full_path}:{sink_rel}:{_line(call)}:{i}", file=hrel,
                      route=r.full_path, method=r.method, handler_line=_line(hnode), sources=srcs,
                      sink=s, route_file=r.rel_path, snippet=snippet, lang="go",
                      confidence=r.confidence)
            p.fingerprint = fingerprint_path(p.to_dict())
            paths.append(p)
    return paths
