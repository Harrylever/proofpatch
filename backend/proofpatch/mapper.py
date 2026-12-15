"""Step 2: Tree-sitter map. Finds routes, user input and risky calls, then pairs
input and risky call into candidate paths. Plain code, no model.

Handlers can be inline (`app.post('/x', (req, res) => ...)`) or named and imported from
another file (`app.post('/x', handler.method)`). One hop into data-access methods
(`dao.method(...)`) is followed, because that is where queries usually live."""
import posixpath
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

import tree_sitter_javascript as tsjs
from tree_sitter import Language, Node, Parser

from .routes import FoundRoute, discover

PARSER = Parser(Language(tsjs.language()))

ROUTE_OBJECTS = {"app", "router", "server", "api"}
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "all"}
INPUT_PREFIXES = ("req.body", "req.query", "req.params", "req.headers", "req.cookies")
FUNC_TYPES = {"arrow_function", "function_expression", "function", "function_declaration",
              "generator_function"}

SQL_STRICT = {"query", "prepare", "execute", "raw"}
SQL_AMBIGUOUS = {"all", "get", "run", "exec"}  # only if the receiver looks like a db handle
NOSQL_METHODS = {"find", "findOne", "findAndModify", "update", "updateOne", "updateMany",
                 "deleteOne", "deleteMany", "remove", "insert", "insertOne", "insertMany",
                 "aggregate", "count", "countDocuments", "distinct", "replaceOne"}
SHELL_FUNCS = {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"}
FS_FUNCS = {"readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync",
            "sendFile", "unlink", "readdir", "readdirSync"}
EVAL_FUNCS = {"eval", "Function"}

DB_RECEIVER = re.compile(r"db|conn|pool|client|sql|knex|database|prepare\(", re.I)
NOT_A_COLLECTION = re.compile(r"cipher|hash|hmac|array|map|set|list|\bres\b|\breq\b", re.I)
KIND_ORDER = {"eval": 0, "shell": 1, "sql": 2, "nosql": 3, "env_route": 3, "path": 4}


@dataclass
class Source:
    expr: str
    line: int


@dataclass
class Sink:
    kind: str  # sql | nosql | shell | path | eval | env_route
    call: str
    line: int
    dynamic: bool  # argument is built from a template, concatenation, or is not a literal
    file: str = ""


@dataclass
class Path_:
    id: str
    file: str  # file holding the route handler
    route: str
    method: str
    handler_line: int
    sources: list[Source]
    sink: Sink
    route_file: str = ""
    via: str = ""  # e.g. "userDAO.validateLogin" when the sink is one hop away
    confidence: str = "high"  # low: the route's app/router object could not be traced
    condition: str = ""  # environment check the route sits in, if any
    lines: list[int] = field(default_factory=list)  # every sink line when similar calls are grouped
    snippet: str = field(repr=False, default="")

    def to_dict(self) -> dict:
        return asdict(self)


def _text(n: Node) -> str:
    return n.text.decode("utf8", "replace")


def _walk(n: Node):
    yield n
    for c in n.children:
        yield from _walk(c)


def _line(n: Node) -> int:
    return n.start_point[0] + 1


def _string_value(n: Node) -> str:
    return _text(n).strip("'\"`")


def _is_dynamic(n: Node) -> bool:
    """Template with ${...} or '+' concatenation anywhere inside the node."""
    for c in _walk(n):
        if c.type == "template_substitution":
            return True
        if c.type == "binary_expression" and any(ch.type == "+" for ch in c.children):
            return True
    return False


# ---------- per-file and per-repo index ----------

def _require_spec(n: Node | None) -> str | None:
    if n is None:
        return None
    if n.type == "member_expression":
        return _require_spec(n.child_by_field_name("object"))
    if n.type == "call_expression":
        fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
        if fn is not None and _text(fn) == "require" and args and args.named_children \
                and args.named_children[0].type == "string":
            return _string_value(args.named_children[0])
    return None


class FileIndex:
    def __init__(self, rel: str, code: bytes):
        self.rel = rel
        self.root = PARSER.parse(code).root_node
        self.funcs: dict[str, Node] = {}      # name -> function node
        self.requires: dict[str, str] = {}    # local var -> require spec
        self.instances: dict[str, str] = {}   # var -> class var (`var = new Class(...)`)
        for n in _walk(self.root):
            if n.type == "variable_declarator":
                self._declarator(n)
            elif n.type == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and right is not None and right.type in FUNC_TYPES \
                        and left.type == "member_expression":
                    t = _text(left)
                    for p in ("this.", "exports.", "module.exports."):
                        if t.startswith(p) and "." not in t[len(p):]:
                            self.funcs[t[len(p):]] = right
            elif n.type in {"function_declaration", "method_definition"}:
                name = n.child_by_field_name("name")
                if name is not None:
                    self.funcs[_text(name)] = n

    def _declarator(self, n: Node) -> None:
        name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
        if name is None or value is None:
            return
        spec = _require_spec(value)
        if spec:
            if name.type == "identifier":
                self.requires[_text(name)] = spec
            elif name.type == "object_pattern":
                for c in name.named_children:
                    if c.type == "shorthand_property_identifier_pattern":
                        self.requires[_text(c)] = spec
        elif value.type == "new_expression":
            ctor = value.child_by_field_name("constructor")
            if ctor is not None and name.type == "identifier":
                self.instances[_text(name)] = _text(ctor)
        elif value.type in FUNC_TYPES and name.type == "identifier":
            self.funcs[_text(name)] = value


class RepoIndex:
    def __init__(self, sources: dict[str, bytes]):
        self.files = set(sources)
        self.idx = {rel: FileIndex(rel, code) for rel, code in sources.items()}

    def resolve_module(self, rel: str, spec: str) -> str | None:
        if not spec.startswith("."):
            return None
        base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
        for cand in (base, base + ".js", base + "/index.js"):
            if cand in self.files:
                return cand
        return None

    def lookup_member(self, rel: str, var: str, prop: str) -> tuple[str, Node] | None:
        """Resolve `var.prop` to a function body, via `new Class()` and/or require()."""
        fi = self.idx[rel]
        cls = fi.instances.get(var, var)
        spec = fi.requires.get(cls)
        if spec is None:
            if cls not in fi.funcs:  # not a class/function declared in this file either
                return None
            target = rel
        else:
            target = self.resolve_module(rel, spec)
        if target is None:
            return None
        node = self.idx[target].funcs.get(prop)
        return (target, node) if node is not None else None


# ---------- classification ----------

def _classify(call: Node) -> tuple[str, str] | None:
    fn = call.child_by_field_name("function")
    args = call.child_by_field_name("arguments")
    first = args.named_children[0] if args and args.named_children else None
    if fn is None:
        return None
    if fn.type == "member_expression":
        prop = _text(fn.child_by_field_name("property"))
        obj = _text(fn.child_by_field_name("object"))
        label = f"{obj}.{prop}" if len(obj) < 40 else prop
        if prop in SHELL_FUNCS and obj in {"child_process", "cp"}:
            return "shell", label
        if prop in SQL_STRICT:
            return "sql", label
        if prop in SQL_AMBIGUOUS and DB_RECEIVER.search(obj):
            return "sql", label
        if prop in NOSQL_METHODS and first is not None and first.type not in FUNC_TYPES \
                and not NOT_A_COLLECTION.search(obj) \
                and (prop != "update" or first.type == "object"):
            return "nosql", label
        if prop in FS_FUNCS:
            return "path", label
        if prop in EVAL_FUNCS:
            return "eval", prop
    elif fn.type == "identifier":
        name = _text(fn)
        if name in SHELL_FUNCS:
            return "shell", name
        if name in FS_FUNCS:
            return "path", name
        if name in EVAL_FUNCS:
            return "eval", name
    return None


def _sources(handler: Node) -> list[Source]:
    seen: dict[str, Source] = {}
    for n in _walk(handler):
        if n.type == "member_expression":
            t = _text(n)
            for p in INPUT_PREFIXES:
                if t == p or t.startswith(p + "."):
                    seen.setdefault(t, Source(t, _line(n)))
                    break
    return sorted(seen.values(), key=lambda s: s.line)


def _sinks(fn_node: Node, file: str) -> list[Sink]:
    out: list[Sink] = []
    for n in _walk(fn_node):
        if n.type == "pair":  # {$where: "..."} server-side JS in a Mongo query
            key, val = n.child_by_field_name("key"), n.child_by_field_name("value")
            if key is not None and val is not None and _string_value(key) == "$where":
                out.append(Sink("nosql", "$where", _line(n), _is_dynamic(val), file))
            continue
        if n.type != "call_expression":
            continue
        cls = _classify(n)
        if not cls:
            continue
        kind, name = cls
        args = n.child_by_field_name("arguments")
        dynamic = bool(args and _is_dynamic(args))
        if args and not dynamic:
            # argument is a variable assigned a dynamic string somewhere in the function
            idents = {_text(a) for a in args.named_children if a.type == "identifier"}
            for d in _walk(fn_node):
                if d.type == "variable_declarator":
                    nm, val = d.child_by_field_name("name"), d.child_by_field_name("value")
                    if nm is not None and val is not None and _text(nm) in idents and _is_dynamic(val):
                        dynamic = True
        if kind == "eval" and args and any(a.type not in {"string", "number"} for a in args.named_children):
            dynamic = True
        out.append(Sink(kind, name, _line(n), dynamic, file))
    # chained calls like db.prepare(sql).all() hit one sink twice: keep one per (kind, line),
    # preferring the dynamic one.
    best: dict[tuple[str, int], Sink] = {}
    for s in out:
        k = (s.kind, s.line)
        if k not in best or (s.dynamic and not best[k].dynamic):
            best[k] = s
    return sorted(best.values(), key=lambda s: s.line)


# ---------- mapping ----------

def _resolve_handler(ri: RepoIndex, rel: str, handler_args: list[Node]) -> tuple[str, Node] | None:
    for a in reversed(handler_args):
        if a.type in FUNC_TYPES:
            return rel, a
    last = handler_args[-1] if handler_args else None
    if last is None:
        return None
    if last.type == "identifier":
        node = ri.idx[rel].funcs.get(_text(last))
        return (rel, node) if node is not None else None
    if last.type == "member_expression":
        obj, prop = last.child_by_field_name("object"), last.child_by_field_name("property")
        if obj is not None and obj.type == "identifier" and prop is not None:
            return ri.lookup_member(rel, _text(obj), _text(prop))
    return None


def _call_summary(via: str, call: Node) -> str:
    """`dao.update(userId, req.body.x, <callback>)`: how the handler calls the method, without
    the callback body (which can hold unrelated risky calls)."""
    args = call.child_by_field_name("arguments")
    parts = ["<callback>" if a.type in FUNC_TYPES else _text(a) for a in (args.named_children if args else [])]
    return f"{via}({', '.join(parts)})"[:400]


def _hops(ri: RepoIndex, hfile: str, handler: Node):
    """Yield (via, dao_file, dao_node) for `x.method(...)` calls that resolve to a function."""
    seen = set()
    for n in _walk(handler):
        if n.type != "call_expression":
            continue
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            continue
        obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
        if obj is None or obj.type != "identifier":
            continue
        r = ri.lookup_member(hfile, _text(obj), _text(prop))
        if r and r[1] is not handler and (r[0], r[1].start_byte) not in seen:
            seen.add((r[0], r[1].start_byte))
            yield f"{_text(obj)}.{_text(prop)}", r[0], r[1], _call_summary(f"{_text(obj)}.{_text(prop)}", n)


def _paths_for_route(ri: RepoIndex, fr: FoundRoute) -> list[Path_]:
    out: list[Path_] = []
    resolved = _resolve_handler(ri, fr.file, fr.handler_args)
    hfile, handler = resolved if resolved else (fr.file, None)
    sources = _sources(handler) if handler is not None else []
    hsnip = _text(handler) if handler is not None else _text(fr.call)
    common = dict(file=hfile, route=fr.full_path, method=fr.method, route_file=fr.file,
                  handler_line=_line(handler) if handler is not None else fr.line,
                  confidence=fr.confidence, condition=fr.condition)
    if fr.non_prod:  # a route that only exists outside production is a finding on its own
        out.append(Path_(id=f"{fr.method} {fr.full_path}:env:{fr.line}", sources=sources, snippet=hsnip,
                         sink=Sink("env_route", f"only when {fr.condition}", fr.line, False, fr.file),
                         **common))
    if handler is None or not sources:
        return out
    hops = list(_hops(ri, hfile, handler))
    hop_vias = {h[0] for h in hops}
    # `dao.insert(...)` in the handler looks like a database call, but it is the hop itself:
    # the real query is inside the method, so keep only the hop to avoid reporting it twice.
    candidates = [("", hfile, s, hsnip) for s in _sinks(handler, hfile) if s.call not in hop_vias]
    for via, dfile, dnode, summary in hops:
        # Show only the call and the method's own body: the rest of the handler may hold other
        # risky calls, and the model would credit them to this sink.
        dsnip = (f"// route handler ({hfile}) calls the data-access method like this:\n{summary}\n\n"
                 f"// --- {via} is defined in {dfile} ---\n" + _text(dnode))
        candidates += [(via, dfile, s, dsnip) for s in _sinks(dnode, dfile)]
    for i, (via, sfile, s, snip) in enumerate(candidates):
        out.append(Path_(id=f"{fr.method} {fr.full_path}:{sfile}:{s.line}:{i}", sources=sources, sink=s,
                         via=via, snippet=snip, **common))
    return out


def map_sources(sources: dict[str, bytes]) -> list[Path_]:
    ri = RepoIndex(sources)
    return [p for fr in discover(ri) for p in _paths_for_route(ri, fr)]


def map_source(code: bytes, file: str) -> list[Path_]:
    return map_sources({file: code})


def map_repo(root: Path, files: list[str]) -> list[Path_]:
    return map_sources({f: (root / f).read_bytes() for f in files})


def rank_paths(paths: list[Path_]) -> list[Path_]:
    """Most likely worth a model call first: dynamic argument, then the nastier sink kinds."""
    return sorted(paths, key=lambda p: (not p.sink.dynamic, KIND_ORDER.get(p.sink.kind, 9),
                                        p.confidence == "low", bool(p.via)))


def group_paths(paths: list[Path_]) -> list[Path_]:
    """Collapse paths that are one flaw seen several times: same route, handler, sink file, sink
    kind, call and DAO hop (for example three eval() calls in one handler). The first path
    represents the group and lists every sink line."""
    groups: dict[tuple, Path_] = {}
    for p in paths:
        key = (p.method, p.route, p.file, p.sink.file, p.sink.kind, p.sink.call, p.via, p.condition)
        if key not in groups:
            p.lines = [p.sink.line]
            groups[key] = p
        else:
            g = groups[key]
            g.lines = sorted(set(g.lines) | {p.sink.line})
            g.sink.dynamic = g.sink.dynamic or p.sink.dynamic
    return list(groups.values())
