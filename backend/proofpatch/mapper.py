"""Step 2: Tree-sitter map. Finds routes, user input and risky calls, then pairs
input and risky call into candidate paths. Plain code, no model.

Handlers can be inline (`app.post('/x', (req, res) => ...)`) or named and imported from
another file (`app.post('/x', handler.method)`). One hop into data-access methods
(`dao.method(...)`) is followed, because that is where queries usually live. A light taint
pass records whether request input reaches each risky call, and the chain it took."""
import json
import posixpath
import re
from itertools import pairwise
from dataclasses import dataclass, field, asdict
from pathlib import Path

import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts
from tree_sitter import Language, Node, Parser

from .routes import FoundRoute, _param_list, _param_names, discover

PARSER = Parser(Language(tsjs.language()))
TS_PARSERS = {
    ".ts": Parser(Language(tsts.language_typescript())),
    ".mts": Parser(Language(tsts.language_typescript())),
    ".cts": Parser(Language(tsts.language_typescript())),
    ".tsx": Parser(Language(tsts.language_tsx())),
}
MODULE_EXTS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")


def _parser_for(rel: str) -> Parser:
    return TS_PARSERS.get(posixpath.splitext(rel)[1], PARSER)


HTTP_METHODS = {"get", "post", "put", "delete", "patch", "all"}
INPUT_PREFIXES = ("req.body", "req.query", "req.params", "req.headers", "req.cookies",
                  "req.nextUrl", "request.nextUrl")  # last two: Next.js App Router request objects
NEXT_BODY_CALLS = {"req.json", "request.json", "req.formData", "request.formData", "req.text",
                   "request.text", "req.blob", "request.blob"}
FUNC_TYPES = {"arrow_function", "function_expression", "function", "function_declaration",
              "generator_function", "method_definition"}
NEST_INPUTS = {"Body", "Param", "Query", "Headers", "Req", "Ip", "Session", "UploadedFile"}
SAFE_PIPES = {"ParseIntPipe", "ParseBoolPipe", "ParseFloatPipe", "ParseEnumPipe", "ParseUUIDPipe"}
SAFE_VALIDATORS = {"IsInt", "IsNumber", "IsBoolean", "IsEnum", "IsUUID"}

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
    tainted: bool = False  # request input reaches the argument that forms the call
    trace: str = ""        # how it gets there, e.g. "req.body.username (19) -> q (21)"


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
    guards: list[str] = field(default_factory=list)  # NestJS @UseGuards(...) on the route
    unresolved: list[str] = field(default_factory=list)  # injected-service calls whose body was not read
    lang: str = "js"  # js | python | php: which stack's sandbox can prove it
    provable: bool = True  # False for entry points without a URL (Next.js Server Actions)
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
        self.root = _parser_for(rel).parse(code).root_node
        self.funcs: dict[str, Node] = {}      # name -> function node
        self.requires: dict[str, str] = {}    # local var -> require spec
        self.imports: dict[str, str] = {}     # local name -> import spec (TS/ESM)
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
            elif n.type == "import_statement":
                self._import(n)
            elif n.type in {"function_declaration", "method_definition"}:
                name = n.child_by_field_name("name")
                if name is not None:
                    self.funcs[_text(name)] = n

    def _import(self, n: Node) -> None:
        src = n.child_by_field_name("source")
        if src is None:
            return
        spec = _string_value(src)
        for clause in (c for c in n.children if c.type == "import_clause"):
            for c in clause.children:
                if c.type == "identifier":
                    self.imports[_text(c)] = spec
                elif c.type == "namespace_import":
                    ids = [x for x in c.children if x.type == "identifier"]
                    if ids:
                        self.imports[_text(ids[0])] = spec
                elif c.type == "named_imports":
                    for s in c.named_children:
                        nm, al = s.child_by_field_name("name"), s.child_by_field_name("alias")
                        if nm is not None:
                            self.imports[_text(al or nm)] = spec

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


def _nest_decorator_name(fi: FileIndex, expr: Node) -> str | None:
    """The @nestjs/common export a decorator calls (`Module`, `Injectable`, ...), or None."""
    nm = expr.child_by_field_name("function") if expr.type == "call_expression" else expr
    if nm is None:
        return None
    if nm.type == "identifier":
        return _text(nm) if fi.imports.get(_text(nm)) == "@nestjs/common" else None
    if nm.type == "member_expression":
        o, p = nm.child_by_field_name("object"), nm.child_by_field_name("property")
        if o is not None and p is not None and o.type == "identifier" \
                and fi.imports.get(_text(o)) == "@nestjs/common":
            return _text(p)
    return None


class RepoIndex:
    def __init__(self, sources: dict[str, bytes]):
        self.files = set(sources)
        self.top_dirs = {f.split("/", 1)[0] for f in sources if "/" in f}
        self.idx = {rel: FileIndex(rel, code) for rel, code in sources.items()}
        self.nosql = True  # map_repo turns this off when the repo has no mongodb/mongoose dependency
        # NestJS DI tokens -> (file, class name): { provide: TOKEN, useClass|useExisting: Class }
        self.providers: dict[str, tuple[str, str]] = {}
        for rel, fi in self.idx.items():
            self._collect_providers(rel, fi)
        # `app.useGlobalPipes(new ValidationPipe(...))`: class-validator decorators are enforced
        self.global_validation = any(
            n.type == "call_expression" and n.child_by_field_name("function") is not None
            and n.child_by_field_name("function").type == "member_expression"
            and _text(n.child_by_field_name("function").child_by_field_name("property")) == "useGlobalPipes"
            and n.child_by_field_name("arguments") is not None
            and any(_is_validation_pipe(a) for a in n.child_by_field_name("arguments").named_children)
            for fi in self.idx.values() for n in _walk(fi.root))

    def _collect_providers(self, rel: str, fi: FileIndex) -> None:
        for n in _walk(fi.root):
            if n.type != "decorator" or not n.named_children:
                continue
            expr = n.named_children[0]
            if _nest_decorator_name(fi, expr) != "Module":
                continue
            args = expr.child_by_field_name("arguments")
            obj = args.named_children[0] if args is not None and args.named_children else None
            if obj is None or obj.type != "object":
                continue
            for prop in obj.named_children:
                key, val = prop.child_by_field_name("key"), prop.child_by_field_name("value")
                if key is None or val is None or _string_value(key) != "providers" or val.type != "array":
                    continue
                for item in val.named_children:
                    if item.type != "object":
                        continue
                    fields = {}
                    for f in item.named_children:
                        k, v = f.child_by_field_name("key"), f.child_by_field_name("value")
                        if k is not None and v is not None:
                            fields[_string_value(k)] = v
                    tok, cls = fields.get("provide"), fields.get("useClass") or fields.get("useExisting")
                    if tok is None or cls is None or cls.type != "identifier":
                        continue
                    if tok.type == "string":
                        token = _string_value(tok)
                    elif tok.type == "identifier":
                        token = _text(tok)
                    else:
                        continue
                    spec = fi.imports.get(_text(cls)) or fi.requires.get(_text(cls))
                    target = self.resolve_module(rel, spec) if spec else None
                    if target is not None:
                        self.providers.setdefault(token, (target, _text(cls)))

    def resolve_module(self, rel: str, spec: str) -> str | None:
        """A relative import, or a baseUrl-style alias such as `src/enum.js` (a common tsconfig
        setup: the first segment is a top-level folder of the repo). TypeScript ESM imports name
        the compiled `.js` file, so `.js` also tries the `.ts` source."""
        if spec.startswith("."):
            base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
        elif spec.split("/", 1)[0] in self.top_dirs:
            base = posixpath.normpath(spec)
        else:
            return None  # a package from node_modules
        stems = [base]
        for js, ts in ((".js", ".ts"), (".jsx", ".tsx"), (".mjs", ".mts"), (".cjs", ".cts")):
            if base.endswith(js):
                stems.append(base[: -len(js)] + ts)
                stems.append(base[: -len(js)])
        for stem in stems:
            cands = [stem, *[stem + e for e in MODULE_EXTS], *[stem + "/index" + e for e in MODULE_EXTS]]
            for cand in cands:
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


def _decorator_call(d: Node) -> tuple[Node | None, list[Node]]:
    """(callee, arguments) of a decorator: `@Get('x')` -> (Get, ['x']); `@Req` -> (Req, [])."""
    expr = d.named_children[0] if d.named_children else None
    if expr is None:
        return None, []
    if expr.type == "call_expression":
        args = expr.child_by_field_name("arguments")
        return expr.child_by_field_name("function"), (args.named_children if args is not None else [])
    return expr, []


def _decorator_name(d: Node) -> str:
    fn, _ = _decorator_call(d)
    if fn is None:
        return ""
    if fn.type == "member_expression":
        p = fn.child_by_field_name("property")
        return _text(p) if p is not None else ""
    return _text(fn)


def _is_safe_pipe(a: Node) -> bool:
    """A pipe that turns the value into a number, boolean or enum: `ParseIntPipe`, `new ParseBoolPipe()`."""
    if a.type == "new_expression":
        a = a.child_by_field_name("constructor")
    if a is not None and a.type == "member_expression":
        a = a.child_by_field_name("property")
    return a is not None and _text(a) in SAFE_PIPES


def _is_validation_pipe(a: Node) -> bool:
    """`ValidationPipe`, `new ValidationPipe(...)` or `common.ValidationPipe`."""
    if a.type == "new_expression":
        a = a.child_by_field_name("constructor")
    if a is not None and a.type == "member_expression":
        a = a.child_by_field_name("property")
    return a is not None and _text(a) == "ValidationPipe"


def _class_decorators(cls: Node | None) -> list[Node]:
    if cls is None:
        return []
    out = [c for c in cls.children if c.type == "decorator"]
    if cls.parent is not None and cls.parent.type == "export_statement":
        out += [c for c in cls.parent.children if c.type == "decorator"]
    return out


def _method_decorators(fn_node: Node) -> list[Node]:
    """Decorators that sit directly above a method in its class body."""
    p = fn_node.parent
    if p is None:
        return []
    out: list[Node] = []
    for c in p.children:
        if c.id == fn_node.id:
            break
        if c.type == "decorator":
            out.append(c)
        elif c.type in FUNC_TYPES:
            out = []
    return out


def _safe_dto_fields(ri: "RepoIndex | None", rel: str, fn_node: Node) -> dict[str, set[str]]:
    """Handler param -> fields of its DTO class whose class-validator decorator forces a non-string
    value (@IsInt, @IsNumber, @IsBoolean, @IsEnum). String validators like @IsString are not safe."""
    out: dict[str, set[str]] = {}
    params = fn_node.child_by_field_name("parameters")
    if ri is None or params is None:
        return out
    for c in params.named_children:
        pat = c.child_by_field_name("pattern")
        ann = next((x for x in c.children if x.type == "type_annotation"), None)
        if pat is None or pat.type != "identifier" or ann is None or not ann.named_children:
            continue
        tnode = ann.named_children[0]
        if tnode.type != "type_identifier":
            continue
        tname = _text(tnode)
        fi = ri.idx[rel]
        target = rel
        if tname in fi.imports:
            target = ri.resolve_module(rel, fi.imports[tname])
            if target is None:
                continue
        tfi = ri.idx[target]
        cls = next((n for n in _walk(tfi.root) if n.type == "class_declaration" and
                    n.child_by_field_name("name") is not None and _text(n.child_by_field_name("name")) == tname), None)
        body = cls.child_by_field_name("body") if cls is not None else None
        safe: set[str] = set()
        for f in (body.named_children if body is not None else []):
            if f.type != "public_field_definition":
                continue
            fname = f.child_by_field_name("name")
            if fname is None:
                continue
            for d in (x for x in f.children if x.type == "decorator"):
                fn, _ = _decorator_call(d)
                if fn is None:
                    continue
                if fn.type == "member_expression":
                    local = _text(fn.child_by_field_name("property"))
                    o = fn.child_by_field_name("object")
                    spec = tfi.imports.get(_text(o)) if o is not None else None
                else:
                    local = _text(fn)
                    spec = tfi.imports.get(local)
                if local in SAFE_VALIDATORS and spec == "class-validator":
                    safe.add(_text(fname))
        if safe:
            out[_text(pat)] = safe
    return out


def _nest_param_inputs(fn_node: Node, ri: "RepoIndex | None" = None, rel: str = ""):
    """(name, source label, line, safe fields) for NestJS handler params marked @Body/@Param/
    @Query/@Headers/@Req. Destructured patterns give one entry per bound name. Params whose value
    is forced to a number/boolean/enum by a Parse*Pipe, @UsePipes, or a DTO validator are left out."""
    out: list[tuple[str, str, int, frozenset[str]]] = []
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return out
    safe_dto = _safe_dto_fields(ri, rel, fn_node)
    method_pipes = False
    for md in _method_decorators(fn_node) + _class_decorators(_class_of(fn_node)):
        if _decorator_name(md) == "UsePipes":
            _, args = _decorator_call(md)
            if args and all(_is_safe_pipe(a) for a in args):
                method_pipes = True

    def validates(decos: list[Node]) -> bool:
        return any(_decorator_name(d) == "UsePipes" and any(_is_validation_pipe(a) for a in _decorator_call(d)[1])
                   for d in decos)

    # class-validator decorators only run when a ValidationPipe is active: globally, on the
    # class or method (@UsePipes), or on the parameter itself (@Body(new ValidationPipe()))
    validation = ((ri is not None and ri.global_validation) or validates(_class_decorators(_class_of(fn_node)))
                  or validates(_method_decorators(fn_node)))
    for c in params.named_children:
        if c.type not in {"required_parameter", "optional_parameter"}:
            continue
        pat = c.child_by_field_name("pattern")
        if pat is None:
            continue
        names = [_text(pat)] if pat.type == "identifier" else _pattern_vars(pat)
        for d in c.children:
            if d.type != "decorator":
                continue
            fn, args = _decorator_call(d)
            if fn is None:
                continue
            nm = fn.child_by_field_name("property") if fn.type == "member_expression" else fn
            if nm is None or _text(nm) not in NEST_INPUTS:
                continue
            if method_pipes:
                continue
            # @Param('id', ParseIntPipe) or a pipe as the only argument, @Query(ParseIntPipe)
            if any(_is_safe_pipe(a) for a in args if a.type not in {"string", "template_string"}):
                continue
            param_validation = any(_is_validation_pipe(a) for a in args)
            safe = frozenset(safe_dto.get(names[0], ())) if (validation or param_validation) \
                and pat.type == "identifier" else frozenset()
            for name in names:  # `@Param() { id }`: every bound name is tainted
                out.append((name, f"{_text(d)} {_text(pat)}", _line(c), safe))
    return out


def _next_params(handler: Node) -> list[str]:
    """Names that carry Next.js dynamic route segments: the second handler parameter (`{ params }`,
    `context: { params }`, `params: Promise<{ id: string }>`). Empty when there is none."""
    params = handler.child_by_field_name("parameters")
    named = params.named_children if params is not None else []
    if len(named) < 2:
        return []
    second = named[1]
    if second.type in {"required_parameter", "optional_parameter"}:
        second = second.child_by_field_name("pattern") or second
    if "params" not in _text(second) and "context" not in _text(second).lower():
        return []
    return [v for v in _pattern_vars(second) if v not in {"string", "number", "boolean", "Promise", "any", "unknown"}]


def _sources(handler: Node, ri: "RepoIndex | None" = None, rel: str = "") -> list[Source]:
    from .routes import is_next_file
    seen: dict[str, Source] = {}
    for n in _walk(handler):
        if n.type == "member_expression":
            t = _text(n)
            for p in INPUT_PREFIXES:
                if t == p or t.startswith(p + "."):
                    seen.setdefault(t, Source(t, _line(n)))
                    break
            if is_next_file(rel) and _base_ident(n) in _next_params(handler):
                seen.setdefault(t, Source(t, _line(n)))
        elif n.type == "call_expression" and is_next_file(rel):  # `await request.json()`
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "member_expression" and _text(fn) in NEXT_BODY_CALLS:
                seen.setdefault(f"{_text(fn)}()", Source(f"{_text(fn)}()", _line(n)))
    for _, label, line, _ in _nest_param_inputs(handler, ri, rel):
        seen.setdefault(label, Source(label, line))
    if is_next_file(rel):
        for pname in _next_params(handler):
            if not any(s.expr.startswith(pname) for s in seen.values()):
                seen.setdefault(pname, Source(pname, _line(handler)))
    return sorted(seen.values(), key=lambda s: s.line)


# ---------- light taint: does request input reach this call? ----------

def _input_prefix(t: str) -> bool:
    return any(t == p or t.startswith(p + ".") for p in INPUT_PREFIXES)


def _base_ident(n: Node) -> str | None:
    """`payload.user.name` -> 'payload'; None when the base is not a plain identifier."""
    while n.type == "member_expression":
        n = n.child_by_field_name("object")
        if n is None:
            return None
    return _text(n) if n.type == "identifier" else None


def _pattern_vars(pat: Node | None) -> list[str]:
    """Names bound by a pattern: `{ a, b: c }`, `[x, ...rest]`, or a plain identifier."""
    if pat is None:
        return []
    if pat.type in {"identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier",
                    "rest_pattern"}:
        return [c for c in [_text(pat)] if pat.type != "rest_pattern"] or \
               [_text(x) for x in pat.named_children if x.type == "identifier"]
    if pat.type == "pair_pattern":
        return _pattern_vars(pat.child_by_field_name("value"))
    if pat.type == "assignment_pattern":
        return _pattern_vars(pat.child_by_field_name("left"))
    out: list[str] = []
    for c in pat.named_children:
        out += _pattern_vars(c)
    return out


def _expr_taint(n: Node | None, tainted: dict[str, str], where: str = "") -> str | None:
    """The chain of where request input enters `n`, or None if `n` carries none."""
    if n is None:
        return None
    at = f"{where}:{_line(n)}" if where else f"line {_line(n)}"
    if n.type == "call_expression":
        fn = n.child_by_field_name("function")
        if fn is not None and fn.type == "member_expression" and _text(fn) in NEXT_BODY_CALLS:
            return f"{_text(fn)}() ({at})"  # await req.json(): the request body itself
    if n.type == "member_expression":
        t = _text(n)
        if t in tainted:  # exact key: `dto.qty` mapped to "" means the field is known safe
            return tainted[t] or None
        if _input_prefix(t):
            return f"{t} ({at})"
        base = _base_ident(n)
        if base is not None and base in tainted:
            return tainted[base] or None
        return _child_taint(n, tainted, where)
    if n.type == "identifier":
        return tainted.get(_text(n)) or None
    if n.type in {"string", "number", "true", "false", "null", "undefined", "regex"}:
        return None
    return _child_taint(n, tainted, where)


def _child_taint(n: Node, tainted: dict[str, str], where: str = "") -> str | None:
    for c in n.named_children:
        hit = _expr_taint(c, tainted, where)
        if hit:
            return hit
    return None


def _taint(fn_node: Node, initial: dict[str, str] | None = None, where: str = "") -> dict[str, str]:
    """Local names that carry request input -> the chain from the request to the name.
    Follows assignments, destructuring and property access within one function."""
    tainted: dict[str, str] = dict(initial or {})
    at = f"{where}:" if where else "line "
    for _ in range(4):
        before = dict(tainted)
        for n in _walk(fn_node):
            if n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                hit = _expr_taint(value, tainted, where) if name is not None else None
                for v in _pattern_vars(name) if hit else []:
                    tainted.setdefault(v, f"{hit} -> {v} ({at}{_line(n)})")
            elif n.type == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and left.type == "identifier" and right is not None:
                    hit = _expr_taint(right, tainted, where)
                    if hit:
                        tainted.setdefault(_text(left), f"{hit} -> {_text(left)} ({at}{_line(n)})")
        if tainted == before:
            break
    return tainted


def _innermost_call(call: Node) -> Node:
    """`db.prepare(sql).all(x)` -> the `db.prepare(sql)` call, where the query text is."""
    fn = call.child_by_field_name("function")
    while fn is not None and fn.type == "member_expression":
        obj = fn.child_by_field_name("object")
        if obj is None or obj.type != "call_expression":
            break
        call, fn = obj, obj.child_by_field_name("function")
    return call


def _payload_taint(call: Node, kind: str, tainted: dict[str, str], where: str = "") -> str | None:
    """Request input reaching the part of the call that forms the query, command or path.
    For SQL only the query text counts: values bound separately (`?`) are parameters."""
    args = _innermost_call(call).child_by_field_name("arguments")
    nodes = list(args.named_children) if args is not None else []
    if kind == "sql":
        nodes = nodes[:1]
    for p in nodes:
        hit = _expr_taint(p, tainted, where)  # the argument as a whole: `await req.json()`, a call
        if hit:
            return hit
        for c in _walk(p):
            if c.type not in {"identifier", "member_expression"}:
                continue
            if c.parent is not None and c.parent.type == "member_expression":
                continue  # part of a larger member expression, tested as a whole
            hit = _expr_taint(c, tainted, where)
            if hit:
                return hit
    return None


def _sinks(fn_node: Node, file: str, tainted: dict[str, str] | None = None) -> list[Sink]:
    tainted = _taint(fn_node, where=file) if tainted is None else tainted
    out: list[Sink] = []
    for n in _walk(fn_node):
        if n.type == "pair":  # {$where: "..."} server-side JS in a Mongo query
            key, val = n.child_by_field_name("key"), n.child_by_field_name("value")
            if key is not None and val is not None and _string_value(key) == "$where":
                hit = _expr_taint(val, tainted, file)
                out.append(Sink("nosql", "$where", _line(n), _is_dynamic(val), file,
                                tainted=bool(hit), trace=hit or ""))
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
        hit = _payload_taint(n, kind, tainted, file)
        out.append(Sink(kind, name, _line(n), dynamic, file, tainted=bool(hit), trace=hit or ""))
    # chained calls like db.prepare(sql).all() hit one sink twice: keep one per (kind, line),
    # preferring the dynamic one and keeping any taint evidence from either.
    best: dict[tuple[str, int], Sink] = {}
    for s in out:
        k = (s.kind, s.line)
        b = best.get(k)
        if b is None:
            best[k] = s
        elif s.dynamic and not b.dynamic:
            s.tainted, s.trace = s.tainted or b.tainted, s.trace or b.trace
            best[k] = s
        else:
            b.tainted, b.trace = b.tainted or s.tainted, b.trace or s.trace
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


def _class_of(node: Node) -> Node | None:
    cls = node.parent
    while cls is not None and cls.type not in {"class_declaration", "class"}:
        cls = cls.parent
    return cls


def _inject_token(c: Node) -> str | None:
    """`@Inject('USERS')` -> 'USERS'; `@Inject(UsersService)` -> 'UsersService'."""
    for d in c.children:
        if d.type != "decorator" or not d.named_children:
            continue
        expr = d.named_children[0]
        if expr.type != "call_expression":
            continue
        fn = expr.child_by_field_name("function")
        nm = fn.child_by_field_name("property") if fn is not None and fn.type == "member_expression" else fn
        if nm is None or _text(nm) != "Inject":
            continue
        args = expr.child_by_field_name("arguments")
        if args is None or not args.named_children:
            continue
        a = args.named_children[0]
        if a.type == "string":
            return _string_value(a)
        if a.type == "identifier":
            return _text(a)
    return None


def _injected(ri: RepoIndex, rel: str, node: Node) -> dict[str, list[str]]:
    """`this.<name>` -> candidate files of the class, for services injected into the NestJS class.
    Handles constructor parameter properties (`private readonly users: UsersService`),
    `constructor(users: UsersService) { this.users = users; }`, and `@Inject()` on a class property.
    Resolves through `@Inject` tokens and interface-typed parameters via `@Module` providers."""
    cls = _class_of(node)
    if cls is None:
        return {}
    body = cls.child_by_field_name("body")
    ctor = next((c for c in (body.named_children if body is not None else [])
                 if c.type == "method_definition" and _text(c.child_by_field_name("name")) == "constructor"), None)
    params = ctor.child_by_field_name("parameters") if ctor is not None else None
    types: dict[str, str] = {}
    tokens: dict[str, str] = {}
    for c in (params.named_children if params is not None else []):
        pat = c.child_by_field_name("pattern") if c.type in {"required_parameter", "optional_parameter"} else None
        ann = next((x for x in c.children if x.type == "type_annotation"), None)
        if pat is None or pat.type != "identifier":
            continue
        tok = _inject_token(c)
        if tok:
            tokens[_text(pat)] = tok
        if ann is None:
            continue
        tnode = ann.named_children[0] if ann.named_children else None
        if tnode is not None and tnode.type == "generic_type":  # Repository<User> -> Repository
            tnode = tnode.child_by_field_name("name") or (tnode.named_children[0] if tnode.named_children else None)
        if tnode is not None and tnode.type == "type_identifier":
            types[_text(pat)] = _text(tnode)
    # `this.x = x` in the constructor body: property name -> parameter name
    props: dict[str, str] = {name: name for name in types | tokens}
    cbody = ctor.child_by_field_name("body") if ctor is not None else None
    for n in _walk(cbody) if cbody is not None else []:
        if n.type == "assignment_expression":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is not None and right is not None and left.type == "member_expression" \
                    and right.type == "identifier" and _text(right) in (types | tokens):
                o, p = left.child_by_field_name("object"), left.child_by_field_name("property")
                if o is not None and _text(o) == "this" and p is not None:
                    props[_text(p)] = _text(right)
    # `@Inject(TOKEN) private readonly repo: IRepo;` as a class property
    fields: list[tuple[str, str | None, str | None]] = []
    for f in (body.named_children if body is not None else []):
        if f.type != "public_field_definition":
            continue
        fname = f.child_by_field_name("name")
        if fname is None:
            continue
        tok = _inject_token(f)
        ann = next((x for x in f.children if x.type == "type_annotation"), None)
        tname = None
        if ann is not None and ann.named_children:
            tn = ann.named_children[0]
            if tn.type == "generic_type":
                tn = tn.child_by_field_name("name") or (tn.named_children[0] if tn.named_children else None)
            if tn is not None and tn.type == "type_identifier":
                tname = _text(tn)
        if tok or tname:
            fields.append((_text(fname), tok, tname))
    fi = ri.idx[rel]

    def candidates(tok: str | None, tname: str | None) -> list[str]:
        cands: list[str] = []
        if tok is not None:
            if tok in ri.providers:
                cands.append(ri.providers[tok][0])
            spec = fi.imports.get(tok) or fi.requires.get(tok)
            target = ri.resolve_module(rel, spec) if spec else None
            if target is not None:
                cands.append(target)
        if tname is not None:
            spec = fi.imports.get(tname) or fi.requires.get(tname)
            target = ri.resolve_module(rel, spec) if spec else None
            if target is not None:
                cands.append(target)
            if tname in ri.providers:
                cands.append(ri.providers[tname][0])
        return list(dict.fromkeys(cands))

    out: dict[str, list[str]] = {}
    for prop, pname in props.items():
        out[prop] = candidates(tokens.get(pname), types.get(pname))
    for prop, tok, tname in fields:
        out.setdefault(prop, candidates(tok, tname))
    return out


DB_INJECT_DECORATORS = {"InjectModel", "InjectRepository", "InjectDataSource", "InjectConnection",
                        "InjectEntityManager", "InjectKnex", "InjectKysely"}


def _db_clients(ri: RepoIndex, rel: str, node: Node) -> set[str]:
    """Injected `this.<name>`s that are database clients rather than application services: injected
    with @InjectModel/@InjectRepository/..., typed with a class from a package (DataSource from
    typeorm, Kysely, Model from mongoose, PrismaClient, ...), or named like one (db, pool, knex...).
    Their calls are the database calls, so they stay sinks; an app service is a hop."""
    cls = _class_of(node)
    body = cls.child_by_field_name("body") if cls is not None else None
    if body is None:
        return set()
    fi = ri.idx[rel]
    ctor = next((c for c in body.named_children
                 if c.type == "method_definition" and _text(c.child_by_field_name("name")) == "constructor"), None)
    params = ctor.child_by_field_name("parameters") if ctor is not None else None
    members = [c for c in (params.named_children if params is not None else [])
               if c.type in {"required_parameter", "optional_parameter"}]
    members += [f for f in body.named_children if f.type == "public_field_definition"]
    out: set[str] = set()
    for m in members:
        nm = m.child_by_field_name("pattern") if m.type != "public_field_definition" else m.child_by_field_name("name")
        if nm is None:
            continue
        name = _text(nm)
        decos = {_decorator_name(d) for d in m.children if d.type == "decorator"}
        tname = None
        ann = next((x for x in m.children if x.type == "type_annotation"), None)
        if ann is not None and ann.named_children:
            tn = ann.named_children[0]
            if tn.type == "generic_type":
                tn = tn.child_by_field_name("name") or (tn.named_children[0] if tn.named_children else None)
            if tn is not None and tn.type == "type_identifier":
                tname = _text(tn)
        spec = (fi.imports.get(tname) or fi.requires.get(tname)) if tname else None
        from_package = bool(spec) and not spec.startswith(".") and spec.split("/", 1)[0] not in ri.top_dirs
        if decos & DB_INJECT_DECORATORS or from_package or DB_RECEIVER.search(name):
            out.add(name)
    return out


def _class_method(node: Node, name: str) -> Node | None:
    """The method `name` of the class that `node` sits in."""
    cls = _class_of(node)
    body = cls.child_by_field_name("body") if cls is not None else None
    for m in (body.named_children if body is not None else []):
        if m.type == "method_definition":
            nm = m.child_by_field_name("name")
            if nm is not None and _text(nm) == name:
                return m
    return None


def _calls(ri: RepoIndex, file: str, node: Node, unresolved: list[str] | None = None):
    """Yield (label, call node, target file, target method) for each call in `node` that resolves
    to a function: `dao.method(...)`, `this.service.method(...)` and `this.method(...)`.
    When `unresolved` is given, calls on an injected service whose body is not in the repo (or not
    read because of the file cap) are appended there, so triage knows the deciding code is missing."""
    injected = _injected(ri, file, node)
    clients = _db_clients(ri, file, node) if unresolved is not None else set()
    for n in _walk(node):
        if n.type != "call_expression":
            continue
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            continue
        obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
        if obj is None or prop is None:
            continue
        p, r = _text(prop), None
        if obj.type == "identifier":
            r = ri.lookup_member(file, _text(obj), p)
        elif _text(obj) == "this":
            m = _class_method(node, p)
            r = (file, m) if m is not None else None
        elif obj.type == "member_expression" and obj.child_by_field_name("object") is not None \
                and _text(obj.child_by_field_name("object")) == "this":
            prop_name = _text(obj.child_by_field_name("property"))
            for target in injected.get(prop_name, []):
                m = ri.idx[target].funcs.get(p)
                if m is not None:
                    r = (target, m)
                    break
            if r is None and prop_name in injected and prop_name not in clients and unresolved is not None:
                unresolved.append(_text(n))  # the service's body was never available
        if r is not None and r[1] is not node:
            label = f"{_text(obj)}.{p}"
            yield label, n, r[0], r[1]


MAX_HOPS = 3


def _trace_hops(ri: RepoIndex, hfile: str, handler: Node, htaint: dict[str, str]):
    """Follow calls out of the handler up to MAX_HOPS deep, carrying taint across each hop.
    Yields (steps, file, method, taint) where steps is [(label, summary, caller file, callee file)]
    along the chain. A method already visited without user input is visited again if a later
    call reaches it with user input, so a shared helper is never silently skipped."""
    out: list[tuple[list, str, Node, dict[str, str]]] = []
    done: set[tuple[str, int, bool]] = set()  # (file, method, reached with user input)

    def rec(file: str, node: Node, taint: dict[str, str], steps: list, depth: int,
            ancestors: frozenset) -> None:
        for label, call, tfile, tnode in list(_calls(ri, file, node)):
            if depth > MAX_HOPS:
                continue
            key = (tfile, tnode.start_byte)
            if key in ancestors:  # recursion cycle, not a new hop
                continue
            params = _param_list(tnode)
            initial: dict[str, str] = {}
            call_args = call.child_by_field_name("arguments")
            for i, a in enumerate(call_args.named_children if call_args is not None else []):
                if i >= len(params) or not params[i]:
                    continue
                hit = _expr_taint(a, taint, file)
                if hit:
                    initial[params[i]] = f"{hit} -> {params[i]} ({file}:{_line(call)})"
                if a.type == "identifier":  # carry known-safe DTO fields to the callee's parameter
                    prefix = _text(a) + "."
                    for k, v in taint.items():
                        if k.startswith(prefix) and not v:
                            initial[params[i] + k[len(prefix) - 1:]] = ""
            dtaint = _taint(tnode, initial, where=tfile)
            dkey = (tfile, tnode.start_byte, any(dtaint.values()))
            if dkey in done:
                continue
            done.add(dkey)
            nsteps = steps + [(label, _call_summary(label, call), file, tfile)]
            out.append((nsteps, tfile, tnode, dtaint))
            rec(tfile, tnode, dtaint, nsteps, depth + 1, ancestors | {key})

    rec(hfile, handler, htaint, [], 1, frozenset({(hfile, handler.start_byte)}))
    return out


def _paths_for_route(ri: RepoIndex, fr: FoundRoute) -> list[Path_]:
    out: list[Path_] = []
    resolved = _resolve_handler(ri, fr.file, fr.handler_args)
    hfile, handler = resolved if resolved else (fr.file, None)
    sources = _sources(handler, ri, hfile) if handler is not None else []
    if fr.server_action and handler is not None:
        # a Server Action's arguments are attacker-controlled: the client calls it with anything
        for name in sorted(_param_names(handler)):
            if name not in {s.expr for s in sources}:
                sources.append(Source(name, _line(handler)))
    hsnip = _text(handler) if handler is not None else _text(fr.call)
    common = dict(file=hfile, route=fr.full_path, method=fr.method, route_file=fr.file,
                  handler_line=_line(handler) if handler is not None else fr.line,
                  confidence=fr.confidence, condition=fr.condition, guards=list(fr.guards),
                  provable=not fr.server_action)
    if fr.non_prod:  # a route that only exists outside production is a finding on its own
        out.append(Path_(id=f"{fr.method} {fr.full_path}:env:{fr.line}", sources=sources, snippet=hsnip,
                         sink=Sink("env_route", f"only when {fr.condition}", fr.line, False, fr.file),
                         **common))
    if handler is None or not sources:
        return out
    hinit: dict[str, str] = {}
    unresolved: list[str] = []
    for name, label, line, safe in _nest_param_inputs(handler, ri, hfile):
        hinit[name] = f"{label} ({hfile}:{line})"
        for f in safe:
            hinit[f"{name}.{f}"] = ""  # a DTO field coerced to a number/boolean/enum: not tainted
    from .routes import is_next_file
    if is_next_file(hfile):
        for pname in _next_params(handler):
            hinit.setdefault(pname, f"route params ({hfile}:{_line(handler)})")  # never coerced
    if fr.server_action:
        for name in _param_names(handler):
            hinit.setdefault(name, f"server action argument ({hfile}:{_line(handler)})")
    htaint = _taint(handler, hinit, where=hfile)
    # `dao.insert(...)` in the handler looks like a database call, but it is the hop itself:
    # the real query is inside the method, so keep only the hop to avoid reporting it twice.
    # A call on an injected service (`this.items.remove(id)`) is a hop even when its file was not
    # read: the method body holds the query, so the call itself is not a database sink.
    injected_names = set(_injected(ri, hfile, handler)) - _db_clients(ri, hfile, handler)
    hop_vias = {label for label, *_ in _calls(ri, hfile, handler, unresolved)}
    candidates = [("", hfile, s, hsnip, unresolved) for s in _sinks(handler, hfile, htaint)
                  if s.call not in hop_vias and not _is_service_call(s.call, injected_names)]
    for steps, dfile, dnode, dtaint in _trace_hops(ri, hfile, handler, htaint):
        via = " -> ".join(label for label, *_ in steps)
        # Show the call at each hop and the deepest method's own body: the rest may hold
        # unrelated risky calls, and the model would credit them to this sink.
        dsnip = f"// route handler ({hfile}) calls:\n{steps[0][1]}\n"
        for prev, cur in pairwise(steps):
            dsnip += f"\n// {prev[0]} (in {prev[3]}) calls:\n{cur[1]}\n"
        dsnip += f"\n// --- {steps[-1][0]} is defined in {dfile} ---\n" + _text(dnode)
        # unread calls inside the reached method decide this path too (a service that asks
        # another, unread, service for the file path): they get the same warning and score cap
        hop_unresolved: list[str] = []
        deeper = {label for label, *_ in _calls(ri, dfile, dnode, hop_unresolved)}
        injected_d = set(_injected(ri, dfile, dnode)) - _db_clients(ri, dfile, dnode)
        chain_unresolved = list(dict.fromkeys(unresolved + hop_unresolved))
        candidates += [(via, dfile, s, dsnip, chain_unresolved) for s in _sinks(dnode, dfile, dtaint)
                       if s.call not in deeper and not _is_service_call(s.call, injected_d)]
    for i, (via, sfile, s, snip, unres) in enumerate(candidates):
        out.append(Path_(id=f"{fr.method} {fr.full_path}:{sfile}:{s.line}:{i}", sources=sources, sink=s,
                         via=via, snippet=snip, unresolved=list(unres), **common))
    if not ri.nosql:  # NoSQL calls are only risky where the repo actually uses MongoDB/mongoose
        out = [p for p in out if p.sink.kind != "nosql"]
    return out


def map_sources(sources: dict[str, bytes]) -> list[Path_]:
    ri = RepoIndex(sources)
    return [p for fr in discover(ri) for p in _paths_for_route(ri, fr)]


def map_source(code: bytes, file: str) -> list[Path_]:
    return map_sources({file: code})


def _is_service_call(call: str, injected_names: set[str]) -> bool:
    """A call on an injected application service (not a database client): a hop, never a sink."""
    return any(call.startswith(f"this.{n}.") for n in injected_names)


def _has_nosql_dep(root: Path, files: list[str] | None = None) -> bool:
    """True when the repo uses MongoDB: the root manifest, or the manifest of any workspace app
    that holds scanned files (a monorepo root rarely lists `mongoose`; `apps/api/package.json` does).
    With no manifest at all (pasted code, a bare folder) NoSQL detection stays on."""
    dirs = {Path(".")}
    for f in files or []:
        parent = Path(f).parent
        while parent != Path("."):
            dirs.add(parent)
            parent = parent.parent
    found = False
    for d in dirs:
        try:
            pkg = json.loads((root / d / "package.json").read_text())
        except (OSError, json.JSONDecodeError):
            continue
        found = True
        deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
        if "mongodb" in deps or "mongoose" in deps:
            return True
    return not found


def map_repo(root: Path, files: list[str]) -> list[Path_]:
    js = [f for f in files if f.endswith(MODULE_EXTS)]
    py = [f for f in files if f.endswith(".py")]
    php = [f for f in files if f.endswith(".php")]
    ri = RepoIndex({f: (root / f).read_bytes() for f in js})
    ri.nosql = _has_nosql_dep(root, js)
    out = [p for fr in discover(ri) for p in _paths_for_route(ri, fr)]
    if py:
        from .pymapper import map_python
        out += map_python({f: (root / f).read_bytes() for f in py})
    if php:
        from .phpmapper import map_php
        out += map_php({f: (root / f).read_bytes() for f in php})
    return out


def rank_paths(paths: list[Path_]) -> list[Path_]:
    """Most likely worth a model call first: a dynamic argument that request input reaches,
    then any dynamic argument, then the nastier sink kinds."""
    return sorted(paths, key=lambda p: (not (p.sink.dynamic and p.sink.tainted), not p.sink.dynamic,
                                        KIND_ORDER.get(p.sink.kind, 9), p.confidence == "low", bool(p.via)))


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
            g.sink.tainted = g.sink.tainted or p.sink.tainted
            g.sink.trace = g.sink.trace or p.sink.trace
    return list(groups.values())
