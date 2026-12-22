"""Step 2: Tree-sitter map. Finds routes, user input and risky calls, then pairs
input and risky call into candidate paths. Plain code, no model.

Handlers can be inline (`app.post('/x', (req, res) => ...)`) or named and imported from
another file (`app.post('/x', handler.method)`). One hop into data-access methods
(`dao.method(...)`) is followed, because that is where queries usually live. A light taint
pass records whether request input reaches each risky call, and the chain it took."""
import json
import posixpath
import copy
import re
from itertools import pairwise
from dataclasses import dataclass, field, asdict
from pathlib import Path

import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts
from tree_sitter import Language, Node, Parser

from .jsresolver import MODULE_EXTS, ModuleResolver
from .routes import FoundRoute, _param_list, _param_names, _Syms, discover, framework_file, is_next_file
from .dataflow import (SCHEMA_VERSION, ANALYSIS_BUDGET, MAX_CALL_DEPTH, MAX_CALL_EDGES,
                       MAX_CONTEXTS_PER_FUNCTION, MAX_HOPS, MAX_LOOP_ITERATIONS, ProgramState, Val, SAFE,
                       assign_step, bound_val, combine, flow_confidence, join, merge_steps,
                       mitigation_confidence, source_val, transform)

PARSER = Parser(Language(tsjs.language()))
TS_PARSERS = {
    ".ts": Parser(Language(tsts.language_typescript())),
    ".mts": Parser(Language(tsts.language_typescript())),
    ".cts": Parser(Language(tsts.language_typescript())),
    ".tsx": Parser(Language(tsts.language_tsx())),
}
# MAX_HOPS stays 3 for sink attribution (the documented product limit); return-value
# propagation and the call graph use MAX_CALL_DEPTH / MAX_CALL_EDGES / MAX_CONTEXTS_PER_FUNCTION
# from dataflow.py (brief §3.1).


def _parser_for(rel: str) -> Parser:
    return TS_PARSERS.get(posixpath.splitext(rel)[1], PARSER)


HTTP_METHODS = {"get", "post", "put", "delete", "patch", "all"}
INPUT_PREFIXES = ("req.body", "req.query", "req.params", "req.headers", "req.cookies",
                  "req.nextUrl", "request.nextUrl",  # last two: Next.js App Router request objects
                  "req.url", "request.url",  # the request URL itself: new URL(request.url)
                  "request.body", "request.query", "request.params", "request.headers",  # Fastify
                  "request.cookies")
NEXT_BODY_CALLS = {"req.json", "request.json", "req.formData", "request.formData", "req.text",
                   "request.text", "req.blob", "request.blob"}
# Hono: request input is read through method calls on `c.req` (`c.req.query('cmd')`, `await c.req.json()`)
HONO_REQ_RE = re.compile(r"^[A-Za-z_$][\w$]*\.req\.(query|param|json|text|parseBody|formData|header|"
                         r"queries|arrayBuffer|valid)$")


def _is_hono_input_call(n: Node) -> bool:
    if n.type != "call_expression":
        return False
    fn = n.child_by_field_name("function")
    return fn is not None and fn.type == "member_expression" and bool(HONO_REQ_RE.match(_text(fn)))


# Meta-framework request input (SvelteKit, Remix, Nuxt): request bodies, URL search params, route
# params and Nitro's event helpers.
REQUEST_BODY_RE = re.compile(r"(?:^|\.)(?:request|req)\.(json|formData|text|blob|arrayBuffer)$")
FRAMEWORK_PARAMS_RE = re.compile(r"^(?:event\.)?params(?:\.[\w$]+)*$")
NUXT_INPUT_FUNCS = {"getQuery", "readBody", "readRawBody", "getRouterParam", "getHeader",
                    "getHeaders", "readMultipartFormData", "getValidatedQuery", "getRequestURL"}


def _framework_input(n: Node, rel: str) -> str | None:
    """Source text when `n` reads request input through a meta-framework's own API."""
    fw = framework_file(rel)
    if fw is None:
        return None
    if n.type == "call_expression":
        fn = n.child_by_field_name("function")
        if fn is None:
            return None
        if fn.type == "member_expression":
            t = _text(fn)
            if REQUEST_BODY_RE.search(t):
                return f"{t}()"
            if fw == "nuxt" and _text(fn.child_by_field_name("property")) in NUXT_INPUT_FUNCS:
                return _text(n)
        elif fn.type == "identifier" and fw == "nuxt" and _text(fn) in NUXT_INPUT_FUNCS:
            return _text(n)
    elif n.type == "member_expression":
        t = _text(n)
        if FRAMEWORK_PARAMS_RE.match(t):
            return t
    return None


def _search_params(n: Node) -> tuple[Node | None, str] | None:
    """(receiver node, source text) for `X.searchParams.get(...)` (getAll/has too) or `X.searchParams`.
    Whether the receiver is request-derived is checked by the caller: a constant
    `new URL('https://example.test/')` is not request input."""
    if n.type == "call_expression":
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "member_expression":
            return None
        if _text(fn.child_by_field_name("property")) not in {"get", "getAll", "has"}:
            return None
        obj = fn.child_by_field_name("object")
        if obj is None or obj.type != "member_expression" \
                or _text(obj.child_by_field_name("property")) != "searchParams":
            return None
        return obj.child_by_field_name("object"), _text(n)
    if n.type == "member_expression" and _text(n.child_by_field_name("property")) == "searchParams":
        return n.child_by_field_name("object"), _text(n)
    return None


def _request_seeds(handler: Node, rel: str) -> dict[str, str]:
    """Request input a file-routed handler receives through its parameters, by the name it is bound
    to: `{ params: p }` -> `p`, `{ url }` -> `url`, `event` -> `event.url`/`event.params`."""
    fw = framework_file(rel)
    params = handler.child_by_field_name("parameters")
    if params is not None:
        named = [c for c in params.named_children if c.type != "comment"]
    else:  # `event => ...`
        single = handler.child_by_field_name("parameter")
        named = [single] if single is not None else []
    if fw not in {None, "sveltekit", "remix", "next"} or not named:
        return {}
    pat = named[0]
    if fw is None and any(c.type == "decorator" for c in pat.children):
        return {}  # a NestJS parameter: its decorator says what it holds
    if pat.type in {"required_parameter", "optional_parameter"}:
        pat = pat.child_by_field_name("pattern") or pat
    labels = {"params": "route params", "url": "request URL", "request": "request"}
    out: dict[str, str] = {}
    if pat.type == "identifier":
        nm = _text(pat)
        if is_next_file(rel):  # the first argument is the request itself
            out |= {f"{nm}.url": labels["url"], f"{nm}.nextUrl": labels["url"]}
        if fw in {"sveltekit", "remix"}:
            out |= {f"{nm}.params": labels["params"], f"{nm}.request": labels["request"]}
        if fw == "sveltekit":
            out[f"{nm}.url"] = labels["url"]
    elif pat.type == "object_pattern" and fw in {"sveltekit", "remix"}:
        wanted = {"params", "request"} | ({"url"} if fw == "sveltekit" else set())
        for c in pat.named_children:
            key, target = _text(c), c
            if c.type == "pair_pattern":
                key, target = _text(c.child_by_field_name("key")), c.child_by_field_name("value")
            elif c.type == "object_assignment_pattern":  # `{ params = {} }`
                target = c.child_by_field_name("left")
                key = _text(target)
            if key not in wanted:
                continue
            for nm in _pattern_vars(target):
                if key == "request":
                    out[f"{nm}.url"] = labels["url"]
                else:
                    out[nm] = labels[key]
    elif pat.type == "object_pattern":  # Express, Fastify, Next.js: `({ body, query: q }, res) => ...`
        for c in pat.named_children:
            key, target = _text(c), c
            if c.type == "pair_pattern":
                key, target = _js_key(c.child_by_field_name("key")), c.child_by_field_name("value")
            elif c.type == "object_assignment_pattern":
                key = _text(c.child_by_field_name("left"))
            if f"req.{key}" in INPUT_PREFIXES:
                out |= {nm: f"req.{key}" for nm in _pattern_vars(target)}
    return out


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
KIND_ORDER = {"eval": 0, "shell": 1, "sql": 2, "nosql": 3, "env_route": 3, "path": 4,
              "ssrf": 2, "ssti": 2, "deserialization": 1, "prototype_pollution": 2, "xss": 2,
              "open_redirect": 4}
# Task 12 families: only recorded when the argument is dynamic, tainted or unknown (a fixed URL,
# local redirect or literal template is not a finding).
NEW_FAMILIES = {"ssrf", "open_redirect", "xss", "ssti", "deserialization", "prototype_pollution"}
SSRF_MODULES = {"axios", "got", "node-fetch", "undici", "superagent", "needle", "request", "ky"}
SSRF_METHODS = {"get", "post", "put", "delete", "patch", "head", "options", "request", "fetch"}
SSTI_MODULES = {"ejs", "pug", "handlebars", "mustache", "nunjucks", "lodash", "underscore"}
PROTO_MODULES = {"lodash", "lodash/merge", "lodash.set", "lodash.defaultsdeep", "object-path",
                 "dot-prop", "deepmerge", "deep-extend", "merge"}
PROTO_METHODS = {"merge", "mergeWith", "defaultsDeep", "set", "setWith", "update", "updateWith"}
REDIRECT_RECEIVERS = {"res", "response", "reply"}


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
    # --- additive, schema-versioned evidence fields (brief §2.4, §10) ---
    schema_version: str = SCHEMA_VERSION
    provenance: list = field(default_factory=list)  # structured steps: source -> ... -> sink
    taint_certainty: str = ""  # tainted | untainted | unknown ("" on runs saved before v1.1)
    sink_confidence: str = ""  # high | medium | low | unresolved
    rule: str = ""             # which classification rule matched, for explanation
    analysis_partial: bool = False           # fixed point / budget did not finish (Task 7)
    partial_reasons: list = field(default_factory=list)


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
    # --- additive, schema-versioned evidence fields (brief §10) ---
    schema_version: str = SCHEMA_VERSION
    discovery_confidence: str = ""   # high | low (from route discovery)
    flow_confidence: str = ""        # high | medium | low | unknown
    sink_confidence: str = ""        # high | medium | low | unresolved
    mitigation_confidence: str = ""  # high | medium | none_found
    execution_status: str = "not_attempted"  # not_attempted | attempted | inconclusive | proven
    fix_status: str = "not_attempted"        # not_attempted | attempted | fix_verified
    mitigations: list = field(default_factory=list)  # typed facts (kind, families, confidence, ...)
    provenance: list = field(default_factory=list)   # same structured steps as sink.provenance
    analysis_partial: bool = False                   # analysis incomplete (budget / non-convergence)
    partial_reasons: list = field(default_factory=list)
    dependencies: list = field(default_factory=list)  # FastAPI Depends/Security facts (Task 9)
    fingerprint: str = ""  # stable finding fingerprint, independent of line numbers (Task 11)
    evidence_state: str = ""  # evidence state machine state (Task 11; set from run records)

    def to_dict(self) -> dict:
        return asdict(self)


def _text(n: Node) -> str:
    return n.text.decode("utf8", "replace")


def _walk(n: Node):
    """Structural traversal: everything, including nested function bodies (declarations, imports,
    module indexes). Analysis uses `_body_walk` instead."""
    yield n
    for c in n.children:
        yield from _walk(c)


def _is_inline_invoked(fn: Node) -> bool:
    """A function expression that is directly an argument to a call (`arr.map(x => ...)`,
    `dao.update(..., (err, row) => ...)`), an IIFE, or a `.then`/`.catch` callback: the call may
    invoke it. A nested `function unused() {}` or `const f = () => {}` is not invoked here."""
    p = fn.parent
    if p is None:
        return False
    if p.type == "arguments":
        return True
    if p.type == "parenthesized_expression" and p.parent is not None and p.parent.type == "call_expression":
        return True
    return p.type == "call_expression" and p.child_by_field_name("function") is fn


def _body_walk(n: Node, _root: Node | None = None):
    """Function-body traversal (brief §2.2): walks the current function, stopping at nested
    function boundaries. Inline-invoked callbacks are the one exception: they are syntactically
    nested but run under the call they are passed to, so their bodies are visited with their own
    parameter scope (closures still see outer symbols)."""
    root = _root or n
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        for c in reversed(cur.children):
            if c is not root and c.type in FUNC_TYPES and not _is_inline_invoked(c):
                continue
            stack.append(c)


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
        # local name -> (spec, kind: default|named|namespace, imported property/original name)
        self.import_bindings: dict[str, tuple[str, str, str | None]] = {}
        self.classes: dict[str, Node] = {}    # class name -> class_declaration
        self.instances: dict[str, str] = {}   # var -> class var (`var = new Class(...)`)
        self.node_count = 0
        for n in _walk(self.root):
            self.node_count += 1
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
            elif n.type == "class_declaration":
                name = n.child_by_field_name("name")
                if name is not None:
                    self.classes[_text(name)] = n

    def _import(self, n: Node) -> None:
        src = n.child_by_field_name("source")
        if src is None:
            return
        spec = _string_value(src)
        for clause in (c for c in n.children if c.type == "import_clause"):
            for c in clause.children:
                if c.type == "identifier":
                    self.imports[_text(c)] = spec
                    self.import_bindings[_text(c)] = (spec, "default", None)
                elif c.type == "namespace_import":
                    ids = [x for x in c.children if x.type == "identifier"]
                    if ids:
                        self.imports[_text(ids[0])] = spec
                        self.import_bindings[_text(ids[0])] = (spec, "namespace", None)
                elif c.type == "named_imports":
                    for s in c.named_children:
                        nm, al = s.child_by_field_name("name"), s.child_by_field_name("alias")
                        if nm is not None:
                            local = _text(al or nm)
                            self.imports[local] = spec
                            self.import_bindings[local] = (spec, "named", _text(nm))

    def _declarator(self, n: Node) -> None:
        name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
        if name is None or value is None:
            return
        spec = _require_spec(value)
        if spec:
            if name.type == "identifier":
                self.requires[_text(name)] = spec
                self.import_bindings.setdefault(_text(name), (spec, "default", None))
            elif name.type == "object_pattern":
                for c in name.named_children:
                    if c.type == "shorthand_property_identifier_pattern":
                        self.requires[_text(c)] = spec
                        self.import_bindings.setdefault(_text(c), (spec, "named", _text(c)))
                    elif c.type == "pair_pattern":
                        k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                        if k is not None and v is not None and v.type == "identifier":
                            local = _text(v)
                            self.requires[local] = spec
                            self.import_bindings.setdefault(local, (spec, "named", _string_value(k)))
        elif value.type == "new_expression":
            ctor = value.child_by_field_name("constructor")
            if ctor is not None and name.type == "identifier":
                self.instances[_text(name)] = _text(ctor)
        elif value.type in FUNC_TYPES and name.type == "identifier":
            self.funcs[_text(name)] = value


def _nest_decorator_name(fi: FileIndex, expr: Node) -> str | None:
    """The @nestjs/common export a decorator calls (`Module`, `Injectable`, ...), or None.
    Import aliases (`Module as M`) resolve to the original export name."""
    nm = expr.child_by_field_name("function") if expr.type == "call_expression" else expr
    if nm is None:
        return None
    if nm.type == "identifier":
        local = _text(nm)
        if fi.imports.get(local) != "@nestjs/common":
            return None
        binding = fi.import_bindings.get(local)
        return (binding[2] or local) if binding else local
    if nm.type == "member_expression":
        o, p = nm.child_by_field_name("object"), nm.child_by_field_name("property")
        if o is not None and p is not None and o.type == "identifier" \
                and fi.imports.get(_text(o)) == "@nestjs/common":
            return _text(p)
    return None


def _is_test_file(rel: str) -> bool:
    """Test/e2e bootstrap files: their global pipes do not protect the application routes."""
    low = rel.lower()
    parts = low.split("/")
    if any(p in {"test", "tests", "__tests__", "e2e", "testing"} for p in parts[:-1]):
        return True
    base = parts[-1]
    if ".spec." in base or ".test." in base or ".e2e-" in base or base.endswith("-spec.ts") \
            or base.endswith("-test.ts"):
        return True
    return base.startswith(("test-", "test_", "testing-", "testing_"))


class RepoIndex:
    def __init__(self, sources: dict[str, bytes], stats: dict | None = None):
        self.files = set(sources)
        self.top_dirs = {f.split("/", 1)[0] for f in sources if "/" in f}
        self.idx = {rel: FileIndex(rel, code) for rel, code in sources.items()}
        self.stats = stats if stats is not None else {}
        self.stats["nodes_visited"] = self.stats.get("nodes_visited", 0) + sum(
            fi.node_count for fi in self.idx.values())
        # shared module identity for route discovery and mapping (brief §3.3)
        self.resolver = ModuleResolver(self.files, self.top_dirs)
        self._exports_cache: dict[str, dict] = {}
        self._callee_cache: dict = {}       # (file, fn, arg signature) -> _JsResult
        self._callee_contexts: dict = {}    # (file, fn) -> number of distinct contexts
        self._active_calls: set = set()     # recursion guard for return propagation
        self._call_edges = 0
        self.nosql = True  # map_repo turns this off when the repo has no mongodb/mongoose dependency
        # NestJS module/provider graph + app-specific global pipes (brief §5.1, §5.2)
        self.classes: dict[tuple[str, str], Node] = {}
        self.modules: dict[tuple[str, str], dict] = {}
        self.provider_defs: dict[tuple, dict] = {}     # (module_key, token) -> provider descriptor
        self.global_module_keys: set = set()
        self.apps: list[dict] = []                     # NestFactory.create apps + their global pipes
        self.providers: dict[str, tuple[str, str]] = {}  # legacy token -> (file, class) for simple classes
        self._build_nest_graph()
        self.global_validation = any(app.get("validation_pipe") for app in self.apps)

    # ----- NestJS module graph, providers and app-specific pipes -----
    def resolve_class_ref(self, rel: str, expr: Node | None, depth: int = 0) -> tuple[str, Node, str] | None:
        """Resolve an expression naming a class (identifier, namespace/default import, require,
        `forwardRef(() => X)` or a dynamic-module call `X.forRoot(...)`) to (file, node, name)."""
        if expr is None or depth > 8:
            return None
        if expr.type == "await_expression" and expr.named_children:
            return self.resolve_class_ref(rel, expr.named_children[0], depth + 1)
        if expr.type == "call_expression":
            fn = expr.child_by_field_name("function")
            if fn is not None and fn.type == "identifier" and _text(fn) == "forwardRef":
                args = expr.child_by_field_name("arguments")
                inner = args.named_children[0] if args is not None and args.named_children else None
                if inner is not None and inner.type in FUNC_TYPES:
                    body = inner.child_by_field_name("body")
                    return self.resolve_class_ref(rel, body, depth + 1)
                return self.resolve_class_ref(rel, inner, depth + 1)
            if fn is not None and fn.type == "member_expression":
                obj = fn.child_by_field_name("object")
                return self.resolve_class_ref(rel, obj, depth + 1)
            return None
        fi = self.idx.get(rel)
        if fi is None:
            return None
        if expr.type == "identifier":
            name = _text(expr)
            if name in fi.classes:
                return rel, fi.classes[name], name
            binding = fi.import_bindings.get(name)
            if binding is not None:
                spec, kind, prop = binding
                target = self.resolve_module(rel, spec)
                if target is None:
                    return None
                tfi = self.idx[target]
                orig = prop or name
                if orig in tfi.classes:
                    return target, tfi.classes[orig], orig
                if kind == "default":
                    if name in tfi.classes:
                        return target, tfi.classes[name], name
                    ex = self.exports_for(target).get("default")
                    found = self._export_target(target, ex)
                    node = found[1] if found else None
                    if node is not None and node.type == "class_declaration":
                        nm = node.child_by_field_name("name")
                        return found[0], node, _text(nm) if nm is not None else name
            return None
        if expr.type == "member_expression":
            spec = _require_spec(expr)
            prop = expr.child_by_field_name("property")
            if spec and prop is not None:
                target = self.resolve_module(rel, spec)
                if target and _text(prop) in self.idx[target].classes:
                    return target, self.idx[target].classes[_text(prop)], _text(prop)
            obj = expr.child_by_field_name("object")
            if obj is not None and obj.type == "identifier" and prop is not None:
                binding = fi.import_bindings.get(_text(obj))
                if binding is not None:
                    target = self.resolve_module(rel, binding[0])
                    if target and _text(prop) in self.idx[target].classes:
                        return target, self.idx[target].classes[_text(prop)], _text(prop)
        return None

    @staticmethod
    def _token_key(expr: Node | None) -> str | None:
        if expr is None:
            return None
        if expr.type == "string":
            return _string_value(expr)
        if expr.type in {"identifier", "member_expression", "call_expression"}:
            return _text(expr)
        return _text(expr)

    @staticmethod
    def _array_items(val: Node | None) -> list[Node]:
        if val is None:
            return []
        if val.type == "array":
            return list(val.named_children)
        return [val]

    def _class_is_module(self, rel: str, cls: Node) -> bool:
        fi = self.idx.get(rel)
        if fi is None:
            return False
        decos = [c for c in cls.children if c.type == "decorator"]
        if cls.parent is not None and cls.parent.type == "export_statement":
            decos += [c for c in cls.parent.children if c.type == "decorator"]
        for d in decos:
            expr = d.named_children[0] if d.named_children else None
            if expr is not None and _nest_decorator_name(fi, expr) == "Module":
                return True
        return False

    @staticmethod
    def _object_fields(obj: Node) -> dict[str, Node]:
        out: dict[str, Node] = {}
        if obj.type != "object":
            return out
        for prop in obj.named_children:
            if prop.type != "pair":
                continue
            k, v = prop.child_by_field_name("key"), prop.child_by_field_name("value")
            if k is not None and v is not None:
                out[_string_value(k) if k.type == "string" else _text(k)] = v
        return out

    def _build_nest_graph(self) -> None:
        for rel, fi in self.idx.items():
            for cname, cls in fi.classes.items():
                self.classes[(rel, cname)] = cls
        # 1) module declarations
        for rel, fi in self.idx.items():
            for cname, cls in fi.classes.items():
                decos = [c for c in cls.children if c.type == "decorator"]
                if cls.parent is not None and cls.parent.type == "export_statement":
                    decos += [c for c in cls.parent.children if c.type == "decorator"]
                module_expr = None
                is_global = False
                for d in decos:
                    expr = d.named_children[0] if d.named_children else None
                    dn = _nest_decorator_name(fi, expr) if expr is not None else None
                    if dn == "Module":
                        module_expr = expr
                    elif dn == "Global":
                        is_global = True
                if module_expr is None:
                    continue
                args = module_expr.child_by_field_name("arguments")
                obj = args.named_children[0] if args is not None and args.named_children else None
                if obj is None or obj.type != "object":
                    continue
                fields = self._object_fields(obj)
                mkey = (rel, cname)
                controllers = []
                for item in self._array_items(fields.get("controllers")):
                    hit = self.resolve_class_ref(rel, item)
                    if hit is not None:
                        controllers.append((hit[0], hit[2]))
                imports = []
                for item in self._array_items(fields.get("imports")):
                    hit = self.resolve_class_ref(rel, item)
                    if hit is not None:
                        imports.append((hit[0], hit[2]))
                exports: list[tuple[str, object]] = []
                for item in self._array_items(fields.get("exports")):
                    hit = self.resolve_class_ref(rel, item)
                    if hit is not None:
                        if hit[1].type == "class_declaration" and self._class_is_module(hit[0], hit[1]):
                            exports.append(("module", (hit[0], hit[2])))
                        else:
                            exports.append(("token", hit[2]))
                    else:
                        tok = self._token_key(item)
                        if tok:
                            exports.append(("token", tok))
                module = {"key": mkey, "file": rel, "name": cname, "controllers": controllers,
                          "imports": imports, "exports": exports, "providers": [], "global": is_global}
                self.modules[mkey] = module
                if is_global:
                    self.global_module_keys.add(mkey)
                for item in self._array_items(fields.get("providers")):
                    pdef = self._parse_provider(rel, item)
                    if pdef is not None:
                        module["providers"].append(pdef)
        # 2) apps created with NestFactory.create(...) and their global pipes
        for rel, fi in self.idx.items():
            if _is_test_file(rel):
                continue
            for n in _walk(fi.root):
                if n.type != "call_expression":
                    continue
                fn = n.child_by_field_name("function")
                if fn is None or fn.type != "member_expression":
                    continue
                prop = fn.child_by_field_name("property")
                obj = fn.child_by_field_name("object")
                if prop is None or obj is None or _text(prop) != "create" or _text(obj) != "NestFactory":
                    continue
                args = n.child_by_field_name("arguments")
                arg = args.named_children[0] if args is not None and args.named_children else None
                hit = self.resolve_class_ref(rel, arg) if arg is not None else None
                var = None
                cur = n.parent
                while cur is not None:
                    if cur.type == "variable_declarator":
                        nm = cur.child_by_field_name("name")
                        if nm is not None and nm.type == "identifier":
                            var = _text(nm)
                        break
                    if cur.type == "assignment_expression":
                        left = cur.child_by_field_name("left")
                        if left is not None and left.type == "identifier":
                            var = _text(left)
                        break
                    cur = cur.parent
                self.apps.append({"file": rel, "var": var, "module_key": (hit[0], hit[2]) if hit else None,
                                  "line": _line(n), "pipes": [], "validation_pipe": False})
        for app in self.apps:
            if app["var"] is None:
                continue
            fi = self.idx[app["file"]]
            for n in _walk(fi.root):
                if n.type != "call_expression":
                    continue
                fn = n.child_by_field_name("function")
                if fn is None or fn.type != "member_expression":
                    continue
                prop = fn.child_by_field_name("property")
                obj = fn.child_by_field_name("object")
                if prop is None or obj is None or _text(prop) != "useGlobalPipes" \
                        or obj.type != "identifier" or _text(obj) != app["var"]:
                    continue
                args = n.child_by_field_name("arguments")
                for a in (args.named_children if args is not None else []):
                    if _is_validation_pipe(a):
                        opts = self._pipe_options(a)
                        app["pipes"].append({"kind": "ValidationPipe", "options": opts,
                                             "security_property": "schema/type validation (not universal sanitization)"})
                        app["validation_pipe"] = True
                    elif _is_safe_pipe(a):
                        app["pipes"].append({"kind": _text(a), "security_property": "type coercion"})
                    else:
                        app["pipes"].append({"kind": _text(a), "security_property": "custom/unresolved pipe"})
        # 3) provider table keyed by (module, token)
        for mkey, module in self.modules.items():
            for pdef in module["providers"]:
                tok = pdef["token"]
                if tok is not None:
                    self.provider_defs[(mkey, tok)] = pdef
                    if pdef["kind"] in {"useClass", "useExisting"} and pdef.get("impl") is not None:
                        self.providers.setdefault(tok, (pdef["impl"][0], pdef["impl"][2]))
        # legacy class tokens for bare classes / class-token providers
        for mkey, module in self.modules.items():
            for pdef in module["providers"]:
                if pdef["kind"] == "useClass" and pdef.get("impl") is not None:
                    self.providers.setdefault(pdef["token"], (pdef["impl"][0], pdef["impl"][2]))

    @staticmethod
    def _pipe_options(pipe_arg: Node) -> dict:
        if pipe_arg.type == "new_expression":
            args = pipe_arg.child_by_field_name("arguments")
            first = args.named_children[0] if args is not None and args.named_children else None
            if first is not None and first.type == "object":
                out = {}
                for prop in first.named_children:
                    if prop.type == "pair":
                        k, v = prop.child_by_field_name("key"), prop.child_by_field_name("value")
                        if k is not None and v is not None:
                            out[_string_value(k) if k.type == "string" else _text(k)] = _text(v)
                return out
        return {}

    def _parse_provider(self, rel: str, item: Node) -> dict | None:
        """Parse one provider entry: bare class, or {provide, useClass|useExisting|useValue|useFactory, inject}."""
        if item.type == "identifier":
            hit = self.resolve_class_ref(rel, item)
            if hit is None:
                return None
            return {"token": hit[2], "kind": "useClass", "impl": hit, "file": rel, "resolved": True,
                    "factory": None, "inject": [], "value": None, "reason": ""}
        if item.type != "object":
            return None
        f = self._object_fields(item)
        tok_expr = f.get("provide")
        tok = self._token_key(tok_expr)
        if tok is None:
            return None
        if "useClass" in f:
            hit = self.resolve_class_ref(rel, f["useClass"])
            return {"token": tok, "kind": "useClass", "impl": hit, "file": rel, "resolved": hit is not None,
                    "factory": None, "inject": [], "value": None,
                    "reason": "" if hit is not None else "useClass target not resolved"}
        if "useExisting" in f:
            alias = self._token_key(f["useExisting"])
            return {"token": tok, "kind": "useExisting", "impl": None, "alias": alias, "file": rel,
                    "resolved": True, "factory": None, "inject": [], "value": None, "reason": ""}
        if "useValue" in f:
            val = f["useValue"]
            hit = self.resolve_class_ref(rel, val) if val.type in {"new_expression", "identifier"} else None
            if val.type == "new_expression":
                ctor = val.child_by_field_name("constructor")
                hit = self.resolve_class_ref(rel, ctor)
            return {"token": tok, "kind": "useValue", "impl": hit, "file": rel, "resolved": True,
                    "factory": None, "inject": [], "value": _text(val), "reason": ""}
        if "useFactory" in f:
            fac = f["useFactory"]
            fn_node = fac
            if fac.type == "identifier":
                local = self.idx[rel].funcs.get(_text(fac))
                if local is not None:
                    fn_node = local
                else:
                    imp = self.resolve_imported(rel, _text(fac))
                    if imp is not None:
                        fn_node = imp[1]
            inject = [self._token_key(x) for x in self._array_items(f.get("inject"))]
            inject = [x for x in inject if x is not None]
            impl, reason = self._factory_return_class(rel, fn_node)
            return {"token": tok, "kind": "useFactory", "impl": impl, "file": rel,
                    "resolved": impl is not None, "factory": fn_node, "inject": inject, "value": None,
                    "reason": reason}
        return {"token": tok, "kind": "unknown", "impl": None, "file": rel, "resolved": False,
                "factory": None, "inject": [], "value": None, "reason": "provider definition not recognised"}

    def _factory_return_class(self, rel: str, fn_node: Node | None, depth: int = 0):
        """The class a sync/async useFactory constructs or returns, or (None, reason)."""
        if fn_node is None or depth > 4:
            return None, "useFactory target not resolved"
        body = fn_node.child_by_field_name("body")
        if body is None:
            return None, "useFactory has no body"
        exprs = [body] if body.type != "statement_block" else []
        if body.type == "statement_block":
            for n in _walk(body):
                if n.type == "return_statement" and n.named_children:
                    exprs.append(n.named_children[0])
            if not exprs:
                return None, "useFactory has no return expression"
        found: list[tuple[str, Node, str]] = []
        for e in exprs:
            hit = self._expr_return_class(rel, e, depth)
            if hit is None and e.type == "identifier":
                # `const repo = new UserRepository(db); return repo;`
                for n in _walk(body):
                    if n.type == "variable_declarator":
                        nm, val = n.child_by_field_name("name"), n.child_by_field_name("value")
                        if nm is not None and val is not None and _text(nm) == _text(e):
                            hit = self._expr_return_class(rel, val, depth)
                            break
            if hit is None:
                return None, "useFactory return is dynamic"
            found.append(hit)
        if not found:
            return None, "useFactory return is dynamic"
        # all return paths must construct the same class
        names = {(h[0], h[2]) for h in found}
        if len(names) != 1:
            return None, "useFactory returns different classes on different paths"
        return found[0], ""

    def _expr_return_class(self, rel: str, expr: Node, depth: int) -> tuple[str, Node, str] | None:
        expr = expr
        while expr is not None and expr.type in {"parenthesized_expression", "await_expression", "as_expression"}:
            expr = next((c for c in expr.named_children if c.type not in {"type_annotation", "type_identifier"}), None)
        if expr is None:
            return None
        if expr.type == "new_expression":
            return self.resolve_class_ref(rel, expr.child_by_field_name("constructor"))
        if expr.type in {"identifier", "member_expression"}:
            hit = self.resolve_class_ref(rel, expr)
            if hit is not None:
                return hit
            # a local variable assigned `new Class(...)` inside the factory body is handled by
            # `_factory_return_class`
            return None
        if expr.type == "call_expression":
            fn = expr.child_by_field_name("function")
            if fn is not None and fn.type == "identifier":
                local = self.idx[rel].funcs.get(_text(fn))
                if local is not None and depth < 4:
                    hit, _ = self._factory_return_class(rel, local, depth + 1)
                    if hit is not None:
                        return hit
        return None

    def validation_active(self, rel: str, fn_node: Node) -> bool:
        """True only when a ValidationPipe is registered on an app whose module graph contains the
        controller of `fn_node` (a pipe on another app or a test bootstrap does not count)."""
        cls = _class_of(fn_node)
        if cls is None:
            return False
        nm = cls.child_by_field_name("name")
        if nm is None:
            return False
        ckey = (rel, _text(nm))
        for app in self.apps:
            if not app.get("validation_pipe") or not app.get("module_key"):
                continue
            if self._module_includes_controller(app["module_key"], ckey, set()):
                return True
        return False

    def _module_includes_controller(self, mkey, ckey, seen: set) -> bool:
        if mkey in seen:
            return False
        seen.add(mkey)
        module = self.modules.get(mkey)
        if module is None:
            return False
        if ckey in module["controllers"]:
            return True
        for imp in module["imports"]:
            if self._module_includes_controller(imp, ckey, seen):
                return True
        return False

    def resolve_provider(self, mkey, token: str, seen: frozenset = frozenset(), depth: int = 0) -> dict | None:
        """Resolve a DI token from a module: own providers, then imported modules' exports, then
        global modules; follows useExisting aliases; records unresolved/dynamic factories."""
        if depth > 10 or token is None:
            return None
        module = self.modules.get(mkey) if mkey is not None else None
        candidates: list[tuple] = []
        if module is not None:
            if (mkey, token) in self.provider_defs:
                candidates.append((mkey, token))
            # imported modules' exported providers (following module re-exports)
            for imp in module["imports"]:
                for src in self._exported_token_sources(imp, token, set()):
                    candidates.append((src, token))
            for gkey in self.global_module_keys:
                if (gkey, token) in self.provider_defs:
                    candidates.append((gkey, token))
        if not candidates and (mkey is None or module is None):
            # repo-wide fallback only when module context is unknown (provider class internals)
            for (mk, tok) in self.provider_defs:
                if tok == token:
                    candidates.append((mk, tok))
        if not candidates:
            return None
        pdef = self.provider_defs[candidates[0]]
        if pdef["kind"] == "useExisting":
            alias = pdef.get("alias")
            if alias is None or alias in seen:
                return {**pdef, "resolved": False, "reason": "useExisting alias cycle or missing"}
            target = self.resolve_provider(mkey, alias, seen | {token}, depth + 1)
            if target is None:
                return {**pdef, "resolved": False, "reason": f"useExisting alias {alias} not resolved"}
            return target
        return pdef

    def _exported_token_sources(self, mkey, token: str, seen: set) -> list:
        """Module keys reachable through exports/re-exports that define `token` and export it."""
        if mkey in seen:
            return []
        seen.add(mkey)
        module = self.modules.get(mkey)
        if module is None:
            return []
        out: list = []
        for kind, val in module["exports"]:
            if kind == "token" and val == token and (mkey, token) in self.provider_defs:
                out.append(mkey)
            elif kind == "module":
                out += self._exported_token_sources(val, token, seen)
                if (val, token) in self.provider_defs:
                    out.append(val)
        return list(dict.fromkeys(out))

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
        """Shared resolver (jsresolver.ModuleResolver): relative imports, baseUrl-style aliases,
        `.js` specifiers to `.ts` sources, directory index files. Ambiguous candidates are not
        guessed (None; see `self.resolver.ambiguous`)."""
        return self.resolver.resolve(rel, spec)

    # ----- imported symbols / exports (shared resolver + routes._Syms export tables) -----
    def exports_for(self, rel: str) -> dict:
        if rel not in self._exports_cache:
            self._exports_cache[rel] = _Syms(rel, self.idx[rel].root).exports if rel in self.idx else {}
        return self._exports_cache[rel]

    def _export_node(self, rel: str, val) -> Node | None:
        hit = self._export_target(rel, val)
        return hit[1] if hit else None

    def _export_target(self, rel: str, val, _seen: frozenset = frozenset()) -> tuple[str, Node] | None:
        """(file that defines it, function node) for an export value. The file follows CommonJS
        forwarding (`module.exports = require('./b')`), so line numbers point into the right
        file. `_seen` holds the export identities already followed: forwarding can cycle back,
        and each hop starts a fresh `export_of` lookup whose own depth guard does not cover it."""
        ident = (rel, val if isinstance(val, str) else getattr(val, "start_byte", id(val)))
        if ident in _seen:
            return None  # a forwarding cycle: unresolved, never a RecursionError
        _seen = _seen | {ident}
        if isinstance(val, str):
            node = self.idx[rel].funcs.get(val) if rel in self.idx else None
            return (rel, node) if node is not None else None
        if val is None:
            return None
        if val.type in FUNC_TYPES:
            return rel, val
        if val.type == "identifier":
            node = self.idx[rel].funcs.get(_text(val)) if rel in self.idx else None
            return (rel, node) if node is not None else None
        if val.type == "call_expression":
            spec = _require_spec(val)
            if spec:
                target = self.resolver.resolve(rel, spec)
                if target:
                    hit = self.resolver.export_of(target, "default", self.exports_for, "default")
                    if hit is not None:
                        return self._export_target(hit[0], hit[1], _seen)
        if val.type == "member_expression":
            # `module.exports = require('./x').fn`-style: resolve the required module member
            spec = _require_spec(val)
            prop = val.child_by_field_name("property")
            if spec and prop is not None:
                target = self.resolver.resolve(rel, spec)
                if target:
                    hit = self.resolver.export_of(target, _text(prop), self.exports_for, "named")
                    if hit is not None:
                        return self._export_target(hit[0], hit[1], _seen)
        return None

    def resolve_imported(self, rel: str, local: str) -> tuple[str, Node] | None:
        """A function imported by name (`import { f } from './x'`, `const { f } = require('./x')`,
        `import f from './x'`), following re-exports and barrel files."""
        if rel not in self.idx:
            return None
        binding = self.idx[rel].import_bindings.get(local)
        if not binding:
            return None
        spec, kind, prop = binding
        target = self.resolver.resolve(rel, spec)
        if target is None:
            return None
        name = "default" if kind == "default" else (prop or local)
        hit = self.resolver.export_of(target, name, self.exports_for, "default" if kind == "default" else "named")
        if hit is None:
            return None
        return self._export_target(hit[0], hit[1])

    def resolve_namespace_member(self, rel: str, obj: str, prop: str) -> tuple[str, Node] | None:
        """`ns.fn(...)` / `defaultExport.fn(...)` where ns/defaultExport is an imported module."""
        if rel not in self.idx:
            return None
        binding = self.idx[rel].import_bindings.get(obj)
        if not binding or binding[1] not in {"namespace", "default"}:
            return None
        target = self.resolver.resolve(rel, binding[0])
        if target is None:
            return None
        hit = self.resolver.export_of(target, prop, self.exports_for, "named")
        if hit is None:
            return None
        return self._export_target(hit[0], hit[1])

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

# Packages whose objects are database clients. Used for receiver provenance: a `.query()` on an
# object constructed from one of these is a SQL sink; the same method name on an unrelated object
# (an HTTP response, an array helper, a DOM node) is not.
DB_PACKAGES = {"better-sqlite3", "sqlite3", "sql.js", "pg", "pg-pool", "mysql", "mysql2", "knex",
               "typeorm", "sequelize", "mongoose", "mongodb", "mssql", "oracledb", "prisma",
               "@prisma/client", "drizzle-orm", "postgres", "slonik", "@neondatabase/serverless"}
DB_CTORS = {"Pool", "Client", "Database", "PrismaClient", "DataSource", "Sequelize", "Knex",
            "MongoClient", "SqliteDatabase", "PrismaService", "EntityManager", "Repository",
            "Connection", "QueryRunner"}
DB_FACTORIES = {"createConnection", "createPool", "createClient", "knex", "connect", "drizzle",
                "getRepository", "getTreeRepository", "getMongoRepository", "createQueryBuilder",
                "model", "define"}
# ORM raw/unsafe APIs recognised by receiver provenance (brief §5.2, Task 10)
PRISMA_UNSAFE_METHODS = {"$queryRawUnsafe", "$executeRawUnsafe"}
KNEX_RAW_METHODS = {"whereRaw", "havingRaw", "orderByRaw", "groupByRaw", "selectRaw", "fromRaw",
                    "joinRaw", "whereInRaw", "onRaw", "raw"}
SEQUELIZE_RAW_METHODS = {"literal"}
TYPEORM_BUILDER_METHODS = {"where", "andWhere", "orWhere", "having", "orderBy", "addOrderBy",
                           "groupBy", "addGroupBy", "select", "addSelect", "leftJoin", "innerJoin"}
FS_PACKAGES = {"fs", "node:fs", "fs/promises", "node:fs/promises"}
DB_RECEIVER_RE = re.compile(r"(^|[._])(db|conn|connection|pool|client|sql|knex|database|sequelize|"
                            r"datasource|prisma|sqlite|mysql|pg|mongo)([._(]|$)", re.I)


def _db_import_names(fi: FileIndex) -> set[str]:
    """Local names in a file that refer to a database package or constructor."""
    out: set[str] = set()
    for local, spec in {**fi.imports, **fi.requires}.items():
        if spec in DB_PACKAGES or spec.split("/", 1)[0] in DB_PACKAGES:
            out.add(local)
    for local, ctor in fi.instances.items():
        root = ctor.split(".")[0]
        if ctor.split(".")[-1] in DB_CTORS or root in out:
            out.add(local)
    return out


def _init_is_db(init: Node | None, fi: FileIndex, db_names: set[str]) -> bool:
    """Is this initializer a database client construction/factory call?"""
    if init is None:
        return False
    if init.type == "new_expression":
        ctor = init.child_by_field_name("constructor")
        if ctor is not None:
            ctext = _text(ctor)
            if ctext.split(".")[-1] in DB_CTORS or ctext.split(".")[0] in db_names:
                return True
    if init.type == "call_expression":
        fn = init.child_by_field_name("function")
        if fn is not None:
            ftext = _text(fn)
            if fn.type == "identifier" and ftext in db_names:
                return True
            if fn.type == "member_expression":
                prop = fn.child_by_field_name("property")
                base = fn.child_by_field_name("object")
                if prop is not None and _text(prop) in DB_FACTORIES:
                    if base is not None and (_text(base) in db_names or _require_spec(base) in DB_PACKAGES
                                             or _require_spec(fn) in DB_PACKAGES):
                        return True
                if base is not None and base.type == "call_expression" and _require_spec(base) in DB_PACKAGES:
                    return True
    if init.type == "call_expression" and _require_spec(init) in DB_PACKAGES:
        return True
    return False


def _scan_db_decls(scope: Node, fi: FileIndex, db_names: set[str]) -> dict[str, str]:
    """Names in one AST scope that are bound to a database client (declarator, assignment or
    typed parameter), with the rule that identified them. Scanned once per scope and cached."""
    found: dict[str, str] = {}
    for n in _walk(scope):
        if n.type == "variable_declarator":
            nm, val = n.child_by_field_name("name"), n.child_by_field_name("value")
            if nm is None:
                continue
            if val is not None and _init_is_db(val, fi, db_names):
                found.setdefault(_text(nm), "receiver constructed from a database package")
            ann = next((x for x in n.children if x.type == "type_annotation"), None)
            if ann is not None and ann.named_children:
                tn = ann.named_children[0]
                if tn.type == "generic_type":
                    tn = tn.child_by_field_name("name") or (tn.named_children[0] if tn.named_children else None)
                if tn is not None and tn.type == "type_identifier" \
                        and (_text(tn) in db_names or _text(tn) in DB_CTORS):
                    found.setdefault(_text(nm), "variable typed with a database client")
        elif n.type == "assignment_expression":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is not None and right is not None and _init_is_db(right, fi, db_names):
                found.setdefault(_text(left), "receiver constructed from a database package")
        elif n.type in {"required_parameter", "optional_parameter"}:
            pat = n.child_by_field_name("pattern")
            ann = next((x for x in n.children if x.type == "type_annotation"), None)
            if pat is not None and ann is not None:
                tn = ann.named_children[0] if ann.named_children else None
                if tn is not None and tn.type == "generic_type":
                    tn = tn.child_by_field_name("name") or (tn.named_children[0] if tn.named_children else None)
                if tn is not None and _text(tn) in db_names:
                    found.setdefault(_text(pat), "parameter typed with a database client")
    return found


def _db_receiver(obj_node: Node | None, obj: str, ri: "RepoIndex | None", rel: str,
                 fn_node: Node | None) -> tuple[bool, str, str]:
    """(is_database_receiver, confidence, rule) for a SQL call's receiver. Construction/import/
    type provenance (high) is checked before the receiver-name heuristic (medium)."""
    name_match = bool(DB_RECEIVER.search(obj))
    if ri is None or rel not in ri.idx:
        return (True, "medium", "receiver name matches a database-handle pattern") if name_match \
            else (False, "low", "")
    fi = ri.idx[rel]
    db_names = _db_import_names(fi)
    if obj_node is not None and obj_node.type == "member_expression" and _text(obj_node).startswith("this.") \
            and fn_node is not None:
        prop = _text(obj_node).split(".", 1)[1]
        if prop in _db_clients(ri, rel, fn_node):
            return True, "high", "injected or typed database client"
    root = obj_node
    while root is not None and root.type == "member_expression":
        root = root.child_by_field_name("object")
    name = _text(root) if root is not None and root.type == "identifier" else None
    if name:
        if name in db_names:
            return True, "high", "receiver constructed from a database package"
        # `const conn = new Pool(...)` / `conn = mysql.createConnection(...)` in the function or file.
        # Each scope is scanned once and cached on the RepoIndex (many calls per file).
        cache = getattr(ri, "_db_decl_cache", None)
        if cache is None:
            cache = {}
            ri._db_decl_cache = cache
        scopes = [(fn_node.id if fn_node is not None else 0, fn_node)] if fn_node is not None else []
        scopes.append((0, fi.root))
        for key_id, scope in scopes:
            key = (rel, key_id)
            decls = cache.get(key)
            if decls is None:
                decls = _scan_db_decls(scope, fi, db_names)
                cache[key] = decls
            if name in decls:
                return True, "high", decls[name]
    if name_match:
        return True, "medium", "receiver name matches a database-handle pattern"
    return False, "low", ""


def _maybe_dynamic_arg(n: Node | None) -> bool:
    """False only for a plain string literal (e.g. a parameterised query builder's fixed SQL)."""
    if n is None:
        return False
    return n.type != "string"


def _js_module_origin(fi: "FileIndex | None", node: Node | None) -> tuple[str | None, str]:
    """(module spec, original export/local name) of a JS identifier/member expression."""
    if fi is None or node is None:
        return None, ""
    if node.type == "identifier":
        name = _text(node)
        binding = fi.import_bindings.get(name)
        if binding is not None:
            return binding[0], binding[2] or name
        spec = fi.requires.get(name)
        if spec:
            return spec, name
        return None, name
    if node.type == "member_expression":
        mod, _ = _js_module_origin(fi, node.child_by_field_name("object"))
        prop = node.child_by_field_name("property")
        return mod, _text(prop) if prop is not None else ""
    return None, _text(node)


def _is_query_builder_receiver(obj_node: Node | None, obj: str, ri: "RepoIndex | None", rel: str,
                               fn_node: Node | None) -> bool:
    if "createQueryBuilder" in obj:
        return True
    if obj_node is None or obj_node.type != "identifier":
        return False
    name = _text(obj_node)
    scopes = [fn_node] if fn_node is not None else []
    if ri is not None and rel in ri.idx:
        scopes.append(ri.idx[rel].root)
    for scope in scopes:
        if scope is None:
            continue
        for n in _walk(scope):
            if n.type == "variable_declarator":
                nm, val = n.child_by_field_name("name"), n.child_by_field_name("value")
                if nm is not None and val is not None and _text(nm) == name and "createQueryBuilder" in _text(val):
                    return True
    return False


def _classify(call: Node, ri: "RepoIndex | None" = None, rel: str = "",
              fn_node: Node | None = None) -> tuple[str, str, str, str] | None:
    """(kind, label, sink_confidence, rule) or None. Receiver provenance gates SQL: a method
    named `query`/`execute`/`prepare`/`raw` on an unrelated receiver is not a SQL sink."""
    fn = call.child_by_field_name("function")
    args = call.child_by_field_name("arguments")
    first = args.named_children[0] if args and args.named_children else None
    if fn is None:
        return None
    if fn.type == "member_expression":
        prop = _text(fn.child_by_field_name("property"))
        obj_node = fn.child_by_field_name("object")
        obj = _text(obj_node) if obj_node is not None else ""
        label = f"{obj}.{prop}" if len(obj) < 40 else prop
        if prop in SHELL_FUNCS and obj in {"child_process", "cp", "child_process"}:
            return "shell", label, "high", "child_process command function"
        if prop in SQL_STRICT or prop in SQL_AMBIGUOUS:
            is_db, conf, rule = _db_receiver(obj_node, obj, ri, rel, fn_node)
            if is_db:
                if prop in SQL_STRICT:
                    return "sql", label, conf, f"{rule}; method `{prop}` is a SQL API"
                return "sql", label, conf, f"{rule}; method `{prop}` on a database handle"
            # not a database handle: `axios.get`/`http.get` etc. may still be another family
        fi = ri.idx.get(rel) if ri is not None and rel in ri.idx else None
        mod, real = _js_module_origin(fi, obj_node)
        if prop in PRISMA_UNSAFE_METHODS and (
                "prisma" in obj.lower() or mod in {"@prisma/client", "prisma"}
                or real in {"PrismaClient", "PrismaService"}):
            return "sql", label, "high", f"Prisma raw query API `{prop}`"
        if prop == "raw" and mod == "@prisma/client" and real == "Prisma":
            return "sql", label, "high", "Prisma.raw() raw SQL fragment"
        if prop in KNEX_RAW_METHODS and (
                "knex" in obj.lower() or mod == "knex"
                or _db_receiver(obj_node, obj, ri, rel, fn_node)[0]):
            return "sql", label, "high", f"Knex raw SQL builder method `{prop}`"
        if prop in SEQUELIZE_RAW_METHODS and ("sequelize" in obj.lower() or mod == "sequelize"):
            return "sql", label, "high", f"Sequelize raw SQL fragment `{prop}()`"
        if prop in TYPEORM_BUILDER_METHODS and _is_query_builder_receiver(obj_node, obj, ri, rel, fn_node) \
                and _maybe_dynamic_arg(first):
            return "sql", label, "high", f"TypeORM query builder `{prop}` with a non-literal SQL fragment"
        if prop in NOSQL_METHODS and first is not None and first.type not in FUNC_TYPES \
                and not NOT_A_COLLECTION.search(obj) \
                and (prop != "update" or first.type == "object"):
            conf = "high" if ("model" in obj.lower() or "mongoose" in obj.lower()
                              or mod == "mongoose" or real in {"Model", "ModelStatic"}
                              or _db_receiver(obj_node, obj, ri, rel, fn_node)[0]) else "medium"
            return "nosql", label, conf, f"collection method `{prop}` (MongoDB-style API)"
        if prop in FS_FUNCS:
            conf = "medium"
            rule = f"filesystem method `{prop}`"
            if ri is not None and rel in ri.idx and obj in _fs_import_names(ri.idx[rel]):
                conf, rule = "high", "filesystem method on an `fs` import"
            return "path", label, conf, rule
        if prop in EVAL_FUNCS:
            return "eval", prop, "high", "dynamic code evaluation"
        # ---- Task 12 families (receiver/import provenance, argument role checked in _record_sink) ----
        recv = obj.split(".")[-1] if obj else ""
        if prop in SSRF_METHODS and (mod in SSRF_MODULES or obj in SSRF_MODULES):
            return "ssrf", label, "high", f"HTTP client `{mod or obj}` request method `{prop}`"
        if prop in {"get", "request"} and (obj in {"http", "https"} or mod in {"http", "https", "node:http", "node:https"}):
            return "ssrf", label, "high", f"Node `{mod or obj}` request method `{prop}`"
        if prop == "redirect" and recv in REDIRECT_RECEIVERS:
            return "open_redirect", label, "high", "response redirect to a request-controlled destination"
        if prop in {"send", "write", "end"} and recv in REDIRECT_RECEIVERS \
                and first is not None and first.type not in {"object", "array"}:
            return "xss", label, "medium", "raw response body built from request input (HTML context)"
        if prop in {"render", "compile", "renderString", "template"} and mod in SSTI_MODULES:
            return "ssti", label, "high", f"template source compiled from request input via `{mod}`"
        if prop in PROTO_METHODS and (mod in PROTO_MODULES or obj in {"_", "lodash", "objectPath", "dotProp", "deepmerge"}):
            return "prototype_pollution", label, "high", f"deep merge/path setter `{mod or obj}.{prop}`"
        if prop == "unserialize" and mod == "node-serialize":
            return "deserialization", label, "high", "unsafe deserialization via node-serialize"
    elif fn.type == "identifier":
        name = _text(fn)
        if name in SHELL_FUNCS:
            return "shell", name, "high", "command execution function"
        if name in FS_FUNCS:
            conf, rule = "medium", f"filesystem function `{name}`"
            if ri is not None and rel in ri.idx and name in _fs_import_names(ri.idx[rel]):
                conf, rule = "high", "filesystem function imported from `fs`"
            return "path", name, conf, rule
        if name in EVAL_FUNCS:
            return "eval", name, "high", "dynamic code evaluation"
        fi_i = ri.idx.get(rel) if ri is not None and rel in ri.idx else None
        mod_i, real_i = _js_module_origin(fi_i, fn)
        if name == "fetch":
            return "ssrf", name, "medium", "global fetch() request to a dynamic URL"
        if mod_i in SSRF_MODULES:
            return "ssrf", name, "high", f"HTTP client `{mod_i}` request function"
        if mod_i in SSTI_MODULES and real_i in {"render", "compile", "renderString", "template"}:
            return "ssti", name, "high", f"template source compiled from request input via `{mod_i}`"
        if mod_i in PROTO_MODULES and real_i in PROTO_METHODS | {"deepmerge", "extend", "defaultsDeep"}:
            return "prototype_pollution", name, "high", f"deep merge/path setter `{mod_i}`"
        if mod_i == "node-serialize" and real_i == "unserialize":
            return "deserialization", name, "high", "unsafe deserialization via node-serialize"
    return None


def _fs_import_names(fi: FileIndex) -> set[str]:
    return {local for local, spec in {**fi.imports, **fi.requires}.items() if spec in FS_PACKAGES}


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
    validation = ((ri is not None and ri.validation_active(rel, fn_node))
                  or validates(_class_decorators(_class_of(fn_node)))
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
    seen: dict[str, Source] = {}
    nest_inputs = _nest_param_inputs(handler, ri, rel)
    nest_names = {name for name, *_ in nest_inputs}
    seeds = _request_seeds(handler, rel)
    for n in _body_walk(handler):
        if n.type == "member_expression":
            t = _text(n)
            for p in INPUT_PREFIXES:
                if t == p or t.startswith(p + "."):
                    # a NestJS @Req() parameter named `request` is described by its decorator, not
                    # by the Fastify-style `request.*` prefix
                    if p.startswith("request.") and _base_ident(n) in nest_names:
                        break
                    seen.setdefault(t, Source(t, _line(n)))
                    break
            if is_next_file(rel) and _base_ident(n) in _next_params(handler):
                seen.setdefault(t, Source(t, _line(n)))
        elif n.type == "call_expression" and is_next_file(rel):  # `await request.json()`
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "member_expression" and _text(fn) in NEXT_BODY_CALLS:
                seen.setdefault(f"{_text(fn)}()", Source(f"{_text(fn)}()", _line(n)))
        elif n.type == "call_expression" and _is_hono_input_call(n):
            seen.setdefault(_text(n), Source(_text(n), _line(n)))
        fsrc = _framework_input(n, rel)
        if fsrc:
            seen.setdefault(fsrc, Source(fsrc, _line(n)))
        if n.type == "member_expression" and _text(n) in seeds:  # `event.url`, `args.params`
            seen.setdefault(_text(n), Source(_text(n), _line(n)))
    for _, label, line, _ in nest_inputs:
        seen.setdefault(label, Source(label, line))
    if is_next_file(rel):
        for pname in _next_params(handler):
            if not any(s.expr.startswith(pname) for s in seen.values()):
                seen.setdefault(pname, Source(pname, _line(handler)))
    for name in seeds:
        if "." not in name:
            seen.setdefault(name, Source(name, _line(handler)))
    return sorted(seen.values(), key=lambda s: s.line)


# ---------- light taint: does request input reach this call? ----------

# a handler that names its request object may read it, by member or by `const { body } = req`
REQUEST_NAME_RE = re.compile(r"\breq(?:uest)?\b")


def _input_prefix(t: str) -> bool:
    return any(t == p or t.startswith(p + ".") for p in INPUT_PREFIXES)


def _base_ident(n: Node) -> str | None:
    """`payload.user.name` -> 'payload'; None when the base is not a plain identifier."""
    while n.type == "member_expression":
        n = n.child_by_field_name("object")
        if n is None:
            return None
    return _text(n) if n.type == "identifier" else None


# a binding with a default value: `x = 1` in parameters, arrays and `{ a: x = 1 }`; `{ x = 1 }`
JS_DEFAULT_PATTERNS = {"assignment_pattern", "object_assignment_pattern"}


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
    if pat.type in JS_DEFAULT_PATTERNS:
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
        if _is_hono_input_call(n):
            return f"{_text(n)} ({at})"  # Hono: c.req.query('cmd'), await c.req.json()
        fsrc = _framework_input(n, where)
        if fsrc:
            return f"{fsrc} ({at})"
    if n.type == "member_expression":
        t = _text(n)
        if t in tainted:  # exact key: `dto.qty` mapped to "" means the field is known safe
            return tainted[t] or None
        fsrc = _framework_input(n, where)
        if fsrc:
            return f"{fsrc} ({at})"
        base = _base_ident(n)
        if base is not None and base in tainted:  # @Req() request: the whole object is input
            return tainted[base] or None
        if _input_prefix(t):
            return f"{t} ({at})"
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


# ---------- statement-ordered, scope-keyed taint analysis (brief §2.1, §2.3) ----------

JS_SAFE_NAMESPACES = {"JSON", "Math", "Object", "Array", "Number", "String", "Boolean", "Date",
                      "Buffer", "URL", "URLSearchParams", "path", "util", "crypto", "qs",
                      "console", "Intl", "Reflect"}
JS_SAFE_FUNCS = {"String", "Number", "Boolean", "parseInt", "parseFloat", "isNaN", "isFinite",
                 "encodeURIComponent", "encodeURI", "decodeURIComponent", "decodeURI", "escape",
                 "unescape", "Array", "Object", "Symbol", "BigInt", "Date", "require"}
JS_SAFE_METHODS = {"trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString",
                   "toFixed", "slice", "substring", "substr", "split", "join", "replace",
                   "replaceAll", "concat", "includes", "indexOf", "lastIndexOf", "startsWith",
                   "endsWith", "padStart", "padEnd", "repeat", "charAt", "at", "map", "filter",
                   "reduce", "reduceRight", "forEach", "find", "findIndex", "some", "every",
                   "flat", "flatMap", "keys", "values", "entries", "push", "pop", "shift",
                   "unshift", "sort", "reverse", "test", "exec", "match", "matchAll", "abs",
                   "floor", "ceil", "round", "max", "min", "stringify", "parse", "stringify",
                   "isArray", "from", "assign", "freeze", "hasOwnProperty", "then", "catch",
                   "finally", "json", "send", "status", "end", "write", "redirect", "render"}
JS_CALLBACK_TYPES = FUNC_TYPES | {"generator_function_declaration"}


class _JsScope:
    __slots__ = ("sid", "kind", "parent", "decls")

    def __init__(self, sid, kind: str, parent: "_JsScope | None"):
        self.sid, self.kind, self.parent = sid, kind, parent
        self.decls: set[str] = set()

    def declare(self, name: str) -> tuple:
        self.decls.add(name)
        return (self.sid, name)

    def resolve(self, name: str) -> tuple | None:
        s: _JsScope | None = self
        while s is not None:
            if name in s.decls:
                return (s.sid, name)
            s = s.parent
        return None

    def function_scope(self) -> "_JsScope":
        s = self
        while s.parent is not None:
            s = s.parent
        return s


JS_WRAPPERS = {"await_expression", "parenthesized_expression", "non_null_expression", "type_assertion",
               "as_expression", "satisfies_expression"}


def _unwrap_js(n: Node) -> Node:
    while n.type in JS_WRAPPERS:
        inner = next((c for c in n.named_children if c.type not in {
            "type_annotation", "type_identifier", "generic_type", "union_type", "predefined_type",
            "type_arguments", "comment"}), None)
        if inner is None:
            break
        n = inner
    return n


def _js_key(key: Node | None) -> str | None:
    """The property name of an object literal or pattern key; None when it is computed at run time."""
    if key is not None and key.type == "computed_property_name":
        key = key.named_children[0] if key.named_children else None
        if key is None or key.type not in {"string", "number", "template_string"} or _is_dynamic(key):
            return None
    if key is None:
        return ""
    return _string_value(key) if key.type in {"string", "template_string"} else _text(key)


def _sets_prototype(c: Node) -> bool:
    """`__proto__: x` in a literal sets its prototype; `['__proto__']: x` is an ordinary property."""
    key = c.child_by_field_name("key") if c.type == "pair" else None
    return key is not None and key.type != "computed_property_name" and _js_key(key) == "__proto__"


def _is_defined(n: "Node | str | None") -> bool:
    """A literal that is never undefined, so a destructuring default does not apply to it."""
    return n is not None and not isinstance(n, str) and _unwrap_js(n).type in {
        "string", "template_string", "number", "true", "false", "null", "regex", "object", "array",
        *JS_CALLBACK_TYPES}


UNDEFINED = "undefined"  # what `_selected` answers for a property its literal does not have
OBJECT_PROTOTYPE = {"constructor", "toString", "toLocaleString", "valueOf", "hasOwnProperty", "isPrototypeOf",
                    "propertyIsEnumerable", "__proto__", "__defineGetter__", "__defineSetter__",
                    "__lookupGetter__", "__lookupSetter__"}


def _is_undefined(n: "Node | str | None", scope: "_JsScope") -> bool:
    if isinstance(n, str):
        return n == UNDEFINED
    return n is not None and _text(_unwrap_js(n)) == UNDEFINED and scope.resolve(UNDEFINED) is None


def _is_plain_object(n: Node | None) -> bool:
    """An object literal that holds only what it spells out (no spread)."""
    n = _unwrap_js(n) if n is not None else None
    return n is not None and n.type == "object" and not any(c.type == "spread_element" for c in n.named_children)


def _js_elements(n: Node) -> list[tuple[int, Node]]:
    """(index, element) of an array literal or a pattern; holes (`[, x]`) count."""
    out, i = [], 0
    for c in n.children:
        if c.type == ",":
            i += 1
        elif c.is_named and c.type != "comment":
            out.append((i, c))
    return out


def _param_pattern(c: Node) -> Node | None:
    if c.type in {"required_parameter", "optional_parameter"}:
        return c.child_by_field_name("pattern")
    if c.type in {"identifier", "rest_pattern", "object_pattern", "array_pattern", "assignment_pattern"}:
        return c
    return None


def _bind_names(pat: Node | None, out: list[str] | None = None) -> list[str]:
    """Names bound by a JS binding pattern (no type identifiers: patterns only)."""
    out = [] if out is None else out
    if pat is None:
        return out
    t = pat.type
    if t in {"identifier", "shorthand_property_identifier_pattern", "shorthand_property_identifier"}:
        out.append(_text(pat))
    elif t == "pair_pattern":
        _bind_names(pat.child_by_field_name("value"), out)
    elif t in JS_DEFAULT_PATTERNS:
        _bind_names(pat.child_by_field_name("left"), out)
    elif t == "rest_pattern":
        for c in pat.named_children:
            _bind_names(c, out)
    elif t in {"object_pattern", "array_pattern", "pattern_list"}:
        for c in pat.named_children:
            _bind_names(c, out)
    return out


@dataclass
class _JsResult:
    flat: dict
    sinks: list
    return_val: Val = SAFE
    call_sites: dict = field(default_factory=dict)   # call node id -> [(name, Val)]
    call_fields: dict = field(default_factory=dict)  # call node id -> arg index -> field map
    object_fields: dict = field(default_factory=dict)  # object literal node id -> key -> Val
    sources_seen: list = field(default_factory=list)
    info: dict = field(default_factory=dict)


class _JsAnalyzer:
    """Abstract interpretation of one JS/TS function in statement order. Last write wins; a safe
    constant kills taint; an unresolved call records `unknown`; symbols are (scope, name) pairs."""

    def __init__(self, fn_node: Node, initial: dict[str, str] | None, where: str,
                 ri: "RepoIndex | None" = None, rel: str = "", initial_vals: dict[str, Val] | None = None,
                 initial_fields: dict[str, dict[str, Val]] | None = None, call_depth: int = 0):
        self.root = fn_node
        self.where = where
        self.file = rel or where
        self.ri = ri
        self.rel = rel or where
        self.call_depth = call_depth
        self.initial = dict(initial or {})
        self.initial_vals = dict(initial_vals or {})
        self.initial_fields = dict(initial_fields or {})
        self.call_sites: dict[int, list[tuple[str | None, Val]]] = {}
        self.call_fields: dict[int, dict[int, dict[str, Val]]] = {}
        self.object_fields: dict[int, dict[str, Val]] = {}
        self.pair_vals: dict[int, Val] = {}  # object literal pair / shorthand node id -> its value
        # spread node id -> what its operand's names held when it was evaluated: it copies at that moment
        self.spread_states: dict[int, ProgramState] = {}
        self.local_objects: set[tuple] = set()  # symbols that only ever held their own object literal
        self.return_val: Val = SAFE
        self.state = ProgramState()
        self.sinks: list[Sink] = []
        self.arg_vals: dict[int, Val] = {}
        self.scopes: dict[int, _JsScope] = {}
        self.safe_fields: set[str] = set()
        self.nodes = 0
        self.nested_funcs: dict[tuple, tuple[Node, _JsScope]] = {}  # sym -> (function, defining scope)
        self.return_stack: list[list[Val]] = []
        self.active_nested: set[int] = set()
        self.sources_seen: list[tuple[str, int]] = []  # request reads in this function and called nested ones
        # control flow + bounded worklist (Task 7)
        self.exit_kind: str | None = None  # None | return | throw | break | continue | budget
        self.break_stack: list[list[ProgramState]] = []
        self.continue_stack: list[list[ProgramState]] = []
        self.blocks_visited = 0
        self.transfer_ops = 0
        self.loop_iterations = 0
        self.partial = False
        self.partial_reasons: list[str] = []
        self._budget_hit = False
        self.fn_scope = _JsScope(fn_node.id, "function", None)
        self.scopes[fn_node.id] = self.fn_scope
        params = fn_node.child_by_field_name("parameters")
        for c in (params.named_children if params is not None else []):
            for name in _bind_names(_param_pattern(c)):
                self.fn_scope.declare(name)
        self._seed()

    def _seed(self) -> None:
        for key, trace in self.initial.items():
            if "." in key:
                base, field_name = key.split(".", 1)
                sym = self.fn_scope.resolve(base) or self.fn_scope.declare(base)
                val = bound_val(trace, self.where, 0, base, detail=trace) if trace else SAFE
                self.state.set_field(sym, field_name, val)
                self.state.sym_names.setdefault(sym, base)
                if not trace:
                    self.safe_fields.add(key)
            else:
                sym = self.fn_scope.resolve(key) or self.fn_scope.declare(key)
                val = bound_val(trace, self.where, 0, key, detail=trace) if trace else SAFE
                self.state.set(sym, val, key)
        for name, val in self.initial_vals.items():
            sym = self.fn_scope.resolve(name) or self.fn_scope.declare(name)
            self.state.set(sym, val, name)
        for base, fmap in self.initial_fields.items():
            sym = self.fn_scope.resolve(base) or self.fn_scope.declare(base)
            self.state.sym_names.setdefault(sym, base)
            for field_name, val in fmap.items():
                self.state.set_field(sym, field_name, val)

    # --- scopes -------------------------------------------------------------------------
    def _scope_for(self, node: Node, kind: str, parent: _JsScope) -> _JsScope:
        sc = self.scopes.get(node.id)
        if sc is None:
            sc = _JsScope(node.id, kind, parent)
            self.scopes[node.id] = sc
        return sc

    def _declare_in(self, name: str, scope: _JsScope) -> tuple:
        existing = scope.resolve(name)
        if existing is not None:
            return existing
        return scope.declare(name)

    # --- binding ------------------------------------------------------------------------
    def _replace(self, sym: tuple, val: Val, name: str, rhs: tuple = (),
                 scope: _JsScope | None = None, before: ProgramState | None = None) -> None:
        """Bind `sym` to a whole new value. Fields tracked on the old object no longer describe it,
        so each is recomputed from the expressions that may have produced the new value (`rhs`, read
        against the state `before` the assignment); an unknown one (None) stands for the new value
        itself. Fields are overwritten rather than dropped, so a join with an untouched branch
        stays conservative."""
        before = before or self.state
        self.local_objects.discard(sym)
        fields: dict[str, Val] = {}
        for prop in [k[1] for k in self.state.fields if k[0] == sym]:
            vals = [val if n is None or isinstance(n, str) or scope is None else self._field_of(n, prop, val, scope, before)
                    for n in rhs or (None,)]
            fields[prop] = vals[0]
            for v in vals[1:]:
                fields[prop] = join(fields[prop], v)
        self.state.set(sym, val, name)
        for prop, v in fields.items():
            self.state.set_field(sym, prop, v)

    def _state_of_names(self, n: Node, scope: _JsScope) -> ProgramState:
        """The part of the current state that describes the names used in `n`."""
        syms = {scope.resolve(_text(c)) for c in _walk(n)
                if c.type in {"identifier", "shorthand_property_identifier"}} - {None}
        out = ProgramState({s: self.state.values[s] for s in syms if s in self.state.values})
        if syms:
            out.fields = {k: v for k, v in self.state.fields.items() if k[0] in syms}
        return out

    def _with_fields(self, n: Node | None, val: Val, scope: _JsScope) -> Val:
        """`val`, the value of `n`, or the tainted field of the variable `n` when only a field is
        tainted. For a property holding that object: `{ x: payload }` read as `input.x.cmd`."""
        n = _unwrap_js(n) if n is not None else None
        if val.tainted or n is None or n.type not in {"identifier", "shorthand_property_identifier"}:
            return val
        sym = scope.resolve(_text(n))
        return next((v for k, v in self.state.fields.items() if sym is not None and k[0] == sym and v.tainted), val)

    def _field_of(self, n: Node, prop: str, val: Val, scope: _JsScope, st: ProgramState,
                  own_only: bool = False) -> Val:
        """The value of property `prop` on the object that the already evaluated expression `n`
        produces. `val` is the aggregate value, used when the property itself is not known.
        `own_only`: leave out what the object inherits, which a spread of it does not copy."""
        n = _unwrap_js(n)
        t = n.type
        if t in {"identifier", "shorthand_property_identifier"}:
            sym = scope.resolve(_text(n))
            fv = st.get_field(sym, prop) if sym is not None else None
            if fv is not None:
                return fv
            tainted = next((v for k, v in st.fields.items() if k[0] == sym and v.tainted), None)
            return join(st.get(sym), tainted) if sym is not None else val
        if t == "object":
            out, own, inherited = SAFE, False, None
            for c in n.named_children:  # a later property wins over an earlier one
                if _sets_prototype(c):  # read only when the literal has no such property itself
                    inherited = self.pair_vals.get(c.id, val)
                elif c.type == "pair":
                    key = _js_key(c.child_by_field_name("key"))
                    if key == prop:
                        out, own = self.pair_vals.get(c.id, val), True
                    elif key is None:  # a computed key may be this property
                        out = join(out, self.pair_vals.get(c.id, val))
                elif c.type == "shorthand_property_identifier" and _text(c) == prop:
                    out, own = self.pair_vals.get(c.id, val), True
                elif c.type == "spread_element" and c.named_children:
                    at = self.spread_states.get(c.id, st)  # a copy: later writes do not reach it
                    fv = self._field_of(c.named_children[0], prop, val, scope, at, own_only=True)
                    if self._supplies(c.named_children[0], prop):
                        out, own = fv, True
                    else:
                        out = join(out, fv)
            return out if own or own_only or inherited is None else join(out, inherited)
        if t == "binary_expression" and _text(n.child_by_field_name("operator")) in {"||", "??", "&&"}:
            return join(self._field_of(n.child_by_field_name("left"), prop, val, scope, st, own_only),
                        self._field_of(n.child_by_field_name("right"), prop, val, scope, st, own_only))
        if t == "ternary_expression" or t == "conditional_expression":
            return join(self._field_of(n.child_by_field_name("consequence"), prop, val, scope, st, own_only),
                        self._field_of(n.child_by_field_name("alternative"), prop, val, scope, st, own_only))
        if t == "assignment_expression":
            return self._field_of(n.child_by_field_name("right"), prop, val, scope, st, own_only)
        if t in {"call_expression", "new_expression"}:  # may return an argument, or an object built from it
            args = n.child_by_field_name("arguments")
            for a in (args.named_children if args is not None else []):
                a = _unwrap_js(a)
                if a.type != "identifier":  # `{...input}` carries the field, `{other: input}` does not
                    val = join(val, self._field_of(a, prop, SAFE, scope, st))
                    continue
                sym = scope.resolve(_text(a))
                fv = st.get_field(sym, prop) if sym is not None else None
                if fv is not None:
                    val = join(val, fv)
        return val

    def _supplies(self, n: Node, prop: str) -> bool:
        """True when spreading `n` always sets `prop`: a literal that spells it out."""
        return _unwrap_js(n).type == "object" and all(s is not None and not isinstance(s, str) for s in self._selected((n,), prop))

    def _selected(self, rhs: tuple, key: str | int | None) -> tuple:
        """The expressions a destructuring pattern may read at `key` (an index of an array, a property
        of an object) from literal right-hand sides; None stands for one that is not known. A call is
        returned whole (it may pass its arguments through). A property of a plain name or member is
        returned as its path: `body` of `req` is "req.body". UNDEFINED: the literal has no such property."""
        out: list[Node | str | None] = []
        for n in rhs:
            if n is not None and not isinstance(n, str):
                n = _unwrap_js(n)
                if n.type in {"identifier", "member_expression"}:
                    n = _text(n)
            if isinstance(n, str):
                out.append(f"{n}.{key}" if isinstance(key, str) else None)
            elif n is not None and n.type in {"call_expression", "new_expression"}:
                out.append(n)
            elif n is not None and n.type == "array" and isinstance(key, int):
                for i, c in _js_elements(n):
                    if c.type == "spread_element":  # indexes from here on are unknown
                        out += [None, *(e for k, e in _js_elements(n) if k > i and e.type != "spread_element")]
                        break
                    if i == key:
                        out.append(c)
                        break
                else:
                    out.append(UNDEFINED)
            elif n is not None and n.type == "object" and isinstance(key, str):
                missing = None if key in OBJECT_PROTOTYPE else UNDEFINED
                for c in reversed(n.named_children):  # the last match wins
                    if _sets_prototype(c):  # any property may come from there
                        missing = None
                        continue
                    name = _js_key(c.child_by_field_name("key")) if c.type == "pair" else \
                        _js_key(c.child_by_field_name("name")) if c.type == "method_definition" else _text(c)
                    if name is None:  # it may add the property
                        missing = None
                    if c.type == "pair" and name in {key, None}:
                        out.append(c.child_by_field_name("value"))
                        if name == key:
                            break
                    elif c.type == "shorthand_property_identifier" and name == key:
                        out.append(c)
                        break
                    elif c.type == "spread_element" or name == key:  # it may override an earlier property
                        out.append(None)
                else:
                    out.append(missing)
            else:
                out.append(None)
        return tuple(out)

    def _bind(self, pat: Node | None, val: Val, scope: _JsScope, line: int,
              kind: str = "assignment", rhs_sym: tuple | None = None, rhs: tuple = (),
              before: ProgramState | None = None) -> Val:
        if pat is None:
            return val
        t = pat.type
        if t in {"identifier", "shorthand_property_identifier_pattern"}:
            name = _text(pat)
            sym = self._declare_in(name, scope)
            fv = self.state.get_field(rhs_sym, name) if rhs_sym is not None else None
            if fv is not None:
                val = fv  # `const { url } = event`: the field carries the taint, not `event` itself
            v = assign_step(val, name, self.file, line, kind)
            self._replace(sym, v, name, rhs, scope, before)
            return v
        if t == "pair_pattern":
            key, value = pat.child_by_field_name("key"), pat.child_by_field_name("value")
            fname = _js_key(key)
            fv = self.state.get_field(rhs_sym, fname) if rhs_sym is not None and fname is not None else None
            if fv is None:
                fv = val
            if fname is None and rhs_sym is not None:  # a run-time key may read any tracked field
                fv = join(fv, next((v for k, v in self.state.fields.items() if k[0] == rhs_sym and v.tainted), None))
            return self._bind(value, fv, scope, line, "destructuring", rhs=rhs, before=before)
        if t in JS_DEFAULT_PATTERNS:
            left, right = pat.child_by_field_name("left"), pat.child_by_field_name("right")
            if t == "object_assignment_pattern" and left is not None and rhs_sym is not None:
                fv = self.state.get_field(rhs_sym, _text(left))
                val = fv if fv is not None else val
            if right is not None and not (rhs and all(_is_defined(n) for n in rhs)):
                if rhs and all(_is_undefined(n, scope) for n in rhs):  # the default always runs
                    val, rhs = self.eval(right, scope), (right,)
                else:  # either the selected value or the default is bound, and only then does it run
                    skipped = self.state.copy()
                    val = join(val, self.eval(right, scope))
                    self.state = self.state.join_with(skipped)
                    rhs = (*(rhs or (None,)), right)
            return self._bind(left, val, scope, line, kind, rhs=rhs, before=before)
        if t == "rest_pattern":
            for c in pat.named_children:
                return self._bind(c, val, scope, line, "destructuring")
            return val
        if t in {"object_pattern", "array_pattern", "pattern_list"}:
            # named fields belong to object properties: `[command]` reads index 0, not `.command`
            field_sym = rhs_sym if t == "object_pattern" else None
            before = before or self.state.copy()  # `[a, b] = [b, a]` reads both before writing either
            for i, c in _js_elements(pat):
                key = i if t != "object_pattern" else (
                    _js_key(c.child_by_field_name("key")) if c.type == "pair_pattern" else
                    _text(c.child_by_field_name("left") if c.type in JS_DEFAULT_PATTERNS else c))
                sel, cval, csym = self._selected(rhs, key), val, field_sym
                src = next((s for s in sel if isinstance(s, str) and _input_prefix(s)
                            and scope.resolve(s.split(".")[0]) not in self.local_objects), None)
                if src and not val.tainted:  # `const { body } = req` reads req.body
                    self.sources_seen.append((src, line))
                    cval, csym = source_val(src, self.file, line), None
                self._bind(c, cval, scope, line, "destructuring", rhs_sym=csym, rhs=sel, before=before)
            return val
        return val

    # --- statements ---------------------------------------------------------------------
    def run(self) -> tuple[dict, list[Sink]]:
        body = self.root.child_by_field_name("body")
        if body is None:
            return {}, []
        if body.type == "statement_block":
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
        else:  # arrow function with an expression body
            self.return_val = self.eval(body, self.fn_scope)
        return self.state.flatten(self.safe_fields), _dedupe_sinks(self.sinks)

    def _exec_block(self, node: Node, scope: _JsScope) -> None:
        self.blocks_visited += 1
        for c in node.named_children:
            if self.exit_kind is not None:
                break  # unreachable after return / throw / break / continue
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
        """Bounded fixed point over a loop body (brief §2.1, Task 7): re-run the body with the
        joined state until the abstract state stops changing, or until the iteration/transfer
        budget is exhausted (recorded as partial analysis, never silently treated as converged)."""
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
            if self._budget_hit or last_exit in {"return", "throw", "budget"}:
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

    def _exec_stmt(self, n: Node, scope: _JsScope) -> None:
        if not self._charge():
            return
        if self.exit_kind is not None:
            return
        self.nodes += 1
        t = n.type
        if t == "statement_block":
            if n is self.root.child_by_field_name("body"):
                self._exec_block(n, scope)
            else:
                self._exec_block(n, self._scope_for(n, "block", scope))
        elif t in {"variable_declaration", "lexical_declaration"}:
            for c in n.named_children:
                self._exec_declarator(c, scope)
        elif t == "expression_statement":
            for c in n.named_children:
                self.eval(c, scope)
        elif t == "if_statement":
            self.eval(n.child_by_field_name("condition"), scope)
            before = self.state.copy()
            self.exit_kind = None
            cons = n.child_by_field_name("consequence")
            if cons is not None:
                self._exec_stmt(cons, scope)
            cons_exit, after_cons = self.exit_kind, self.state
            self.exit_kind = None
            self.state = before.copy()
            alt = n.child_by_field_name("alternative")
            if alt is not None:
                self._exec_stmt(alt, scope)
            alt_exit, after_alt = self.exit_kind, self.state
            self.exit_kind = None
            if cons_exit and alt_exit:
                # both branches leave this block (return/throw/break/continue)
                self.state = after_cons.join_with(after_alt)
                self.exit_kind = cons_exit if cons_exit == alt_exit else (
                    "return" if {cons_exit, alt_exit} & {"return", "throw"} else cons_exit)
            elif cons_exit:
                self.state = after_alt  # the only fall-through is the else / missing-else path
            elif alt_exit:
                self.state = after_cons
            else:
                self.state = after_cons.join_with(after_alt)
        elif t in {"for_statement", "for_in_statement", "while_statement", "do_statement"}:
            self._exec_loop(n, scope)
        elif t == "switch_statement":
            self._exec_switch(n, scope)
        elif t == "try_statement":
            self._exec_try(n, scope)
        elif t in {"return_statement", "throw_statement"}:
            rv = SAFE
            for c in n.named_children:
                rv = self.eval(c, scope)
            if t == "return_statement" and self.return_stack:
                self.return_stack[-1].append(rv)
            self.exit_kind = "return" if t == "return_statement" else "throw"
        elif t == "break_statement":
            if self.break_stack:
                self.break_stack[-1].append(self.state.copy())
            self.exit_kind = "break"
        elif t == "continue_statement":
            if self.continue_stack:
                self.continue_stack[-1].append(self.state.copy())
            self.exit_kind = "continue"
        elif t == "labeled_statement":
            for c in n.named_children:
                if c.type != "statement_identifier":
                    self._exec_stmt(c, scope)
        elif t in {"function_declaration", "generator_function_declaration"}:
            name = n.child_by_field_name("name")
            if name is not None:
                # analysed independently; connected to this function only through a resolved call
                self.nested_funcs[scope.declare(_text(name))] = (n, scope)
        elif t == "class_declaration":
            name = n.child_by_field_name("name")
            if name is not None:
                scope.declare(_text(name))
        elif t in {"empty_statement", "import_statement", "debugger_statement",
                   "comment", "type_alias_declaration", "interface_declaration"}:
            pass
        else:
            self.eval(n, scope)

    def _exec_loop(self, n: Node, scope: _JsScope) -> None:
        t = n.type
        fsc = self._scope_for(n, "block", scope)
        if t == "for_statement":
            init = n.child_by_field_name("initializer")
            if init is not None:
                if init.type in {"variable_declaration", "lexical_declaration"}:
                    self._exec_stmt(init, fsc)
                else:
                    self.eval(init, fsc)
            cond = n.child_by_field_name("condition")
            body = n.child_by_field_name("body")
            inc = n.child_by_field_name("increment")

            def iteration() -> None:
                if cond is not None:
                    self.eval(cond, fsc)
                if body is not None:
                    self._exec_stmt(body, fsc)
                if inc is not None and self.exit_kind is None:
                    self.eval(inc, fsc)
            self._run_loop(iteration, may_skip=True)
        elif t == "for_in_statement":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            rv = self.eval(right, fsc)
            elem = Val(rv.tainted, rv.trace, rv.steps, unknown=rv.unknown and not rv.tainted,
                       dynamic=rv.dynamic) if (rv.tainted or rv.unknown) else SAFE
            body = n.child_by_field_name("body")

            def iteration() -> None:
                if left is not None:
                    if left.type in {"variable_declaration", "lexical_declaration"}:
                        for c in left.named_children:
                            self._bind(c.child_by_field_name("name"), elem, fsc, _line(c), "assignment")
                    else:
                        self._bind(left, elem, fsc, _line(n), "assignment")
                if body is not None:
                    self._exec_stmt(body, fsc)
            self._run_loop(iteration, may_skip=True)
        elif t == "while_statement":
            cond = n.child_by_field_name("condition")
            body = n.child_by_field_name("body")

            def iteration() -> None:
                if cond is not None:
                    self.eval(cond, fsc)
                if body is not None:
                    self._exec_stmt(body, fsc)
            self._run_loop(iteration, may_skip=True)
        else:  # do { ... } while (cond): the body runs at least once
            cond = n.child_by_field_name("condition")
            body = n.child_by_field_name("body")

            def iteration() -> None:
                if body is not None:
                    self._exec_stmt(body, fsc)
                if cond is not None and self.exit_kind is None:
                    self.eval(cond, fsc)
            self._run_loop(iteration, may_skip=True)

    def _exec_switch(self, n: Node, scope: _JsScope) -> None:
        self.eval(n.child_by_field_name("value"), scope)
        entry = self.state.copy()
        body = next((c for c in n.named_children if c.type == "switch_body"), None)
        if body is None:
            return
        ssc = self._scope_for(body, "block", scope)
        self.break_stack.append([])
        acc: ProgramState | None = None
        fall: ProgramState | None = None
        has_default = False
        for case in body.named_children:
            if case.type not in {"switch_case", "switch_default"}:
                continue
            stmts = case.named_children
            if case.type == "switch_case":
                if case.named_children:
                    self.state = entry.copy()
                    self.exit_kind = None
                    self.eval(case.named_children[0], ssc)
                stmts = case.named_children[1:]
            else:
                has_default = True
            start = entry.copy() if fall is None else entry.join_with(fall)
            self.state = start
            self.exit_kind = None
            for c in stmts:
                if self.exit_kind is not None:
                    break
                if c.type == "statement_block":
                    self._exec_block(c, ssc)
                else:
                    self._exec_stmt(c, ssc)
            fall = self.state
            self.exit_kind = None
            acc = fall.copy() if acc is None else acc.join_with(fall)
        breaks = self.break_stack.pop()
        for bs in breaks:
            acc = bs.copy() if acc is None else acc.join_with(bs)
        if acc is None:
            acc = entry.copy()
        if not has_default:  # no case matched: the state is unchanged
            acc = acc.join_with(entry)
        self.state = acc
        self.exit_kind = "budget" if self._budget_hit else None

    def _exec_try(self, n: Node, scope: _JsScope) -> None:
        before = self.state.copy()
        body = next((c for c in n.named_children if c.type == "statement_block"), None)
        self.exit_kind = None
        if body is not None:
            self._exec_block(body, scope)
        after_try, exit_try = self.state, self.exit_kind
        handlers = [c for c in n.named_children if c.type == "catch_clause"]
        fin = next((c for c in n.named_children if c.type == "finally_clause"), None)
        fallthrough: list[ProgramState] = []
        exits: list[str] = []
        if exit_try is None:
            fallthrough.append(after_try)
        else:
            exits.append(exit_try)
        for h in handlers:
            # a throw can happen before, during or after the try body's assignments
            self.state = before.join_with(after_try)
            self.exit_kind = None
            csc = self._scope_for(h, "catch", scope)
            param = h.child_by_field_name("parameter")
            for name in _bind_names(param):
                csc.declare(name)
            hb = h.child_by_field_name("body")
            if hb is not None:
                self._exec_block(hb, csc)
            if self.exit_kind is None:
                fallthrough.append(self.state)
            else:
                exits.append(self.exit_kind)
        if fallthrough:
            st = fallthrough[0].copy()
            for s in fallthrough[1:]:
                st = st.join_with(s)
            self.state, self.exit_kind = st, None
        else:
            self.state = after_try
            self.exit_kind = exits[0] if exits else "return"
        if fin is not None:
            saved_exit = self.exit_kind
            self.exit_kind = None
            for cc in fin.named_children:
                if self.exit_kind is not None:
                    break
                self._exec_stmt(cc, scope)
            if self.exit_kind is None:
                self.exit_kind = saved_exit
        if self._budget_hit:
            self.exit_kind = "budget"

    def _exec_declarator(self, n: Node, scope: _JsScope) -> None:
        name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
        if name is None:
            return
        val = self.eval(value, scope) if value is not None else SAFE
        is_var = n.parent is not None and n.parent.type == "variable_declaration"
        target = scope.function_scope() if is_var else scope
        if name.type == "identifier":
            known = target.resolve(_text(name))
            local = not is_var and (known is None or known in self.local_objects) and _is_plain_object(value)
            sym = self._declare_in(_text(name), target)
            v = assign_step(val, _text(name), self.file, _line(n), "assignment")
            if value is not None:
                self._replace(sym, v, _text(name), (value,), scope)
                if local:
                    self.local_objects.add(sym)
            else:
                self.state.set(sym, v, _text(name))
            if value is not None and value.type in JS_CALLBACK_TYPES:
                self.nested_funcs[sym] = (value, scope)  # called by name -> local call edge
        else:
            for b in _bind_names(name):
                self._declare_in(b, target)
            # `const { url } = e` on a seeded object (e.g. a SvelteKit event): each bound name keeps
            # the field's provenance (`e.url` is the request URL, `e.params` the route params)
            rhs_sym = None
            if value is not None and value.type == "identifier":
                vsym = scope.resolve(_text(value))
                if vsym is not None and any(k[0] == vsym for k in self.state.fields):
                    rhs_sym = vsym
            self._bind(name, val, target, _line(n), "destructuring", rhs_sym=rhs_sym,
                       rhs=(value,) if value is not None else ())

    # --- expressions --------------------------------------------------------------------
    def eval(self, n: Node | None, scope: _JsScope) -> Val:
        if n is None:
            return SAFE
        self.transfer_ops += 1
        if self.transfer_ops > ANALYSIS_BUDGET:
            self._mark_budget()
            return Val(unknown=True)
        self.nodes += 1
        t = n.type
        if t in {"identifier", "shorthand_property_identifier"}:
            sym = scope.resolve(_text(n))
            v = self.state.get(sym) if sym is not None else SAFE
            self.arg_vals[n.id] = v
            return v
        if t == "member_expression":
            return self._eval_member(n, scope)
        if t in {"string", "regex"}:
            v = SAFE
            self.arg_vals[n.id] = v
            return v
        if t in {"number", "true", "false", "null", "undefined"}:
            v = Val(numeric=(t == "number"))
            self.arg_vals[n.id] = v
            return v
        if t in {"this", "super"}:
            return SAFE
        if t == "template_string":
            subs = []
            for c in n.named_children:
                if c.type == "template_substitution":
                    for e in c.named_children:
                        subs.append(self.eval(e, scope))
            v = combine(subs, self.file, _line(n), detail="template literal", dynamic=bool(subs))
            self.arg_vals[n.id] = v
            return v
        if t == "binary_expression":
            return self._eval_binary(n, scope)
        if t == "unary_expression":
            arg = self.eval(n.child_by_field_name("argument") or (n.named_children[-1] if n.named_children else None), scope)
            op = _text(n).lstrip()[:1]
            return Val(arg.tainted, arg.trace, arg.steps, arg.unknown, arg.dynamic,
                       numeric=arg.numeric if op in {"-", "+", "~"} else False)
        if t in {"await_expression", "parenthesized_expression", "non_null_expression",
                 "type_assertion", "as_expression", "satisfies_expression"}:
            cur = n
            while cur is not None and cur.type in {"await_expression", "parenthesized_expression",
                                                    "non_null_expression", "type_assertion",
                                                    "as_expression", "satisfies_expression"}:
                cur = next((c for c in cur.named_children if c.type not in {
                    "type_annotation", "type_identifier", "generic_type", "union_type", "predefined_type"}), None)
            return self.eval(cur, scope)
        if t == "call_expression":
            return self._eval_call(n, scope)
        if t == "new_expression":
            args = []
            args_node = n.child_by_field_name("arguments")
            for a in (args_node.named_children if args_node is not None else []):
                args.append(self.eval(a, scope))
            v = combine(args, self.file, _line(n), detail="constructor call")
            return Val(v.tainted, v.trace, v.steps, unknown=not v.tainted, dynamic=v.dynamic)
        if t in {"assignment_expression", "augmented_assignment_expression"}:
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            rv = self.eval(right, scope)
            if t == "augmented_assignment_expression" and left is not None:
                lv = self.eval(left, scope)
                rv = combine([lv, rv], self.file, _line(n), detail=_text(n)[:40],
                             dynamic=(lv.tainted or rv.tainted) and not (lv.numeric and rv.numeric))
            if left is not None:
                if left.type == "identifier":
                    name = _text(left)
                    sym = self._declare_in(name, scope)
                    v = assign_step(rv, name, self.file, _line(n), "assignment")
                    if t == "assignment_expression":
                        self._replace(sym, v, name, (right,), scope)
                    else:  # `x ||= {}` / `x += y` keep the object they started from
                        self.local_objects.discard(sym)
                        self.state.set(sym, v, name)
                    return v
                if left.type == "member_expression":
                    self._assign_member(left, rv, scope, _line(n))
                    return rv
                if left.type == "subscript_expression":
                    obj = left.child_by_field_name("object")
                    if obj is not None and obj.type == "identifier":
                        name = _text(obj)
                        sym = self._declare_in(name, scope)
                        self.state.set_field(sym, "*", rv)
                        self.state.sym_names.setdefault(sym, name)
                    return rv
                if left.type in {"object_pattern", "array_pattern"}:
                    for b in _bind_names(left):
                        self._declare_in(b, scope)
                    self._bind(left, rv, scope, _line(n), "destructuring", rhs=(right,))
            return rv
        if t == "update_expression":
            return self.eval(next((c for c in n.named_children), None), scope)
        if t == "conditional_expression":
            self.eval(n.child_by_field_name("condition"), scope)
            before = self.state.copy()
            a = self.eval(n.child_by_field_name("consequence"), scope)
            after_a = self.state
            self.state = before.copy()
            b = self.eval(n.child_by_field_name("alternative"), scope)
            self.state = after_a.join_with(self.state)
            return join(a, b)
        if t == "sequence_expression":
            v = SAFE
            for c in n.named_children:
                v = self.eval(c, scope)
            return v
        if t == "object":
            vals = []
            members: dict[str, Val] = {}
            for c in n.named_children:
                if c.type == "pair":
                    key, value = c.child_by_field_name("key"), c.child_by_field_name("value")
                    if key is not None and key.type == "computed_property_name":
                        for kc in key.named_children:
                            self.eval(kc, scope)
                    v = self.eval(value, scope)
                    vals.append(v)
                    v = self.pair_vals[c.id] = self._with_fields(value, v, scope)
                    kname = _js_key(key)
                    if kname is None:  # a computed key may be any of the properties before it
                        members = {k: join(m, v) for k, m in members.items()}
                    elif not _sets_prototype(c):
                        members[kname] = v
                    if key is not None and _string_value(key) == "$where" and value is not None:
                        self._record_where(c, v)
                elif c.type == "spread_element":
                    v = self.eval(c.named_children[0] if c.named_children else None, scope)
                    vals.append(v)
                    self.spread_states[c.id] = self._state_of_names(c, scope)
                    if c.named_children:  # it may override the properties before it
                        for k, m in members.items():
                            fv = self._field_of(c.named_children[0], k, v, scope, self.state, own_only=True)
                            members[k] = fv if self._supplies(c.named_children[0], k) else join(m, fv)
                elif c.type == "method_definition":
                    continue
                else:
                    v = self.eval(c, scope)
                    vals.append(v)
                    v = self.pair_vals[c.id] = self._with_fields(c, v, scope)
                    if c.type == "shorthand_property_identifier":
                        members[_text(c)] = v
            if members:
                self.object_fields[n.id] = members
            return combine(vals, self.file, _line(n))
        if t == "array":
            return combine([self.eval(c, scope) for c in n.named_children], self.file, _line(n))
        if t in JS_CALLBACK_TYPES:
            if _is_inline_invoked(n):
                return self._run_callback(n, scope)
            return SAFE
        if t == "class":
            return SAFE
        if t == "subscript_expression":
            obj = self.eval(n.child_by_field_name("object"), scope)
            idx = self.eval(n.child_by_field_name("index"), scope)
            return combine([obj, idx], self.file, _line(n), detail="index access")
        if t == "spread_element":
            return self.eval(n.named_children[0] if n.named_children else None, scope)
        if t in {"type_annotation", "type_identifier", "predefined_type", "generic_type", "union_type",
                 "intersection_type", "type_arguments", "type_parameters", "literal_type", "array_type",
                 "function_type", "object_type", "tuple_type", "parenthesized_type"}:
            return SAFE
        # default: combine the values of the named children (conservative)
        return combine([self.eval(c, scope) for c in n.named_children
                        if c.type not in {"property_identifier", "private_property_identifier"}],
                       self.file, _line(n))

    def _run_callback(self, fn: Node, scope: _JsScope) -> Val:
        csc = _JsScope(fn.id, "function", scope)
        self.scopes[fn.id] = csc
        params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        plist = []
        if params is not None:
            plist = params.named_children if params.type == "formal_parameters" else [params]
        for c in plist:
            for name in _bind_names(_param_pattern(c)):
                csc.declare(name)
        body = fn.child_by_field_name("body")
        if body is None:
            return SAFE
        if body.type == "statement_block":
            saved_exit, self.exit_kind = self.exit_kind, None
            try:
                self._exec_block(body, csc)
            finally:
                self.exit_kind = saved_exit
            return SAFE
        return self.eval(body, csc)

    def _call_nested(self, fn_node: Node, def_scope: _JsScope, arg_vals: list[Val]) -> Val:
        """Analyse a nested function that is actually called by name: parameters bound from the
        call arguments, outer symbols visible through the defining scope (closure capture). An
        uncalled nested function is never visited, so it cannot contaminate this function."""
        if fn_node.id in self.active_nested:  # recursion cycle
            return Val(unknown=True)
        csc = _JsScope(fn_node.id, "function", def_scope)
        self.scopes[fn_node.id] = csc
        params = fn_node.child_by_field_name("parameters") or fn_node.child_by_field_name("parameter")
        plist = []
        if params is not None:
            plist = params.named_children if params.type == "formal_parameters" else [params]
        for i, c in enumerate(plist):
            pat = _param_pattern(c)
            if pat is None:
                continue
            val = arg_vals[i] if i < len(arg_vals) else SAFE
            if pat.type == "assignment_pattern" and i >= len(arg_vals):
                val = SAFE
            self._bind(pat, val, csc, _line(fn_node), "argument_binding")
        body = fn_node.child_by_field_name("body")
        if body is None:
            return SAFE
        self.active_nested.add(fn_node.id)
        saved_exit, self.exit_kind = self.exit_kind, None
        try:
            if body.type != "statement_block":
                return self.eval(body, csc)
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

    def _eval_binary(self, n: Node, scope: _JsScope) -> Val:
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        op = n.child_by_field_name("operator")
        op_text = _text(op) if op is not None else ""
        lv = self.eval(left, scope)
        rv = self.eval(right, scope)
        if op_text == "+":
            numeric = lv.numeric and rv.numeric
            v = combine([lv, rv], self.file, _line(n),
                        detail="numeric addition" if numeric else "string concatenation",
                        dynamic=not numeric, numeric=numeric)
        elif op_text in {"-", "*", "/", "%", "**"}:
            numeric = lv.numeric and rv.numeric
            v = combine([lv, rv], self.file, _line(n), detail=f"arithmetic `{op_text}`",
                        dynamic=False, numeric=numeric)
        else:
            v = combine([lv, rv], self.file, _line(n), detail=f"operator `{op_text}`", dynamic=False)
        self.arg_vals[n.id] = v
        return v

    def _eval_search_params(self, n: Node, scope: _JsScope) -> Val | None:
        """`url.searchParams.get('q')` is request input only when `url` itself is."""
        sp = _search_params(n)
        if sp is None or framework_file(self.file) is None or not self.eval(sp[0], scope).tainted:
            return None
        self.sources_seen.append((sp[1], _line(n)))
        v = source_val(sp[1], self.file, _line(n))
        self.arg_vals[n.id] = v
        return v

    def _eval_member(self, n: Node, scope: _JsScope) -> Val:
        obj, prop = n.child_by_field_name("object"), n.child_by_field_name("property")
        text = _text(n)
        base_tainted = False
        if obj is not None and obj.type == "identifier":
            bsym = scope.resolve(_text(obj))
            bval = self.state.get(bsym) if bsym is not None else None
            base_tainted = bval is not None and bval.tainted
        if _input_prefix(text) and not base_tainted:
            self.sources_seen.append((text, _line(n)))
            v = source_val(text, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        fsrc = _framework_input(n, self.file)
        if fsrc:
            self.sources_seen.append((fsrc, _line(n)))
            v = source_val(fsrc, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        v = self._eval_search_params(n, scope)
        if v is not None:
            return v
        prop_name = _text(prop) if prop is not None else ""
        if obj is not None and obj.type == "identifier":
            base = _text(obj)
            sym = scope.resolve(base)
            if sym is not None:
                fv = self.state.get_field(sym, prop_name)
                if fv is not None:
                    self.arg_vals[n.id] = fv
                    return fv
                bv = self.state.get(sym)
                if bv.tainted:
                    v = transform(bv, f"property access .{prop_name} on {base}", self.file, _line(n), "property_access")
                    self.arg_vals[n.id] = v
                    return v
                if bv.unknown:
                    v = transform(bv, f"property access .{prop_name} on unresolved {base}", self.file, _line(n),
                                  "property_access")
                    self.arg_vals[n.id] = v
                    return v
                # reading an untracked property of an object that holds tainted properties: conservative
                if any(k[0] == sym and v2.tainted for k, v2 in self.state.fields.items()):
                    v = transform(Val(True, "", bv.steps), f"property access .{prop_name} on {base}",
                                  self.file, _line(n), "property_access")
                    v = Val(True, f"{base}.{prop_name} ({self.file}:{_line(n)})", v.steps)
                    self.arg_vals[n.id] = v
                    return v
                return SAFE
        base_val = self.eval(obj, scope) if obj is not None else SAFE
        if base_val.tainted:
            v = transform(base_val, f"property access .{prop_name}", self.file, _line(n), "property_access")
        elif base_val.unknown:
            v = transform(base_val, f"property access .{prop_name} on unresolved value", self.file, _line(n),
                          "property_access")
        else:
            v = SAFE
        self.arg_vals[n.id] = v
        return v

    def _assign_member(self, left: Node, rv: Val, scope: _JsScope, line: int) -> None:
        obj, prop = left.child_by_field_name("object"), left.child_by_field_name("property")
        if obj is None or prop is None:
            return
        prop_name = _text(prop)
        if obj.type == "identifier":
            base = _text(obj)
            sym = self._declare_in(base, scope)
            self.state.sym_names.setdefault(sym, base)
            v = transform(rv, f"property write {base}.{prop_name}", self.file, line, "property_access")
            if v.tainted:
                v = Val(True, f"{v.trace} -> {base}.{prop_name} ({self.file}:{line})", v.steps)
            self.state.set_field(sym, prop_name, v)
        elif obj.type == "this":
            base = "this"
            sym = ("this", self.fn_scope.sid, base)
            self.state.sym_names.setdefault(sym, base)
            self.state.set_field(sym, prop_name, rv)

    def _eval_call(self, n: Node, scope: _JsScope) -> Val:
        fn = n.child_by_field_name("function")
        args_node = n.child_by_field_name("arguments")
        arg_nodes = list(args_node.named_children) if args_node is not None else []
        arg_vals = []
        for a in arg_nodes:
            v = self.eval(a, scope)
            self.arg_vals[a.id] = v
            arg_vals.append(v)
        records = [(None, v) for v in arg_vals]
        self.call_sites[n.id] = records
        fmap_args: dict[int, dict[str, Val]] = {}
        for i, a in enumerate(arg_nodes):
            if a.type == "identifier":
                sym = scope.resolve(_text(a))
                if sym is not None:
                    fm = {k[1]: v for k, v in self.state.fields.items() if k[0] == sym}
                    if fm:
                        fmap_args[i] = fm
            elif a.type == "object" and a.id in self.object_fields:
                fmap_args[i] = self.object_fields[a.id]
        if fmap_args:
            self.call_fields[n.id] = fmap_args
        fn_val = SAFE
        if fn is not None and fn.type == "member_expression" and _text(fn) in NEXT_BODY_CALLS:
            if is_next_file(self.file):  # `await request.json()`: the Next.js request body itself
                text = f"{_text(fn)}()"
                self.sources_seen.append((text, _line(n)))
                v = source_val(text, self.file, _line(n))
                self.arg_vals[n.id] = v
                return v
        if fn is not None and fn.type == "member_expression" and HONO_REQ_RE.match(_text(fn)):
            # Hono: c.req.query('cmd'), await c.req.json(), c.req.param('id'): request input itself
            text = _text(n)
            self.sources_seen.append((text, _line(n)))
            v = source_val(text, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        fsrc = _framework_input(n, self.file)
        if fsrc:
            self.sources_seen.append((fsrc, _line(n)))
            v = source_val(fsrc, self.file, _line(n))
            self.arg_vals[n.id] = v
            return v
        v = self._eval_search_params(n, scope)
        if v is not None:
            return v
        if fn is not None:
            if fn.type == "member_expression":
                obj = fn.child_by_field_name("object")
                if obj is not None and obj.type == "call_expression":
                    fn_val = self.eval(obj, scope)
                elif obj is not None and _input_prefix(_text(obj)):
                    # a method on request input (`request.nextUrl.searchParams.get('q')`): its
                    # result is request input too
                    fn_val = self.eval(obj, scope)
            elif fn.type in {"call_expression", "parenthesized_expression"}:
                fn_val = self.eval(fn, scope)
        if fn is not None and fn.type == "identifier":
            sym = scope.resolve(_text(fn))
            if sym in self.nested_funcs:
                def_node, def_scope = self.nested_funcs[sym]
                v = self._call_nested(def_node, def_scope, arg_vals)
                self.arg_vals[n.id] = v
                return v
        if self.ri is not None:
            resolved = _resolve_js_call(self.ri, self.file, n, self.root)
            if resolved is not None:
                _label, tfile, tnode = resolved
                vals, fields = _bind_js_call_args(tnode, records, fmap_args, self.file, _line(n), tfile)
                cres, reason = _analyze_callee_js(self.ri, tfile, tnode, vals, fields, self.file, _line(n),
                                                  self.call_depth + 1)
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
        cls = _classify(n, self.ri, self.rel, self.root)
        if cls:
            self._record_sink(n, cls, arg_nodes)
        # result value of the call
        base = combine([*arg_vals, *([fn_val] if fn_val.tainted else [])], self.file, _line(n),
                       detail=f"call {_text(fn)[:40]}" if arg_vals else "", dynamic=any(v.dynamic for v in arg_vals))
        if base.tainted:
            self.arg_vals[n.id] = base
            return base
        if fn_val.unknown:
            v = Val(unknown=True, dynamic=base.dynamic)
            self.arg_vals[n.id] = v
            return v
        if fn is None:
            v = Val(unknown=True, dynamic=base.dynamic)
            self.arg_vals[n.id] = v
            return v
        if fn.type == "identifier":
            name = _text(fn)
            if name in JS_SAFE_FUNCS:
                v = Val(False, "", (), False, dynamic=base.dynamic, numeric=name in {"Number", "parseInt", "parseFloat"})
            else:
                v = Val(unknown=True, dynamic=base.dynamic)
            self.arg_vals[n.id] = v
            return v
        if fn.type == "member_expression":
            obj = fn.child_by_field_name("object")
            prop = fn.child_by_field_name("property")
            pname = _text(prop) if prop is not None else ""
            obj_text = _text(obj) if obj is not None else ""
            if obj_text in JS_SAFE_NAMESPACES:
                v = Val(unknown=pname not in JS_SAFE_METHODS, dynamic=base.dynamic,
                        numeric=obj_text == "Math" or (obj_text == "Number" and pname in {"parseInt", "parseFloat"}))
            elif obj is not None and obj.type == "identifier" and scope.resolve(_text(obj)) is None:
                if pname in JS_SAFE_METHODS:
                    v = Val(unknown=False, dynamic=base.dynamic)
                elif obj_text in {"db", "conn", "pool", "client", "col", "knex", "database"}:
                    v = Val(unknown=True, dynamic=base.dynamic)
                else:
                    v = Val(unknown=True, dynamic=base.dynamic)
            elif obj is not None and obj.type == "identifier":
                bv = self.state.get(scope.resolve(_text(obj)))
                if bv.tainted:
                    v = bv
                elif bv.unknown:
                    v = Val(unknown=True, dynamic=base.dynamic)
                else:
                    v = Val(unknown=False, dynamic=base.dynamic)
            else:
                v = Val(unknown=True, dynamic=base.dynamic)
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

    def _record_sink(self, call: Node, cls: tuple[str, str, str, str], _arg_nodes: list[Node]) -> None:
        kind, name, conf, rule = cls
        fn = call.child_by_field_name("function")
        prop = _text(fn.child_by_field_name("property")) if fn is not None and fn.type == "member_expression" \
            and fn.child_by_field_name("property") is not None else ""
        orm_call = prop in (TYPEORM_BUILDER_METHODS | KNEX_RAW_METHODS | SEQUELIZE_RAW_METHODS
                            | PRISMA_UNSAFE_METHODS)
        if kind in NEW_FAMILIES:
            inner = call
            args_node = call.child_by_field_name("arguments")
            nodes = list(args_node.named_children) if args_node is not None else []
            if kind in {"ssrf", "xss", "ssti", "deserialization"}:
                nodes = nodes[:1]
            elif kind == "open_redirect":
                nodes = [nodes[-1]] if len(nodes) >= 2 and nodes[0].type == "number" else nodes[:1]
            elif kind == "prototype_pollution":
                # path setters: the path argument; merges: the source argument(s)
                if prop in {"set", "setWith", "update", "updateWith"}:
                    nodes = nodes[1:2] or nodes[:1]
                else:
                    nodes = nodes[1:] or nodes[:1]
        else:
            inner = call if orm_call else _innermost_call(call)
            iargs = inner.child_by_field_name("arguments")
            nodes = list(iargs.named_children) if iargs is not None else []
            if kind == "sql":
                nodes = nodes[:1]  # SQL: only the query text counts; bound parameters are values
        vals = []
        for p in nodes:
            v = self.arg_vals.get(p.id)
            if v is None:
                cur = p.parent
                while cur is not None and v is None:
                    v = self.arg_vals.get(cur.id)
                    cur = cur.parent
            if v is None:
                child_vals = [self.arg_vals[c.id] for c in _walk(p) if c.id in self.arg_vals]
                v = combine(child_vals, self.file, _line(call), dynamic=any(x.dynamic for x in child_vals)) \
                    if child_vals else SAFE
            vals.append(v)
        payload = combine(vals, self.file, _line(call), dynamic=any(v.dynamic for v in vals)) if vals else SAFE
        dynamic = payload.dynamic
        if kind == "eval" and any(a.type not in {"string", "number"} for a in nodes):
            dynamic = True
        tainted = payload.tainted
        unknown = payload.unknown and not tainted
        if kind in NEW_FAMILIES and not (dynamic or tainted or unknown):
            return  # a fixed URL, local redirect, literal template or trusted merge is not a finding
        steps = merge_steps(payload.steps, ({"kind": "sink_argument", "detail": f"argument to {name}",
                                             "file": self.file, "line": _line(call), "confidence": "high"},)) \
            if (tainted or unknown) else ()
        self.sinks.append(Sink(
            kind, name, _line(call), dynamic, self.file, tainted=tainted, trace=payload.trace,
            schema_version=SCHEMA_VERSION, provenance=list(steps),
            taint_certainty="tainted" if tainted else ("unknown" if unknown else "untainted"),
            sink_confidence=conf, rule=rule))

    def _record_where(self, pair: Node, payload: Val) -> None:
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


def _dedupe_sinks(out: list[Sink]) -> list[Sink]:
    """Chained calls like db.prepare(sql).all() hit one sink twice: keep one per (kind, line),
    preferring the dynamic one and keeping any taint evidence from either."""
    best: dict[tuple[str, int], Sink] = {}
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


def _binding_val(val: Val, name: str, call_file: str, call_line: int) -> Val:
    """The value a callee parameter receives from a call argument (call edge in the trace)."""
    if val.tainted:
        step = {"kind": "argument_binding", "detail": f"{name} <- {val.trace}", "symbol": name,
                "file": call_file, "line": call_line, "confidence": "high"}
        steps = merge_steps(val.steps, (step,))
        trace = f"{val.trace} -> {name} ({call_file}:{call_line})" if val.trace else f"{name} ({call_file}:{call_line})"
        return Val(True, trace, steps, False, dynamic=val.dynamic, numeric=val.numeric)
    if val.unknown:
        step = {"kind": "argument_binding", "detail": f"{name} <- unresolved argument", "symbol": name,
                "file": call_file, "line": call_line, "confidence": "low"}
        return Val(False, "", merge_steps(val.steps, (step,)), True, dynamic=val.dynamic)
    return SAFE


def _bind_pat_into(vals: dict[str, Val], fields: dict[str, dict[str, Val]], pat: Node | None,
                   val: Val, fmap: dict[str, Val] | None, call_file: str, call_line: int) -> None:
    """Bind one parameter pattern from a call argument: plain name, object destructuring (using
    the argument object literal's fields when known), array destructuring (conservative), defaults."""
    if pat is None:
        return
    t = pat.type
    if t in {"identifier", "shorthand_property_identifier_pattern"}:
        name = _text(pat)
        vals[name] = _binding_val(val, name, call_file, call_line)
        if fmap:
            fields[name] = dict(fmap)
        return
    if t == "pair_pattern":
        key, value = pat.child_by_field_name("key"), pat.child_by_field_name("value")
        fname = _string_value(key) if key is not None and key.type == "string" else (_text(key) if key is not None else "")
        sub = fmap.get(fname, val) if fmap else val
        _bind_pat_into(vals, fields, value, sub, None, call_file, call_line)
        return
    if t in JS_DEFAULT_PATTERNS:
        left = pat.child_by_field_name("left")
        if t == "object_assignment_pattern" and fmap and left is not None:  # `{ cmd = 'x' }`: that field
            val, fmap = fmap.get(_text(left), val), None
        _bind_pat_into(vals, fields, left, val, fmap, call_file, call_line)
        return
    if t == "rest_pattern":
        for c in pat.named_children:
            _bind_pat_into(vals, fields, c, val, None, call_file, call_line)
        return
    if t == "object_pattern":
        for c in pat.named_children:
            if c.type in {"pair_pattern", "shorthand_property_identifier_pattern", "object_assignment_pattern"}:
                _bind_pat_into(vals, fields, c, val, fmap, call_file, call_line)
            else:
                _bind_pat_into(vals, fields, c, val, None, call_file, call_line)
        return
    if t == "array_pattern":
        for c in pat.named_children:
            _bind_pat_into(vals, fields, c, val, None, call_file, call_line)
        return
    for name in _bind_names(pat):
        vals[name] = _binding_val(val, name, call_file, call_line)


def _bind_js_call_args(fn_node: Node, arg_records, arg_field_maps, call_file: str, call_line: int,
                       callee_file: str) -> tuple[dict[str, Val], dict[str, dict[str, Val]]]:
    """Map call arguments to a JS/TS function's parameters: positional, default parameters, rest
    (`...args`) and destructured parameters. Returns (param values, param field maps)."""
    vals: dict[str, Val] = {}
    fields: dict[str, dict[str, Val]] = {}
    params = fn_node.child_by_field_name("parameters") or fn_node.child_by_field_name("parameter")
    plist: list[Node] = []
    if params is not None:
        plist = params.named_children if params.type == "formal_parameters" else [params]
    records = list(arg_records or [])
    idx = 0
    for c in plist:
        pat = _param_pattern(c)
        if pat is None:
            continue
        if pat.type == "assignment_pattern":
            pat = pat.child_by_field_name("left")  # default value only applies when the argument is absent
        if pat is None:
            continue
        if pat.type == "rest_pattern":
            rest_vals = [v for (_, v) in records[idx:]]
            idx = len(records)
            combined = combine(rest_vals, callee_file, call_line, detail="rest arguments") if rest_vals else SAFE
            for name in _bind_names(pat):
                vals[name] = _binding_val(combined, name, call_file, call_line)
            continue
        if idx < len(records):
            val = records[idx][1]
            fmap = (arg_field_maps or {}).get(idx)
            idx += 1
        else:
            val, fmap = SAFE, None  # default value or undefined: a static default, not caller input
        _bind_pat_into(vals, fields, pat, val, fmap, call_file, call_line)
    return vals, fields


def _val_sig(vals: dict[str, Val] | None, fields: dict[str, dict[str, Val]] | None = None):
    parts = []
    for name in sorted(vals or {}):
        v = vals[name]
        parts.append((name, v.tainted, v.trace, v.unknown, v.dynamic, v.numeric))
    fparts = []
    for base in sorted(fields or {}):
        for f in sorted(fields[base]):
            v = fields[base][f]
            fparts.append((base, f, v.tainted, v.trace, v.unknown, v.dynamic, v.numeric))
    return (tuple(parts), tuple(fparts))


def _is_module_level_func(n: Node) -> bool:
    """True for a function declared at module scope (not nested inside another function/class)."""
    p = n.parent
    while p is not None:
        if p.type in FUNC_TYPES or p.type in {"class_declaration", "class"}:
            return False
        if p.type == "program":
            return True
        p = p.parent
    return False


def _resolve_js_call(ri: "RepoIndex | None", file: str, call: Node, enclosing_node: Node):
    """(label, target file, target function node) for one call expression that resolves to a repo
    function/method: same-file function, imported/barrel function, `obj.method` via require/new,
    `this.method`, injected service `this.service.method`. None when unresolved."""
    if ri is None or file not in ri.idx:
        return None
    fn = call.child_by_field_name("function")
    if fn is None:
        return None
    if fn.type == "identifier":
        name = _text(fn)
        node = ri.idx[file].funcs.get(name)
        if node is not None and node is not enclosing_node and _is_module_level_func(node):
            return name, file, node
        imp = ri.resolve_imported(file, name)
        if imp is not None and imp[1] is not enclosing_node:
            return name, imp[0], imp[1]
        return None
    if fn.type == "member_expression":
        obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
        if obj is None or prop is None:
            return None
        p = _text(prop)
        if obj.type == "identifier":
            r = ri.lookup_member(file, _text(obj), p)
            if r is not None and r[1] is not enclosing_node:
                return f"{_text(obj)}.{p}", r[0], r[1]
            ns = ri.resolve_namespace_member(file, _text(obj), p)
            if ns is not None and ns[1] is not enclosing_node:
                return f"{_text(obj)}.{p}", ns[0], ns[1]
            return None
        if _text(obj) == "this":
            m = _class_method(enclosing_node, p)
            if m is not None and m is not enclosing_node:
                return f"this.{p}", file, m
            return None
        if obj.type == "member_expression" and obj.child_by_field_name("object") is not None \
                and _text(obj.child_by_field_name("object")) == "this":
            prop_name = _text(obj.child_by_field_name("property"))
            for target in _injected(ri, file, enclosing_node).get(prop_name, []):
                m = ri.idx[target].funcs.get(p)
                if m is not None and m is not enclosing_node:
                    return f"this.{prop_name}.{p}", target, m
    return None


def _analyze_full(fn_node: Node, initial: dict[str, str] | None = None, where: str = "",
                  ri: "RepoIndex | None" = None, rel: str = "",
                  sources_out: list | None = None, info_out: dict | None = None,
                  initial_vals: dict[str, Val] | None = None,
                  initial_fields: dict[str, dict[str, Val]] | None = None,
                  call_depth: int = 0) -> _JsResult:
    key = ((rel or where), fn_node.start_byte)
    manage = ri is not None
    if manage:
        ri._active_calls.add(key)
    try:
        analyzer = _JsAnalyzer(fn_node, initial, where, ri, rel, initial_vals=initial_vals,
                               initial_fields=initial_fields, call_depth=call_depth)
        flat, sinks = analyzer.run()
    finally:
        if manage:
            ri._active_calls.discard(key)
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
    return _JsResult(flat, sinks, analyzer.return_val, analyzer.call_sites, analyzer.call_fields,
                     analyzer.object_fields, list(analyzer.sources_seen), info)


def _analyze(fn_node: Node, initial: dict[str, str] | None = None, where: str = "",
             ri: "RepoIndex | None" = None, rel: str = "",
             sources_out: list | None = None,
             info_out: dict | None = None) -> tuple[dict[str, str], list[Sink]]:
    res = _analyze_full(fn_node, initial, where, ri, rel, sources_out=sources_out, info_out=info_out)
    return res.flat, res.sinks


def _analyze_callee_js(ri: "RepoIndex | None", tfile: str, tnode: Node, vals: dict[str, Val],
                       fields: dict[str, dict[str, Val]], call_file: str, call_line: int,
                       depth: int) -> tuple[_JsResult | None, str]:
    """Analyze a callee in the caller's argument context. Context-sensitive cache on the
    RepoIndex; bounded by MAX_CALL_DEPTH, MAX_CALL_EDGES and MAX_CONTEXTS_PER_FUNCTION (brief §3.1)."""
    if ri is None or tfile not in ri.idx:
        return None, "missing"
    fkey = (tfile, tnode.start_byte)
    if fkey in ri._active_calls:
        return None, "recursion"
    if depth > MAX_CALL_DEPTH:
        ri.stats["call_depth_hits"] = ri.stats.get("call_depth_hits", 0) + 1
        return None, "depth"
    if ri._call_edges >= MAX_CALL_EDGES:
        ri.stats["call_edge_cap_hits"] = ri.stats.get("call_edge_cap_hits", 0) + 1
        return None, "edge_cap"
    sig = _val_sig(vals, fields)
    key = (tfile, tnode.start_byte, sig)
    if key in ri._callee_cache:
        return ri._callee_cache[key], "ok"
    if ri._callee_contexts.get(fkey, 0) >= MAX_CONTEXTS_PER_FUNCTION:
        ri.stats["context_cap_hits"] = ri.stats.get("context_cap_hits", 0) + 1
        return None, "context_cap"
    ri._callee_contexts[fkey] = ri._callee_contexts.get(fkey, 0) + 1
    ri._call_edges += 1
    res = _analyze_full(tnode, initial_vals=vals, initial_fields=fields, where=tfile, ri=ri, rel=tfile,
                        call_depth=depth)
    ri._callee_cache[key] = res
    _merge_analysis_info(ri.stats, res.info)
    return res, "ok"


def _merge_analysis_info(stats: dict, info: dict) -> None:
    """Accumulate analyzer work counters and partial-analysis facts into the run's mapper stats."""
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


def _taint(fn_node: Node, initial: dict[str, str] | None = None, where: str = "") -> dict[str, str]:
    """Compatibility wrapper: the flattened `name -> trace` view of the analyzed function state."""
    return _analyze(fn_node, initial, where)[0]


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


def _sinks(fn_node: Node, file: str, tainted: dict[str, str] | None = None,
           ri: "RepoIndex | None" = None, rel: str = "") -> list[Sink]:
    """Compatibility wrapper: analyze the function with `tainted` as the initial parameter state
    and return the sinks recorded at their program points."""
    return _analyze(fn_node, tainted or {}, where=file, ri=ri, rel=rel or file)[1]


# ---------- mapping ----------

def _resolve_handler(ri: RepoIndex, rel: str, handler_args: list[Node]) -> tuple[str, Node] | None:
    for a in reversed(handler_args):
        if a.type in FUNC_TYPES:
            return rel, a
    last = handler_args[-1] if handler_args else None
    if last is None:
        return None
    if last.type in {"identifier", "shorthand_property_identifier"}:
        node = ri.idx[rel].funcs.get(_text(last))
        if node is not None:
            return rel, node
        # ESM / CommonJS / barrel-exported handler (`import { h } from './handlers'`)
        return ri.resolve_imported(rel, _text(last)) if hasattr(ri, "resolve_imported") \
            else ri.resolve_imported(rel, _text(last))
    if last.type == "member_expression":
        obj, prop = last.child_by_field_name("object"), last.child_by_field_name("property")
        if obj is not None and obj.type == "identifier" and prop is not None:
            hit = ri.lookup_member(rel, _text(obj), _text(prop))
            if hit is not None:
                return hit
            # namespace/default import: `import * as handlers from './handlers'; handlers.show`
            return ri.resolve_namespace_member(rel, _text(obj), _text(prop))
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
        if a.type in {"identifier", "member_expression", "call_expression"}:
            return _text(a)  # class/const token, namespaced token, or Symbol('X')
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
    cname = cls.child_by_field_name("name")
    mkeys = [mk for mk, mod in ri.modules.items()
             if cname is not None and (rel, _text(cname)) in mod["controllers"]]

    def candidates(tok: str | None, tname: str | None) -> list[str]:
        cands: list[str] = []
        # 1) the module-aware provider graph (useClass/useExisting/useFactory/useValue, re-exports,
        #    global modules, forwardRef); a dynamic factory yields no candidate (recorded unresolved)
        for key in (tok, tname):
            if key is None:
                continue
            found = False
            for mkey in (mkeys or [None]):
                pdef = ri.resolve_provider(mkey, key)
                if pdef is not None:
                    found = True
                    impl = pdef.get("impl")
                    if impl is not None:
                        cands.append(impl[0])
                    break
            if found:
                continue
            # a provider defined somewhere but not visible to this module (not exported / not
            # imported / not global) must not be guessed: leave it unresolved
            if mkeys and any(tok == key for (_mk, tok) in ri.provider_defs):
                continue
            # 2) legacy repo-wide table / direct class import fallback
            if not mkeys and key in ri.providers:
                cands.append(ri.providers[key][0])
            spec = fi.imports.get(key) or fi.requires.get(key)
            target = ri.resolve_module(rel, spec) if spec else None
            if target is not None:
                cands.append(target)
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
    cname = cls.child_by_field_name("name")
    mkeys = [mk for mk, mod in ri.modules.items()
             if cname is not None and (rel, _text(cname)) in mod["controllers"]]
    out: set[str] = set()

    def provider_is_db(tok: str | None, tname: str | None) -> bool:
        """A provider whose implementation/factory constructs a DB client (DataSource, PrismaClient,
        Pool, Database, Knex, Sequelize, ...) is a database client, not an application service."""
        for mkey in (mkeys or [None]):
            for key in (tok, tname):
                if key is None:
                    continue
                pdef = ri.resolve_provider(mkey, key)
                if pdef is None:
                    continue
                impl = pdef.get("impl")
                if impl is not None:
                    trel, node, cname2 = impl
                    if cname2 in DB_CTORS or cname2 in {"Repository", "EntityManager"}:
                        return cname2 in DB_CTORS
                    tfi = ri.idx.get(trel)
                    if tfi is not None:
                        binding = tfi.import_bindings.get(cname2)
                        if binding is not None and binding[0] in DB_PACKAGES:
                            return True
                    if cname2 in DB_PACKAGES:
                        return True
                if pdef.get("kind") == "useFactory" and impl is None:
                    return False
                if key and DB_RECEIVER.search(key):
                    return True
        return False

    for m in members:
        nm = m.child_by_field_name("pattern") if m.type != "public_field_definition" else m.child_by_field_name("name")
        if nm is None:
            continue
        name = _text(nm)
        decos = {_decorator_name(d) for d in m.children if d.type == "decorator"}
        tok = _inject_token(m)
        tname = None
        ann = next((x for x in m.children if x.type == "type_annotation"), None)
        if ann is not None and ann.named_children:
            tn = ann.named_children[0]
            if tn.type == "generic_type":
                tn = tn.child_by_field_name("name") or (tn.named_children[0] if tn.named_children else None)
            if tn is not None and tn.type == "type_identifier":
                tname = _text(tn)
        spec = (fi.imports.get(tname) or fi.requires.get(tname)) if tname else None
        internal_roots = ri.top_dirs | {"src", "app", "lib", "packages", "apps", "services", "server"}
        from_package = bool(spec) and not spec.startswith((".", "@/", "~/", "#")) \
            and spec.split("/", 1)[0] not in internal_roots
        if decos & DB_INJECT_DECORATORS or from_package or DB_RECEIVER.search(name) \
                or provider_is_db(tok, tname):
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
    for n in _body_walk(node):
        if n.type != "call_expression":
            continue
        fn = n.child_by_field_name("function")
        if fn is None:
            continue
        if fn.type == "identifier":
            name = _text(fn)
            r = None
            local = ri.idx[file].funcs.get(name) if file in ri.idx else None
            if local is not None and _is_module_level_func(local):
                r = (file, local)
            else:
                r = ri.resolve_imported(file, name)
            if r is not None and r[1] is not node:
                yield name, n, r[0], r[1]
            continue
        if fn.type != "member_expression":
            continue
        obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
        if obj is None or prop is None:
            continue
        p, r = _text(prop), None
        if obj.type == "identifier":
            r = ri.lookup_member(file, _text(obj), p)
            if r is None:
                r = ri.resolve_namespace_member(file, _text(obj), p)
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


def _legacy_js_bind(tnode: Node, call: Node, taint: dict[str, str], file: str):
    """Fallback argument binding from the flattened name map when a call was not evaluated by the
    analyzer (e.g. a call inside code that was unreachable)."""
    params = _param_list(tnode)
    initial: dict[str, str] = {}
    call_args = call.child_by_field_name("arguments")
    for i, a in enumerate(call_args.named_children if call_args is not None else []):
        if i >= len(params) or not params[i]:
            continue
        hit = _expr_taint(a, taint, file)
        if hit:
            initial[params[i]] = f"{hit} -> {params[i]} ({file}:{_line(call)})"
        if a.type == "identifier":
            prefix = _text(a) + "."
            for k, v in taint.items():
                if k.startswith(prefix) and not v:
                    initial[params[i] + k[len(prefix) - 1:]] = ""
    vals: dict[str, Val] = {}
    fields: dict[str, dict[str, Val]] = {}
    for k, v in initial.items():
        if "." in k:
            base, f = k.split(".", 1)
            fields.setdefault(base, {})[f] = SAFE
        else:
            vals[k] = bound_val(v, file, _line(call), k) if v else SAFE
    return vals, fields


def _trace_hops(ri: RepoIndex, hfile: str, handler: Node, htaint: dict[str, str],
                hresult: _JsResult | None = None):
    """Follow calls out of the handler up to MAX_HOPS deep, carrying taint across each hop with
    the analyzer's statement-ordered, context-sensitive semantics: arguments are bound from the
    caller's state at the call site (positional, destructured, rest, defaults), and each callee is
    analysed in that argument context. Yields (steps, file, method, taint, sinks) where steps is
    [(label, summary, caller file, callee file)]. Returns (out, truncated): `truncated` is true
    when a hop/context/depth limit stopped the chain (the affected analysis is marked partial)."""
    out: list[tuple[list, str, Node, dict[str, str], list[Sink]]] = []
    done: set[tuple] = set()  # (file, method, argument signature)
    truncated = False

    def rec(file: str, node: Node, result: _JsResult | None, taint: dict[str, str], steps: list, depth: int,
            ancestors: frozenset) -> None:
        nonlocal truncated
        for label, call, tfile, tnode in list(_calls(ri, file, node)):
            if depth > MAX_HOPS:
                ri.stats["hop_cap_hits"] = ri.stats.get("hop_cap_hits", 0) + 1
                truncated = True
                continue
            key = (tfile, tnode.start_byte)
            if key in ancestors:  # recursion cycle, not a new hop
                continue
            records = result.call_sites.get(call.id) if result is not None else None
            if records is not None:
                vals, fields = _bind_js_call_args(tnode, records, result.call_fields.get(call.id, {}),
                                                  file, _line(call), tfile)
            elif result is not None:
                # the analyzer never reached this call (an earlier return, or code it could not
                # run): it is not an observed hop. If the analysis itself stopped at a limit, keep
                # the route partial instead of guessing.
                if result.info.get("partial"):
                    truncated = True
                continue
            else:
                vals, fields = _legacy_js_bind(tnode, call, taint, file)
            dres, reason = _analyze_callee_js(ri, tfile, tnode, vals, fields, file, _line(call), depth)
            if dres is None:
                if reason in {"depth", "context_cap", "edge_cap"}:
                    truncated = True
                continue
            ri.stats["handlers_analysed"] = ri.stats.get("handlers_analysed", 0) + 1
            dkey = (tfile, tnode.start_byte, _val_sig(vals, fields))
            if dkey in done:
                continue
            done.add(dkey)
            ri.stats["hops_traversed"] = ri.stats.get("hops_traversed", 0) + 1
            nsteps = steps + [(label, _call_summary(label, call), file, tfile)]
            out.append((nsteps, tfile, tnode, dres.flat, dres.sinks))
            rec(tfile, tnode, dres, dres.flat, nsteps, depth + 1, ancestors | {key})

    rec(hfile, handler, hresult, htaint, [], 1, frozenset({(hfile, handler.start_byte)}))
    return out, truncated


def _dimensions(sink: Sink, discovery: str, via: str, unresolved: list, safe_fields: bool) -> dict:
    """Split confidence dimensions and typed mitigation facts for a candidate path (additive)."""
    certainty = sink.taint_certainty or ("tainted" if sink.tainted else "untainted")
    mit = mitigation_confidence(sink.kind, sink.dynamic, sink.tainted, certainty, safe_fields)
    mitigations: list[dict] = []
    if mit == "high":
        mitigations.append({"kind": "query_parameterisation", "families": ["sql"], "confidence": "high",
                            "detail": "SQL query text resolves to a literal (no request input reaches it); any values are passed separately"})
    elif mit == "medium":
        mitigations.append({"kind": "input_validation", "families": ["sql", "nosql", "shell", "path", "eval"],
                            "confidence": "medium",
                            "detail": "DTO field coerced to a non-string type by an active validation pipe"})
    partial = bool(getattr(sink, "analysis_partial", False))
    return {
        "discovery_confidence": discovery,
        "flow_confidence": flow_confidence(sink.tainted, certainty, bool(via) or partial, not unresolved),
        "sink_confidence": sink.sink_confidence or "medium",
        "mitigation_confidence": mit,
        "mitigations": mitigations,
        "provenance": list(sink.provenance),
        "analysis_partial": partial,
        "partial_reasons": list(getattr(sink, "partial_reasons", []) or []),
    }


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
                         sink=Sink("env_route", f"only when {fr.condition}", fr.line, False, fr.file,
                                   taint_certainty="untainted", sink_confidence="high",
                                   rule="route registered only outside production"),
                         discovery_confidence=fr.confidence, flow_confidence="high", sink_confidence="high",
                         mitigation_confidence="none_found", **common))
    if handler is None:
        # the route is kept by discovery; record it as unresolved rather than silently dropping it
        ri.stats.setdefault("unresolved_handlers", []).append(f"{fr.method} {fr.full_path}")
        return out
    hinit: dict[str, str] = {}
    unresolved: list[str] = []
    for name, label, line, safe in _nest_param_inputs(handler, ri, hfile):
        hinit[name] = f"{label} ({hfile}:{line})"
        for f in safe:
            hinit[f"{name}.{f}"] = ""  # a DTO field coerced to a number/boolean/enum: not tainted
    if is_next_file(hfile):
        for pname in _next_params(handler):
            hinit.setdefault(pname, f"route params ({hfile}:{_line(handler)})")  # never coerced
    for name, label in _request_seeds(handler, hfile).items():
        hinit.setdefault(name, f"{label} ({hfile}:{_line(handler)})")
    if fr.server_action:
        for name in _param_names(handler):
            hinit.setdefault(name, f"server action argument ({hfile}:{_line(handler)})")
    if not sources and not hinit and not REQUEST_NAME_RE.search(_text(handler)):
        return out  # no request input can reach this handler; nothing to analyze
    hres = _analyze_full(handler, hinit, where=hfile, ri=ri, rel=hfile)
    _merge_analysis_info(ri.stats, hres.info)
    htaint, hsinks, seen_sources = hres.flat, hres.sinks, hres.sources_seen
    known_sources = {s.expr for s in sources}
    for expr, line in seen_sources:
        if expr not in known_sources:
            known_sources.add(expr)
            sources.append(Source(expr, line))
    if not sources:
        return out
    ri.stats["handlers_analysed"] = ri.stats.get("handlers_analysed", 0) + 1
    ri.stats["analysis_nodes"] = ri.stats.get("analysis_nodes", 0)
    safe_fields = any(v == "" for v in hinit.values())
    # `dao.insert(...)` in the handler looks like a database call, but it is the hop itself:
    # the real query is inside the method, so keep only the hop to avoid reporting it twice.
    # A call on an injected service (`this.items.remove(id)`) is a hop even when its file was not
    # read: the method body holds the query, so the call itself is not a database sink.
    injected_names = set(_injected(ri, hfile, handler)) - _db_clients(ri, hfile, handler)
    hop_vias = {label for label, *_ in _calls(ri, hfile, handler, unresolved)}
    candidates = [("", hfile, s, hsnip, unresolved, safe_fields) for s in hsinks
                  if s.call not in hop_vias and not _is_service_call(s.call, injected_names)]
    hop_out, truncated = _trace_hops(ri, hfile, handler, htaint, hres)
    if truncated:
        reason = f"call chain truncated (MAX_HOPS={MAX_HOPS} / call budget); deeper calls were not analysed"
        ri.stats["hop_truncated_routes"] = ri.stats.get("hop_truncated_routes", 0) + 1
        reasons = ri.stats.setdefault("partial_reasons", [])
        if reason not in reasons:
            reasons.append(reason)
    for steps, dfile, dnode, dtaint, dsinks in hop_out:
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
        candidates += [(via, dfile, s, dsnip, chain_unresolved, safe_fields) for s in dsinks
                       if s.call not in deeper and not _is_service_call(s.call, injected_d)]
    if truncated:
        # route-level truncation goes on a COPY: callee sinks come from the context cache and are
        # shared with other routes that reach the same helper without truncating
        reason = f"call chain truncated (MAX_HOPS={MAX_HOPS} / call budget); deeper calls were not analysed"
        marked = []
        for via, sfile, s, snip, unres, sf in candidates:
            s = copy.copy(s)
            s.partial_reasons = list(s.partial_reasons or [])  # the callee's own reasons are kept
            s.analysis_partial = True
            if reason not in s.partial_reasons:
                s.partial_reasons.append(reason)
            marked.append((via, sfile, s, snip, unres, sf))
        candidates = marked
    from .ir import fingerprint_path
    for i, (via, sfile, s, snip, unres, sf) in enumerate(candidates):
        p = Path_(id=f"{fr.method} {fr.full_path}:{sfile}:{s.line}:{i}", sources=sources, sink=s,
                  via=via, snippet=snip, unresolved=list(unres),
                  **_dimensions(s, fr.confidence, via, unres, sf), **common)
        p.fingerprint = fingerprint_path(p.to_dict())
        out.append(p)
    if not ri.nosql:  # NoSQL calls are only risky where the repo actually uses MongoDB/mongoose
        out = [p for p in out if p.sink.kind != "nosql"]
    return out


def map_sources(sources: dict[str, bytes], stats: dict | None = None) -> list[Path_]:
    ri = RepoIndex(sources, stats=stats)
    found = discover(ri)
    if stats is not None:
        stats["routes"] = stats.get("routes", 0) + len(found)
    out = [p for fr in found for p in _paths_for_route(ri, fr)]
    go = {f: b for f, b in sources.items() if f.endswith(".go")}
    if go:
        from .gomapper import map_go
        out += map_go(go, stats=stats)
    return out


def map_source(code: bytes, file: str, stats: dict | None = None) -> list[Path_]:
    return map_sources({file: code}, stats=stats)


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


def map_repo(root: Path, files: list[str], stats: dict | None = None,
             contents: dict[str, bytes] | None = None) -> list[Path_]:
    """Map every route in a repo. `contents` optionally supplies the snapshot read at ingest, so
    mapping and the commit check see the same bytes. `stats` (optional) is filled with §14.1
    instrumentation: nodes_visited, handlers_analysed, hops_traversed, hop_cap_hits, routes."""
    stats = stats if stats is not None else {}

    def read(rel: str) -> bytes:
        return contents[rel] if contents is not None else (root / rel).read_bytes()

    js = [f for f in files if f.endswith(MODULE_EXTS)]
    py = [f for f in files if f.endswith(".py")]
    php = [f for f in files if f.endswith(".php")]
    ri = RepoIndex({f: read(f) for f in js}, stats=stats)
    ri.nosql = _has_nosql_dep(root, js)
    found = discover(ri)
    stats["routes"] = stats.get("routes", 0) + len(found)
    out = [p for fr in found for p in _paths_for_route(ri, fr)]
    if py:
        from .pymapper import map_python
        out += map_python({f: read(f) for f in py}, stats=stats)
    if php:
        from .phpmapper import map_php
        out += map_php({f: read(f) for f in php})
    go = [f for f in files if f.endswith(".go")]
    if go:
        from .gomapper import map_go
        out += map_go({f: read(f) for f in go}, stats=stats)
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
    members: dict[tuple, list[Path_]] = {}
    for p in paths:
        key = (p.method, p.route, p.file, p.sink.file, p.sink.kind, p.sink.call, p.via, p.condition)
        if key not in groups:
            p.lines = [p.sink.line]
            groups[key] = p
            # a snapshot of the facts the merge below may change, per member
            members[key] = [{"mitigations": list(p.mitigations or []), "confidence": p.mitigation_confidence}]
        else:
            members[key].append({"mitigations": list(p.mitigations or []), "confidence": p.mitigation_confidence})
            g = groups[key]
            g.lines = sorted(set(g.lines) | {p.sink.line})
            if p.sink.tainted and not g.sink.tainted:
                g.sink.taint_certainty = p.sink.taint_certainty
                g.provenance = list(p.sink.provenance)
            elif p.sink.taint_certainty == "unknown" and g.sink.taint_certainty != "tainted":
                g.sink.taint_certainty = "unknown"
            g.sink.dynamic = g.sink.dynamic or p.sink.dynamic
            g.sink.tainted = g.sink.tainted or p.sink.tainted
            g.sink.trace = g.sink.trace or p.sink.trace
            if not g.sink.provenance:
                g.sink.provenance = list(p.sink.provenance)
    for key, g in groups.items():
        if len(members[key]) < 2:
            continue
        # derive the group's confidence and controls from the MERGED evidence: a control stays
        # only when every represented call carries it
        certainty = g.sink.taint_certainty or ("tainted" if g.sink.tainted else "untainted")
        if g.flow_confidence:
            g.flow_confidence = flow_confidence(g.sink.tainted, certainty, via=bool(g.via),
                                                resolved=not g.unresolved)
        kinds = [{m.get("kind") for m in mem["mitigations"]} for mem in members[key]]
        common = set.intersection(*kinds) if kinds else set()
        g.mitigations = [m for m in members[key][0]["mitigations"] if m.get("kind") in common]
        if g.mitigation_confidence:
            confs = [mem["confidence"] for mem in members[key]]
            g.mitigation_confidence = (confs[0] if g.mitigations and len(set(confs)) == 1
                                       else "medium" if g.mitigations else "none_found")
    return list(groups.values())
