"""Shared abstract values for the statement-ordered taint analysis (brief §2.1, §2.4, §10).

Both mappers (JavaScript/TypeScript and Python) use the same value model:

* `tainted`  - request input reaches the value; `trace` is the legacy human string and `steps` is
               the structured provenance (source -> assignment -> ... -> sink argument).
* `unknown`  - the value comes from an unresolved call/expression: it is neither proven tainted
               nor proven safe. It must never be reported as safe.
* `dynamic`  - the value is built by concatenation / interpolation / formatting (used for the
               "argument is not a literal" signal, and to keep numeric `+`/`%` from counting).

A `ProgramState` maps symbol keys (scope-qualified, never bare names) to values, plus a small
per-symbol property map so `obj.prop = ...; sink(obj.prop)` and `obj.prop` reads stay coherent.
"""
from dataclasses import dataclass, field, replace

SCHEMA_VERSION = "1.2"  # additive fields on Sink/Path_/result (never rename or remove existing keys)
MAX_STEPS = 24          # provenance is for a person/model to read: bound it
# Bounded fixed point for loops and total analysis work per function (brief §2.1, Task 7).
MAX_LOOP_ITERATIONS = 8
ANALYSIS_BUDGET = 50_000  # transfer operations (statements + expressions) per function
# Interprocedural bounds (brief §3.1, Task 8).
MAX_CALL_DEPTH = 8
MAX_CALL_EDGES = 20_000
MAX_CONTEXTS_PER_FUNCTION = 20
MAX_HOPS = 3  # sink-attribution chain depth (product limit; truncation is recorded as partial)

# Confidence dimensions (brief §10). Values are plain strings so old runs without them stay readable.
CONFIDENCE_LEVELS = ("high", "medium", "low", "unknown", "unresolved")
TAINT_CERTAINTY = ("tainted", "untainted", "unknown")


@dataclass(frozen=True)
class Val:
    tainted: bool = False
    trace: str = ""
    steps: tuple = ()
    unknown: bool = False
    dynamic: bool = False
    numeric: bool = False

    def as_safe(self) -> "Val":
        return SAFE

    def abstract_eq(self, other: "Val") -> bool:
        """Stability check for the loop fixed point: ignores the trace/provenance strings (which
        grow as `v = v + x` repeats) and compares the abstract components only."""
        return (self.tainted, self.unknown, self.dynamic, self.numeric) == \
               (other.tainted, other.unknown, other.dynamic, other.numeric)


SAFE = Val()


def _cap(steps: tuple) -> tuple:
    if len(steps) <= MAX_STEPS:
        return steps
    # keep the source step(s) and the most recent steps
    return steps[:4] + steps[-(MAX_STEPS - 4):]


def _merge_steps(*groups) -> tuple:
    out: list[dict] = []
    seen: set[tuple] = set()
    for g in groups:
        for s in g:
            key = (s.get("kind"), s.get("detail"), s.get("file"), s.get("line"), s.get("symbol"))
            if key not in seen:
                seen.add(key)
                out.append(s)
    return _cap(tuple(out))


def source_val(expr: str, file: str, line: int, detail: str = "") -> Val:
    step = {"kind": "source", "detail": detail or expr, "expr": expr, "file": file, "line": line,
            "confidence": "high"}
    return Val(True, f"{expr} ({file}:{line})" if file else f"{expr} (line {line})", (step,))


def bound_val(trace: str, file: str = "", line: int = 0, symbol: str = "", detail: str = "") -> Val:
    """A tainted value handed in from a caller (route parameter or hop argument)."""
    step = {"kind": "source", "detail": detail or trace, "expr": trace, "file": file, "line": line,
            "confidence": "high"}
    if symbol:
        step["symbol"] = symbol
    return Val(True, trace, (step,))


def assign_step(val: Val, name: str, file: str, line: int, kind: str = "assignment") -> Val:
    """Record that `name` now holds `val` (last write wins)."""
    if val.tainted:
        step = {"kind": kind, "detail": f"{name} <- {val.trace}" if val.trace else name,
                "symbol": name, "file": file, "line": line, "confidence": "high"}
        steps = _merge_steps(val.steps, (step,))
        trace = f"{val.trace} -> {name} ({file}:{line})" if val.trace else f"{name} ({file}:{line})"
        return replace(val, trace=bound_trace(trace), steps=steps)
    if val.unknown:
        return replace(val, steps=_merge_steps(val.steps, (
            {"kind": kind, "detail": f"{name} <- unresolved expression", "symbol": name,
             "file": file, "line": line, "confidence": "low"},)))
    return replace(val, trace="", steps=())


MAX_TRACE_CHARS = 600  # the legacy trace string; structured `steps` are bounded by MAX_STEPS


def bound_trace(trace: str, limit: int = MAX_TRACE_CHARS) -> str:
    """Keep the source end and the recent end of a long legacy trace. Joining two arms that both
    carry the full predecessor trace otherwise doubles the string at every branch join."""
    if len(trace) <= limit:
        return trace
    head = limit // 3
    tail = limit - head - 5
    return f"{trace[:head]} ... {trace[-tail:]}"


def transform(val: Val, detail: str, file: str = "", line: int = 0, kind: str = "transformation") -> Val:
    if not (val.tainted or val.unknown):
        return val
    step = {"kind": kind, "detail": detail, "file": file, "line": line, "confidence": "medium"}
    if val.tainted:
        return replace(val, steps=_merge_steps(val.steps, (step,)))
    return replace(val, steps=_merge_steps(val.steps, (step,)))


def combine(vals, file: str = "", line: int = 0, detail: str = "", kind: str = "transformation",
            dynamic: bool = False, numeric: bool = False) -> Val:
    """Combine the values of an expression's parts. Any tainted part makes the result tainted;
    otherwise any unknown part makes it unknown; otherwise it is safe."""
    vals = [v for v in vals if v is not None]
    tainted = [v for v in vals if v.tainted]
    if tainted:
        steps = _merge_steps(*(v.steps for v in tainted))
        if detail:
            steps = _merge_steps(steps, ({"kind": kind, "detail": detail, "file": file, "line": line,
                                          "confidence": "medium"},))
        return Val(True, tainted[0].trace, steps, False,
                   dynamic=dynamic or any(v.dynamic for v in vals),
                   numeric=numeric and all(v.numeric for v in vals))
    unknown = [v for v in vals if v.unknown]
    if unknown:
        steps = _merge_steps(*(v.steps for v in unknown))
        return Val(False, "", steps, True, dynamic=dynamic or any(v.dynamic for v in vals),
                   numeric=numeric and all(v.numeric for v in vals))
    return Val(False, "", (), False, dynamic=dynamic or any(v.dynamic for v in vals),
               numeric=numeric and all(v.numeric for v in vals))


def join(a: Val | None, b: Val | None) -> Val:
    """Conservative merge at a control-flow join (if/else, conditional expression)."""
    a = a or SAFE
    b = b or SAFE
    if a.tainted and b.tainted:
        steps = _merge_steps(a.steps, b.steps)
        trace = a.trace if a.trace == b.trace else bound_trace(" | ".join(t for t in (a.trace, b.trace) if t))
        return Val(True, trace, steps, False, dynamic=a.dynamic or b.dynamic,
                   numeric=a.numeric and b.numeric)
    if a.tainted:
        return a
    if b.tainted:
        return b
    if a.unknown or b.unknown:
        steps = _merge_steps(a.steps, b.steps)
        return Val(False, "", steps, True, dynamic=a.dynamic or b.dynamic,
                   numeric=a.numeric and b.numeric)
    return Val(False, "", (), False, dynamic=a.dynamic or b.dynamic, numeric=a.numeric and b.numeric)


def merge_steps(*groups) -> tuple:
    return _merge_steps(*groups)


@dataclass
class ProgramState:
    """Symbol -> value, and (symbol, property) -> value. Keys are scope-qualified symbols."""
    values: dict = field(default_factory=dict)
    fields: dict = field(default_factory=dict)
    sym_names: dict = field(default_factory=dict)  # symbol -> bare name (for flattening)

    def copy(self) -> "ProgramState":
        return ProgramState(dict(self.values), dict(self.fields), dict(self.sym_names))

    def get(self, sym) -> Val:
        return self.values.get(sym, SAFE)

    def set(self, sym, val: Val, name: str = "") -> None:
        self.values[sym] = val
        if name:
            self.sym_names[sym] = name

    def kill(self, sym) -> None:
        self.values[sym] = SAFE
        for key in [k for k in self.fields if k[0] == sym]:
            self.fields[key] = SAFE

    def get_field(self, sym, prop: str) -> Val | None:
        return self.fields.get((sym, prop))

    def set_field(self, sym, prop: str, val: Val) -> None:
        self.fields[(sym, prop)] = val

    def abstract_equal(self, other: "ProgramState") -> bool:
        """True when two states agree on every symbol's abstract value (loop convergence)."""
        keys = set(self.values) | set(other.values)
        if any(not self.values.get(k, SAFE).abstract_eq(other.values.get(k, SAFE)) for k in keys):
            return False
        fkeys = set(self.fields) | set(other.fields)
        return all(self.fields.get(k, SAFE).abstract_eq(other.fields.get(k, SAFE)) for k in fkeys)

    def join_with(self, other: "ProgramState") -> "ProgramState":
        out = ProgramState(sym_names=dict(self.sym_names))
        for sym in set(self.values) | set(other.values):
            out.values[sym] = join(self.values.get(sym), other.values.get(sym))
        for key in set(self.fields) | set(other.fields):
            out.fields[key] = join(self.fields.get(key), other.fields.get(key))
        out.sym_names.update(other.sym_names)
        return out

    def flatten(self, initial_safe_fields=()) -> dict:
        """Legacy `name -> trace` view used by hop propagation and public callers. The analyzer
        itself never keys taint by bare name; this is only the boundary rendering."""
        out: dict[str, str] = {}
        for sym, val in self.values.items():
            name = self.sym_names.get(sym)
            if not name:
                continue
            if val.tainted:
                out.setdefault(name, val.trace)
            elif val.unknown:
                out.setdefault(name, "")
        for (sym, prop), val in self.fields.items():
            base = self.sym_names.get(sym)
            if not base:
                continue
            key = f"{base}.{prop}"
            if val.tainted:
                out[key] = val.trace
            elif not val.unknown:
                out.setdefault(key, "")
        for key in initial_safe_fields:
            out.setdefault(key, "")
        return out


# ---------- confidence dimensions and provenance rendering ----------

def flow_confidence(tainted: bool, certainty: str, via: bool = False, resolved: bool = True) -> str:
    if tainted:
        return "medium" if (via or not resolved) else "high"
    if certainty == "unknown":
        return "unknown"
    return "low" if via else "high"


def mitigation_confidence(sink_kind: str, dynamic: bool, tainted: bool, certainty: str,
                          safe_fields: bool = False) -> str:
    """Confidence that an applicable control stops this sink. `none_found` when nothing applies."""
    if sink_kind == "sql" and not dynamic and not tainted and certainty == "untainted":
        # positive evidence only: the analyzer resolved the query text to a literal. An unresolved
        # (`unknown`) argument is never reported as a control.
        return "high"
    if not tainted and certainty != "unknown" and safe_fields:
        return "medium"  # a validated/coerced DTO field: validation, not universal sanitization
    return "none_found"


def render_provenance(steps, max_chars: int = 1200) -> str:
    """Human-readable rendering of structured provenance steps, bounded for the triage prompt."""
    if not steps:
        return ""
    lines: list[str] = []
    used = 0
    for s in steps:
        kind = s.get("kind", "step")
        detail = s.get("detail") or s.get("expr") or ""
        loc = ""
        if s.get("file"):
            loc = f" ({s['file']}:{s['line']})" if s.get("line") else f" ({s['file']})"
        conf = s.get("confidence")
        line = f"- {kind}: {detail}{loc}" + (f" [confidence: {conf}]" if conf and conf != "high" else "")
        if used + len(line) + 1 > max_chars:
            lines.append("- ... (provenance truncated)")
            break
        lines.append(line)
        used += len(line) + 1
    return "\n".join(lines)
