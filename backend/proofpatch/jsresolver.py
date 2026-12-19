"""Shared JS/TS module resolver (brief §3.2, §3.3).

Route discovery (`routes.Discovery` / `routes._Syms`) and the vulnerability mapper
(`mapper.RepoIndex` / `_JsAnalyzer`) both consume this one resolver, so a module identity
(relative path, baseUrl-style alias, `.js` specifier to `.ts` source, directory `index` file,
extensionless import) is resolved the same way everywhere. Ambiguous candidates are never guessed:
`resolve()` returns None and `ambiguous()` lists them.

The resolver is JS/TS-only; the Python resolver in `pymapper._Repo` stays independent.
"""
import posixpath

MODULE_EXTS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
INTERNAL_ALIAS_ROOTS = {"src", "app", "lib", "packages", "apps", "services", "server"}
JS_TO_TS = ((".js", ".ts"), (".jsx", ".tsx"), (".mjs", ".mts"), (".cjs", ".cts"))


class ModuleResolver:
    def __init__(self, files, top_dirs=None):
        self.files = set(files)
        self.top_dirs = set(top_dirs) if top_dirs is not None else {
            f.split("/", 1)[0] for f in self.files if "/" in f}
        self._ambiguous: dict[tuple[str, str], list[str]] = {}

    def candidates(self, rel: str, spec: str) -> list[str]:
        """Every repo file the specifier could name, in deterministic preference order."""
        if spec.startswith("."):
            base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
        elif spec.split("/", 1)[0] in self.top_dirs or spec.split("/", 1)[0] in INTERNAL_ALIAS_ROOTS:
            base = posixpath.normpath(spec)
        else:
            return []  # a package from node_modules
        stems = [base]
        for js, ts in JS_TO_TS:
            if base.endswith(js):
                stems.append(base[: -len(js)] + ts)
                stems.append(base[: -len(js)])
        out: list[str] = []
        for stem in stems:
            cands = [stem, *[stem + e for e in MODULE_EXTS], *[stem + "/index" + e for e in MODULE_EXTS]]
            for cand in cands:
                if cand in self.files and cand not in out:
                    out.append(cand)
        return out

    def resolve(self, rel: str, spec: str) -> str | None:
        """The unique repo file for a specifier, or None (external package, missing, or ambiguous)."""
        cands = self.candidates(rel, spec)
        if len(cands) == 1:
            return cands[0]
        if len(cands) > 1:
            self._ambiguous[(rel, spec)] = cands
        return None

    def ambiguous(self, rel: str, spec: str) -> list[str]:
        return self._ambiguous.get((rel, spec), [])

    # ----- export lookup across re-exports / barrel files -----
    def export_of(self, rel: str, name: str, exports_for, kind: str = "named", depth: int = 0):
        """Resolve `name` (or the default export when kind == 'default') from `rel`, following
        `export * from` / `export { x } from` re-export descriptors. `exports_for(rel)` returns
        the file's export table: name -> Node | str, or ("reexport", spec, orig, kind), or
        "__star__" -> [spec, ...]. Returns (target_rel, node_or_local_name) or None."""
        if depth > 12:
            return None
        ex = exports_for(rel) or {}
        key = "default" if kind == "default" else name
        val = ex.get(key)
        if isinstance(val, tuple) and val and val[0] == "reexport":
            _, spec, orig, rkind = val
            target = self.resolve(rel, spec)
            if target is None:
                return None
            return self.export_of(target, orig, exports_for, rkind, depth + 1)
        if val is not None:
            return rel, val  # an explicit export is authoritative over `export *`
        if kind != "default":
            # `export *` from several modules: two paths to the SAME binding are fine, two distinct
            # bindings with this name are a conflict (ES modules make it ambiguous) -> unresolved,
            # never decided by declaration order
            hits: dict[tuple, tuple] = {}
            for spec in ex.get("__star__", []):
                target = self.resolve(rel, spec)
                if target is None:
                    continue
                hit = self.export_of(target, name, exports_for, "named", depth + 1)
                if hit is not None:
                    ident = (hit[0], hit[1] if isinstance(hit[1], str) else getattr(hit[1], "start_byte", id(hit[1])))
                    hits.setdefault(ident, hit)
            if len(hits) == 1:
                return next(iter(hits.values()))
            if len(hits) > 1:
                self._ambiguous[(rel, f"export * {name}")] = sorted({h[0] for h in hits.values()})
        return None
