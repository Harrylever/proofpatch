"""Dependency CVE suite: lockfile pins matched against an OSV snapshot, plus import reachability.

Static only: reads lockfiles and source text, never runs repo code. An advisory match is a
deterministic observation, so findings are ``confirmed`` (never ``proven``).
"""
from __future__ import annotations

import re
from pathlib import Path

from . import lockfiles, make_finding
from .osv import advisories_for, load_snapshot

MAX_SITES = 5
_summary: dict = {}


def _blank() -> dict:
    return {"lockfiles": [], "packages": 0, "advisories": 0, "truncated": False, "skipped": {}}


def last_summary() -> dict:
    return dict(_summary) if _summary else _blank()


def _severity(cvss) -> str:
    if not isinstance(cvss, (int, float)):
        return "unknown"
    if cvss >= 9:
        return "critical"
    if cvss >= 7:
        return "high"
    if cvss >= 4:
        return "medium"
    return "low"


def _patterns(name: str, ecosystem: str) -> list[re.Pattern]:
    n = re.escape(name)
    if ecosystem == "npm":
        return [re.compile(rf"""require\(\s*['"]{n}(?:/[^'"]*)?['"]\s*\)"""),
                re.compile(rf"""\bfrom\s+['"]{n}(?:/[^'"]*)?['"]"""),
                re.compile(rf"""\bimport\s+['"]{n}(?:/[^'"]*)?['"]""")]
    if ecosystem == "PyPI":
        mod = re.escape(name.lower().replace("-", "_"))
        return [re.compile(rf"^\s*(?:import|from)\s+{mod}\b", re.I)]
    if ecosystem == "Packagist":
        vendor, _, pkg = name.partition("/")
        if not pkg:
            return []
        ns = rf"{re.escape(vendor)}\\{re.escape(pkg)}"
        return [re.compile(rf"\buse\s+\\?{ns}", re.I),
                re.compile(rf"""require[^\n]*['"]{re.escape(name)}['"]""", re.I)]
    return []


def reachability_for(name: str, ecosystem: str, root: Path, files: list[str]) -> dict:
    sites: list[str] = []
    try:
        pats = _patterns(name, ecosystem)
        for rel in files:
            if len(sites) >= MAX_SITES or not pats:
                break
            try:
                text = (Path(root) / rel).read_text(errors="ignore")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if any(p.search(line) for p in pats):
                    sites.append(f"{rel}:{i}")
                    if len(sites) >= MAX_SITES:
                        break
    except Exception:
        pass
    return {"imported": bool(sites), "import_sites": sites}


def detect(root: Path, files: list[str], paths: list, stack: dict,
           snapshot: dict | None = None) -> list[dict]:
    global _summary
    _summary = _blank()
    pkgs, parses = lockfiles.resolve_packages(root)
    if snapshot is None:
        snapshot = load_snapshot()
    for parse in parses:
        if parse.skipped_reason.startswith("package cap"):
            _summary["truncated"] = True
        elif parse.skipped_reason:
            _summary["skipped"][parse.lockfile] = parse.skipped_reason
        if parse.lockfile:
            _summary["lockfiles"].append(parse.lockfile)
    _summary["packages"] = len(pkgs)
    out: list[dict] = []
    for pkg in pkgs:
        reach = None
        for adv in advisories_for(pkg, snapshot):
            if reach is None:
                reach = reachability_for(pkg.name, pkg.ecosystem, root, files)
            fixed = adv.get("fixed")
            f = make_finding(
                type="package-advisory", family="dep_cve",
                subject={"package": pkg.name, "version": pkg.version,
                         "ecosystem": pkg.ecosystem, "advisories": [adv["id"]],
                         "fixed": [fixed] if fixed else [], "lockfile": pkg.lockfile},
                title=f"Vulnerable dependency: {pkg.name}@{pkg.version}",
                detail=adv.get("summary") or adv["id"],
                evidence_state="confirmed",
                oracle={"kind": "advisory-match",
                        "result": f"{adv['id']} lists {pkg.ecosystem}:{pkg.name}@{pkg.version} as affected"},
                remediation=(f"Upgrade {pkg.name} to {fixed} or later (recommended; not applied)"
                             if fixed else f"No fixed version published for {pkg.name}; "
                             "review the advisory (recommended; not applied)"),
                severity=_severity(adv.get("cvss")),
                reachability=dict(reach),
            )
            # one finding per (package, advisory): keep ids distinct for run_static dedupe
            f["id"] = f"{f['id']}:{adv['id']}"
            out.append(f)
    _summary["advisories"] = len(out)
    return out
