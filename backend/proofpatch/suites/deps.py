"""Dependency CVE suite: lockfile pins matched against OSV advisories, plus import reachability.

Static only: reads lockfiles and source text, never runs repo code. Advisory data comes from the
bundled snapshot plus a live OSV lookup for packages it does not cover (``osv.lookup``). An advisory
match is a deterministic observation, so findings are ``confirmed`` (never ``proven``). The summary
counts every package as checked or unchecked, so "no advisory" is never confused with "not looked up".
"""
from __future__ import annotations

import re
from pathlib import Path

from . import lockfiles, make_finding, osv
from .osv import load_snapshot

MAX_SITES = 5
_summary: dict = {}


def _blank() -> dict:
    return {"lockfiles": [], "packages": 0, "advisories": 0, "truncated": False, "skipped": {},
            "checked": 0, "unchecked": 0, "snapshot_generated_at": "", "live_checked": 0,
            "live_error": "", "unchecked_reason": ""}


def last_summary() -> dict:
    return dict(_summary) if _summary else _blank()


def _severity(adv: dict) -> str:
    """CVSS band, falling back to the advisory's own label (CRITICAL/HIGH/MEDIUM/LOW)."""
    return osv.band(adv)


def _unchecked_reason(info: dict) -> str:
    parts = []
    if info.get("offline"):
        parts.append("live OSV lookup is off: OSV_OFFLINE=1")
    if info.get("live_error"):
        parts.append(f"live OSV lookup failed: {info['live_error']}")
    if info.get("invalid_versions"):
        parts.append(f"{info['invalid_versions']} version(s) are not plain release numbers")
    return "; ".join(parts)


def coverage_line(summary: dict | None) -> str | None:
    """One line saying what the dependency scan covered; None when no lockfile was found."""
    s = summary or {}
    if not s.get("lockfiles"):
        return None
    files = ", ".join(s["lockfiles"])
    n = s.get("packages", 0)
    line = (f"{n:,} package{'' if n == 1 else 's'} from {files}; "
            f"{s.get('unchecked', 0):,} without advisory data (not checked)")
    if s.get("error"):
        line += f"; {s['error']}; results incomplete"
    if s.get("live_checked"):
        line += f"; {s['live_checked']:,} looked up live on OSV"
    gen = str(s.get("snapshot_generated_at") or "")[:10]
    line += f"; snapshot {gen or 'missing'}"
    if s.get("unchecked") and s.get("unchecked_reason"):
        line += f" ({s['unchecked_reason']})"
    if s.get("truncated"):
        line += "; package cap reached, later packages not scanned"
    return line


def skipped_lines(summary: dict | None) -> list[str]:
    return [f"skipped {lf}: {why}" for lf, why in ((summary or {}).get("skipped") or {}).items()]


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
           snapshot: dict | None = None, fetch=None) -> list[dict]:
    global _summary
    _summary = _blank()
    pkgs, parses = lockfiles.resolve_packages(root)
    if snapshot is None:
        snapshot = load_snapshot()
    _summary["snapshot_generated_at"] = str(snapshot.get("generated_at") or "")
    for parse in parses:
        if parse.skipped_reason.startswith("package cap"):
            _summary["truncated"] = True
        elif parse.skipped_reason:
            _summary["skipped"][parse.lockfile] = parse.skipped_reason
        if parse.lockfile:
            _summary["lockfiles"].append(parse.lockfile)
    _summary["packages"] = len(pkgs)
    _summary["unchecked"] = len(pkgs)  # nothing counts as checked until the lookup says so
    entries, info = osv.lookup(pkgs, snapshot, fetch=fetch) if pkgs else ({}, {})
    checked = sum(1 for p in pkgs if osv.key(p.ecosystem, p.name, p.version) in entries)
    _summary.update(checked=checked, unchecked=len(pkgs) - checked,
                    live_checked=info.get("live_checked", 0), live_error=info.get("live_error", ""),
                    unchecked_reason=_unchecked_reason(info) if checked < len(pkgs) else "")
    out: list[dict] = []
    for pkg in pkgs:
        reach = None
        for adv in osv.active(entries.get(osv.key(pkg.ecosystem, pkg.name, pkg.version), [])):
            if reach is None:
                reach = reachability_for(pkg.name, pkg.ecosystem, root, files)
            fixed = adv.get("fixed")
            f = make_finding(
                type="package-advisory", family="dep_cve",
                subject={"package": pkg.name, "version": pkg.version,
                         "ecosystem": pkg.ecosystem, "advisories": [adv["id"]],
                         "fixed": [fixed] if fixed else [], "lockfile": pkg.lockfile,
                         "cvss": adv.get("cvss")},
                title=f"Vulnerable dependency: {pkg.name}@{pkg.version}",
                detail=adv.get("summary") or adv["id"],
                evidence_state="confirmed",
                oracle={"kind": "advisory-match",
                        "result": f"{adv['id']} lists {pkg.ecosystem}:{pkg.name}@{pkg.version} as affected"},
                remediation=(f"Upgrade {pkg.name} to {fixed} or later (recommended; not applied)"
                             if fixed else f"No fixed version published for {pkg.name}; "
                             "review the advisory (recommended; not applied)"),
                severity=_severity(adv),
                reachability=dict(reach),
            )
            # one finding per (package, advisory): keep ids distinct for run_static dedupe
            f["id"] = f"{f['id']}:{adv['id']}"
            out.append(f)
    _summary["advisories"] = len(out)
    return out
