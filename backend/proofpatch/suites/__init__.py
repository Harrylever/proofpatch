"""Security suites: one finding contract shared by every family."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

TYPES = ("route-path", "route-check", "app-check", "package-advisory")
FAMILIES = ("sql", "nosql", "eval", "shell", "path", "env_route", "ssrf", "open_redirect",
            "xss", "ssti", "deserialization", "prototype_pollution", "authz", "csrf",
            "session", "config", "dep_cve")
EVIDENCE_STATES = ("candidate", "confirmed")


def _subject_key(type: str, subject: dict) -> str:
    if type == "package-advisory":
        return f"{subject['package']}@{subject['version']}"
    if type == "app-check":
        return str(subject["check"])
    if type == "route-check":
        return f"{subject['method']} {subject['route']}"
    return str(subject["fingerprint"])


def make_finding(*, type: str, family: str, subject: dict, title: str, detail: str,
                 evidence_state: str, oracle: dict, remediation: str,
                 severity: str = "unknown", reachability: dict | None = None) -> dict:
    if type not in TYPES:
        raise ValueError(f"unknown finding type: {type!r}")
    if family not in FAMILIES:
        raise ValueError(f"unknown finding family: {family!r}")
    if evidence_state not in EVIDENCE_STATES:
        raise ValueError(f"unknown evidence_state: {evidence_state!r}")
    return {
        "id": f"{family}:{type}:{_subject_key(type, subject)}",
        "type": type, "family": family, "subject": subject, "title": title,
        "detail": detail, "evidence_state": evidence_state, "oracle": oracle,
        "remediation": remediation, "severity": severity, "reachability": reachability,
    }


@dataclass
class Suite:
    name: str
    families: tuple[str, ...]
    detect: Callable[[Path, list[str], list, dict], list[dict]]
    runtime: bool = False


SUITES: list[Suite] = []
SEVERITY_BANDS = ("critical", "high", "medium", "low", "unknown")


def rank_key(f: dict) -> tuple:
    """Within a family: severity band, then CVSS descending (package advisories), then id."""
    sev = f.get("severity")
    cvss = (f.get("subject") or {}).get("cvss")
    score = float(cvss) if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) else -1.0
    band = SEVERITY_BANDS.index(sev) if sev in SEVERITY_BANDS else len(SEVERITY_BANDS)
    return (f.get("family", ""), band, -score, f.get("id", ""))


def run_static(root: Path, files: list[str], paths: list, stack: dict) -> list[dict]:
    seen: dict[str, dict] = {}
    for suite in SUITES:
        for f in suite.detect(root, files, paths, stack):
            seen.setdefault(f["id"], f)
    return sorted(seen.values(), key=rank_key)


def card(f: dict) -> dict:
    return {"id": f["id"], "type": f["type"], "family": f["family"], "title": f["title"],
            "subject": f["subject"], "severity": f["severity"],
            "evidence_state": f["evidence_state"], "oracle_kind": f["oracle"]["kind"],
            "detail": f["detail"], "reachability": f["reachability"]}


from . import deps as _deps  # noqa: E402  (registers the dependency suite)

SUITES.append(Suite(name="deps", families=("dep_cve",), detect=_deps.detect))
