"""OSV advisory lookup against a checked-in snapshot, plus a refresh path to api.osv.dev.

Scans read only the snapshot (offline, deterministic). Only ``refresh`` touches the network.
"""
from __future__ import annotations

import json
import math
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from .lockfiles import LockedPackage

SNAPSHOT_PATH = Path(__file__).resolve().parent.parent / "advisories" / "osv_snapshot.json"
BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 1000


class OsvError(RuntimeError):
    pass


def _empty() -> dict:
    return {"generated_at": "", "entries": {}}


def key(ecosystem: str, name: str, version: str) -> str:
    return f"{ecosystem}:{name}@{version}"


def load_snapshot(path: Path | None = None) -> dict:
    p = Path(path or os.environ.get("OSV_SNAPSHOT") or SNAPSHOT_PATH)
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError):
        return _empty()
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        return _empty()
    data.setdefault("generated_at", "")
    return data


def advisories_for(pkg: LockedPackage, snapshot: dict) -> list[dict]:
    entries = snapshot.get("entries", {}).get(key(pkg.ecosystem, pkg.name, pkg.version), [])
    active = [a for a in entries if not a.get("withdrawn")]
    return sorted(active, key=lambda a: (-(a.get("cvss") or 0), a.get("id", "")))


def _default_fetch(url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    n = round(x * 100000)
    return n / 100000.0 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.x base score from a vector string, or None if it is not a valid v3 vector."""
    if not isinstance(vector, str) or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    total = impact + expl
    return _roundup(min(1.08 * total, 10) if changed else min(total, 10))


def _to_advisory(rec: dict) -> dict:
    cvss = None
    for entry in rec.get("severity") or []:
        score = entry.get("score")
        cvss = cvss3_score(score)
        if cvss is None:
            try:
                cvss = float(score)
            except (TypeError, ValueError):
                cvss = None
        if cvss is not None:
            break
    label = str((rec.get("database_specific") or {}).get("severity") or "").upper()
    if label == "MODERATE":
        label = "MEDIUM"
    fixed = None
    for aff in rec.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    fixed = ev["fixed"]
                    break
            if fixed:
                break
        if fixed:
            break
    return {
        "id": rec.get("id", ""),
        "aliases": list(rec.get("aliases") or []),
        "summary": rec.get("summary") or "",
        "severity": label,
        "cvss": cvss,
        "fixed": fixed,
        "url": f"https://osv.dev/vulnerability/{rec.get('id', '')}",
        "withdrawn": bool(rec.get("withdrawn")),
    }


def query_osv(packages: list[LockedPackage], fetch=None) -> dict[str, list[dict]]:
    fetch = fetch or _default_fetch
    uniq: dict[str, LockedPackage] = {}
    for p in packages:
        uniq.setdefault(key(p.ecosystem, p.name, p.version), p)
    items = list(uniq.items())
    hits: dict[str, list[str]] = {}
    try:
        for i in range(0, len(items), BATCH_SIZE):
            chunk = items[i:i + BATCH_SIZE]
            body = {"queries": [{"package": {"ecosystem": p.ecosystem, "name": p.name},
                                 "version": p.version} for _, p in chunk]}
            results = (fetch(BATCH_URL, body) or {}).get("results") or []
            for (k, _), res in zip(chunk, results):
                ids = [v["id"] for v in (res or {}).get("vulns") or [] if v.get("id")]
                if ids:
                    hits[k] = list(dict.fromkeys(ids))
        records: dict[str, dict] = {}
        for vid in dict.fromkeys(v for ids in hits.values() for v in ids):
            records[vid] = _to_advisory(fetch(VULN_URL.format(id=vid), None))
    except OsvError:
        raise
    except Exception as exc:  # network, HTTP, JSON
        raise OsvError(f"OSV query failed: {exc}") from exc
    return {k: [records[v] for v in ids] for k, ids in hits.items()}


def refresh(packages: list[LockedPackage], snapshot_path: Path, fetch=None) -> dict:
    snapshot_path = Path(snapshot_path)
    snap = load_snapshot(snapshot_path)
    snap["entries"].update(query_osv(packages, fetch=fetch))
    snap["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot_path.write_text(json.dumps(snap, indent=2, sort_keys=True) + "\n")
    return snap
