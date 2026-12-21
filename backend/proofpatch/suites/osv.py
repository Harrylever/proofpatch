"""OSV advisory lookup: a checked-in snapshot first, then a live api.osv.dev query for the rest.

The snapshot holds an entry for every package it was refreshed with (``[]`` = checked, no
advisory). Packages it does not cover are looked up live at scan time unless ``OSV_OFFLINE=1``
(tests, CI); a package that could not be looked up is reported as unchecked, never as clean.
"""
from __future__ import annotations

import json
import math
import os
import re
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from .lockfiles import LockedPackage

SNAPSHOT_PATH = Path(__file__).resolve().parent.parent / "advisories" / "osv_snapshot.json"
BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 1000
MAX_PAGES = 20  # follow-up pages per batch for packages with more advisories than one page holds
FETCH_WORKERS = 8
LIVE_TTL_S = 24 * 3600


class OsvError(RuntimeError):
    pass


# Strict version grammars: only a plain release/pre-release number is ever sent to OSV.
_VERSION_RE = {
    "npm": re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
                      r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"),
    "PyPI": re.compile(r"^(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?\d*)?"
                       r"(?:[-_.]?(?:post|rev|r)[-_.]?\d*|-\d+)?(?:[-_.]?dev[-_.]?\d*)?"
                       r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$", re.IGNORECASE),
    "Packagist": re.compile(r"^\d+(?:\.\d+){0,3}(?:-?(?:alpha|beta|rc|patch|pl|p)[.-]?\d*)?$", re.IGNORECASE),
    "Go": re.compile(r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$"),
}


def valid_version(ecosystem: str, version: str) -> bool:
    pat = _VERSION_RE.get(ecosystem)
    return bool(pat and isinstance(version, str) and len(version) <= 64 and pat.fullmatch(version))


def offline() -> bool:
    return os.environ.get("OSV_OFFLINE", "").strip().lower() in ("1", "true", "yes", "on")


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


BANDS = ("critical", "high", "medium", "low", "unknown")
_LABEL_BAND = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "MODERATE": "medium", "LOW": "low"}


def band(adv: dict) -> str:
    """Severity band from the CVSS score, else from the advisory's own label, else 'unknown'."""
    cvss = adv.get("cvss")
    if isinstance(cvss, (int, float)) and not isinstance(cvss, bool):
        return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
    return _LABEL_BAND.get(str(adv.get("severity") or "").upper(), "unknown")


def rank(adv: dict) -> tuple:
    """Sort key: severity band first, then CVSS descending, then id."""
    cvss = adv.get("cvss")
    score = cvss if isinstance(cvss, (int, float)) and not isinstance(cvss, bool) else -1.0
    return (BANDS.index(band(adv)), -score, adv.get("id", ""))


def active(advisories: list[dict]) -> list[dict]:
    return sorted((a for a in advisories or [] if not a.get("withdrawn")), key=rank)


def advisories_for(pkg: LockedPackage, snapshot: dict) -> list[dict]:
    return active(snapshot.get("entries", {}).get(key(pkg.ecosystem, pkg.name, pkg.version), []))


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


# ---------------------------------------------------------------- version ranges
def _vkey(version: str, ecosystem: str) -> tuple | None:
    """A comparable key for an npm (semver), PyPI (PEP 440-ish) or Packagist version; None if unparseable."""
    s = str(version).strip().lstrip("vV").split("+", 1)[0]
    m = re.match(r"^(?:(\d+)!)?(\d+(?:\.\d+)*)(.*)$", s)
    if not m:
        return None
    rel = [int(x) for x in m.group(2).split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    rest = m.group(3).lstrip(".-_").lower()
    if not rest:
        phase = 1  # a final release sorts after its pre-releases
    elif ecosystem == "PyPI" and re.match(r"(?:post|rev|r)?\d|post|rev", rest):
        phase = 2  # post-release
    elif ecosystem == "PyPI" and rest.startswith("dev"):
        phase = -1
    else:
        phase = 0  # pre-release (semver: anything after '-')
    toks = tuple((0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|[a-z]+", rest))
    return (int(m.group(1) or 0), tuple(rel), phase, toks)


def _norm(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem == "Packagist" else name


def fixed_for(rec: dict, pkg: LockedPackage) -> str | None:
    """The fixed version for the range that contains the installed version, from the ``affected``
    entry for this package. Never a version at or below the installed one; None when no fix applies."""
    cur = _vkey(pkg.version, pkg.ecosystem)
    if cur is None:
        return None
    above: list[tuple] = []
    unfixed = False
    for aff in rec.get("affected") or []:
        p = aff.get("package") or {}
        if p and (p.get("ecosystem") != pkg.ecosystem
                  or _norm(pkg.ecosystem, str(p.get("name") or "")) != _norm(pkg.ecosystem, pkg.name)):
            continue
        for rng in aff.get("ranges") or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            evs = []
            for i, ev in enumerate(rng.get("events") or []):
                for kind in ("introduced", "fixed", "last_affected"):
                    if kind in ev:
                        k = _vkey(ev[kind], pkg.ecosystem)
                        if k is not None:
                            evs.append((k, i, kind, str(ev[kind])))
            evs.sort(key=lambda e: (e[0], e[1]))
            start = None
            for k, _, kind, raw in evs:
                if kind == "introduced":
                    start = k if start is None else start
                    continue
                if kind == "fixed" and k > cur:
                    above.append((k, raw))
                if start is not None and start <= cur:
                    if kind == "fixed" and cur < k:
                        return raw
                    if kind == "last_affected" and cur <= k:
                        unfixed = True
                start = None
    if unfixed or not above:
        return None
    return min(above)[1]


def _to_advisory(rec: dict, pkg: LockedPackage | None = None) -> dict:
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
    return {
        "id": rec.get("id", ""),
        "aliases": list(rec.get("aliases") or []),
        "summary": rec.get("summary") or "",
        "severity": label,
        "cvss": cvss,
        "fixed": fixed_for(rec, pkg) if pkg is not None else None,
        "url": f"https://osv.dev/vulnerability/{rec.get('id', '')}",
        "withdrawn": bool(rec.get("withdrawn")),
    }


# ---------------------------------------------------------------- queries
def _query(p: LockedPackage, page_token: str | None) -> dict:
    q = {"package": {"ecosystem": p.ecosystem, "name": p.name}, "version": p.version}
    if page_token:
        q["page_token"] = page_token
    return q


def query_osv(packages: list[LockedPackage], fetch=None) -> dict[str, list[dict]]:
    """Advisories for every queried package key; a checked package with none maps to ``[]``.
    Packages whose version fails the strict grammar are not queried (and so not in the result).
    Raises OsvError on any network/HTTP/JSON failure or an answer that does not cover every query."""
    fetch = fetch or _default_fetch
    uniq: dict[str, LockedPackage] = {}
    for p in packages:
        if valid_version(p.ecosystem, p.version):
            uniq.setdefault(key(p.ecosystem, p.name, p.version), p)
    hits: dict[str, list[str]] = {k: [] for k in uniq}
    items = list(uniq.items())
    try:
        for i in range(0, len(items), BATCH_SIZE):
            pending = [(k, p, None) for k, p in items[i:i + BATCH_SIZE]]
            for _page in range(MAX_PAGES):
                body = {"queries": [_query(p, tok) for _, p, tok in pending]}
                results = (fetch(BATCH_URL, body) or {}).get("results")
                if not isinstance(results, list) or len(results) != len(pending):
                    got = len(results) if isinstance(results, list) else 0
                    raise OsvError(f"OSV answered {got} results for {len(pending)} queries")
                nxt = []
                for (k, p, _), res in zip(pending, results):
                    if not isinstance(res, dict):
                        raise OsvError(f"OSV returned a malformed result for {k}")
                    for v in res.get("vulns") or []:
                        if not isinstance(v, dict) or not v.get("id"):
                            raise OsvError(f"OSV returned a vuln without an id for {k}")
                        if v["id"] not in hits[k]:
                            hits[k].append(v["id"])
                    if res.get("next_page_token"):
                        nxt.append((k, p, res["next_page_token"]))
                pending = nxt
                if not pending:
                    break
            else:
                raise OsvError(f"OSV results still paginated after {MAX_PAGES} pages")
        ids = list(dict.fromkeys(v for vs in hits.values() for v in vs))
        with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
            recs = dict(zip(ids, pool.map(lambda vid: fetch(VULN_URL.format(id=vid), None), ids)))
        for vid, rec in recs.items():
            if not isinstance(rec, dict):
                raise OsvError(f"OSV returned no record for {vid}")
        # mapping is inside the try: a malformed record is an OSV failure (packages stay unchecked).
        # Records that share an alias (GHSA-… and GO-… for one flaw) collapse into the first record,
        # which keeps the other database ids in its aliases list.
        out: dict[str, list[dict]] = {}
        for k, vs in hits.items():
            rows: list[dict] = []
            ords: list[int | None] = []  # position in `vs` of the earliest active record in each row
            for pos, v in enumerate(vs):
                adv = _to_advisory(recs[v], uniq[k])
                names = {adv["id"], *adv["aliases"]}
                # rows already recorded that this record connects through a shared alias; a record
                # can bridge two earlier rows, so every overlapping row merges into the first
                hits_idx = [i for i, row in enumerate(rows) if names & {row["id"], *row["aliases"]}]
                my_ord = None if adv["withdrawn"] else pos
                if hits_idx:
                    merged = set(names)
                    for i in hits_idx:
                        merged |= {rows[i]["id"], *rows[i]["aliases"]}
                    first = rows[hits_idx[0]]
                    active = [(ords[i], rows[i]) for i in hits_idx if ords[i] is not None]
                    if my_ord is not None:
                        active.append((my_ord, adv))
                    # withdrawn only when every record in the merged row is; details come from the
                    # earliest active record by original OSV order, under the kept (first) id
                    earliest = min(active, key=lambda x: x[0]) if active else None
                    for i in reversed(hits_idx[1:]):
                        del rows[i]
                        del ords[i]
                    ords[hits_idx[0]] = earliest[0] if earliest else None
                    first["aliases"] = sorted(merged - {first["id"]})
                    first["withdrawn"] = earliest is None
                    if earliest is not None and earliest[1] is not first:
                        for field in ("summary", "severity", "cvss", "fixed", "url"):
                            first[field] = earliest[1][field]
                    continue
                rows.append(adv)
                ords.append(my_ord)
            out[k] = rows
        return out
    except OsvError:
        raise
    except Exception as exc:  # network, HTTP, JSON, malformed records
        raise OsvError(f"OSV query failed: {type(exc).__name__}: {exc}"[:300]) from exc


_live_cache: dict[str, tuple[float, list[dict]]] = {}
_live_lock = threading.Lock()


def lookup(packages: list[LockedPackage], snapshot: dict, fetch=None) -> tuple[dict[str, list[dict]], dict]:
    """Advisory data per package key: the snapshot first, then a live OSV query for the rest.

    Returns (entries, info). A key is in ``entries`` only if it was actually checked (``[]`` =
    checked, no advisory). Live lookup is skipped when ``OSV_OFFLINE=1`` and no ``fetch`` is
    injected; a live failure is recorded in ``info['live_error']`` and never raised. Real network
    answers are cached in-process for a day (the worker serves many runs)."""
    snap = snapshot.get("entries", {}) if isinstance(snapshot, dict) else {}
    found: dict[str, list[dict]] = {}
    missing: list[LockedPackage] = []
    info = {"from_snapshot": 0, "live_checked": 0, "live_error": "", "invalid_versions": 0, "offline": False}
    for p in packages:
        k = key(p.ecosystem, p.name, p.version)
        if k in found:
            continue
        if k in snap:
            found[k] = snap[k]
            info["from_snapshot"] += 1
        elif not valid_version(p.ecosystem, p.version):
            info["invalid_versions"] += 1
        else:
            missing.append(p)
    if not missing:
        return found, info
    if fetch is None and offline():
        info["offline"] = True
        return found, info
    now = time.time()
    todo: list[LockedPackage] = []
    with _live_lock:
        for k in [k for k, (ts, _) in _live_cache.items() if now - ts >= LIVE_TTL_S]:
            del _live_cache[k]  # prune expired answers so the worker cache cannot grow without bound
        for p in missing:
            k = key(p.ecosystem, p.name, p.version)
            hit = _live_cache.get(k) if fetch is None else None
            if hit and now - hit[0] < LIVE_TTL_S:
                found[k] = hit[1]
                info["live_checked"] += 1
            else:
                todo.append(p)
    if todo:
        try:
            got = query_osv(todo, fetch=fetch)
        except OsvError as exc:
            info["live_error"] = str(exc)[:300]
        else:
            if fetch is None:
                with _live_lock:
                    for k, advs in got.items():
                        _live_cache[k] = (now, advs)
            found.update(got)
            info["live_checked"] += len(got)
    return found, info


def refresh(packages: list[LockedPackage], snapshot_path: Path, fetch=None) -> dict:
    snapshot_path = Path(snapshot_path)
    snap = load_snapshot(snapshot_path)
    snap["entries"].update(query_osv(packages, fetch=fetch))
    snap["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot_path.write_text(json.dumps(snap, indent=2, sort_keys=True) + "\n")
    return snap
