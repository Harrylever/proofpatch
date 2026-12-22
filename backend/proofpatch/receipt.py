"""Proof receipts: one proven run as a signed zip that anyone can check offline.

  receipt.json   what was proven and fixed, the model calls, and the sha256 of every other file
  exploit.har    the exploit's requests and responses before and after the patch, plus normal use
  patch.diff     the fix, when the same exploit failed against it
  receipt.sig    an Ed25519 signature over receipt.json

What a valid signature means: the holder of the proofpatch key issued this record and nobody changed
it since. It does not re-run the exploit; the HAR and the diff are there so a reader can do that.

Only marker proofs get a receipt. A proof that rests on a model's judgement is not one we sign.
Bundles are built on request from the saved run, and the same run always gives the same bytes.
"""
import base64
import hashlib
import io
import json
import math
import os
import re
import zipfile
from datetime import datetime, timezone
from decimal import Decimal
from http import HTTPStatus
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .ir import migrate_result
from .pipeline import finding_card

SCHEMA = "proofpatch.receipt/1"
CONTEXT = b"proofpatch-receipt-v1\n"  # signed with the document, so the key's signatures can't be reused elsewhere
KEYS_DIR = Path(__file__).parent / "receipt_keys"  # public keys this checkout trusts, one .pem each
MAX_FILE = 20_000_000  # bytes, per file in a bundle we are asked to verify
STATEMENT = ("Signed by proofpatch from its saved record of this run. The signature shows who issued the "
             "record and that it was not changed; it does not re-run the exploit.")


class ReceiptError(ValueError):
    """No receipt can be issued for this run, or a bundle failed its check."""


# keys -------------------------------------------------------------------------------------------
def signing_key() -> Ed25519PrivateKey | None:
    """The key named by RECEIPT_SIGNING_KEY_PATH, or None when receipts are off."""
    path = os.environ.get("RECEIPT_SIGNING_KEY_PATH", "")
    if not path:
        return None
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("the receipt signing key must be Ed25519")
    return key


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except ValueError as e:
        raise ReceiptError("that is not a PEM public key") from e
    if not isinstance(key, Ed25519PublicKey):
        raise ReceiptError("the public key must be Ed25519")
    return key


def public_pem(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def key_id(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def trusted_keys() -> list[Ed25519PublicKey]:
    return [load_public_key(p.read_bytes()) for p in sorted(KEYS_DIR.glob("*.pem"))]


# build ------------------------------------------------------------------------------------------
def _jsonl(path: Path) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    out = []
    for line in lines:
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def _proven_at(run_id: str, events: list[dict]) -> str:
    """When the proof was confirmed, from the event log; a run without one falls back to its id."""
    t = next((e.get("t") for e in events if e.get("event") == "attempt"
              and (e.get("data") or {}).get("stage") == "verify" and e["data"].get("confirmed")), None)
    when = (datetime.fromtimestamp(t, timezone.utc) if isinstance(t, (int, float))
            else datetime.strptime(run_id[:15], "%Y%m%d-%H%M%S").replace(tzinfo=timezone.utc))
    return when.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _utf8(text: str) -> bytes:
    """UTF-8 as Node encodes a string: an unpaired surrogate becomes U+FFFD, not a Python '?'."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace").encode("utf-8")


def _js_number(v: float) -> str:
    """JavaScript Number#toString (used by URLSearchParams and String), not Python's repr."""
    try:
        x = float(v)
    except OverflowError:
        return "-Infinity" if v < 0 else "Infinity"
    if math.isnan(x):
        return "NaN"
    if math.isinf(x):
        return "-Infinity" if x < 0 else "Infinity"
    if x == 0:
        return "0"
    sign, d = ("-" if x < 0 else ""), Decimal(repr(abs(x)))
    tup = d.as_tuple()
    raw = "".join(str(n) for n in tup.digits)
    digits = raw.rstrip("0") or "0"
    n = len(raw) + tup.exponent  # where the decimal point falls, in digits
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    exp = n - 1
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return sign + mantissa + "e" + ("+" if exp >= 0 else "-") + str(abs(exp))


def _js_string(v, in_array: bool = False) -> str:
    """JavaScript String(v) for values parsed from JSON (null in an array joins as empty)."""
    if v is None:
        return "" if in_array else "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, str):
        return v
    if isinstance(v, (int, float)):
        return _js_number(v)
    if isinstance(v, list):
        return ",".join(_js_string(x, in_array=True) for x in v)
    if isinstance(v, dict):
        return "[object Object]"
    return str(v)


def _form_encode(v) -> str:
    """One URLSearchParams application/x-www-form-urlencoded component, as the probe sends it."""
    safe = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789*-._"
    return "".join("+" if b == 0x20 else chr(b) if b in safe else f"%{b:02X}" for b in _utf8(_js_string(v)))


def _request(step: dict, base: str) -> dict:
    """The request the sandbox probe sends for a plan step (see PROBE_JS)."""
    headers = {str(k).lower(): _js_string(v) for k, v in (step.get("headers") or {}).items()}
    body, text = step.get("body"), None
    if body is not None:
        if step.get("form") and isinstance(body, (dict, list)):
            if isinstance(body, dict):
                pairs = list(body.items())
            elif all(isinstance(pair, (list, tuple)) and len(pair) == 2 for pair in body):
                pairs = [(pair[0], pair[1]) for pair in body]
            else:
                raise ReceiptError("a form body must be an object or [name, value] pairs")
            text = "&".join(f"{_form_encode(k)}={_form_encode(v)}" for k, v in pairs)
            headers["content-type"] = "application/x-www-form-urlencoded"
        elif isinstance(body, (dict, list)):
            text = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
            headers["content-type"] = headers.get("content-type") or "application/json"
        else:
            text = _js_string(body)
    url = base + str(step.get("path", "/"))
    try:
        query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:  # an attack path can be malformed on purpose
        query = []
    out = {"method": step.get("method") or "GET", "url": url, "httpVersion": "HTTP/1.1", "cookies": [],
           "headers": [{"name": k, "value": v} for k, v in headers.items()],
           "queryString": [{"name": k, "value": v} for k, v in query],
           "headersSize": -1, "bodySize": len(_utf8(text)) if text is not None else 0}
    if text is not None:
        out["postData"] = {"mimeType": headers.get("content-type", "text/plain"), "text": text}
    return out


def _response(r: dict) -> dict:
    status = r.get("status") if isinstance(r.get("status"), int) else 0
    text = str(r.get("body") or "")
    full = r.get("body_length")
    content = {"size": full or len(text), "mimeType": r.get("content_type") or "", "text": text}
    if full:
        content["comment"] = f"truncated: the first {len(text)} of {full} characters were kept"
    if r.get("marker_excerpt"):
        content["_marker_excerpt"] = r["marker_excerpt"]
    location = r.get("location") or ""
    out = {"status": status, "statusText": HTTPStatus(status).phrase if status in HTTPStatus._value2member_map_ else "",
           "httpVersion": "HTTP/1.1", "cookies": [], "content": content, "redirectURL": location,
           "headers": ([{"name": "content-type", "value": r["content_type"]}] if r.get("content_type") else [])
           + ([{"name": "location", "value": location}] if location else []),
           "headersSize": -1, "bodySize": -1}
    if r.get("error"):
        out["_error"] = str(r["error"])
    return out


def _har(phases: list[tuple[str, list[dict], list[dict]]], base: str, at: str) -> dict:
    entries = [{"startedDateTime": at, "time": 0, "request": _request(step, base), "response": _response(resp),
                "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
                "_phase": phase, "comment": f"{phase}, step {i}"}
               for phase, steps, responses in phases
               for i, (step, resp) in enumerate(zip(steps, responses), 1)]
    return {"log": {"version": "1.2", "creator": {"name": "proofpatch", "version": SCHEMA}, "entries": entries,
                    "comment": "Fired inside an isolated sandbox. Per-request times, session cookies and most response "
                               "headers are not recorded: every entry carries the time the proof was confirmed."}}


def _model_calls(rows: list[dict]) -> dict | None:
    if not rows:
        return None
    calls, total = [], 0.0
    for r in rows:
        usage = r.get("usage") if isinstance(r.get("usage"), dict) else {}
        cost = usage.get("cost")
        cost = cost if isinstance(cost, (int, float)) and not isinstance(cost, bool) else None
        total += cost or 0
        calls.append({"step": r.get("step"), "model": r.get("model"), "latency_s": r.get("latency_s"),
                      "tokens": usage.get("total_tokens"), "cost_usd": cost})
    return {"count": len(calls), "cost_usd": round(total, 6), "calls": calls}


def _dump(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def build(run_id: str, run_dir: Path, key: Ed25519PrivateKey) -> bytes:
    """The signed zip for a finished run. ReceiptError when there is no marker proof to sign."""
    result = migrate_result(json.loads((run_dir / "result.json").read_text()))
    ex = result.get("exploit") or {}
    proven = ex.get("proven") or {}
    if proven.get("proof") != "marker" or not proven.get("attempts"):
        raise ReceiptError("this run has no exploit proven by a marker, so there is no receipt")
    card = next((finding_card(f) for f in result["findings"] if f["path"]["id"] == proven["finding_id"]), None)
    if card is None:
        raise ReceiptError("the proven finding is missing from this run's record")

    patch = ex.get("patch") or {}
    fixed = bool(patch.get("fixed") and patch.get("attempts") and patch.get("diff"))
    base = (ex.get("sandbox") or {}).get("base_url") or "http://target"
    hit = proven["attempts"][-1]
    plan = hit.get("plan") or proven.get("plan") or {}
    phases = [("before the patch", plan.get("steps") or [], hit.get("responses") or [])]
    if fixed:
        last = patch["attempts"][-1]
        phases.append(("after the patch", plan.get("steps") or [], last.get("exploit_after") or []))
        phases.append(("normal use after the patch", (last.get("check") or {}).get("steps") or [],
                       last.get("check_after") or []))
    at = _proven_at(run_id, _jsonl(run_dir / "events.jsonl"))
    files = {"exploit.har": _dump(_har(phases, base, at))}
    if fixed:
        files["patch.diff"] = patch["diff"].encode()

    check = result.get("verification") or {}
    tags = card.get("tags") or {}
    receipt = {
        "schema": SCHEMA, "run_id": run_id, "proven_at": at, "statement": STATEMENT,
        "target": {"source": result["source"], "commit": result.get("commit")},  # None: not recorded
        "finding": {"id": card["id"], "route": card["route"], "where": card["where"], "kind": card["kind"],
                    "title": tags.get("title") or card["vuln_type"], "cwe": (tags.get("cwe") or {}).get("id")},
        "verdict": {"proven": True, "proof": "marker", "marker": plan.get("marker"),
                    "proof_binding": proven.get("proof_binding"), "fixed": fixed,
                    "outcome": check.get("outcome") if fixed else None,
                    "root_cause_verified": bool(fixed and check.get("root_cause_verified")),
                    "not_tested": (check.get("not_tested") or []) if fixed else []},
        "models": _model_calls(_jsonl(run_dir / "routing.jsonl")),
        "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)} for n, b in files.items()},
    }
    doc = _dump(receipt)
    sig = _dump({"alg": "Ed25519", "key_id": key_id(key.public_key()), "signed": "receipt.json",
                 "signature": base64.b64encode(key.sign(CONTEXT + doc)).decode()})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in {"receipt.json": doc, "receipt.sig": sig, **files}.items():
            z.writestr(zipfile.ZipInfo(name), data, zipfile.ZIP_DEFLATED)  # fixed 1980 date: same run, same bytes
    return buf.getvalue()


# verify -----------------------------------------------------------------------------------------
def verify(bundle: bytes, keys: list[Ed25519PublicKey]) -> dict:
    """The receipt, once its signature and every file's hash check out; ReceiptError otherwise.
    Nothing in the bundle is trusted before that, and a key inside a bundle would never be used."""
    if not keys:
        raise ReceiptError("no public key to check against: pass --key with the key proofpatch publishes")
    try:
        with zipfile.ZipFile(io.BytesIO(bundle)) as z:
            infos = z.infolist()
            names = [i.filename for i in infos]
            if len(names) > 8 or len(set(names)) != len(names):
                raise ReceiptError("the bundle has duplicate or unexpected files")
            if any(i.file_size > MAX_FILE for i in infos):
                raise ReceiptError("a file in the bundle is too large to be a receipt")
            data = {i.filename: z.read(i) for i in infos}
        doc, sig = data.pop("receipt.json"), json.loads(data.pop("receipt.sig"))
        signature, kid = base64.b64decode(sig["signature"], validate=True), sig["key_id"]
    except ReceiptError:
        raise
    except KeyError as e:
        raise ReceiptError(f"not a proofpatch receipt: {e.args[0]} is missing") from e
    except Exception as e:  # noqa: BLE001 — any unreadable bundle is a failed check, never a crash
        raise ReceiptError("not a readable proofpatch receipt") from e

    key = next((k for k in keys if key_id(k) == kid), None)
    if key is None:
        raise ReceiptError("signed with a key that is not trusted here")
    try:
        key.verify(signature, CONTEXT + doc)
    except InvalidSignature as e:
        raise ReceiptError("the signature does not match: receipt.json was changed or not issued by proofpatch") from e
    receipt = json.loads(doc)
    if receipt.get("schema") != SCHEMA:
        raise ReceiptError("this receipt version is not supported; update proofpatch")
    if set(data) != set(receipt["files"]):
        raise ReceiptError("files were added to or removed from the bundle: "
                           + ", ".join(sorted(map(_plain, set(data) ^ set(receipt["files"])))))
    for name, want in receipt["files"].items():
        if hashlib.sha256(data[name]).hexdigest() != want["sha256"]:
            raise ReceiptError(f"{name} was changed after signing")
    return receipt


def _plain(v) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", str(v))  # route and file names come from scanned repos


def render(receipt: dict) -> str:
    f, v, t = receipt["finding"], receipt["verdict"], receipt["target"]
    fix = ("no fix in this receipt" if not v["fixed"]
           else "the same exploit fails after the patch"
           + ("; root cause verified" if v["root_cause_verified"] else "; root cause not fully verified"))
    rows = [("Run", f"{receipt['run_id']}, proven {receipt['proven_at']}"), ("Target", t["source"]),
            ("Commit", t["commit"] or "not recorded"),
            ("Flaw", f"{f['title']} ({f['cwe'] or f['kind']}) on {f['route']}, {f['where']}"),
            ("Proof", f"marker {v['marker']!r} observed in the sandbox"), ("Fix", fix)]
    rows += [("Not tested", x) for x in v["not_tested"]]
    return "\n".join(["VALID: signature and file hashes match", *(f"  {k + ':':<12}{_plain(x)}" for k, x in rows),
                      f"  {receipt['statement']}"])
