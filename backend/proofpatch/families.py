"""Task 12 vulnerability families: safe proof oracles the harness (not the model) controls.

SSRF, open redirect and reflected XSS cannot be proven with a model-chosen marker: the attack value
itself is what comes back. Each gets a harness-generated per-run token and a structural check:

- ssrf: the plan may target ONLY the sandbox's canary service (`http://canary:8080/<token>`) on the
  internal network. Any other absolute URL in the plan is rejected before anything is fired, and the
  sandbox network has no route out anyway. Proven when the canary's body (`pp-canary-<token>`) is
  reflected in a response, or — blind SSRF — when the canary's own log shows the token path.
- open_redirect: the destination must be `https://redirect.proofpatch.invalid/<token>` (an
  `.invalid` host can never resolve). Proven only by a 3xx `Location` header carrying it; an echo
  of the input in a body is not proof.
- xss: the payload is a harmless token-bearing tag. Proven only when the raw, unescaped tag comes
  back in a response whose content type is HTML; `&lt;b ...` (escaped) or a JSON body is not proof.

SSTI and unsafe deserialization are code execution: exploit.STRICT_NONCE_KINDS requires the
harness arithmetic nonce for them. Prototype pollution has no generic oracle and keeps the
marker + fresh-baseline path (or a judged proof, which is never upgraded to `proven`).
"""
import copy
import json
import re
import secrets
from urllib.parse import quote, quote_plus, unquote, unquote_plus

CANARY_HOST = "canary"
CANARY_PORT = 8080
CANARY_PREFIX = "pp-canary-"
REDIRECT_HOST = "redirect.proofpatch.invalid"
HARNESS_KINDS = {"ssrf", "open_redirect", "xss"}
PROOF_BINDING = {"ssrf": "canary", "open_redirect": "redirect_location", "xss": "unescaped_html"}
ABS_URL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s\"'?#\\]+)")


def new_token() -> str:
    return "pp" + secrets.token_hex(6)


def attack_value(kind: str, token: str) -> str:
    """The exact value the plan must send for the family."""
    if kind == "ssrf":
        return f"http://{CANARY_HOST}:{CANARY_PORT}/{token}"
    if kind == "open_redirect":
        return f"https://{REDIRECT_HOST}/{token}"
    if kind == "xss":
        return f"<b data-pp='{token}'>"
    raise ValueError(kind)


def harness_marker(kind: str, token: str) -> str:
    """What the harness looks for in responses (see `family_hits`)."""
    if kind == "ssrf":
        return CANARY_PREFIX + token
    if kind == "open_redirect":
        return f"{REDIRECT_HOST}/{token}"
    return attack_value(kind, token)


def instructions(kind: str, token: str) -> str:
    """Prompt text: how the plan must prove this family."""
    v = attack_value(kind, token)
    if kind == "ssrf":
        return (f"\nSSRF proof rule (harness-enforced): the ONLY destination you may make the server request is "
                f"{v} (a canary service inside the isolated sandbox network that answers "
                f"'{CANARY_PREFIX}{token}'). Put that exact URL where the server takes the URL. Never target any "
                "other host, cloud metadata address, loopback port or external site: such a plan is rejected "
                "unfired. The harness checks the canary's response and its access log itself, so the marker "
                "you give is ignored.\n")
    if kind == "open_redirect":
        return (f"\nOpen-redirect proof rule (harness-enforced): send the redirect destination {v} exactly "
                "(an .invalid host that can never resolve). The harness confirms the flaw only from a 3xx "
                "Location header that carries it, so the marker you give is ignored.\n")
    return (f"\nXSS proof rule (harness-enforced): send the harmless tag {v} exactly where the input is "
            "written into the page (no script, no event handler). The harness confirms the flaw only when that "
            "raw, unescaped tag comes back in an HTML response, so the marker you give is ignored.\n")


def check_plan(kind: str, steps: list[dict], token: str) -> str:
    """'' when the plan follows the family's proof rule, else the problem (the plan is not fired)."""
    blob = json.dumps(steps, ensure_ascii=False)
    v = attack_value(kind, token)
    forms = {v, quote(v, safe=""), quote_plus(v), quote(v)}
    if not any(f in blob for f in forms):
        return f"the plan must send {v!r} exactly (the harness-generated proof value)"
    if kind == "ssrf":
        decoded = blob
        for f in forms:
            decoded = decoded.replace(f, " ")
        decoded = unquote(unquote_plus(decoded)).replace("%3A%2F%2F", "://").replace("%3a%2f%2f", "://")
        bad = other_destination(decoded, {CANARY_HOST, "target"})
        if bad:
            return f"the plan names another destination ({bad!r}); only the canary {v} may be requested"
    return ""


def family_hits(kind: str, responses: list[dict], marker: str, canary_log: str = "") -> list[int]:
    """Step indices where the family's structural check passes."""
    m = marker.lower()
    if kind == "open_redirect":
        return [i for i, r in enumerate(responses)
                if isinstance(r.get("status"), int) and 300 <= r["status"] < 400
                and m in str(r.get("location") or "").lower()]
    if kind == "xss":
        out = []
        for i, r in enumerate(responses):
            ctype = str(r.get("content_type") or "").lower()
            if ctype and "html" not in ctype:
                continue
            if m in str(r.get("body", "")).lower():
                out.append(i)
        return out
    hits = [i for i, r in enumerate(responses) if m in str(r.get("body", "")).lower()]
    if kind == "ssrf" and not hits and canary_log and m.startswith(CANARY_PREFIX):
        token = m[len(CANARY_PREFIX):]
        if f"/{token}" in canary_log.lower():
            hits = [max(len(responses) - 1, 0)]  # blind SSRF: the canary saw the request
    return hits


# attack chains: an open redirect and an SSRF compose into one critical result -------------------
CHAIN_PAIR = ("open_redirect", "ssrf")
# the target app's own origin only (never the canary's): the prefix stripped before the nested match
TARGET_ORIGIN_RE = re.compile(r"(?i)^[a-z][a-z0-9+.-]*:[/\\]+target(?::\d+)?(?=[/\\?#]|$)")


def _kind_of(finding: dict) -> str:
    """Sink kind of a triage finding ({path: ...}) or a bare path dict."""
    p = finding.get("path") if isinstance(finding.get("path"), dict) else finding
    return str(((p or {}).get("sink") or {}).get("kind") or "")


def _route_of(finding: dict) -> str:
    p = finding.get("path") if isinstance(finding.get("path"), dict) else finding
    return str((p or {}).get("route") or "")


def chain_candidate(findings: list[dict]) -> tuple[dict, dict] | None:
    """The first (open_redirect, ssrf) pair among findings, in their given (ranked) order."""
    redirects = [f for f in findings if _kind_of(f) == "open_redirect"]
    ssrfs = [f for f in findings if _kind_of(f) == "ssrf"]
    if not redirects or not ssrfs:
        return None
    return redirects[0], ssrfs[0]


def _route_src(route: str, param: str = r"[^/?#&\"'\s]+") -> str:
    """A route template as regex source: a parameter segment (:id, {id}, <id>) matches `param`."""
    segs = [seg for seg in route.strip("/").split("/") if seg != ""]
    if not segs:
        return r"/(?=[?#&\"'\s]|$)"
    parts = []
    for seg in segs:
        if seg.startswith(":") or (seg.startswith("{") and seg.endswith("}")) \
                or (seg.startswith("<") and seg.endswith(">")):
            parts.append(param)
        else:
            parts.append(re.escape(seg))
    return r"/" + "/".join(parts)


def _route_rx(route: str) -> re.Pattern:
    return re.compile(r"(?<![\w-])" + _route_src(route) + r"(?=$|[/?#&\"'\s])")


def _plan_text(steps: list[dict]) -> str:
    """The plan as the target sees it after transport decoding (raw JSON plus percent/plus
    decoding), so an encoded query value still reveals the route it names."""
    raw = json.dumps(steps, ensure_ascii=False)
    once = unquote(raw)
    return "\n".join({raw, once, unquote_plus(raw), unquote(once), unquote_plus(once)})


def _decoded_forms(text: str) -> list[str]:
    once = unquote(text)
    return list(dict.fromkeys([text, once, unquote_plus(text), unquote(once), unquote_plus(once)]))


def _authority_ok(authority: str, allowed: set[str]) -> bool:
    """A URL authority (everything before the path/query) is allowed only when it has no userinfo
    (`@`) and its host is in `allowed`: `target&@evil.example` is read by URL parsers as host
    `evil.example`, so any `@` fails the allowlist."""
    if "@" in authority:
        return False
    host = authority.split(":")[0].strip("[]").lower()
    return host in allowed


def other_destination(text: str, allowed: set[str]) -> str | None:
    """The first URL-like destination in `text` whose authority is not allowed. Covers absolute
    URLs with any number of slashes or backslashes after the scheme (`http://`, `http:/`,
    `http:\\`), and scheme-relative `//authority` or `\\\\authority` values; the whole authority
    (userinfo included) is checked."""
    for m in re.finditer(r"(?i)\b[a-z][a-z0-9+.-]*:(?:/|\\)+([^/\s\\\"'?#]+)", text):
        if not _authority_ok(m.group(1), allowed):
            return m.group(0)
    # a scheme-relative scan over the whole text too (its lookbehind allows `:`), so a URL that
    # follows another one (`http://target:3000&url=http://127.0.0.1/...`) is still seen on its own
    for m in re.finditer(r"(?<![\w/.\\])(?:/|\\){2}([^/\s\\\"'?#]+)", text):
        if not _authority_ok(m.group(1), allowed):
            return m.group(0)
    # an authority the loops above cannot read whole (quotes inside it, e.g. `http://canary'x@evil.example/`)
    # still hides a userinfo: reject it, allowing quotes (raw or JSON-escaped `\"`) anywhere in the
    # authority run, and do the same for scheme-relative values (`//canary'x@evil.example/`)
    m = re.search(r'(?i)\b[a-z][a-z0-9+.-]*:(?:/|\\)+(?:[^/\s\\?#]|\\")*@', text)
    if m:
        return m.group(0)
    m = re.search(r'(?<![\w/.\\])(?:/|\\){2}(?:[^/\s\\?#]|\\")*@', text)
    if m:
        return m.group(0)
    return None


def _input_values(step: dict) -> list[str]:
    """Fully decoded input values the SSRF route could read: every query parameter value of the
    request path and every string in the request body (never headers). The outer query is split
    before its values are decoded, so an encoded `&` inside a nested URL stays in that one value."""
    def decoded(raw: str) -> str:
        return unquote_plus(unquote(raw))

    out: list[str] = []
    raw_path = str(step.get("path", ""))
    if "?" in raw_path:
        for pair in raw_path.split("?", 1)[1].split("&"):
            if "=" in pair:
                out.append(decoded(pair.split("=", 1)[1]))

    def strings(x):
        if isinstance(x, str):
            yield x
        elif isinstance(x, dict):
            for val in x.values():
                yield from strings(val)
        elif isinstance(x, list):
            for val in x:
                yield from strings(val)

    for raw in strings(step.get("body")):
        out.append(decoded(raw))
    return out


def check_chain_plan(steps: list[dict], redirect_finding: dict, ssrf_finding: dict, token: str) -> str:
    """'' when the plan follows the chain rule, else the problem (the plan is never fired).
    The SSRF route must be requested with the canary URL nested inside the redirect route, so the
    server itself follows the redirect to the canary; the canary URL may never be handed to the
    SSRF route directly, no other host may appear, and the canary's answer may not be sent."""
    if not isinstance(steps, list) or not steps:
        return "the plan has no steps"
    for s in steps:
        if not isinstance(s, dict) or not str(s.get("path", "")).startswith("/"):
            return "every step needs a path starting with /"
    blob = json.dumps(steps, ensure_ascii=False)
    v = attack_value("ssrf", token)
    marker = harness_marker("ssrf", token)
    forms = {v, quote(v, safe=""), quote_plus(v), quote(v)}
    if not any(f in blob for f in forms):
        return f"the plan must send {v!r} exactly (the harness-generated canary URL)"
    text = _plan_text(steps)
    if marker.lower() in text.lower():
        return f"the plan contains the canary's answer {marker!r}; only the server's reply may produce it"
    scan = text
    for f in forms:
        scan = scan.replace(f, " ")
    bad = other_destination(scan, {CANARY_HOST, "target"})
    if bad:
        return f"the plan names another destination ({bad!r}); only the canary {v} may be requested"
    red_route, ssrf_route = _route_of(redirect_finding), _route_of(ssrf_finding)
    if not ssrf_route:
        return "the plan does not use the ssrf route: both flaws must be in the chain"
    ssrf_rx = _route_rx(ssrf_route)
    nested_rx = (re.compile(r"(?<![\w-])" + _route_src(red_route, param=r"[^?#&\"'\s]+") + r"\?[^\"'\s]*?"
                            + re.escape(v), re.I) if red_route else None)
    nested_ok = False
    for s in steps:
        forms_s = _decoded_forms(json.dumps(s, ensure_ascii=False))
        decoded_path = unquote_plus(unquote(str(s.get("path", ""))))
        path_only = decoded_path.split("?", 1)[0]
        on_ssrf = bool(ssrf_rx.search(path_only))
        # the redirect must start the value of the input the SSRF route reads (a query parameter
        # or a body field, never a header); every such value carrying the canary URL must be the
        # nested redirect, so a direct canary next to a decoy value is rejected
        with_canary = [val for val in _input_values(s) if any(f in val for f in forms)]
        # a value may name the target app's own origin explicitly (`http://target:3000/go?url=...`):
        # strip only that prefix before the anchored match — the canary's origin must not be stripped,
        # or fetching /go on the canary host would masquerade as the redirect route
        nested = bool(nested_rx and with_canary and all(
            nested_rx.match(TARGET_ORIGIN_RE.sub("", val, count=1)) for val in with_canary))
        has_canary = any(v in t or any(f in t for f in forms) for t in forms_s)
        if on_ssrf and has_canary and not nested:
            return (f"the plan sends the canary URL to the SSRF route {ssrf_route} directly; it must be "
                    f"reached through the redirect route {red_route}")
        if on_ssrf and nested:
            nested_ok = True
    if not nested_ok:
        return (f"the plan must request the SSRF route {ssrf_route} with the redirect route {red_route} "
                f"leading to the canary URL {v}")
    return ""


def chain_hits(responses: list[dict], marker: str, canary_log: str = "") -> dict | None:
    """The chain is proven only when the canary log shows this run's token path AND a response
    shows the chain's end effect (a 3xx Location to the canary or the canary body marker).
    Returns the evidence dict, or None when either condition is missing."""
    m = marker.lower()
    if not m.startswith(CANARY_PREFIX):
        return None
    token = m[len(CANARY_PREFIX):]
    if not token or f"/{token}" not in (canary_log or "").lower():
        return None
    redirect_status = location = None
    body_marker = False
    excerpt = ""
    canary_url_part = f"{CANARY_HOST}:{CANARY_PORT}/{token}".lower()
    for r in responses:
        status = r.get("status")
        loc = str(r.get("location") or "")
        if isinstance(status, int) and 300 <= status < 400 and canary_url_part in loc.lower():
            redirect_status = status
            location = loc
        body = str(r.get("body", ""))
        i = body.lower().find(m)
        if i >= 0:
            body_marker = True
            if not excerpt:
                excerpt = body[max(0, i - 150): i + len(m) + 150]
    if redirect_status is None and not body_marker:
        return None
    return {"canary_logged": True, "redirect_status": redirect_status, "location": location,
            "body_marker": body_marker, "body_excerpt": excerpt}


# patch verification variants -------------------------------------------------------------------
def _variant_values(kind: str, token: str) -> list[tuple[str, str]]:
    """(value sent, marker expected) per variant; each SSRF variant has its own token suffix so the
    canary log tells them apart."""
    if kind == "ssrf":
        out = []
        for n, url in enumerate([
            "http://{h}:{p}/{t}", "http://{H}:{p}/{t}", "http://{h}.:{p}/{t}",
            "http://pp@{h}:{p}/{t}", "http://{h}:{p}/./{t}",
        ], 1):
            t = f"{token}v{n}"
            out.append((url.format(h=CANARY_HOST, H=CANARY_HOST.upper(), p=CANARY_PORT, t=t), CANARY_PREFIX + t))
        return out
    if kind == "open_redirect":
        target = f"{REDIRECT_HOST}/{token}"
        return [(f"//{target}", target), (f"/\\{target}", target), (f"HTTPS://{target.upper()}", target),
                (f"https:{target}", target), (f"\\\\{target}", target)]
    if kind == "xss":
        return [(t, t) for t in (
            f"<img src=x data-pp='{token}'>", f"<svg data-pp='{token}'>", f"\"><b data-pp='{token}'>",
            f"<B DATA-PP='{token}'>", f"<details data-pp='{token}' open>")]
    return []


def harness_variants(plan: dict, kind: str) -> list[dict]:
    """Variants for a harness-proven plan: the exact proof value is swapped (raw and URL-encoded
    forms) for each alternate value. Returns [{name, steps, marker}]."""
    token = (plan.get("harness") or {}).get("token")
    if not token or kind not in HARNESS_KINDS:
        return []
    orig = attack_value(kind, token)
    out = []
    for n, (value, marker) in enumerate(_variant_values(kind, token), 1):
        steps = copy.deepcopy(plan.get("steps") or [])
        changed = False

        def swap(x):
            nonlocal changed
            if isinstance(x, str):
                y = x
                for a, b in ((orig, value), (quote(orig, safe=""), quote(value, safe="")),
                             (quote_plus(orig), quote_plus(value)), (quote(orig), quote(value))):
                    y = y.replace(a, b)
                if y != x:
                    changed = True
                return y
            if isinstance(x, dict):
                return {k: swap(v) for k, v in x.items()}
            if isinstance(x, list):
                return [swap(v) for v in x]
            return x
        steps = [{**s, "path": swap(s.get("path", "")), "body": swap(s.get("body")),
                  "headers": swap(s.get("headers") or {})} for s in steps]
        if changed:
            out.append({"name": f"{kind}-variant-{n}", "steps": steps, "marker": marker})
    return out
