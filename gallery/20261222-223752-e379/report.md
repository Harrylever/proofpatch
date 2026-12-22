# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-chain

Scanned 1 files; 2 candidate paths; 2 scored by Nexus Auto.

## Attack chain: Open redirect → Server-side request forgery (SSRF): proven and fixed

- **Hop 1:** `GET /go` — Open redirect at `server.js:14` · [CWE-601](https://cwe.mitre.org/data/definitions/601.html) URL Redirection to Untrusted Site ('Open Redirect') · [ASVS v5.0.0-1.2.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **Hop 2:** `GET /preview` — Server-side request forgery (SSRF) at `server.js:21` · [CWE-918](https://cwe.mitre.org/data/definitions/918.html) Server-Side Request Forgery (SSRF) · [ASVS v5.0.0-1.2.6](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)

- **How it was proven:** SSRF route fetches /go with the canary URL as its redirect parameter; /go redirects to the canary and fetch follows it.
- **Proof:** **chain_canary** (the canary service logged the request and a response showed the chain's end effect), after 1 attempt(s), in a sandbox with no internet access.

```http
GET /preview?url=%2Fgo%3Furl%3Dhttp%3A%2F%2Fcanary%3A8080%2Fpp9f1abb8947a0
```

Response excerpt:

```
pp-canary-pp9f1abb8947a0
```

### What changed

Restrict /go to same-site relative paths, rejecting protocol-relative and backslash forms, so /preview's fetch can no longer be redirected off-site.

```diff
--- a/server.js
+++ b/server.js
@@ -11,7 +11,11 @@
 app.get('/health', (_req, res) => res.json({ ok: true }));
 
 app.get('/go', (req, res) => {
-  res.redirect(req.query.url);
+  const target = String(req.query.url || '');
+  if (!target.startsWith('/') || target.startsWith('//') || target.startsWith('/\\')) {
+    return res.status(400).json({ error: 'only site paths' });
+  }
+  res.redirect(target);
 });
 
 app.get('/preview', async (req, res) => {
```

- **Same chain after the fix:** HTTP 200, canary not reached.
- **Normal use after the fix:** `GET /preview?url=%2Fhealth` → HTTP 200, "{"ok":true}"

## Other findings

These were found in the code; only paths marked proven are confirmed flaws.

| Route | Where | Class | Standards | Score | Status | Confidence | Unknown | Evidence |
|---|---|---|---|---|---|---|---|---|
| `GET /go` | `server.js:14` | Open redirect | CWE-601, ASVS v5.0.0-1.2.2 | 9/10 | proven (chain) | discovery high, flow high, sink high, mitigation none_found | - | proven |
| `GET /preview` | `server.js:21` | ssrf | - | 3/10 | proven (chain) | discovery high, flow high, sink medium, mitigation none_found | - | proven |

## Verification

- Outcome: `blocked_original_payload`; root cause verified: no
- Original payload blocked: yes; payload variants blocked: no; normal use passed: yes; route still usable: yes
- Not tested: payload variants for the chain, related routes/handlers sharing the root cause

## Run metrics

- Phases: ingest 114982.69 ms, map 15.61 ms, scan 4.92 ms, triage 6167.84 ms, exploit 24192.96 ms
- Mapper: 3 routes, 2 handlers, 0 hops, 361 nodes, 0 loop iterations, 38 transfer ops
- Model: 4 calls (0 retries), 9138 tokens


## Stack

Detected Express (JavaScript): fully supported
