# proofpatch report: https://github.com/OWASP/NodeGoat

Scanned 33 files; 15 candidate paths; 13 scored by Nexus Auto.

## Server-side code injection (eval) on `POST /contributions`: proven and fixed

The audit found that POST /contributions passed three user-supplied values into eval, which runs text as code, and the fix replaced eval with parseInt(..., 10).

- **Where:** `app/routes/contributions.js:32,33,34` (eval)
- **Standards:** [CWE-95](https://cwe.mitre.org/data/definitions/95.html) Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') · [ASVS v5.0.0-1.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** The application avoids the use of eval() or other dynamic code execution features. Where there is no alternative, any user input being included must be sanitized before being executed.

### What was wrong

In app/routes/contributions.js lines 32–34, the POST /contributions route passed req.body.preTax, req.body.afterTax and req.body.roth into eval. eval runs text as code, so user input could be executed on the server.

### How it was proven

After logging in as user1, a POST /contributions request set preTax to res.end('pp'+(7*191)). The response contained pp1337, showing the supplied text was run as code.

Proof: **marker** (the response contained `pp1337`, text that is not in the request), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"userName": "user1", "password": "User1_123"}
POST /contributions {"preTax": "res.end('pp'+(7*191))", "afterTax": "0", "roth": "0"}
```

Response to step 2 (HTTP 200):

```
pp1337
```

### What changed

eval was replaced with parseInt(..., 10) for the contribution inputs. Normal use still returned “Contributions updated successfully.”

```diff
--- a/app/routes/contributions.js
+++ b/app/routes/contributions.js
@@ -27,11 +27,9 @@
 
     this.handleContributionsUpdate = (req, res, next) => {
 
-        /*jslint evil: true */
-        // Insecure use of eval() to parse inputs
-        const preTax = eval(req.body.preTax);
-        const afterTax = eval(req.body.afterTax);
-        const roth = eval(req.body.roth);
+        const preTax = parseInt(req.body.preTax, 10);
+        const afterTax = parseInt(req.body.afterTax, 10);
+        const roth = parseInt(req.body.roth, 10);
 
         /*
         //Fix for A1 -1 SSJS Injection attacks - uses alternate method to eval
```

- **Same attack after the fix:** HTTP 200, marker gone.
- **Normal use after the fix:** `POST /contributions {"preTax": "10", "afterTax": "5", "roth": "5"}` → HTTP 200, "× Contributions updated successfully."

## Other findings

These were found in the code but not proven here, so treat them as leads, not facts.

| Route | Where | Class | Standards | Score | Status |
|---|---|---|---|---|---|
| `POST /login` | `app/data/user-dao.js:91` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 9/10 | found, not yet proven |
| `GET /allocations/:userId` | `app/data/allocations-dao.js:78` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 9/10 | found, not yet proven |
| `GET /allocations/:userId` | `app/data/allocations-dao.js:86` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 9/10 | found, not yet proven |
| `POST /signup` | `app/data/user-dao.js:104` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 8/10 | found, not yet proven |
| `POST /contributions` | `app/data/contributions-dao.js:28` | nosql | - | 2/10 | judged unlikely |
| `POST /signup` | `app/data/user-dao.js:45` | nosql | - | 1/10 | judged unlikely |
| `POST /profile` | `app/data/profile-dao.js:78` | nosql | - | 1/10 | judged unlikely |
| `POST /contributions` | `app/data/user-dao.js:98` | nosql | - | 1/10 | judged unlikely |
| `POST /benefits` | `app/data/benefits-dao.js:24` | nosql | - | 1/10 | judged unlikely |
| `GET /allocations/:userId` | `app/data/user-dao.js:98` | nosql | - | 1/10 | judged unlikely |
| `POST /memos` | `app/data/memos-dao.js:23` | nosql | - | 1/10 | judged unlikely |
| `POST /benefits` | `app/data/benefits-dao.js:16` | nosql | - | 0/10 | judged unlikely |


## Stack

Detected Express (JavaScript): fully supported


## Benchmark: OWASP NodeGoat

2 of 2 in-scope OWASP NodeGoat flaws proven in the sandbox (by marker; 2 of 2 found); 12 other documented flaws are outside what proofpatch maps.

| Documented flaw | Route | Result |
|---|---|---|
| Server-side JavaScript injection (eval) | `POST /contributions` | proven (marker) |
| NoSQL injection ($where) | `GET /allocations/:userId` | proven (marker) |

Outside what proofpatch maps:

- Log injection on login: a log write is not a risky call proofpatch maps
- Server-side request forgery on /research: SSRF sinks are not mapped yet
- Open redirect on /learn: redirect sinks are not mapped yet
- Stored XSS (profile, memos): XSS is a browser-side flaw; proofpatch proves server-side calls
- Insecure direct object reference on /allocations/:userId: an authorization flaw, not a risky call
- Missing function-level access control on /benefits: an authorization flaw, not a risky call
- Cross-site request forgery on /profile: a browser/session flaw, not a risky call
- Broken authentication and session management: session and password handling are not mapped
- Sensitive data exposure (plain-text SSN, no TLS): a storage/transport flaw
- Security misconfiguration (missing headers): a configuration flaw
- Using components with known vulnerabilities: a dependency flaw, not code paths
- Regular-expression denial of service on /profile: ReDoS is not mapped

Source: https://github.com/OWASP/NodeGoat (tutorial: app/views/tutorial)
