# proofpatch report: https://github.com/OWASP/NodeGoat

Scanned 50 files; 13 candidate paths; 11 scored by Nexus Auto.

## Server-side code injection (eval) on `POST /contributions`: proven and fixed

The audit found that POST /contributions passed user input to eval, allowing server-side code injection, and the issue was fixed by parsing the inputs as integers.

- **Where:** `app/routes/contributions.js:32,33,34` (eval)
- **Standards:** [CWE-95](https://cwe.mitre.org/data/definitions/95.html) Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') · [ASVS v5.0.0-1.3.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** The application avoids the use of eval() or other dynamic code execution features. Where there is no alternative, any user input being included must be sanitized before being executed.

### What was wrong

The POST /contributions route used eval on req.body.preTax, req.body.afterTax, and req.body.roth. This let user input run as server-side JavaScript, a code injection risk (CWE-95).

### How it was proven

After logging in as user1, a POST to /contributions with preTax set to res.end('pp' + (7*191)) returned pp1337 with status 200, showing the input was executed.

Proof: **marker** (the response contained `pp1337`, text that is not in the request), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"userName": "user1", "password": "User1_123"}
POST /contributions {"preTax": "res.end('pp' + (7*191))", "afterTax": "0", "roth": "0"}
```

Response to step 2 (HTTP 200):

```
pp1337
```

### What changed

eval() was replaced with parseInt() so contribution inputs are parsed as integers. The exploit no longer returned the marker, and normal numeric updates still succeeded.

```diff
--- a/app/routes/contributions.js
+++ b/app/routes/contributions.js
@@ -28,10 +28,9 @@
     this.handleContributionsUpdate = (req, res, next) => {
 
         /*jslint evil: true */
-        // Insecure use of eval() to parse inputs
-        const preTax = eval(req.body.preTax);
-        const afterTax = eval(req.body.afterTax);
-        const roth = eval(req.body.roth);
+        const preTax = parseInt(req.body.preTax);
+        const afterTax = parseInt(req.body.afterTax);
+        const roth = parseInt(req.body.roth);
 
         /*
         //Fix for A1 -1 SSJS Injection attacks - uses alternate method to eval
```

- **Same attack after the fix:** HTTP 200, marker gone.
- **Normal use after the fix:** `POST /contributions {"preTax": "10", "afterTax": "5", "roth": "5"}` → HTTP 200, "× Contributions updated successfully."

## Other findings

These were found in the code but not proven here, so treat them as leads, not facts.

| Route | Where | Class | Standards | Score | Status |
|---|---|---|---|---|---|
| `GET /allocations/:userId` | `app/data/allocations-dao.js:78` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 9/10 | found, not yet proven |
| `GET /allocations/:userId` | `app/data/allocations-dao.js:86` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 9/10 | found, not yet proven |
| `POST /login` | `app/data/user-dao.js:91` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 8/10 | found, not yet proven |
| `POST /signup` | `app/data/user-dao.js:104` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 8/10 | found, not yet proven |
| `POST /memos` | `app/data/memos-dao.js:23` | NoSQL injection | CWE-943, ASVS v5.0.0-1.2.4 | 8/10 | found, not yet proven |
| `POST /signup` | `app/data/user-dao.js:45` | nosql | - | 2/10 | judged unlikely |
| `POST /profile` | `app/data/profile-dao.js:78` | nosql | - | 2/10 | judged unlikely |
| `POST /contributions` | `app/data/contributions-dao.js:28` | nosql | - | 2/10 | judged unlikely |
| `POST /benefits` | `app/data/benefits-dao.js:24` | nosql | - | 2/10 | judged unlikely |
| `POST /benefits` | `app/data/benefits-dao.js:16` | nosql | - | 0/10 | judged unlikely |
