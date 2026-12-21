# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-hono

Scanned 1 files; 1 candidate paths; 1 scored by Nexus Auto.

## SQL injection on `POST /login`: proven and fixed

The login endpoint had a SQL injection flaw, it was confirmed with a test request, and the query is now fixed to use bound values.

- **Where:** `server.js:22` (db.prepare)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.
- **Why it matters:** Request input is concatenated into SQL text, so it can change the query instead of being a bound value.
- **Confidence:** discovery high, flow high, sink high, mitigation none_found
- **Evidence state:** `regression_passed`
- **Fingerprint:** `f_574f105f9c873b25`

### What was wrong

At POST /login in server.js:22, request input was joined directly into SQL text, so a user could change the database query instead of just supplying a value.

### How it was proven

A test login request used a UNION injection; the response returned username pp789828, the result of 793*996, showing the database ran the changed query.

Proof: **marker** (the response contained `pp789828`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"username": "' UNION SELECT 1, 'pp' || (793*996), 'x' --", "password": "x"}
```

Response to step 1 (HTTP 200):

```
{"ok":true,"users":[{"id":1,"username":"pp789828","role":"x"}]}
```

### What changed

The login query now uses placeholders and binds username and password. The same attack request now returns 401 invalid credentials, while normal login still returns 200.

```diff
--- a/server.js
+++ b/server.js
@@ -17,9 +17,9 @@
 
 app.post('/login', async (c) => {
   const { username, password } = await c.req.json();
-  const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;
+  const sql = 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';
   try {
-    const rows = db.prepare(sql).all();
+    const rows = db.prepare(sql).all(username, password);
     if (rows.length === 0) return c.json({ error: 'invalid credentials' }, 401);
     return c.json({ ok: true, users: rows });
   } catch (e) {
```

- **Same attack after the fix:** HTTP 401, marker gone.
- **Normal use after the fix:** `POST /login {"username": "alice", "password": "correct-horse"}` → HTTP 200, "{"ok":true,"users":[{"id":1,"username":"alice","role":"user"}]}"

## Verification

- Outcome: `blocked_original_payload`; root cause verified: no
- Original payload blocked: yes; payload variants blocked: no; normal use passed: yes; route still usable: yes
- Not tested: related routes/handlers sharing the root cause, payload variants that did not reproduce on the original app: sql-variant-1, sql-variant-2, sql-variant-3, sql-variant-4, sql-variant-5

## Run metrics

- Phases: ingest 1.67 ms, map 7.88 ms, scan 2.59 ms, triage 1519.3 ms, exploit 25189.97 ms
- Mapper: 2 routes, 1 handlers, 0 hops, 356 nodes, 0 loop iterations, 33 transfer ops
- Model: 4 calls (0 retries), 6526 tokens


## Stack

Detected Hono (JavaScript): fully supported
