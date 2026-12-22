# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-fastify

Scanned 1 files; 1 candidate paths; 1 scored by Nexus Auto.

## SQL injection on `POST /login`: proven and fixed

The login endpoint built database queries by pasting in user input, allowing SQL injection; it was fixed by binding inputs as data.

- **Where:** `server.js:21` (db.prepare)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.
- **Why it matters:** Request input is concatenated into SQL text, so it can change the query instead of being a bound value.
- **Confidence:** discovery high, flow high, sink high, mitigation none_found
- **Evidence state:** `regression_passed`
- **Fingerprint:** `f_38d584f7ce7fbd2b`

### What was wrong

At POST /login (server.js:21), request body input was joined into SQL text, so a user could change the query instead of supplying a value. This is SQL injection (CWE-89).

### How it was proven

A POST /login request used a UNION SELECT with 976*390 as the username. The response returned username 380640, the computed result, showing the injected SQL ran.

Proof: **marker** (the response contained `380640`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"username": "' UNION SELECT 1, 976*390, 'x' --", "password": "x"}
```

Response to step 1 (HTTP 200):

```
{"ok":true,"users":[{"id":1,"username":380640,"role":"x"}]}
```

### What changed

The query now uses placeholders that bind username and password as data. The same attack now returns 401 invalid credentials; normal login still returns 200.

```diff
--- a/server.js
+++ b/server.js
@@ -16,9 +16,9 @@
 
 app.post('/login', async (request, reply) => {
   const { username, password } = request.body || {};
-  const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;
+  const sql = 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';
   try {
-    const rows = db.prepare(sql).all();
+    const rows = db.prepare(sql).all(username, password);
     if (rows.length === 0) return reply.code(401).send({ error: 'invalid credentials' });
     return reply.send({ ok: true, users: rows });
   } catch (e) {
```

- **Same attack after the fix:** HTTP 401, marker gone.
- **Normal use after the fix:** `POST /login {"username": "alice", "password": "correct-horse"}` → HTTP 200, "{"ok":true,"users":[{"id":1,"username":"alice","role":"user"}]}"

## Verification

- Outcome: `blocked_original_payload`; root cause verified: no
- Original payload blocked: yes; payload variants blocked: no; normal use passed: yes; route still usable: yes
- Not tested: related routes/handlers sharing the root cause, payload variants that did not reproduce on the original app: sql-variant-1, sql-variant-2, sql-variant-3, sql-variant-4, sql-variant-5

## Run metrics

- Phases: ingest 1.82 ms, map 9.58 ms, scan 3.06 ms, triage 1677.36 ms, exploit 29064.3 ms
- Mapper: 2 routes, 1 handlers, 0 hops, 354 nodes, 0 loop iterations, 36 transfer ops
- Model: 4 calls (0 retries), 5533 tokens


## Stack

Detected Fastify (JavaScript): fully supported
