# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express

Scanned 1 files; 1 candidate paths; 1 scored by Nexus Auto.

## SQL injection on `POST /login`: proven and fixed

The audit found and fixed a SQL injection in POST /login at server.js:22.

- **Where:** `server.js:22` (db.prepare)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.

### What was wrong

The login route used user input from req.body in a database query via db.prepare without parameterization, so crafted input could change the SQL and bypass login.

### How it was proven

A POST /login request with username "' OR 1=1 --" and password "x" returned 200 and listed users alice and admin, including admin's role, showing the injected query worked.

Proof: **marker** (the response contained `admin`, text that is not in the request), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"username": "' OR 1=1 --", "password": "x"}
```

Response to step 1 (HTTP 200):

```
{"ok":true,"users":[{"id":1,"username":"alice","role":"user"},{"id":2,"username":"admin","role":"admin"}]}
```

### What changed

The string-interpolated SQL was replaced with a parameterized query, binding input as values. The same attack then returned 401 invalid credentials; normal login still worked.

```diff
--- a/server.js
+++ b/server.js
@@ -17,9 +17,9 @@
 
 app.post('/login', (req, res) => {
   const { username, password } = req.body;
-  const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;
+  const sql = 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';
   try {
-    const rows = db.prepare(sql).all();
+    const rows = db.prepare(sql).all(username, password);
     if (rows.length === 0) return res.status(401).json({ error: 'invalid credentials' });
     return res.json({ ok: true, users: rows });
   } catch (e) {
```

- **Same attack after the fix:** HTTP 401, marker gone.
- **Normal use after the fix:** `POST /login {"username": "alice", "password": "correct-horse"}` → HTTP 200, "{"ok":true,"users":[{"id":1,"username":"alice","role":"user"}]}"
