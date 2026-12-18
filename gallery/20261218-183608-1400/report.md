# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-flask

Scanned 1 files; 1 candidate paths; 1 scored by Nexus Auto.

## SQL injection on `POST /login`: proven and fixed

The audit found and fixed a SQL injection in the POST /login route at app.py:29.

- **Where:** `app.py:29` (db.execute)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.

### What was wrong

The login route at app.py:29 built a database query by inserting the username from request.get_json directly into SQL, allowing SQL injection.

### How it was proven

One POST /login request with username "' OR 1=1 --" returned status 200 and all users, including the admin role value "admin", which was not in the request.

Proof: **marker** (the response contained `admin`, text that is not in the request), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"username": "' OR 1=1 --", "password": "x"}
```

Response to step 1 (HTTP 200):

```
{"ok":true,"users":[{"id":1,"role":"user","username":"alice"},{"id":2,"role":"admin","username":"admin"}]}

```

### What changed

The query now uses ? placeholders so user input is not inserted into SQL. The same injection attempt returns 401, and normal login still returns 200.

```diff
--- a/app.py
+++ b/app.py
@@ -24,9 +24,9 @@
     data = request.get_json()
     username = data.get("username")
     password = data.get("password")
-    sql = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"
+    sql = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
     try:
-        rows = db.execute(sql).fetchall()
+        rows = db.execute(sql, (username, password)).fetchall()
     except Exception as e:  # noqa: BLE001
         return jsonify({"error": str(e)}), 500
     if not rows:
```

- **Same attack after the fix:** HTTP 401, marker gone.
- **Normal use after the fix:** `POST /login {"username": "alice", "password": "correct-horse"}` → HTTP 200, "{"ok":true,"users":[{"id":1,"role":"user","username":"alice"}]}
"


## Stack

Detected Flask (Python): fully supported
