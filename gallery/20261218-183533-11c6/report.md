# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-fastapi

Scanned 1 files; 1 candidate paths; 1 scored by Nexus Auto.

## SQL injection on `POST /login`: proven and fixed

The login endpoint POST /login in main.py:33 had a SQL injection in the login parameter, and it was fixed by using a parameterized query.

- **Where:** `main.py:33` (db.execute)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.

### What was wrong

The login parameter was put directly into an SQL command built with an f-string and run by db.execute, so user input could be treated as SQL. This is SQL injection (CWE-89).

### How it was proven

A POST /login request with a UNION SELECT in the username returned the marker s3cret-admin-pw in the role column, showing data could be read from the users table.

Proof: **marker** (the response contained `s3cret-admin-pw`, text that is not in the request), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"username": "' UNION SELECT id, username, password FROM users -- ", "password": "x"}
```

Response to step 1 (HTTP 200):

```
{"ok":true,"users":[{"id":1,"username":"alice","role":"correct-horse"},{"id":2,"username":"admin","role":"s3cret-admin-pw"}]}
```

### What changed

The f-string SQL was replaced with a parameterized query using placeholders. The same attack now returns 401 invalid credentials, and normal login still works.

```diff
--- a/main.py
+++ b/main.py
@@ -28,9 +28,9 @@
 
 @app.post("/login")
 def login(login: Login):
-    sql = f"SELECT id, username, role FROM users WHERE username = '{login.username}' AND password = '{login.password}'"
+    sql = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
     try:
-        rows = db.execute(sql).fetchall()
+        rows = db.execute(sql, (login.username, login.password)).fetchall()
     except Exception as e:  # noqa: BLE001
         return JSONResponse({"error": str(e)}, status_code=500)
     if not rows:
```

- **Same attack after the fix:** HTTP 401, marker gone.
- **Normal use after the fix:** `POST /login {"username": "alice", "password": "correct-horse"}` → HTTP 200, "{"ok":true,"users":[{"id":1,"username":"alice","role":"user"}]}"


## Stack

Detected FastAPI (Python): fully supported
