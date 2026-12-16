# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-nest

Scanned 9 files; 2 candidate paths; 2 scored by Nexus Auto.

## SQL injection on `POST /login`: proven and fixed

The login endpoint POST /login had a SQL injection in src/users/users.repository.ts:7, and it was fixed by using parameterized placeholders.

- **Where:** `src/users/users.repository.ts:7` (db.prepare, through this.users.login -> this.repo.findByCredentials)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.

### What was wrong

The POST /login route passed the request body into a database query at src/users/users.repository.ts:7 through db.prepare, allowing SQL injection (CWE-89).

### How it was proven

One request to POST /login with username "' OR role != 'user' --" and password "x" returned status 201 with the admin user row, showing the password check was bypassed.

Proof: **marker** (the response contained `admin`, text that is not in the request), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"username": "' OR role != 'user' --", "password": "x"}
```

Response to step 1 (HTTP 201):

```
{"ok":true,"users":[{"id":2,"username":"admin","role":"admin"}]}
```

### What changed

The login query now uses parameterized placeholders, so username and password are bound as data. The same attack now returns "invalid credentials", and normal login for alice still works.

```diff
--- a/src/users/users.repository.ts
+++ b/src/users/users.repository.ts
@@ -3,8 +3,8 @@
 
 export class UsersRepository implements IUsersRepository {
   findByCredentials(username: string, password: string) {
-    const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;
-    return db.prepare(sql).all();
+    const sql = 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';
+    return db.prepare(sql).all(username, password);
   }
 
   findById(id: string) {
```

- **Same attack after the fix:** HTTP 201, marker gone.
- **Normal use after the fix:** `POST /login {"username": "alice", "password": "correct-horse"}` → HTTP 201, "{"ok":true,"users":[{"id":1,"username":"alice","role":"user"}]}"

## Other findings

These were found in the code but not proven here, so treat them as leads, not facts.

| Route | Where | Class | Standards | Score | Status |
|---|---|---|---|---|---|
| `GET /users/:id` | `src/users/users.repository.ts:12` | SQL injection | CWE-89, ASVS v5.0.0-1.2.4 | 9/10 | found, not yet proven |
