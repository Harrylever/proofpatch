# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-django

Scanned 8 files; 2 candidate paths; 2 scored by Nexus Auto.

## SQL injection on `ANY /api/users/search/`: proven and fixed

A security review found that the user search endpoint built its database query from request input, allowing SQL injection, and the query was changed to use a safe placeholder.

- **Where:** `users/views.py:15` (cursor.execute)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.
- **Why it matters:** Request input is concatenated into SQL text, so it can change the query instead of being a bound value.
- **Confidence:** discovery high, flow high, sink medium, mitigation none_found
- **Evidence state:** `regression_passed`
- **Fingerprint:** `f_d2f6700e18f8b1eb`

### What was wrong

The user search endpoint at ANY /api/users/search/ (users/views.py:15) put request input directly into SQL text. Because the input was joined into the query instead of passed as a separate value, a caller could change the database query. This is SQL injection (CWE-89).

### How it was proven

A test request to the search endpoint returned a server-computed marker, pp43927, in the response. The marker came from the database expression 109*403, showing the added SQL ran. The response was HTTP 200 with users [[1, "pp43927", "x"]].

Proof: **marker** (the response contained `pp43927`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
GET /api/users/search/?username=%27%20UNION%20SELECT%201%2C%20%27pp%27%7C%7C(109*403)%2C%20%27x%27--%20
```

Response to step 1 (HTTP 200):

```
{"users": [[1, "pp43927", "x"]]}
```

### What changed

The query now uses a placeholder and a separate argument list instead of joining input into SQL text. The same test request after the fix returned an empty user list, and normal search still worked.

```diff
--- a/users/views.py
+++ b/users/views.py
@@ -12,7 +12,7 @@
     """GET /api/users/search/?username=...: the parameter is concatenated into raw SQL."""
     username = request.GET.get("username", "")
     with connection.cursor() as cursor:
-        cursor.execute("SELECT id, username, role FROM users_user WHERE username = '" + username + "'")
+        cursor.execute("SELECT id, username, role FROM users_user WHERE username = %s", [username])
         rows = cursor.fetchall()
     return JsonResponse({"users": rows})
```

- **Same attack after the fix:** HTTP 200, marker gone.
- **Normal use after the fix:** `GET /api/users/search/?username=nonexistentuser123` → HTTP 200, "{"users": []}"

## Other findings

These were found in the code but not proven here, so treat them as leads, not facts.

| Route | Where | Class | Standards | Score | Status | Confidence | Unknown | Evidence |
|---|---|---|---|---|---|---|---|---|
| `ANY /api/ping/` | `users/views.py:29` | OS command injection | CWE-78, ASVS v5.0.0-1.2.5 | 9/10 | found, not yet proven | discovery high, flow high, sink high, mitigation none_found | - | strong_candidate |

## Verification

- Outcome: `blocked_original_payload`; root cause verified: no
- Original payload blocked: yes; payload variants blocked: no; normal use passed: yes; route still usable: yes
- Not tested: payload variants that did not reproduce on the original app: sql-variant-1, sql-variant-2, sql-variant-3, sql-variant-4, sql-variant-5

## Run metrics

- Phases: ingest 3.75 ms, map 55.55 ms, triage 2550.59 ms, exploit 36838.13 ms
- Mapper: 2 routes, 2 handlers, 0 hops, 695 nodes, 0 loop iterations, 50 transfer ops
- Model: 6 calls (1 retries), 21038 tokens


## Stack

Detected Django (Python): fully supported
