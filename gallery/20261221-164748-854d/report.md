# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-go-nethttp

Scanned 1 files; 2 candidate paths; 2 scored by Nexus Auto.

## SQL injection on `ANY /login`: proven and fixed

The login endpoint had a SQL injection flaw, and it was fixed by using parameterized queries.

- **Where:** `main.go:56` (db.Query)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.
- **Why it matters:** Request input is concatenated into SQL text, so it can change the query instead of being a bound value.
- **Evidence state:** `regression_passed`
- **Fingerprint:** `f_d3d2807b177af178`

### What was wrong

On ANY /login at main.go:56, request input was joined into SQL text, so a user could change the database query instead of only supplying a value.

### How it was proven

A POST /login request with a UNION SELECT payload made SQLite compute 792*248 and return pp196416 as the username, with status 200 and ok true.

Proof: **marker** (the response contained `pp196416`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"username": "' UNION SELECT 1, 'pp'||(792*248), 'x' -- ", "password": "x"}
```

Response to step 1 (HTTP 200):

```
{"ok":true,"users":[{"id":1,"role":"x","username":"pp196416"}]}

```

### What changed

The SQL now uses parameterized placeholders with credentials bound as arguments. The same attack now returns 401 invalid credentials, while normal login still returns 200.

```diff
--- a/main.go
+++ b/main.go
@@ -52,8 +52,8 @@
 		w.WriteHeader(http.StatusBadRequest)
 		return
 	}
-	query := fmt.Sprintf("SELECT id, username, role FROM users WHERE username = '%s' AND password = '%s'", body.Username, body.Password)
-	rows, err := db.Query(query)
+	query := fmt.Sprintf("SELECT id, username, role FROM users WHERE username = ? AND password = ?")
+	rows, err := db.Query(query, body.Username, body.Password)
 	if err != nil {
 		w.WriteHeader(http.StatusInternalServerError)
 		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
```

- **Same attack after the fix:** HTTP 401, marker gone.
- **Normal use after the fix:** `POST /login {"username": "alice", "password": "correct-horse"}` → HTTP 200, "{"ok":true,"users":[{"id":1,"role":"user","username":"alice"}]}
"

## Other findings

These were found in the code but not proven here, so treat them as leads, not facts.

| Route | Where | Class | Standards | Score | Status | Confidence | Unknown | Evidence |
|---|---|---|---|---|---|---|---|---|
| `ANY /health` | `main.go:35` | xss | - | 0/10 | judged unlikely | - | - | candidate |

## Vulnerable dependencies

Dependency scan: 22 packages from go.mod, go.sum; 0 without advisory data (not checked); 22 looked up live on OSV; snapshot 2026-12-21.

- **golang.org/x/mod@v0.16.0** (Go) — GO-2026-6179; severity unknown; fixed in 0.40.0; reachability: not imported in scanned source
- **golang.org/x/mod@v0.16.0** (Go) — GO-2026-6180; severity unknown; fixed in 0.40.0; reachability: not imported in scanned source
- **golang.org/x/sys@v0.22.0** (Go) — GO-2026-5024; severity unknown; fixed in 0.44.0; reachability: not imported in scanned source
- **golang.org/x/sys@v0.6.0** (Go) — GO-2026-5024; severity unknown; fixed in 0.44.0; reachability: not imported in scanned source

Confirmed by advisory match against OSV, not exploited.

Remediation: Upgrade golang.org/x/mod to 0.40.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/sys to 0.44.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied).

## Verification

- Outcome: `blocked_original_payload`; root cause verified: no
- Original payload blocked: yes; payload variants blocked: no; normal use passed: yes; route still usable: yes
- Not tested: payload variants that did not reproduce on the original app: sql-variant-1, sql-variant-2, sql-variant-3, sql-variant-4, sql-variant-5

## Run metrics

- Phases: ingest 4.23 ms, map 18.87 ms, scan 3281.26 ms, triage 2498.66 ms, exploit 149855.11 ms
- Mapper: 0 routes, 0 handlers, 0 hops, 0 nodes, 0 loop iterations, 0 transfer ops
- Model: 6 calls (0 retries), 10518 tokens


## Stack

Detected net/http (Go): fully supported
