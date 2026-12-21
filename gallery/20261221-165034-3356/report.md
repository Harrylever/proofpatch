# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-go-gin

Scanned 1 files; 1 candidate paths; 1 scored by Nexus Auto.

## SQL injection on `POST /login`: proven and fixed

The login endpoint had a SQL injection flaw, it was proven with a test request, and it has been fixed.

- **Where:** `main.go:54` (db.Query)
- **Standards:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html) Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') · [ASVS v5.0.0-1.2.4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** Data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks.
- **Why it matters:** Request input is concatenated into SQL text, so it can change the query instead of being a bound value.
- **Evidence state:** `regression_passed`
- **Fingerprint:** `f_95772a0000604fc3`

### What was wrong

At POST /login (main.go:54), request input was joined directly into SQL text, so a user could change the database query instead of only supplying a value.

### How it was proven

A test login request used a UNION SELECT to make the database compute 952*460 and return it as the username. The response contained the marker pp437920, showing the input changed the query.

Proof: **marker** (the response contained `pp437920`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /login {"username": "' UNION SELECT 1, 'pp' || (952*460), 'x' -- ", "password": "x"}
```

Response to step 1 (HTTP 200):

```
{"ok":true,"users":[{"id":1,"role":"x","username":"pp437920"}]}
```

### What changed

The SQL was changed to use placeholders, so input is treated as data, not SQL. The same attack now returns 401 invalid credentials, and normal login still works.

```diff
--- a/main.go
+++ b/main.go
@@ -50,8 +50,8 @@
 		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
 		return
 	}
-	query := "SELECT id, username, role FROM users WHERE username = '" + in.Username + "' AND password = '" + in.Password + "'"
-	rows, err := db.Query(query)
+	query := "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
+	rows, err := db.Query(query, in.Username, in.Password)
 	if err != nil {
 		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
 		return
```

- **Same attack after the fix:** HTTP 401, marker gone.
- **Normal use after the fix:** `POST /login {"username": "alice", "password": "correct-horse"}` → HTTP 200, "{"ok":true,"users":[{"id":1,"role":"user","username":"alice"}]}"

## Vulnerable dependencies

Dependency scan: 67 packages from go.mod, go.sum; 0 without advisory data (not checked); 67 looked up live on OSV; snapshot 2026-12-21.

- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-x527-x647-q7gg; severity critical; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-5cgq-3rg8-m6cv; severity critical; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-89gr-r52h-f8rx; severity critical; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-f5wc-c3c7-36mc; severity critical; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-jppx-rxg9-jmrx; severity critical; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-rm3j-f69w-wqmq; severity critical; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-v778-237x-gjrc; severity critical; fixed in 0.31.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-vgwf-h737-ff37; severity critical; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-hcg3-q754-cr77; severity high; fixed in 0.35.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-q4h4-gmj2-qvw2; severity high; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-w879-237q-wc7r; severity high; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-qpw4-5x99-6vjp; severity medium; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GHSA-5cv4-jp36-h3mw; severity medium; fixed in 0.55.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-45gg-vh54-h5m9; severity medium; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-78mq-xcr3-xm33; severity medium; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-9m57-25v3-79x9; severity medium; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-f6x5-jh6r-wrfv; severity medium; fixed in 0.45.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GHSA-j5w8-q4qc-rx2x; severity medium; fixed in 0.45.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GHSA-qxp5-gwg8-xv66; severity medium; fixed in 0.36.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GHSA-vvgc-356p-c3xw; severity medium; fixed in 0.38.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2024-3321; severity unknown; fixed in 0.31.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2025-3487; severity unknown; fixed in 0.35.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2025-4116; severity unknown; fixed in 0.43.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2025-4134; severity unknown; fixed in 0.45.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2025-4135; severity unknown; fixed in 0.45.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5005; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5006; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5013; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5014; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5015; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5016; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5017; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5018; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5019; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5020; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5021; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5033; severity unknown; fixed in 0.52.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-5932; severity unknown; fixed in 0.58.1-0.20261009181718-2f1f834330b2; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-6303; severity unknown; fixed in 0.55.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-6354; severity unknown; fixed in 0.56.0; reachability: not imported in scanned source
- **golang.org/x/crypto@v0.23.0** (Go) — GO-2026-6355; severity unknown; fixed in 0.56.0; reachability: not imported in scanned source
- **golang.org/x/mod@v0.16.0** (Go) — GO-2026-6179; severity unknown; fixed in 0.40.0; reachability: not imported in scanned source
- **golang.org/x/mod@v0.16.0** (Go) — GO-2026-6180; severity unknown; fixed in 0.40.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2024-3333; severity unknown; fixed in 0.33.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2025-3503; severity unknown; fixed in 0.36.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2025-3595; severity unknown; fixed in 0.38.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-4440; severity unknown; fixed in 0.45.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-4441; severity unknown; fixed in 0.45.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-4918; severity unknown; fixed in 0.53.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-5025; severity unknown; fixed in 0.55.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-5026; severity unknown; fixed in 0.57.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-5027; severity unknown; fixed in 0.55.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-5028; severity unknown; fixed in 0.55.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-5029; severity unknown; fixed in 0.55.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-5030; severity unknown; fixed in 0.55.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-5942; severity unknown; fixed in 0.56.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-6603; severity unknown; fixed in 0.60.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-6610; severity unknown; fixed in 0.60.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-6611; severity unknown; fixed in 0.60.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-6612; severity unknown; fixed in 0.60.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-6617; severity unknown; fixed in 0.60.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-6860; severity unknown; fixed in 0.62.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-6866; severity unknown; fixed in 0.62.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-7051; severity unknown; fixed in 0.64.0; reachability: not imported in scanned source
- **golang.org/x/net@v0.25.0** (Go) — GO-2026-7052; severity unknown; fixed in 0.64.0; reachability: not imported in scanned source
- **golang.org/x/sys@v0.22.0** (Go) — GO-2026-5024; severity unknown; fixed in 0.44.0; reachability: not imported in scanned source
- **golang.org/x/sys@v0.5.0** (Go) — GO-2026-5024; severity unknown; fixed in 0.44.0; reachability: not imported in scanned source
- **golang.org/x/sys@v0.6.0** (Go) — GO-2026-5024; severity unknown; fixed in 0.44.0; reachability: not imported in scanned source
- **golang.org/x/text@v0.15.0** (Go) — GO-2026-5970; severity unknown; fixed in 0.39.0; reachability: not imported in scanned source
- **golang.org/x/text@v0.15.0** (Go) — GO-2026-6629; severity unknown; fixed in 0.41.0; reachability: not imported in scanned source
- **rsc.io/pdf@v0.1.1** (Go) — GO-2026-5781; severity unknown; fixed in none published; reachability: not imported in scanned source

Confirmed by advisory match against OSV, not exploited.

Remediation: Upgrade golang.org/x/crypto to 0.52.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/crypto to 0.31.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/crypto to 0.35.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.55.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/crypto to 0.45.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.36.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.38.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/crypto to 0.43.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/crypto to 0.58.1-0.20261009181718-2f1f834330b2, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/crypto to 0.55.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/crypto to 0.56.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/mod to 0.40.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.33.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.45.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.53.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.57.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.56.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.60.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.62.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/net to 0.64.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/sys to 0.44.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/text to 0.39.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). Upgrade golang.org/x/text to 0.41.0, the fixed version for the affected range (later versions may be affected by other ranges of this advisory; recommended; not applied). No fixed version published for rsc.io/pdf; review the advisory (recommended; not applied).

## Verification

- Outcome: `blocked_original_payload`; root cause verified: no
- Original payload blocked: yes; payload variants blocked: no; normal use passed: yes; route still usable: yes
- Not tested: related routes/handlers sharing the root cause, payload variants that did not reproduce on the original app: sql-variant-1, sql-variant-2, sql-variant-3, sql-variant-4, sql-variant-5

## Run metrics

- Phases: ingest 1.16 ms, map 11.74 ms, scan 8050.31 ms, triage 1567.0 ms, exploit 107493.9 ms
- Mapper: 0 routes, 0 handlers, 0 hops, 0 nodes, 0 loop iterations, 0 transfer ops
- Model: 4 calls (0 retries), 4984 tokens


## Stack

Detected Gin (Go): fully supported
