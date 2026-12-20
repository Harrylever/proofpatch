# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-laravel

Scanned 6 files; 2 candidate paths; 2 scored by Nexus Auto.

## OS command injection on `POST /api/ping`: proven and fixed

The audit found an OS command injection in POST /api/ping at app/Http/Controllers/UserController.php:24, where request input was passed to shell_exec, and the fix was verified.

- **Where:** `app/Http/Controllers/UserController.php:24` (shell_exec)
- **Standards:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html) Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') · [ASVS v5.0.0-1.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** The application protects against OS command injection and operating system calls use parameterized OS queries or use contextual command line output encoding.
- **Why it matters:** Request input becomes part of an operating-system command, so shell metacharacters can run other commands.
- **Evidence state:** `fix_verified`

### What was wrong

Request input from POST /api/ping became part of an operating-system command passed to shell_exec. Shell metacharacters could therefore run other commands. This is OS command injection (CWE-78).

### How it was proven

A POST to /api/ping with host set to $(echo $((426*401))) returned 170826 in the response. That showed the shell computed the expression, proving command substitution worked.

Proof: **marker** (the response contained `170826`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
POST /api/ping {"host": "$(echo $((426*401)))"}
```

Response to step 1 (HTTP 200):

```
{"output":"pinging 170826\n"}
```

### What changed

The host value is now wrapped in escapeshellarg(), so the shell treats it as one literal argument. The same test returned the text unchanged, and normal hostnames still worked.

```diff
--- a/app/Http/Controllers/UserController.php
+++ b/app/Http/Controllers/UserController.php
@@ -21,7 +21,7 @@
     public function ping(Request $request)
     {
         $host = $request->input('host', 'localhost');
-        $output = shell_exec('echo pinging ' . $host);
+        $output = shell_exec('echo pinging ' . escapeshellarg($host));
 
         return response()->json(['output' => $output]);
     }
```

- **Same attack after the fix:** HTTP 200, marker gone.
- **Normal use after the fix:** `POST /api/ping {"host": "example.com"}` → HTTP 200, "{"output":"pinging example.com\n"}"

## Other findings

These were found in the code but not proven here, so treat them as leads, not facts.

| Route | Where | Class | Standards | Score | Status | Confidence | Unknown | Evidence |
|---|---|---|---|---|---|---|---|---|
| `GET /api/users/search` | `app/Http/Controllers/UserController.php:15` | SQL injection | CWE-89, ASVS v5.0.0-1.2.4 | 9/10 | found, not yet proven | - | - | candidate |

## Verification

- Outcome: `root_cause_verified`; root cause verified: yes
- Original payload blocked: yes; payload variants blocked: yes; normal use passed: yes; route still usable: yes
- Not tested: nothing (all listed checks ran)

## Run metrics

- Phases: ingest 1.94 ms, map 19.99 ms, triage 1795.9 ms, exploit 27001.14 ms
- Mapper: 0 routes, 0 handlers, 0 hops, 0 nodes, 0 loop iterations, 0 transfer ops
- Model: 5 calls (0 retries), 6238 tokens


## Stack

Detected Laravel (PHP): fully supported
