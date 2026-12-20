# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-next

Scanned 6 files; 3 candidate paths; 3 scored by Nexus Auto.

## OS command injection on `GET /api/ping`: proven and fixed

The audit found and fixed an OS command injection in GET /api/ping at app/api/ping/route.ts:9.

- **Where:** `app/api/ping/route.ts:9` (exec)
- **Standards:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html) Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') · [ASVS v5.0.0-1.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** The application protects against OS command injection and operating system calls use parameterized OS queries or use contextual command line output encoding.
- **Why it matters:** Request input becomes part of an operating-system command, so shell metacharacters can run other commands.
- **Confidence:** discovery high, flow high, sink high, mitigation none_found
- **Evidence state:** `fix_verified`
- **Fingerprint:** `f_4ac663804b5e7dcc`

### What was wrong

The host query parameter was read from the request and placed into an operating-system command run with exec, so shell characters could run other commands.

### How it was proven

A request to GET /api/ping with an encoded semicolon and echo arithmetic returned the marker pp82278 in the response, showing command execution succeeded.

Proof: **marker** (the response contained `pp82278`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
GET /api/ping?host=%3B%20echo%20pp%24%28%28653*126%29%29%3B%20%23
```

Response to step 1 (HTTP 200):

```
{"output":"pinging\npp82278\n"}
```

### What changed

The shell exec call was replaced with execFile('echo', [...]) so host is passed as an argument and not interpreted by a shell; normal pings still echo the host. The exploit now returns literal text.

```diff
--- a/app/api/ping/route.ts
+++ b/app/api/ping/route.ts
@@ -1,12 +1,12 @@
 // DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
-import { exec } from 'child_process';
+import { execFile } from 'child_process';
 import { NextRequest, NextResponse } from 'next/server';
 
 // App Router route handler: `?host=` is interpolated into a shell command.
 export async function GET(request: NextRequest) {
   const host = request.nextUrl.searchParams.get('host') ?? 'localhost';
   return new Promise<NextResponse>((resolve) => {
-    exec(`echo pinging ${host}`, (err, stdout) => {
+    execFile('echo', ['pinging', host], (err, stdout) => {
       resolve(NextResponse.json({ output: String(stdout || err) }));
     });
   });
```

- **Same attack after the fix:** HTTP 200, marker gone.
- **Normal use after the fix:** `GET /api/ping?host=localhost` → HTTP 200, "{"output":"pinging localhost\n"}"

## Other findings

These were found in the code but not proven here, so treat them as leads, not facts.

| Route | Where | Class | Standards | Score | Status | Confidence | Unknown | Evidence |
|---|---|---|---|---|---|---|---|---|
| `POST app/actions.ts#runCommand` | `app/actions.ts:10` | OS command injection | CWE-78, ASVS v5.0.0-1.2.5 | 9/10 | found, not yet proven | discovery high, flow high, sink high, mitigation none_found | - | strong_candidate |
| `POST /api/run` | `pages/api/run.ts:9` | OS command injection | CWE-78, ASVS v5.0.0-1.2.5 | 9/10 | found, not yet proven | discovery high, flow high, sink high, mitigation none_found | - | strong_candidate |

## Verification

- Outcome: `root_cause_verified`; root cause verified: yes
- Original payload blocked: yes; payload variants blocked: yes; normal use passed: yes; route still usable: yes
- Not tested: related routes/handlers sharing the root cause, payload variants that did not reproduce on the original app: shell-variant-4

## Run metrics

- Phases: ingest 1.68 ms, map 17.73 ms, triage 4961.43 ms, exploit 52213.83 ms
- Mapper: 3 routes, 3 handlers, 0 hops, 687 nodes, 0 loop iterations, 63 transfer ops
- Model: 6 calls (0 retries), 6330 tokens


## Stack

Detected Next.js (TypeScript): fully supported
