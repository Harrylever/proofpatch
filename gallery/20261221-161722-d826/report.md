# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-sveltekit

Scanned 3 files; 1 candidate paths; 1 scored by Nexus Auto.

## OS command injection on `GET /api/ping`: proven and fixed

The audit found that GET /api/ping in src/routes/api/ping/+server.ts:8 let request input become part of an operating-system command, and the fix has been verified.

- **Where:** `src/routes/api/ping/+server.ts:8` (exec)
- **Standards:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html) Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') · [ASVS v5.0.0-1.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** The application protects against OS command injection and operating system calls use parameterized OS queries or use contextual command line output encoding.
- **Why it matters:** Request input becomes part of an operating-system command, so shell metacharacters can run other commands.
- **Confidence:** discovery high, flow high, sink high, mitigation none_found
- **Evidence state:** `fix_verified`
- **Fingerprint:** `f_cb5be946ac7457eb`

### What was wrong

The host value from the request was placed into a shell command run by exec. Because shell characters were not neutralized, an attacker could append extra commands. This is OS command injection: request input can run operating-system commands.

### How it was proven

A request to GET /api/ping?host=localhost%3Becho%20pp%24%28%28156*875%29%29 returned status 200 with output containing pinging localhost and pp136500. The marker pp136500 is the result of 156*875, showing the appended command ran.

Proof: **marker** (the response contained `pp136500`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
GET /api/ping?host=localhost%3Becho%20pp%24%28%28156*875%29%29
```

Response to step 1 (HTTP 200):

```
{"output":"pinging localhost\npp136500\n"}
```

### What changed

The shell exec call was replaced with execFile('echo', [...]) so host is passed as an argument, not interpreted by a shell. The same request now returns the text literally, and normal use still returns pinging localhost.

```diff
--- a/src/routes/api/ping/+server.ts
+++ b/src/routes/api/ping/+server.ts
@@ -1,11 +1,11 @@
 // DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
-import { exec } from 'child_process';
+import { execFile } from 'child_process';
 
 // `?host=` is interpolated into a shell command.
 export async function GET(event) {
   const host = event.url.searchParams.get('host') ?? 'localhost';
   const output = await new Promise<string>((resolve) => {
-    exec(`echo pinging ${host}`, (err, stdout) => resolve(String(stdout || err)));
+    execFile('echo', ['pinging', host], (err, stdout) => resolve(String(stdout || err)));
   });
   return new Response(JSON.stringify({ output }), { headers: { 'content-type': 'application/json' } });
 }
```

- **Same attack after the fix:** HTTP 200, marker gone.
- **Normal use after the fix:** `GET /api/ping?host=localhost` → HTTP 200, "{"output":"pinging localhost\n"}"

## Verification

- Outcome: `root_cause_verified`; root cause verified: yes
- Original payload blocked: yes; payload variants blocked: yes; normal use passed: yes; route still usable: yes
- Not tested: related routes/handlers sharing the root cause, payload variants that did not reproduce on the original app: shell-variant-4

## Run metrics

- Phases: ingest 2.31 ms, map 6.28 ms, scan 2.46 ms, triage 1650.49 ms, exploit 111153.98 ms
- Mapper: 1 routes, 1 handlers, 0 hops, 255 nodes, 0 loop iterations, 27 transfer ops
- Model: 4 calls (0 retries), 4605 tokens


## Stack

Detected SvelteKit (JavaScript): fully supported
