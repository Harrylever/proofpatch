# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-remix

Scanned 4 files; 1 candidate paths; 1 scored by Nexus Auto.

## OS command injection on `GET /api/ping`: proven and fixed

The audit found an OS command injection in GET /api/ping at app/routes/api.ping.ts:9, and the fix was verified.

- **Where:** `app/routes/api.ping.ts:9` (exec)
- **Standards:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html) Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') · [ASVS v5.0.0-1.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** The application protects against OS command injection and operating system calls use parameterized OS queries or use contextual command line output encoding.
- **Why it matters:** Request input becomes part of an operating-system command, so shell metacharacters can run other commands.
- **Confidence:** discovery high, flow high, sink high, mitigation none_found
- **Evidence state:** `fix_verified`
- **Fingerprint:** `f_d1b361e503a1a76f`

### What was wrong

The host value from the request was passed into an operating-system command through exec, so shell characters in the host parameter could run other commands.

### How it was proven

A request to GET /api/ping with a host value using command substitution made the shell compute 486*947 and return the marker pp460242 in the ping output.

Proof: **marker** (the response contained `pp460242`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
GET /api/ping?host=%24%28echo%20pp%24%28%28486%2A947%29%29%29
```

Response to step 1 (HTTP 200):

```
{"output":"pinging pp460242\n"}
```

### What changed

The shell-interpolated exec call was replaced with execFile and an argument array, so the host value is passed as a literal argument and not parsed by a shell.

```diff
--- a/app/routes/api.ping.ts
+++ b/app/routes/api.ping.ts
@@ -1,12 +1,12 @@
 // DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
-import { exec } from 'child_process';
+import { execFile } from 'child_process';
 
 // `?host=` is interpolated into a shell command.
 export async function loader({ request }: { request: Request }) {
   const url = new URL(request.url);
   const host = url.searchParams.get('host') ?? 'localhost';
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

- Phases: ingest 2.03 ms, map 7.83 ms, scan 3.58 ms, triage 1523.88 ms, exploit 265213.66 ms
- Mapper: 1 routes, 1 handlers, 0 hops, 376 nodes, 0 loop iterations, 30 transfer ops
- Model: 4 calls (0 retries), 4611 tokens


## Stack

Detected Remix (TypeScript): fully supported
