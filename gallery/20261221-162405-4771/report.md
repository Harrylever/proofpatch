# proofpatch report: https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-nuxt

Scanned 2 files; 1 candidate paths; 1 scored by Nexus Auto.

## OS command injection on `GET /api/ping`: proven and fixed

The audit found and fixed an OS command injection in GET /api/ping at server/api/ping.get.ts:8, where the host query value was passed into a shell command.

- **Where:** `server/api/ping.get.ts:8` (exec)
- **Standards:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html) Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection') · [ASVS v5.0.0-1.2.5](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- **ASVS requirement:** The application protects against OS command injection and operating system calls use parameterized OS queries or use contextual command line output encoding.
- **Why it matters:** Request input becomes part of an operating-system command, so shell metacharacters can run other commands.
- **Confidence:** discovery high, flow high, sink high, mitigation none_found
- **Evidence state:** `fix_verified`
- **Fingerprint:** `f_cbff0c5d0122f1c9`

### What was wrong

The host value from the request was put into an operating-system command run through exec, so special characters could make the shell run other commands. This is OS command injection (CWE-78).

### How it was proven

A request to GET /api/ping with a host value using command substitution made the shell compute 787*735. The response contained the marker pp578445, showing the injected command ran.

Proof: **marker** (the response contained `pp578445`, text that is not in the request; nonce-bound: nonce), after 1 attempt(s), in a sandbox with no internet access.

```http
GET /api/ping?host=%24%28echo%20pp%24%28%28787*735%29%29%29
```

Response to step 1 (HTTP 200):

```
{"output":"pinging pp578445\n"}
```

### What changed

The shell exec call was replaced with execFile, which passes host as a separate argument. The same injected input now returns as plain text, and normal use with host=localhost still works.

```diff
--- a/server/api/ping.get.ts
+++ b/server/api/ping.get.ts
@@ -1,11 +1,11 @@
 // DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
-import { exec } from 'child_process';
+import { execFile } from 'child_process';
 
 // `?host=` is interpolated into a shell command.
 export default defineEventHandler(async (event) => {
   const { host } = getQuery(event);
   const output = await new Promise<string>((resolve) => {
-    exec(`echo pinging ${host ?? 'localhost'}`, (err, stdout) => resolve(String(stdout || err)));
+    execFile('echo', ['pinging', String(host ?? 'localhost')], (err, stdout) => resolve(String(stdout || err)));
   });
   return { output };
 });
```

- **Same attack after the fix:** HTTP 200, marker gone.
- **Normal use after the fix:** `GET /api/ping?host=localhost` → HTTP 200, "{"output":"pinging localhost\n"}"

## Verification

- Outcome: `root_cause_verified`; root cause verified: yes
- Original payload blocked: yes; payload variants blocked: yes; normal use passed: yes; route still usable: yes
- Not tested: related routes/handlers sharing the root cause, payload variants that did not reproduce on the original app: shell-variant-4

## Run metrics

- Phases: ingest 6.5 ms, map 10.87 ms, scan 6.83 ms, triage 1527.13 ms, exploit 407532.41 ms
- Mapper: 1 routes, 1 handlers, 0 hops, 163 nodes, 0 loop iterations, 22 transfer ops
- Model: 4 calls (0 retries), 5260 tokens


## Stack

Detected Nuxt (JavaScript): fully supported
