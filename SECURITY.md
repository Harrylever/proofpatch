# Security Policy

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report them privately through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability** (Security
Advisories). Only the maintainers can see the report until a fix is ready.

Helpful things to include:

- What is affected (file, route, or component) and why it is a problem.
- A minimal reproduction: a repo URL or code snippet, the mode you ran
  (`full` or `reason`), and any run evidence (`report.md`, `events.jsonl`,
  logs) with API keys and secrets redacted.
- The impact you think it has, and any suggested fix.

## Deliberately vulnerable targets

`targets/` holds intentionally vulnerable demo apps used to exercise the
sandbox. Flaws in those apps are expected — they are what proofpatch is built
to find. **Never deploy them**, and do not report them as vulnerabilities in
proofpatch.

## In scope

- Sandbox escape, or a way for a target or pasted code to reach the host or
  the internet when it should not.
- Leakage of the Fireworks (Nexus) API key or other secrets.
- Bypass of the public-mode limits (per-visitor and daily caps, prepared
  targets only on the worker itself, source-only patches, pasted code never
  run).
- With `REMOTE_SANDBOX=1`: a way for a visitor's repo to reach the worker,
  another run's sandbox, or the Docker bridge without its per-run token, or a
  throwaway sandbox that outlives its run.
- Weaknesses in the patch checks that let an unfixed or unsafe patch count as
  fixed.
- Vulnerabilities in the worker (FastAPI) or the web page (Next.js).
