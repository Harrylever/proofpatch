# vuln-next (demo target)

Deliberately vulnerable: shell injection on `GET /api/ping?host=` (App Router), `POST /api/run`
(Pages Router) and the `runCommand` Server Action in `app/actions.ts` (mapped and triaged, not
provable over HTTP). `middleware.ts` is pass-through and guards `/api/:path*`.
Fixture for the proofpatch demo. Written fresh for this project. Never deploy it.
