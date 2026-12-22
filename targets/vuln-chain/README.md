# vuln-chain (demo target)

Deliberately vulnerable: an open redirect (`GET /go?url=`) and an SSRF (`GET /preview?url=`, relative
paths only) that compose into one attack. Neither flaw alone reaches an internal service; together
`/preview` fetches `/go`, which redirects to the canary on the sandbox network. Fixture for the
proofpatch attack-chain demo. Written fresh for this project. Never deploy it.
