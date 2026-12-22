# Parity with the redesign artifact

Source of truth for the target: the "proofpatch redesign" canvas
(https://claude.ai/artifact/9wJ3qcbgmoRDsXdqHYxDxE, slug `9wJ3qcbgmoRDsXdqHYxDxE`),
artboards `Main.dc.html` (landing), `Proof.dc.html` (run page), `Guard.dc.html`
(workspace / PR Guard), `PRCheck.dc.html` (pull request check), `Mobile.dc.html`
(phone), and the "ProofPatch design system" artifact (`SNAnmcDFceyMGMV6BNVvDz`).

Goal: every feature shown in the artifact is tracked here, and proofpatch either
**matches or beats** it. A feature the artifact marks "New · proposed, not live yet"
must stay labelled that way on the site until its done-when test passes.

## Status values

- `missing` — not built
- `partial` — something equivalent exists, but not to the artifact's level
- `have` — shipped and verified; keep it
- `keep` — exists here and is *not* in the artifact; keep it (do not regress)
- `wont-do` — decided against, with a reason

## Register

| ID | Feature (artifact) | Where | State | Gap / done-when | Size |
|---|---|---|---|---|---|
| D1 ([#54](https://github.com/Harrylever/proofpatch/issues/54)) | Landing redesign: before/after hero, stats strip, live sandbox strip, ledger strip, "Why proof" comparison, "The loop", platform cards, benchmarks table, pricing, closing CTA, new nav/footer | Main | have (branch) | Current landing has its own design (HeroLoop, Cost, Gallery, Coverage, ClosingCta). Done when the artifact's sections and copy exist, backed by real data or marked proposed | L |
| D2 ([#55](https://github.com/Harrylever/proofpatch/issues/55)) | Run page redesign: repo/branch/commit header, duration, replay scrubber, before/after cards, attack-path hops, diff, receipt card, model calls with timings, "also tried", workspace sidebar | Proof | have (branch) | Current run view has StepRail, ProofBench, Report, Findings, TracePanel, share link, MD/PDF download. Done when the artifact's layout and replay timeline are live on real runs | L |
| D3 | Phone landing | Mobile | partial | Current site is responsive; done when the phone artboard's layout is checked at 390px and passes | S |
| D4 | Design tokens from the ProofPatch design system | tokens | partial | Tailwind theme is close but not taken from the system artifact; done when tokens (colour, type, spacing) are installed and the landing uses them | S |
| D5 | PathFunnel elastic strands (hover/drag, reduced-motion fallback) | — | keep | Not in the artifact (its loop is a static 5-step list); re-skin to the new tokens, never drop | S |
| N1 | Docs page (nav "Docs") | Main | have (branch) | `/docs` (`frontend/src/app/docs/page.tsx` + `components/docs.tsx`): overview, quick start, proof/fix rules, frameworks, CLI, worker API, PR Guard, sandbox rules, limits, troubleshooting, removing; FAQ section on the landing (`components/faq.tsx`); nav/footer point at `/docs`. Done when merged to `main` | M |
| N2 | Proof ledger page (nav "Proof ledger") | Main | partial | Gallery is inline on the landing; done when a full ledger page lists saved runs with status and replay links | M |
| N3 | Benchmarks table (mapped / proven / fixed / run date, failures included) | Main | partial | README table + run-view bench exist; done when a public page/section shows the table with replay links | S |
| N4 | Pricing (Open / Team / Enterprise) | Main | have (branch) | Team tier price undecided ("Coming soon"); proposed features noted under the cards | S |
| N5 | Sign in (Clerk) | Main, Proof, Guard | partial (branch) | Clerk (`@clerk/nextjs`, app ProofPatch `app_3Nm30j39BaHBR65EY0c8GhTP7Mq`, dev instance) is wired in Next.js: `proxy.ts`, `ClerkProvider` with the shadcn theme, `/sign-in` and `/sign-up` pages (the signed-out header shows "Run a proof" instead of a Sign in link); signed-in header is server-decided and shows account label, org switcher, avatar and Sign out; Organizations enabled. Remaining: worker verifies session tokens via JWKS and routes are gated | M |
| N6 | "See what's new" changelog entry | Main | missing | BUILD_LOG exists; done when the site links a short public changelog | S |
| P1 | Proof receipts: signed bundle (`receipt.json`, `exploit.har`, `patch.diff`, sha256) downloadable and verifiable | Proof | partial (branch) | Built and verified offline with a test key (`receipt.py`, `python -m proofpatch verify`, run page download). Done when the worker has its production signing key; the landing card turns "Live today" by itself then | M |
| P2 | Open pull request from a run | Proof | partial (branch) | `worktree-open-pull-request`: protected worker endpoint, GitHub App Git Data publication and run-page form, offline-tested. Done when the App has contents: write, worker Clerk settings are deployed and a signed-in collaborator opens and verifies a real PR | M |
| P3 | "Guard this exploit" action | Proof | missing | Depends on G2; done when a proven exploit can be registered for PR Guard from the run page | S |
| P4 | "Also tried on this run" (not proven, with scores) | Proof | have (branch) | Findings list shows leads; done when it shows the artifact's score + not-proven rows | S |
| G1 | GitHub App: "Add a repository" install flow, private repo read (`contents: read`), webhooks, installation tokens | Guard | missing | Done when an org can install the App and the worker receives signed `pull_request` webhooks | M |
| G2 ([#56](https://github.com/Harrylever/proofpatch/issues/56)) | PR Guard: re-fire every proven exploit on each PR, post check (`checks: write`), PR comment (`pull_requests: write`), block merge | Guard, PRCheck | missing | Largest item; done when a PR that reintroduces a proven flaw gets a failing check and is blocked, re-fired in a throwaway Railway sandbox | L |
| G3 | Suggested fix in the PR comment, re-fired and failing before posting | PRCheck | missing | Done when a fix suggestion is only posted after it passes the re-fire | M |
| G4 ([#57](https://github.com/Harrylever/proofpatch/issues/57)) | Workspace: overview, runs, repos table, receipts, settings, team | Guard | missing | Depends on N5; done when each section reads real data for the signed-in org | L |
| G5 ([#58](https://github.com/Harrylever/proofpatch/issues/58)) | Live targets: staging URL, recorded login, route mapping back to code, nightly run | Guard | missing | Proposed; done when a recorded session maps live routes to source lines | L |
| G6 ([#59](https://github.com/Harrylever/proofpatch/issues/59)) | Attack chains: compose two flaws (e.g. open redirect → SSRF) and prove end to end | Guard | partial | Pipeline pairs an open redirect with an SSRF, plans the chain, proves it end to end with the harness canary oracle, fixes one link and re-fires the chain; run page, report and CLI show it; demo target `targets/vuln-chain` added. Registration and preparation for the worker are on branch `feat/attack-chains-live` (`targets.py`, `public_prepare.sh`, deploy health check), pending worker deployment. Remaining: deploy, public run saved to gallery, landing card to "Live today", chain quick target | L |
| G7 ([#68](https://github.com/Harrylever/proofpatch/issues/68)) | Agent mode: MCP server + `npx proofpatch prove …` | Main | have (branch) | Rust `cli/` crate (`proofpatch prove`, `verify`, `receipt`, `mcp`; rmcp stdio tools `prove`, `get_run`, `verify_receipt`, `health`), npm wrapper `proofpatch` + five `@proofpatch/cli-<os>-<arch>` packages assembled by `cli/npm/build.mjs`, `cli` CI job and manual `publish-cli` workflow, docs `/docs#agent`; landing card snippet updated, still "Not live yet". Done when published to npm and smoke-tested from the registry; the follow-up PR then flips the card live | M |
| G8 | Benchmarks: OWASP Juice Shop, DVWA | Main | missing | Done when both targets are prepared and scored like NodeGoat | M |
| G9 | Frameworks: Fastify, Koa | Main | missing | Done when both are mapped, triaged, proven and fixed like the other seven | M |
| G10 | Team accounts (Clerk Organizations: members, roles, invites, per-org repos and guarded exploits) | Guard | missing | Depends on N5; done when a second member can join an org and see its guarded exploits | M |
| G11 | Public ledger opt-in (public repos listed, live status) | Main | partial | Saved gallery exists; done when repo owners can opt in and status shows live | M |

## Decisions (2026-12-21)

- **Auth:** Clerk, **B2B** application type (Organizations give Team accounts). GitHub OAuth social connection.
- **GitHub App owner:** the `Khalide-Technologies` org (https://github.com/organizations/Khalide-Technologies/). Issues live on `Harrylever/proofpatch` for now.
- **Name:** "proofpatch" is a placeholder (many unrelated projects share it); a rename is a separate decision — keep copy in one place (`frontend/src/lib/site.ts`) until then.
- **Pricing:** Team tier price undecided (the user, 2026-12-21: no US$10 on the site yet — the card reads "Coming soon"); Open free; Enterprise "talk to us".

## Progress log

- **2026-12-22, branch `feat/agent-mode` (G7):** agent mode — Rust `cli/` crate (`proofpatch` binary: `prove` streams worker steps and prints a verdict with exit codes 0/1/2, `verify` checks receipt signatures and hashes offline at parity with `receipt.py` incl. a Python-built fixture, `receipt` downloads a run's zip, `mcp` is an rmcp stdio server with tools `prove`, `get_run`, `verify_receipt`, `health`); npm wrapper `proofpatch` + five platform packages (`cli/npm/build.mjs`); `cli` CI job and manual `publish-cli` workflow; docs page "Agent mode", landing card snippet `npx proofpatch prove <repo>` (still "Not live yet" until the package is published). 47 Rust tests + 3 npm shim tests pass; local `npm pack` + install of both tarballs runs `npx proofpatch --version`. Publish + registry smoke test pending (needs the npm token).
- **2026-12-22, branch `feat/attack-chains` (G6):** attack chains — `families.py` chain rule and canary oracle (`check_chain_plan`, `chain_hits`), `chain.py` (`prove_chain`, `patch_chain`), pipeline chain stage before single proofs (all exploitable findings of the language, canary added when a pair exists, skipped for `all_findings`/reason mode), `exploit.chain` record, both findings marked `proven` with `proof_binding: "chain"` while `exploit.proven` stays null (receipts/PR/PR Guard unchanged), report section + chain agent prompt, CLI and run summary, run-page Attack chain card and "Proven (chain)" finding tags, gallery outcome, new demo target `targets/vuln-chain` with prepared-target entry. Offline tests in `tests/test_chain.py` (31). Live local run pending: the Nexus triage call returns HTTP 401 in this environment.

- **2026-12-22, branch `worktree-open-pull-request` (D2/P2):** added the run-page Open pull request flow: Clerk session verification on the worker, connected-GitHub and repository write checks, App installation lookup, strict diff application to the current base tree (including `/tree/<branch>/<folder>` prefixes), idempotent branch/PR creation and a signed-in form with unavailable/error/success states. Offline tests cover auth, authorization, path safety, stale context and retries. P2 stays partial until the App's contents: write permission and worker Clerk settings are live and a real PR is verified. The D2 workspace sidebar remains with G4/N5.
- **2026-12-21, branch `worktree-parity` (D2):** run page rebuilt in `frontend/src/components/run-view.tsx` — app bar with source breadcrumb, state line + headline ("SQL injection on POST /login"), meta (CWE, location, duration from event timestamps, files, candidates), Share replay (copies link) and New run; dark replay scrubber with play/pause, clock, step timestamps and Proven/Re-fired markers; before/after cards and diff (existing ProofBench, header hidden); Attack path (request → call → sink); Proof receipt card (real statuses, diff counts, spend from the run list; signing and download marked not live yet); Guard this exploit marked not live yet; Model calls with model and latency; Also tried on this run. Report and findings typography aligned. Still missing from the artifact: workspace sidebar/nav (needs accounts, N5/G4) and Open pull request (P2).
- **2026-12-21, branch `worktree-parity`:** D1 built — `frontend/src/components/landing.tsx` (SeamHero with hero run form and seam figure, ProofStrip, LabLive animated console + ledger, Comparison, Loop, Platform cards, Benchmarks, Pricing US$10), restyled closing and footer, new nav; PathFunnel kept; D4 Seam tokens (`paper`, `ink`, `quiet`, `hairline`, `signal`, `fail*`, `pass*`, `lab*`, `chip`) added to `globals.css`; Cost, Coverage, RunForm, Gallery and the run view kept. Spacing pass: Cost, Loop and Coverage removed from the landing (content folded into ProofStrip, Comparison and Platform); sections share one `py-20 sm:py-28` rhythm and one header pattern. Copy kept honest where the artifact shows proposed features as live: hero says "Every result is saved and replayable", comparison says "A minimal patch, with the diff shown", closing says "See the proof." — restore the receipt/PR wording when P1/P2 ship. Ledger shows the five saved runs as Fixed (real status).

## Progress log — Clerk (N5)
- **2026-12-21, branch `worktree-parity`:** `bunx clerk@latest init --app app_3Nm30j39BaHBR65EY0c8GhTP7Mq` in `frontend/` (keys in git-ignored `frontend/.env.local`), `@clerk/ui` shadcn theme, header Sign in / UserButton / OrganizationSwitcher, Organizations enabled (CLI reported no changes needed), `clerk doctor` clean, sign-in modal and `/sign-in` verified in Chrome. Light/dark toggle and the dark-mode init script removed: one theme only.

## Already shipped (keep, verify each release)

- Seven frameworks mapped, triaged, proven in the sandbox and fixed (Express, NestJS, Next.js, FastAPI, Flask, Django, Laravel).
- Marker/nonce-bound proof, patch re-fire with payload variants, normal-use regression, root-cause outcome.
- Dependency CVE scan (OSV snapshot + live lookup) with coverage line.
- SSE streaming, replay of saved runs, share links with OG cards, gallery of nine saved runs.
- NodeGoat 2/2 in-scope flaws proven; under 1¢ model spend per small-app run.
- Markdown/PDF report download and copy-fix-prompt.
- Sandbox hardening and public-mode limits (never weakened).

## Rules

- Every change that closes or moves an item updates its row here and adds a line to `BUILD_LOG.md`.
- Done-when is a testable check, not a mockup.
- Proposed features stay labelled "proposed, not live" on the site until shipped.
- Never weaken the sandbox or public-mode limits.
- Work in a worktree/branch; confirm before anything reaches `main`.
