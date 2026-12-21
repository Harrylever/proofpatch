# Agent guide for proofpatch

Short, pointer-style on purpose. Read these before making changes:

- [CONTRIBUTING.md](CONTRIBUTING.md) — setup, tests, PR conventions, repo rules (the authoritative list)
- [README.md](README.md) — architecture, demo flow, repo layout
- [Makefile](Makefile) — the common entry points
- [docs/DEPLOY.md](docs/DEPLOY.md) — how the Railway worker is deployed
- [BUILD_LOG.md](BUILD_LOG.md) — append a line under today's date for every user-visible change

## Commands

- Backend tests (offline): `(cd backend && uv run pytest)`
- Frontend: `(cd frontend && bun run lint && bun run build)`
- Web worker: `make worker`; web page: `make web`

Use **bun** for the frontend (`bun install`, `bun dev`, `bun run …`) — never
npm/npx. Use **uv** for Python — never pip.

## Rules agents tend to break

- **Never commit secrets.** `.env` holds the Fireworks API key; it stays out of
  commits, logs, and issues. `runs/` and `workdir/` are git-ignored run
  artifacts — don't commit them either.
- **`targets/` is deliberately vulnerable.** It exists to be exploited in the
  sandbox; don't "fix" it unless that is the point of the change.
- **Don't weaken the sandbox.** No internet access for targets, no published
  ports, and the memory/read-only/capability/timeout limits stay as they are.
  Public-mode limits (prepared targets only, source-only patches, per-visitor
  and daily caps) also stay.
- **Patches touch source only** — never a target's Dockerfile or `package.json`.
- **PR titles are Conventional Commits** (`<type>(scope): <description>`, ≤72
  chars, lowercase description, no trailing period) and the PR description must
  keep every section of the template — CI fails the PR otherwise.
- **`main` deploys the live site.** Confirm with a human before pushing or
  merging to `main`; work on a feature branch.

## Clean-tree notes

- `next dev` writes and re-adds the block in `frontend/AGENTS.md`; commit it
  with your work instead of reverting it.
- `frontend/AGENTS.md` is generated — hand-written rules go here, not there.
