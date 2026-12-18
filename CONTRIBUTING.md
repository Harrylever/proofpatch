# Contributing to proofpatch

Thanks for helping improve proofpatch. Issues and pull requests are welcome.
For security problems, follow [SECURITY.md](SECURITY.md) instead of opening a
public issue.

## Setup

Requirements: Docker (running), Node 22+, Python 3.11+, [uv](https://docs.astral.sh/uv/), git, the [GitHub CLI](https://cli.github.com/) (`gh`, checked by `make check`), and [bun](https://bun.sh/).

```bash
git clone https://github.com/Harrylever/proofpatch.git && cd proofpatch
make check                 # verifies the toolchain
cp .env.example .env       # then add your Fireworks API key (never commit it)
make setup                 # python deps
make images                # pre-pull and pre-build Docker images
cd frontend && bun install # web page deps
```

Useful targets: `make smoke`, `make nexus`, `make worker`, `make web`, and
`make nodegoat-prepare` / `make nodegoat-up` / `make nodegoat-smoke` /
`make nodegoat-down` for the NodeGoat benchmark.

## Tests

Run each from the repository root (the parentheses keep the `cd` local, so
the block works when pasted whole):

```bash
(cd backend && uv run pytest)      # offline test suite
(cd frontend && bun run lint)      # frontend lint
(cd frontend && bun run build)     # frontend production build
```

Please run the backend tests before opening a pull request.

## Making a change

- Branch off `main` and keep each pull request small and focused.
- Follow the existing style and the repo's tooling: **bun** for the frontend
  (`bun install`, `bun dev`, `bun run ...`) — not npm/npx; **uv** for the
  backend.
- Commit messages are plain imperative sentences describing what changed
  (for example, "Add saved demo runs to the gallery").
- For user-visible changes, add a line to [BUILD_LOG.md](BUILD_LOG.md) under today's date.
- Use the pull request template and issue templates. A CI check
  (`scripts/check_pr_template.py`, run by `.github/workflows/pr-template.yml`)
  fails while a PR description is missing the template's sections, has an empty
  section, or drops a checklist item; edit the description to re-run it.
- PR titles follow Conventional Commits: `<type>(scope): <description>`, for
  example `feat: add login check` or `fix(api): handle empty body`. Types:
  `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`, `revert`,
  `style`, `test`; the scope and `!` (breaking change) are optional. The
  description starts lowercase, has no trailing period, and the whole title is
  at most 72 characters. A `WIP:`/`Draft:` prefix is allowed only on draft PRs.
  The same CI check enforces this.

## Repo rules

- **Never commit secrets.** `.env` and `.env.*` (except `.env.example`) are
  git-ignored; keep the Fireworks API key out of commits, logs, and issues.
- **`targets/` is deliberately vulnerable.** Demo apps there exist to be
  exploited in the sandbox; never deploy them, and don't "fix" them unless the
  change is the point of the pull request.
- **Sandbox rules are not weakened.** Targets run on an internal Docker
  network with no internet access and no ports published to the host, with
  memory, read-only filesystem, capability, and timeout limits. Don't relax
  these.
- **Patches touch source only.** Patches produced by the pipeline may only edit
  source files, never the Dockerfile or `package.json`.
- **Don't commit run artifacts.** `runs/` and `workdir/` are git-ignored.
- **Public-mode limits stay in place.** On the worker itself, prepared targets
  only; any other repo is reasoned about only, unless `REMOTE_SANDBOX=1` sends
  it to a throwaway Railway sandbox that is destroyed after the run. Pasted
  code is never run. Source-only patches, per-visitor and daily caps.

## Reporting bugs and requesting features

Open an issue using the templates. Include the repo URL or code you tested,
the mode (full or reason), whether Docker was available, and any run evidence
with secrets redacted.
