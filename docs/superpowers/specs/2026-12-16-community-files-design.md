# Community health files — design

Date: 2026-12-16 · Branch: `worktree-community-files` · Size: small change

## Intent and why

The repo is public on GitHub (github.com/Harrylever/proofpatch, MIT) with no
community files. This adds the standard set so issues and PRs from outside are
easy to triage and GitHub's Community Standards checklist is complete. Part of
polishing the repo before the buildathon submission (due Sun 20 Dec 2026).

## Goals

- A PR template and issue templates that ask for what this project uniquely
  needs (repo URL / pasted code, full vs reason mode, Docker availability,
  run evidence).
- A Code of Conduct (Contributor Covenant v2.1) with a working contact method.
- A SECURITY.md that routes real vulnerability reports to GitHub's private
  security advisory, and explains that `targets/` flaws are intentional.
- A CONTRIBUTING.md that matches the repo's real workflow: `make check` /
  `make setup` / `make images`, backend on uv (`uv run pytest`), frontend on
  bun (`bun run lint`, `bun run build`).

## Non-goals / anti-goals

- No CI workflows, Dependabot, CODEOWNERS, or funding files.
- No changes to application code, README, or existing docs.

## Constraints

- Everything must be true of the repo as it stands (commands, limits, sandbox
  rules) — copied from README/Makefile, not invented.
- Issue templates use GitHub's issue *forms* (YAML) so fields render as
  inputs, not free markdown.
- No API keys, personal emails, or private info in any file (enforcement
  contact is GitHub private reporting, chosen by the user 2026-12-16).

## Approaches considered

1. **Minimal set (PR template + one issue template + CoC only).** Least work,
   but leaves security reporting unaddressed — poor fit for a security tool.
2. **Full tailored set (7 files, chosen).** Covers community standards and
   the project's specific needs; still only docs.
3. **Copy another project's files wholesale.** Fast, but carries commands and
   rules that don't apply here (npm instead of bun, wrong test commands).

## Decisions

- CoC enforcement contact: GitHub private security advisory / contacting the
  maintainer through GitHub — keeps personal contact details private (user's
  choice, 2026-12-16).
- `config.yml` disables blank issues and links security reports to SECURITY.md.
- Frontend commands documented with bun, never npm (matches bun.lock).

## Files

| Path | What |
|---|---|
| `CODE_OF_CONDUCT.md` | Contributor Covenant v2.1, GitHub-report contact |
| `CONTRIBUTING.md` | Setup, tests, PR expectations, repo-specific rules |
| `SECURITY.md` | Private advisory reporting; `targets/` is intentionally vulnerable |
| `.github/pull_request_template.md` | Summary, changes, tests, sandbox-safety checklist |
| `.github/ISSUE_TEMPLATE/bug_report.yml` | Issue form: URL/code, mode, Docker, evidence |
| `.github/ISSUE_TEMPLATE/feature_request.yml` | Issue form: problem, proposal, alternatives |
| `.github/ISSUE_TEMPLATE/config.yml` | Blank issues off; security link |

## Left to the builder

Exact wording of each file within these constraints.
