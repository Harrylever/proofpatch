# Community Health Files Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the seven community health files (CoC, SECURITY, CONTRIBUTING, PR template, two issue forms, issue-template config) to proofpatch.

**Architecture:** Pure documentation/config — no application code. Policy docs at repo root (GitHub picks them up automatically); templates and issue forms under `.github/`. Verification is by parsing the YAML, checking every command referenced exists in the repo, and confirming no placeholder or personal contact data remains.

**Tech Stack:** Markdown, GitHub issue forms (YAML), Contributor Covenant 2.1.

**Spec:** `docs/superpowers/specs/2026-12-16-community-files-design.md`

## Global Constraints

- Every command documented must be true of the repo: `make check`, `make setup`, `make images`, `make smoke`, `make nexus`, `make worker`, `make web`, `make nodegoat-*` (Makefile); backend `uv run pytest` and `uv run python -m proofpatch audit ...`; frontend **bun only** (`bun install`, `bun dev`, `bun run lint`, `bun run build`), never npm/npx.
- CoC enforcement contact is **GitHub private reporting only** — no personal email anywhere.
- `targets/` contains deliberately vulnerable apps: never deploy; bugs there are intentional.
- Issue templates are GitHub issue *forms* (`.yml` with `name`, `description`, `body` with `type`/`attributes`/`validations`); `config.yml` disables blank issues and adds a security contact link to `../SECURITY.md`.
- Do not modify README, application code, or existing docs.

## Review Focus

- A contributor pastes a command from CONTRIBUTING that doesn't exist (e.g. `make test`, `npm run dev`) — must match the Makefile/package.json exactly.
- An issue form uses an invalid field type or missing required attribute — GitHub silently rejects the form; must parse and follow the issue-form schema (`textarea`/`input`/`dropdown`/`checkboxes`/`markdown`).
- A security report gets opened as a public issue — `config.yml` must route to SECURITY.md and blank issues must be off.
- CoC contact leaks a personal email or leaves a `[INSERT CONTACT METHOD]` placeholder — must use GitHub private reporting wording only.
- A PR touching the sandbox/worker omits safety checks — PR template checklist must cover network/secret/Dockerfile rules.

---

### Task 1: Root policy docs (CODE_OF_CONDUCT.md, SECURITY.md, CONTRIBUTING.md)

**Files:**
- Create: `CODE_OF_CONDUCT.md`
- Create: `SECURITY.md`
- Create: `CONTRIBUTING.md`

**Interfaces:**
- Produces: `SECURITY.md` at repo root (referenced by `.github/ISSUE_TEMPLATE/config.yml` in Task 2 as `../SECURITY.md`).

- [ ] **Step 1: Write `CODE_OF_CONDUCT.md`**

Contributor Covenant v2.1 verbatim body (https://www.contributor-covenant.org/version/2/1/code_of_conduct/), with enforcement contact section worded as: report incidents privately to the maintainers through GitHub (the repository's private reporting / security advisory channel or by contacting the maintainer on GitHub); all reports are reviewed promptly and kept confidential. No email address. Include Attribution section linking Contributor Covenant v2.1.

- [ ] **Step 2: Write `SECURITY.md`**

Sections: **Reporting a vulnerability** — do not open a public issue; use GitHub's private vulnerability reporting ("Report a vulnerability" under the repo's Security tab / Security Advisories). Include what to send (affected file/route, repo URL or snippet, mode, run evidence). **Deliberately vulnerable targets** — `targets/` holds intentionally vulnerable demo apps for the sandbox; flaws there are expected and are not vulnerabilities in proofpatch; never deploy them. **Scope** — the worker/sandbox escape, secret handling (Nexus key stays on server), public-mode limits bypass, and patch-safety bypasses are in scope.

- [ ] **Step 3: Write `CONTRIBUTING.md`**

Sections: **Setup** (`make check`, `cp .env.example .env`, `make setup`, `make images`; frontend `cd frontend && bun install`; never commit `.env`/API keys). **Tests** (`cd backend && uv run pytest`; frontend `cd frontend && bun run lint` and `bun run build`). **Making a change** — small focused branches off `main`; keep the README build log updated for user-visible changes; commit messages are plain imperative sentences (match existing history). **Repo rules** — frontend uses bun (not npm); backend uses uv; `targets/` stays intentionally vulnerable; sandbox rules (internal network, no internet, no published ports, resource caps) must not be weakened; patches may only touch source files, never Dockerfile/package.json; never commit secrets or run artifacts (`runs/`, `workdir/` are git-ignored). **Reporting bugs / security** — link to issues and SECURITY.md.

- [ ] **Step 4: Verify**

Run: `grep -nE 'npm |npx ' CODE_OF_CONDUCT.md SECURITY.md CONTRIBUTING.md; grep -niE 'insert contact|\[email|TODO' CODE_OF_CONDUCT.md SECURITY.md CONTRIBUTING.md; ls CODE_OF_CONDUCT.md SECURITY.md CONTRIBUTING.md`
Expected: no npm/npx hits, no placeholder/TODO hits, all three files listed.

- [ ] **Step 5: Commit**

```bash
git add CODE_OF_CONDUCT.md SECURITY.md CONTRIBUTING.md
git commit -m "Add code of conduct, security policy and contributing guide"
```

---

### Task 2: GitHub templates (PR template, issue forms, config)

**Files:**
- Create: `.github/pull_request_template.md`
- Create: `.github/ISSUE_TEMPLATE/bug_report.yml`
- Create: `.github/ISSUE_TEMPLATE/feature_request.yml`
- Create: `.github/ISSUE_TEMPLATE/config.yml`

**Interfaces:**
- Consumes: `SECURITY.md` from Task 1 (linked from `config.yml` as `../SECURITY.md`).
- Produces: nothing consumed later.

- [ ] **Step 1: Write `.github/pull_request_template.md`**

Sections: **What and why** (summary, linked issue), **What changed** (bullets), **How it was tested** (checkboxes: `cd backend && uv run pytest`, `cd frontend && bun run lint`, `cd frontend && bun run build`, manual run — with note to paste output/evidence), **Checklist** (no secrets or `.env` committed; sandbox rules unchanged or explained; patches limited to source files if touching patch logic; README build log updated for user-visible changes).

- [ ] **Step 2: Write `.github/ISSUE_TEMPLATE/bug_report.yml`**

Top-level: `name: Bug report`, `description`, `labels: [bug]`, `body`. Fields: markdown intro ("Do not report security vulnerabilities here — see SECURITY.md"), `textarea` "What happened" (required), `textarea` "Steps to reproduce" (required; paste the repo URL or code and say whether you used the page, CLI, or worker), `dropdown` "Mode" (`full (Docker sandbox)`, `reason`, `not sure`, `not applicable`) (required), `input` "Environment" (OS, Docker available yes/no, backend/frontend versions if relevant), `textarea` "Evidence" (run id, `report.md`, `events.jsonl`, logs — remind to redact the API key), `checkboxes` "Confirmations" (checked: searched existing issues; this is not a security report; no API keys/secrets pasted).

- [ ] **Step 3: Write `.github/ISSUE_TEMPLATE/feature_request.yml`**

Top-level: `name: Feature request`, `description`, `labels: [enhancement]`, `body`. Fields: `textarea` "Problem" (required), `textarea` "Proposed solution" (required), `textarea` "Alternatives considered" (optional), `dropdown` "Area" (`backend / pipeline`, `frontend`, `sandbox / worker`, `docs`, `other`) (required), `checkboxes` confirm searched existing issues and read CONTRIBUTING.

- [ ] **Step 4: Write `.github/ISSUE_TEMPLATE/config.yml`**

```yaml
blank_issues_enabled: false
contact_links:
  - name: Report a security vulnerability
    url: https://github.com/Harrylever/proofpatch/security/advisories/new
    about: Please report vulnerabilities privately, never as a public issue. See SECURITY.md.
```

- [ ] **Step 5: Verify**

Run (from the repository root; the subshell keeps `cd` from changing the caller's directory):

```bash
(cd backend && uv run python -c "import yaml,glob; [yaml.safe_load(open(f)) for f in glob.glob('../.github/ISSUE_TEMPLATE/*.yml')]; print('yaml ok')" && uv run python -c "import yaml; c=yaml.safe_load(open('../.github/ISSUE_TEMPLATE/config.yml')); assert c['blank_issues_enabled'] is False and c['contact_links'][0]['url'].endswith('/security/advisories/new'); print('config ok')")
```
Expected: `yaml ok` and `config ok`. Also confirm every form `body` entry has `type` in {markdown, textarea, input, dropdown, checkboxes}, `attributes.label` (except markdown `content`), and `validations.required: true` on the required fields.

- [ ] **Step 6: Commit**

```bash
git add .github
git commit -m "Add pull request template and issue forms"
```

---

### Task 3: Whole-branch verification

**Files:** none (verification only).

- [ ] **Step 1: Confirm no stray edits and baseline still passes**

Run: `git status --short && git log --oneline main..HEAD && cd backend && uv run pytest -q`
Expected: clean working tree, only the design/plan/docs commits, `96 passed`.

- [ ] **Step 2: Cross-check documented commands exist**

Run: `grep -oE 'make [a-z-]+' CONTRIBUTING.md .github/pull_request_template.md | sort -u` and confirm each target appears in the root `Makefile` (or is the documented `make nodegoat-*` set). Confirm `bun run lint` and `bun run build` exist in `frontend/package.json` scripts.

- [ ] **Step 3: Report** — summarize files created and commit list for the user.
