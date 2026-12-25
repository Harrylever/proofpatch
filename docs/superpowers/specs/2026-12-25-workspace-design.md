# Workspace (G4) design

Issue: [#57](https://github.com/Harrylever/proofpatch/issues/57) · Parity: G4, with the parts of N5 and G10 it needs · 2026-12-25

## Intent

A signed-in area for one organization that answers "are the exploits we fixed still failing?" It is
for teams using PR Guard, and for buildathon judges who follow the PR Guard path and want to see the
result in one place. (The "why" is our reading of the issue and artboard.)

**Done when:** every section reads real data for the signed-in organization.

## Decided

- **Repositories join one by one.** A member connects a repository that has the proofpatch-guard App
  installed; the worker checks that their connected GitHub account can write to it.
- A repository belongs to one workspace at a time.
- Only members of the organization can read its workspace.
- Live targets stay in #58; the artboard's card is left out.

## What people see

| Section | Content |
|---|---|
| Overview | Exploits guarded now; PRs re-fired, regressions caught and model spend over 7 days; the latest regression; the repositories table |
| Repositories | Name, stack, guarded count, last PR check, status; "Add a repository" |
| Runs | Runs started while signed in to the organization, plus the past runs behind its guarded exploits |
| Receipts | Signed downloads for proven runs |
| Settings | Connected repositories; disconnect (organization admins only) |
| Team | Members, roles and invites (Clerk) |

- No organization: a prompt to create or choose one. Empty sections say what to do next. Never sample data.
- Signed out: `/sign-in`, then back to the workspace.
- A run's link still opens for anyone who has it, as today.

Repository status comes from the last finished check that fired exploits, first match wins:

| Condition | Status |
|---|---|
| nothing guarded | No proofs yet |
| no such check | Waiting for a pull request |
| any `came_back` | N came back |
| any `still_open` | N still open |
| any `inconclusive` | Could not be checked |
| otherwise | All failing |

The table keeps the artboard's note that "All failing" is good.

## Rules

- The organization and role come only from the verified Clerk session token, never from a request field.
- A connection is tied to the App installation it was made through. If the App is removed, or the
  repository name later belongs to another installation, the old workspace loses access at once.
- Starting a run never depends on sign-in. A missing, invalid or unverifiable session gives an
  anonymous run, and the response says whether it was saved to a workspace.
- Spend counts only runs linked to the workspace. PR checks make no model calls.
- An exploit's payload, marker and response bodies are never sent by workspace endpoints.

## Approaches

1. **The worker serves the workspace (chosen).** It already holds the database, run files, token
   verification and GitHub App. The page calls it with the Clerk session token.
2. **Next.js reads Postgres directly.** Fewer hops, but the database has a private address, and run
   spend and receipts live on the worker's disk, so it would need the worker anyway.
3. **Store repositories in Clerk organization metadata.** No table, but one-workspace-per-repository
   could not be enforced and every overview would join two services.

How a repository joins, picked by the user: repo by repo, over linking a whole GitHub account, which
needs a new admin check and shows every repository to all members.

## Delivery

1. **Part one:** connection, run attribution, Overview and Repositories, including disconnect.
   Attribution comes first because runs started before it cannot be linked later.
2. **Part two:** Runs, Receipts, Settings and Team pages, with its own plan.

## Constraints and non-goals

- The worker needs `CLERK_ISSUER` and `CLERK_SECRET_KEY`. On 2026-12-25 the live worker reported
  `"pull_requests": false`, so they are not in effect there; the page must say the workspace is not available.
- Sandbox and public-mode limits do not change. No private-repository runs, billing or live targets.
- Anti-goal: a workspace that shows one organization's exploits to another.
