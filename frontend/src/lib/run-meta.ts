// Title, description and card copy for a shared ?run= link, built on the server from the worker's
// run summary. Never claims more than the run proved: leads stay leads.

import { WORKER_URL, type RunSummary } from "./api"
import { shortSource } from "./format"

export type Verdict = "fixed" | "proven" | "leads" | "none" | "unsupported"

export interface RunMeta {
  title: string
  description: string
  verdict: Verdict
  repo: string
  /** "SQL injection in POST /login" when a flaw was proven, else null. */
  finding: string | null
}

// Same shape the worker accepts (backend/proofpatch/server.py RUN_ID); anything else never leaves this server.
const RUN_ID = /^[0-9]{8}-[0-9]{6}(-(?:[0-9a-f]{4}|[0-9a-f]{32}))?$/
export const isRunId = (id: string) => RUN_ID.test(id)

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1).trimEnd()}…` : s)
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`

/**
 * The run's summary, or null if the id is malformed, the run is unknown or unfinished, or the
 * worker is slow or offline. Metadata must never hold up or break the page.
 */
export async function fetchRunSummary(runId: string, timeoutMs = 1500): Promise<RunSummary | null> {
  if (!isRunId(runId)) return null
  try {
    const res = await fetch(`${WORKER_URL}/runs/${runId}`, { signal: AbortSignal.timeout(timeoutMs) })
    if (!res.ok) return null
    const body = (await res.json()) as { summary?: RunSummary }
    return body.summary ? { ...body.summary, run_id: runId } : null
  } catch {
    return null
  }
}

export function describeRun(s: RunSummary): RunMeta {
  const repo = clip(shortSource(s.source) || "a pasted snippet", 60)
  const p = s.proven
  if (p) {
    const finding = clip(`${p.label ?? p.tags?.title ?? p.vuln_type} in ${p.route}`, 80)
    return s.fixed
      ? {
          verdict: "fixed",
          finding,
          repo,
          title: clip(`${finding}, proven and patched`, 110),
          description: clip(
            s.summary ?? `${finding} of ${repo}: exploited in a sandbox, patched, and the same attack now fails.`,
            200,
          ),
        }
      : {
          verdict: "proven",
          finding,
          repo,
          title: clip(`${finding}, proven`, 110),
          description: clip(`${finding} of ${repo}: exploited in a sandbox. No fix has held yet.`, 200),
        }
  }
  if (s.unsupported)
    return {
      verdict: "unsupported",
      finding: null,
      repo,
      title: clip(`${repo}: not supported yet`, 110),
      description: clip(s.unsupported, 200),
    }
  if (s.leads > 0)
    return {
      verdict: "leads",
      finding: null,
      repo,
      title: clip(`${repo}: ${plural(s.leads, "lead")}, none proven`, 110),
      description: `proofpatch mapped ${repo} and ranked ${plural(s.leads, "lead")}. None was confirmed in the sandbox, so none is reported as a flaw.`,
    }
  return {
    verdict: "none",
    finding: null,
    repo,
    title: clip(`${repo}: nothing to prove`, 110),
    description: `proofpatch mapped ${repo} and found no risky call reachable from user input.`,
  }
}
