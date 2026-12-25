// Types and calls for the FastAPI worker (backend/proofpatch/server.py, events from pipeline.py).
import type { StackApp } from "./useRun";

// Inlined at build time (NEXT_PUBLIC_*); set it before `bun run build` for a deployed page.
export const WORKER_URL = (process.env.NEXT_PUBLIC_WORKER_URL ?? "http://127.0.0.1:8000").replace(/\/$/, "");

export type StepName = "ingest" | "map" | "triage" | "exploit" | "verify" | "patch" | "report";
export type StepStatus = "pending" | "start" | "done" | "skipped" | "error";
export type Mode = "full" | "reason";

export interface Tags {
  title: string;
  cwe: { id: string; name: string; url: string };
  asvs: { id: string; text: string; url: string };
}

export interface FindingCard {
  id: string;
  route: string;
  kind: string;
  where: string;
  call: string;
  via: string | null;
  score: number;
  exploitable: boolean;
  parsed: boolean;
  vuln_type: string;
  reason: string;
  tags: Tags | null;
  label?: string;        // the sink kind's CWE title; older saved runs lack it
  app?: string | null;   // which app the route belongs to when a repo holds several
  guards?: string[];     // NestJS @UseGuards / custom auth decorators on the route
  unresolved?: string[]; // calls whose bodies were not available to triage
}

export interface SuiteFindingCard {
  id: string;
  type: string;
  family: string;
  title: string;
  subject: Record<string, unknown>;
  severity: string;
  evidence_state: string;
  oracle_kind: string;
  detail: string;
  reachability: { imported?: boolean; import_sites?: string[] } | null;
}

export interface PlanStep {
  method: string;
  path: string;
  headers?: Record<string, string>;
  body: unknown;
  form?: boolean;
}

export interface Plan {
  steps: PlanStep[];
  marker: string;
  explanation: string;
}

export interface ProbeResponse {
  method?: string;
  path?: string;
  status?: number;
  location?: string | null;
  body?: string;
  body_length?: number;
  marker_excerpt?: string;
  error?: string;
}

export interface ModelCall {
  id: number;
  step: string;
  model?: string;
  latency_s?: number;
  finish_reason?: string;
  tokens?: number;
  error?: string;
  attempt?: number;
  t: number;
}

export interface ChainHop {
  id: string;
  kind: string;
  label: string;
  route: string;
  where: string;
}

export interface ChainEvidence {
  canary_logged: boolean;
  redirect_status: number | null;
  location: string | null;
  body_marker: boolean;
  body_excerpt: string;
}

export type Attempt =
  | { stage: "exploit"; finding_id: string; n: number; plan: Plan | null; problem: string | null }
  | {
      stage: "chain";
      chain_id: string;
      title: string;
      hops: ChainHop[];
      n: number;
      plan: Plan | null;
      problem: string | null;
    }
  | {
      stage: "chain_verify";
      chain_id: string;
      n: number;
      confirmed: boolean;
      proof: "chain_canary" | null;
      evidence: ChainEvidence | null;
      responses: ProbeResponse[];
    }
  | { stage: "chain_patch"; chain_id: string; n: number; explanation: string | null; problem: string | null }
  | { stage: "chain_patch_problem"; chain_id: string; n: number; problem: string }
  | {
      stage: "chain_reprove";
      chain_id: string;
      n: number;
      diff: string;
      exploit_blocked: boolean;
      still_works: boolean;
      exploit_after: ProbeResponse[];
      check_after: ProbeResponse[];
    }
  | {
      stage: "verify";
      finding_id: string;
      n: number;
      confirmed: boolean;
      proof: "marker" | "judged" | null;
      /** What the marker proof was checked against: canary, redirect_location, unescaped_html, nonce, marker_baseline. */
      proof_binding?: string | null;
      responses: ProbeResponse[];
      marker_found_in_steps?: number[];
      judge?: { confirmed: boolean; reason: string };
    }
  | { stage: "patch"; finding_id: string; n: number; explanation: string | null; problem: string | null }
  | { stage: "patch_problem"; finding_id: string; n: number; problem: string }
  | {
      stage: "reprove";
      finding_id: string;
      n: number;
      diff: string;
      exploit_blocked: boolean;
      still_works: boolean;
      exploit_after: ProbeResponse[];
      check_after: ProbeResponse[];
    }
  | { stage: "plan_only"; finding_id: string; n: number; plan: Plan | null; problem: string | null };

export interface RunSummary {
  run_id: string;
  featured: boolean; // a committed demo run from gallery/
  replayable: boolean; // false for runs started from the command line (no event record)
  source: string;
  commit?: string | null; // the scanned commit; absent on runs saved before it was recorded
  mode: Mode;
  files: number;
  findings: number;
  leads: number;
  proven: FindingCard | null;
  proof: "marker" | "judged" | null;
  fixed: boolean;
  summary: string | null;
  error: string | null;
  benchmark?: string | null; // e.g. "2 of 2 in-scope OWASP NodeGoat flaws proven in the sandbox ..."
  unsupported?: string | null; // the stack was not supported, so the run stopped early
  stack?: { apps: StackApp[]; supported: boolean; message: string } | null; // absent on older saved runs
  /** Model calls and summed Nexus cost from the run's routing.jsonl; null without a routing log. */
  spend?: { calls: number; cost_usd: number } | null;
  /** An attack chain (open redirect + SSRF) proven end to end; absent on older saved runs. */
  chain?: { title: string; proven: boolean; fixed: boolean; outcome: string | null } | null;
}

export interface Health {
  ok: boolean;
  public: boolean;
  sandbox: boolean;
  /** Public worker only: the prepared repos that run in the sandbox on the worker itself. */
  full_sources: { label: string; url: string }[] | null;
  /** Public worker only: any other public repo is proven on a throwaway sandbox, destroyed after the run. */
  remote_sandbox?: boolean;
  /** The worker can verify Clerk sessions and open PRs through the GitHub App. */
  pull_requests?: boolean;
  /** The worker has a signing key, so proven runs have a downloadable receipt. */
  receipts?: boolean;
  /** Set while a run is going: its id, or just "run" on the public worker. */
  busy: string | null;
}

/** Same loose match as the worker: case, a trailing slash and .git don't matter. */
export function normalizeRepoUrl(url: string): string {
  const u = url.trim().replace(/\/+$/, "").toLowerCase();
  return u.endsWith(".git") ? u.slice(0, -4) : u;
}

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let detail = `The worker answered ${res.status}.`;
    try {
      const body = await res.json();
      const d = body.detail;
      detail = typeof d === "string" ? d : d?.message ?? (Array.isArray(d) ? d.map((x) => x.msg).join("; ") : detail);
    } catch {}
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export interface GuardStatus {
  /** The worker has PR Guard switched on (GitHub App, webhook secret and database configured). */
  configured: boolean;
  repo: string;
  /** The proofpatch-guard GitHub App is installed on this repository. */
  installed: boolean;
  /** Exploits guarded on this repository, re-fired on every pull request. */
  guarded: number;
  install_url: string;
}

/** PR Guard state for a repository, for the run page's Guard card. */
export async function getGuardStatus(repo: string): Promise<GuardStatus> {
  const res = await fetch(`${WORKER_URL}/guard/status?repo=${encodeURIComponent(repo)}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`guard status ${res.status}`);
  return (await res.json()) as GuardStatus;
}

export async function getHealth(): Promise<Health> {
  return json(await fetch(`${WORKER_URL}/health`, { cache: "no-store" }));
}

export interface PullRequestResult {
  url: string;
  number: number;
  branch: string;
  base: string;
}

export async function openPullRequest(
  runId: string,
  token: string,
  input: { title?: string; base?: string },
): Promise<PullRequestResult> {
  const res = await fetch(`${WORKER_URL}/runs/${encodeURIComponent(runId)}/pull-request`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify(input),
  });
  return json<PullRequestResult>(res);
}

export async function startRun(input: { source: string } | { code: string }, mode: Mode) {
  const res = await fetch(`${WORKER_URL}/runs`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ...input, mode }),
  });
  return json<{ run_id: string; mode: Mode }>(res);
}

export async function listRuns(): Promise<RunSummary[]> {
  return json(await fetch(`${WORKER_URL}/runs?limit=24`, { cache: "no-store" }));
}

export interface RunReportText {
  markdown: string | null;
  prompt: string | null;
}

export async function getReport(runId: string): Promise<RunReportText> {
  const r = await json<{
    report_markdown: string | null;
    result?: { report?: { agent_prompt?: string | null } };
  }>(await fetch(`${WORKER_URL}/runs/${runId}`));
  return { markdown: r.report_markdown, prompt: r.result?.report?.agent_prompt ?? null };
}

/** The signed receipt bundle (zip) of a run proven by a marker. */
export function receiptUrl(runId: string) {
  return `${WORKER_URL}/runs/${runId}/receipt`;
}

export function eventsUrl(runId: string) {
  return `${WORKER_URL}/runs/${runId}/events`;
}
