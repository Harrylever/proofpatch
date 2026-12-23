"use client";

import { useEffect, useReducer } from "react";
import { shortStepError } from "./format";
import { type TrailEntry, trailLines } from "./trail";
import {
  type Attempt,
  type ChainEvidence,
  type ChainHop,
  eventsUrl,
  type FindingCard,
  type ModelCall,
  type Mode,
  type Plan,
  type ProbeResponse,
  type StepName,
  type StepStatus,
  type SuiteFindingCard,
} from "./api";

export const STEPS: StepName[] = ["ingest", "map", "triage", "exploit", "verify", "patch", "report"];

export interface StackApp {
  path: string;
  language: string;
  framework: string;
  support: "full" | "map" | "none" | string;
}

export interface StepState {
  status: StepStatus;
  note?: string;
  detail?: string;  // the raw error/log, behind a toggle
}

export interface Proof {
  findingId: string;
  plan: Plan;
  proof: "marker" | "judged";
  /** The worker's oracle for a marker proof (canary, redirect_location, unescaped_html, nonce, marker_baseline). */
  binding?: string | null;
  responses: ProbeResponse[];
  markerSteps: number[];
  judge?: string;
}

export interface ChainState {
  id: string;
  title: string;
  hops: ChainHop[];
  plan: Plan | null;
  confirmed: boolean;
  proof: "chain_canary" | null;
  evidence: ChainEvidence | null;
  explanation: string | null;
  diff: string | null;
  fixed: boolean | null;
}

export interface Fix {
  diff: string;
  explanation: string | null;
  exploitAfter: ProbeResponse[];
  checkAfter: ProbeResponse[];
  stillWorks: boolean;
  blocked: boolean;
}

export interface RunState {
  runId: string | null;
  source: string | null;
  mode: Mode | null;
  steps: Record<StepName, StepState>;
  files?: number;
  truncated?: boolean;
  stack?: { apps: StackApp[]; supported: boolean; message: string };
  stackWarning?: string;
  candidates?: number;
  findings: FindingCard[];
  suiteFindings: SuiteFindingCard[];  // static scan cards (dependency CVEs), independent of route mapping
  scanSummary: Record<string, unknown> | null;  // the scan step's coverage summary (packages, unchecked, error)
  scanNote: string | null;  // why the scan did not run (pasted code, or a failure)
  models: ModelCall[];
  attempts: Attempt[];
  /** What happened so far, oldest first, with the reasons the models gave. */
  trail: TrailEntry[];
  /** How many paths triage will score, once it has scored one. */
  toScore?: number;
  /** The latest confirmed proof in the replay (used by the live proof view). */
  proof: Proof | null;
  /** The first confirmed proof, which the saved result keeps and a receipt describes. */
  primaryProof: Proof | null;
  fix: Fix | null;
  fixed: boolean | null;
  /** An attack chain (open redirect + SSRF) proven end to end in this run, when there is one. */
  chain: ChainState | null;
  proposed: { findingId: string; plan: Plan } | null;
  report: { markdown: string; prose: Record<string, string> | null; proseBy: string | null; agentPrompt: string | null } | null;
  finished: boolean;
  error: string | null;
  /** stalled: the stream keeps closing with nothing new, e.g. the worker restarted mid-run. */
  connection: "idle" | "open" | "stalled" | "lost";
  /** The stored events have arrived. Until then a finished run looks like one in progress. */
  caughtUp: boolean;
  /** Wall-clock seconds from the event stream (saved runs carry the original times). */
  startedAt: number | null;
  /** How far this browser's clock is ahead of the worker's, in seconds (negative: behind). Null until
   *  known. The smallest reading wins, being the least delayed, so a clock using it never steps back. */
  clockAhead: number | null;
  endedAt: number | null;
  stepTimes: Partial<Record<StepName, { start?: number; done?: number }>>;
}

const initial = (): RunState => ({
  runId: null,
  source: null,
  mode: null,
  steps: Object.fromEntries(STEPS.map((s) => [s, { status: "pending" }])) as Record<StepName, StepState>,
  findings: [],
  suiteFindings: [],
  scanSummary: null,
  scanNote: null,
  models: [],
  attempts: [],
  trail: [],
  proof: null,
  primaryProof: null,
  fix: null,
  fixed: null,
  chain: null,
  proposed: null,
  report: null,
  finished: false,
  error: null,
  connection: "idle",
  caughtUp: false,
  startedAt: null,
  clockAhead: null,
  endedAt: null,
  stepTimes: {},
});

type Action =
  | { type: "reset"; runId: string | null }
  | { type: "event"; name: string; id: number; data: Record<string, unknown>; t: number; ahead: number | null }
  | { type: "caught-up" }
  | { type: "connection"; value: RunState["connection"] };

/* eslint-disable @typescript-eslint/no-explicit-any */
function reduce(s: RunState, a: Action): RunState {
  let next = apply(s, a);
  if (a.type !== "event") return next;
  if (a.ahead !== null) next = { ...next, clockAhead: Math.min(s.clockAhead ?? Infinity, a.ahead) };
  const lines = trailLines(s, a.name, a.data);
  if (lines.length === 0) return next;
  return { ...next, trail: [...s.trail, ...lines.map((l, i) => ({ ...l, id: `${a.id}.${i}`, t: a.t }))] };
}

function apply(s: RunState, a: Action): RunState {
  if (a.type === "reset") return { ...initial(), runId: a.runId };
  if (a.type === "caught-up") return { ...s, caughtUp: true };
  if (a.type === "connection") return { ...s, connection: a.value };
  const d = a.data as any;
  const t = a.t;
  const mark = (s: RunState, step: StepName, status: string): RunState => {
    const prev = s.stepTimes[step] ?? {};
    const next = status === "start" ? { ...prev, start: t } : { ...prev, done: t };
    return { ...s, stepTimes: { ...s.stepTimes, [step]: next } };
  };
  switch (a.name) {
    case "run":
      return { ...s, source: d.source, mode: d.mode, startedAt: s.startedAt ?? t };
    case "step": {
      const step = d.step as StepName;
      const error = d.error ? String(d.error) : undefined;
      const note = error ? shortStepError(error) : d.reason ?? (d.status === "error" ? "failed" : undefined);
      const next: RunState = mark({ ...s, steps: { ...s.steps, [step]: { status: d.status, note, detail: error } } }, step, String(d.status));
      if (step === "ingest" && d.status === "done") {
        next.files = d.files;
        next.truncated = !!d.truncated;
        if (d.stack) next.stack = d.stack;
      }
      if (step === "map" && d.status === "done" && d.warning) next.stackWarning = d.warning;
      if (step === "map" && d.status === "done") next.candidates = d.candidates;
      if (step === "triage" && d.status === "done") next.findings = d.findings;
      if ((d.step as string) === "scan") {
        if (d.status === "done") {
          next.scanSummary = d.summary ?? null;
          next.scanNote = null;
          if (Array.isArray(d.findings)) next.suiteFindings = d.findings;
        } else if (d.status === "skipped" || d.status === "error") {
          next.scanNote = note ?? "the dependency scan did not run";
        }
      }
      if (step === "patch" && d.status === "done") next.fixed = d.fixed;
      if (step === "report" && d.status === "done")
        next.report = {
          markdown: d.markdown,
          prose: d.prose ?? null,
          proseBy: d.prose_by ?? null,
          agentPrompt: typeof d.agent_prompt === "string" ? d.agent_prompt : null,
        };
      return next;
    }
    case "finding":  // one path scored; triage's done step replaces these with the worker's ranked list
      return {
        ...s,
        toScore: d.total,
        findings: [...s.findings, d.finding as FindingCard].sort(
          (x, y) => Number(y.parsed) - Number(x.parsed) || Number(y.exploitable) - Number(x.exploitable) || y.score - x.score,
        ),
      };
    case "model":
      return { ...s, models: [...s.models, { ...d, id: a.id }] };
    case "attempt": {
      const att = d as Attempt;
      const next: RunState = { ...s, attempts: [...s.attempts, att] };
      if (att.stage === "verify" && att.confirmed) {
        const plan = [...s.attempts]
          .reverse()
          .find((x) => x.stage === "exploit" && x.finding_id === att.finding_id && x.n === att.n) as
          | Extract<Attempt, { stage: "exploit" }>
          | undefined;
        if (plan?.plan) {
          const confirmed: Proof = {
            findingId: att.finding_id,
            plan: plan.plan,
            proof: att.proof ?? "judged",
            binding: att.proof_binding ?? null,
            responses: att.responses,
            markerSteps: att.marker_found_in_steps ?? [],
            judge: att.judge?.reason,
          };
          next.proof = confirmed;
          if (!next.primaryProof) next.primaryProof = confirmed;
        }
      }
      if (att.stage === "reprove" && att.exploit_blocked && att.still_works) {
        const patch = [...s.attempts].reverse().find((x) => x.stage === "patch" && x.n === att.n) as
          | Extract<Attempt, { stage: "patch" }>
          | undefined;
        next.fix = {
          diff: att.diff,
          explanation: patch?.explanation ?? null,
          exploitAfter: att.exploit_after,
          checkAfter: att.check_after,
          stillWorks: att.still_works,
          blocked: att.exploit_blocked,
        };
      }
      if (att.stage === "chain") {
        const base: ChainState = s.chain ?? {
          id: att.chain_id,
          title: att.title,
          hops: att.hops,
          plan: null,
          confirmed: false,
          proof: null,
          evidence: null,
          explanation: null,
          diff: null,
          fixed: null,
        };
        next.chain = { ...base, title: att.title, hops: att.hops, plan: att.plan ?? base.plan };
      }
      if (att.stage === "chain_verify" && s.chain) {
        next.chain = att.confirmed
          ? { ...s.chain, confirmed: true, proof: att.proof, evidence: att.evidence }
          : s.chain;
      }
      if (att.stage === "chain_patch" && s.chain) {
        next.chain = { ...s.chain, explanation: att.explanation ?? s.chain.explanation };
      }
      if (att.stage === "chain_reprove" && s.chain) {
        const ok = att.exploit_blocked && att.still_works;
        const patch = [...s.attempts]
          .reverse()
          .find((x) => x.stage === "chain_patch" && x.n === att.n) as
          | Extract<Attempt, { stage: "chain_patch" }>
          | undefined;
        next.chain = {
          ...s.chain,
          explanation: patch?.explanation ?? s.chain.explanation,
          diff: ok ? att.diff : s.chain.diff,
          fixed: ok,
        };
      }
      if (att.stage === "plan_only" && att.plan) next.proposed = { findingId: att.finding_id, plan: att.plan };
      return next;
    }
    case "done":
      return { ...s, finished: true, connection: "idle", endedAt: t };
    case "error":
      return { ...s, finished: true, error: String(d.message ?? "The run failed."), connection: "idle", endedAt: t };
    default:
      return s;
  }
}
/* eslint-enable @typescript-eslint/no-explicit-any */

// the stream has no "end of backlog" event, so a short quiet spell after the first one stands for it
const QUIET_MS = 500;
// EventSource retries every few seconds; this many in a row with no event means nobody is running it
const STALLED_AFTER = 3;

const EVENT_NAMES = ["run", "step", "finding", "model", "attempt", "done", "error"];

/** Follows one run's event stream. EventSource reconnects on its own and sends Last-Event-ID,
 *  so the worker resumes where the page left off; replaying a finished run gives the same state. */
export function useRun(runId: string | null): RunState {
  const [state, dispatch] = useReducer(reduce, undefined, initial);

  useEffect(() => {
    dispatch({ type: "reset", runId });
    if (!runId) return;
    const es = new EventSource(eventsUrl(runId));
    let finished = false;
    let drops = 0;
    let quiet: number | undefined;
    es.onopen = () => {
      if (drops < STALLED_AFTER) dispatch({ type: "connection", value: "open" });
    };
    for (const name of EVENT_NAMES) {
      es.addEventListener(name, (e) => {
        const ev = e as MessageEvent;
        // EventSource fires its own data-less "error" on connection trouble; only the worker's carry data
        if (typeof ev.data !== "string") return;
        const data = JSON.parse(ev.data) as Record<string, unknown>;
        if (drops >= STALLED_AFTER) dispatch({ type: "connection", value: "open" });
        drops = 0;
        window.clearTimeout(quiet);
        quiet = window.setTimeout(() => dispatch({ type: "caught-up" }), QUIET_MS);
        dispatch({
          type: "event",
          name,
          id: Number(ev.lastEventId),
          data,
          t: typeof data.t === "number" ? data.t : Date.now() / 1000,
          ahead: typeof data.now === "number" ? Date.now() / 1000 - data.now : null,
        });
        if (name === "done" || name === "error") {
          finished = true;
          es.close();
        }
      });
    }
    es.onerror = () => {
      // the worker closes the stream after the last event of a finished run; that is not an error
      if (finished) return;
      drops += 1;
      const value = es.readyState === EventSource.CLOSED ? "lost" : drops >= STALLED_AFTER ? "stalled" : "open";
      dispatch({ type: "connection", value });
    };
    return () => {
      window.clearTimeout(quiet);
      es.close();
    };
  }, [runId]);

  return state;
}
