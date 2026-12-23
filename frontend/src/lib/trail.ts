import type { Attempt, FindingCard, ProbeResponse, StepName } from "./api";
import type { RunState } from "./useRun";

/** One line of the run's trail: what the worker did, and why in the model's own stated words. */
export interface TrailEntry {
  id: string;
  /** Wall-clock seconds, from the event. */
  t: number;
  step: StepName;
  text: string;
  /** The finding the entry is about, for example "POST /login". */
  route?: string;
  /** The rationale the model gave with its answer, or the harness's reason for refusing it. */
  reason?: string;
  /** The model that gave `reason`; absent when the harness did. */
  model?: string;
  tone?: "fail" | "pass" | "problem";
}

type Line = Omit<TrailEntry, "id" | "t">;

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function findingLine(f: FindingCard, model?: string): Line {
  return {
    step: "triage",
    route: f.route,
    text: f.parsed ? `${f.label ?? f.vuln_type}, ${f.score}/10${f.exploitable ? "" : ", unlikely"}` : "Could not be scored",
    reason: f.reason || undefined,
    model: f.parsed ? model : undefined,
  };
}

/** No proof is not proof of safety, and a probe that broke off says nothing either way. */
const unconfirmed = (responses: ProbeResponse[], what: string) =>
  responses.length === 0 || responses.some((r) => r.error || r.status == null)
    ? `${what} not proven, the sandbox check did not finish`
    : `${what} not proven`;

function attemptLine(s: RunState, a: Attempt): Line | null {
  const model = s.models.at(-1)?.model;
  const route = "finding_id" in a ? s.findings.find((f) => f.id === a.finding_id)?.route : undefined;
  const again = a.n > 1 ? `, attempt ${a.n}` : "";
  switch (a.stage) {
    case "exploit":
    case "chain":
    case "plan_only": {
      const step = "exploit";
      if (a.problem || !a.plan) return { step, route, text: `Attack plan refused${again}`, reason: a.problem ?? undefined, tone: "problem" };
      const text = a.stage === "chain" ? `Planned a chain${again}` : a.stage === "plan_only" ? "Wrote a proposed attack, not run" : `Planned an attack${again}`;
      return { step, route, text, reason: a.plan.explanation || undefined, model };
    }
    case "verify": {
      const judged = a.judge?.reason;
      const text = a.confirmed
        ? a.proof === "marker" ? "Attack worked, proven" : "Attack judged to have worked"
        : unconfirmed(a.responses, "Attack");
      return { step: "verify", route, text, reason: judged, model: judged ? model : undefined, tone: a.confirmed ? "fail" : undefined };
    }
    case "chain_verify":
      return { step: "verify", text: a.confirmed ? "Chain worked end to end, proven" : unconfirmed(a.responses, "Chain"), tone: a.confirmed ? "fail" : undefined };
    case "patch":
    case "chain_patch":
      // a refused patch is followed by its own *_problem event
      return a.explanation ? { step: "patch", route, text: `Wrote a patch${again}`, reason: a.explanation, model } : null;
    case "patch_problem":
    case "chain_patch_problem":
      return { step: "patch", route, text: "Patch refused", reason: a.problem, tone: "problem" };
    case "reprove":
    case "chain_reprove":
      if (a.exploit_blocked && a.still_works) return { step: "patch", route, text: "Same attack now fails, normal use still works", tone: "pass" };
      return { step: "patch", route, text: a.exploit_blocked ? "Same attack now fails, but normal use was not confirmed" : "Attack still works after the patch", tone: "problem" };
    default:
      return null;
  }
}

/* eslint-disable @typescript-eslint/no-explicit-any */
/** The lines one event adds. `s` is the state before the event. */
export function trailLines(s: RunState, name: string, d: any): Line[] {
  if (name === "finding") return [findingLine(d.finding, s.models.at(-1)?.model)];
  if (name === "attempt") {
    const line = attemptLine(s, d as Attempt);
    return line ? [line] : [];
  }
  if (name !== "step") return [];
  // the dependency scan runs inside the map step
  const step: StepName = d.step === "scan" ? "map" : d.step;
  if (d.status === "error") return [{ step, text: d.step === "scan" ? "Dependency scan failed" : "This step failed", tone: "problem" }];
  if (d.status === "skipped") {
    // one reason often skips several steps in a row; say it once
    const reason = d.reason ? String(d.reason) : undefined;
    if (d.step === "scan" || (reason && s.trail.some((e) => e.reason === reason))) return [];
    return [{ step, text: "Skipped", reason }];
  }
  if (d.status === "start") {
    if (d.step === "verify") return [{ step, text: "The app is up in the sandbox" }];
    return [];
  }
  switch (d.step) {
    case "ingest": {
      const stack = (d.stack?.apps ?? []).map((a: { framework: string }) => a.framework).join(", ");
      return [{ step, text: `Read ${plural(d.files ?? 0, "file")}${stack ? `, found ${stack}` : ""}` }];
    }
    case "scan": {
      const n = Array.isArray(d.findings) ? d.findings.length : 0;
      return n ? [{ step, text: `${plural(n, "known advisory", "known advisories")} in dependencies` }] : [];
    }
    case "map":
      return [{ step, text: d.candidates ? `Found ${plural(d.candidates, "path")} from user input to a risky call` : "No risky call reachable from user input" }];
    case "triage":
      // runs saved before findings were streamed one by one carry them only here
      return s.findings.length ? [] : ((d.findings ?? []) as FindingCard[]).map((f) => findingLine(f));
    case "report":
      return [{ step, text: "Report written" }];
    default:
      return [];
  }
}
/* eslint-enable @typescript-eslint/no-explicit-any */
