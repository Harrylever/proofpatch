import type { PlanStep, StepName } from "./api";

export const STEP_LABEL: Record<StepName, string> = {
  ingest: "Get the code",
  map: "Map routes and risky calls",
  triage: "Rank the risks",
  exploit: "Write an exploit",
  verify: "Prove it in a sandbox",
  patch: "Patch and re-fire",
  report: "Write the report",
};

// Nexus call names as the trace panel shows them
export const CALL_LABEL: Record<string, string> = {
  triage: "Rank a risk",
  triage_retry: "Rank a risk (retry)",
  exploit: "Write the exploit",
  exploit_retry: "Write the exploit (retry)",
  verify: "Judge the evidence",
  patch: "Write the fix",
  patch_retry: "Write the fix (retry)",
  chain: "Plan the chain",
  chain_retry: "Plan the chain (retry)",
  chain_patch: "Fix one link",
  chain_patch_retry: "Fix one link (retry)",
  report: "Write the report",
};

/** What a person would read: HTML without head, scripts, styles and tags; entities decoded. */
export function visibleText(body: string): string {
  if (!/<[a-z!/]/i.test(body)) return body;
  const stripped = body
    .replace(/^[^<]*?>/, " ")
    .replace(/<[^>]*$/, " ")
    .replace(/<(script|style|head)\b[\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (typeof document === "undefined") return stripped;
  const el = document.createElement("textarea");
  el.innerHTML = stripped;
  return el.value;
}

export function requestText(s: PlanStep): string {
  if (s.body === null || s.body === undefined) return `${s.method} ${s.path}`;
  const body = typeof s.body === "string" ? s.body : JSON.stringify(s.body);
  return `${s.method} ${s.path}\n${s.form ? "(form) " : ""}${body}`;
}

/** Split text around every case-insensitive occurrence of `marker`. */
export function splitMarker(text: string, marker: string): { text: string; hit: boolean }[] {
  if (!marker) return [{ text, hit: false }];
  const out: { text: string; hit: boolean }[] = [];
  const lower = text.toLowerCase();
  const m = marker.toLowerCase();
  let i = 0;
  for (let j = lower.indexOf(m); j !== -1; j = lower.indexOf(m, i)) {
    if (j > i) out.push({ text: text.slice(i, j), hit: false });
    out.push({ text: text.slice(j, j + marker.length), hit: true });
    i = j + marker.length;
  }
  if (i < text.length) out.push({ text: text.slice(i), hit: false });
  return out;
}

export function shortSource(source: string | null): string {
  if (!source) return "";
  return source.replace(/^https:\/\/github\.com\//, "").replace(/\.git$/, "");
}

/** One plain sentence for a step error. The raw log stays in the step's detail for the toggle. */
export function shortStepError(note: string): string {
  if (/not in this folder/i.test(note)) {
    const files = note.match(/not in this folder: ([^.]*)\./);
    if (files) return `Couldn't build this repo: its Dockerfile needs ${files[1].trim()} from the repository root.`;
  }
  if (/COPY failed|image build failed/i.test(note))
    return "Couldn't build this repo: its Dockerfile needs files that aren't in this folder.";
  if (/did not answer its health check/i.test(note)) return "The app didn't answer in the sandbox.";
  if (/only builds prepared targets/i.test(note)) return "This repo can't be built on the public worker.";
  return note.split("\n")[0].slice(0, 180);
}
