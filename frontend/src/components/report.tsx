"use client";

import { useEffect, useRef, useState } from "react";
import { HugeiconsIcon } from "@hugeicons/react";
import { Copy01Icon, Download04Icon, Pdf02Icon, Tick02Icon } from "@hugeicons/core-free-icons";
import { Button } from "@/components/ui/button";
import type { Plan } from "@/lib/api";
import { requestText } from "@/lib/format";
import { downloadReportPdf } from "@/lib/report-pdf";
import { SectionLabel } from "./section-label";

const SECTIONS: [string, string][] = [
  ["what_was_wrong", "What was wrong"],
  ["how_it_was_proven", "How it was proven"],
  ["what_changed", "What changed"],
];

function download(markdown: string, runId: string) {
  const url = URL.createObjectURL(new Blob([markdown], { type: "text/markdown" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: `proofpatch-${runId}.md` });
  a.click();
  URL.revokeObjectURL(url);
}

/** Copy-fix-prompt and Markdown/PDF download buttons for a report. */
export function ReportDownloads({
  runId,
  markdown,
  prompt,
}: {
  runId: string;
  markdown: string;
  prompt?: string | null;
}) {
  const [state, setState] = useState<"idle" | "busy" | "error">("idle");
  const [copy, setCopy] = useState<"idle" | "copied" | "error">("idle");
  const copyTimer = useRef<number | null>(null);

  useEffect(() => () => {
    if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
  }, []);

  async function pdf() {
    if (state === "busy") return;
    setState("busy");
    try {
      await downloadReportPdf(markdown, runId);
      setState("idle");
    } catch {
      setState("error");
    }
  }

  async function copyPrompt() {
    if (!prompt) return;
    try {
      await navigator.clipboard.writeText(prompt);
      setCopy("copied");
      if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
      copyTimer.current = window.setTimeout(() => setCopy("idle"), 2000);
    } catch {
      setCopy("error");
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      {prompt && (
        <Button
          onClick={copyPrompt}
          title="Paste into Claude Code, Codex, Cursor, or any AI coding agent"
          aria-label="Copy the fix prompt for your AI coding agent"
        >
          <HugeiconsIcon icon={copy === "copied" ? Tick02Icon : Copy01Icon} size={16} />
          {copy === "copied" ? "Copied" : "Copy AI fix prompt"}
        </Button>
      )}
      <Button variant="outline" onClick={() => download(markdown, runId)}>
        <HugeiconsIcon icon={Download04Icon} size={16} /> Markdown
      </Button>
      <Button variant="outline" onClick={pdf} disabled={state === "busy"} aria-busy={state === "busy"}>
        <HugeiconsIcon icon={Pdf02Icon} size={16} /> {state === "busy" ? "Preparing PDF…" : "PDF"}
      </Button>
      {state === "error" && (
        <span role="alert" className="text-xs text-exploit">
          Could not make the PDF. Try again.
        </span>
      )}
      {copy === "error" && (
        <span role="alert" className="text-xs text-exploit">
          Could not copy the prompt. Your browser blocked the clipboard.
        </span>
      )}
    </div>
  );
}

export function Report({
  runId,
  markdown,
  prose,
  proseBy,
  prompt,
}: {
  runId: string;
  markdown: string;
  prose: Record<string, string> | null;
  proseBy: string | null;
  prompt: string | null;
}) {
  return (
    <section aria-labelledby="report-title" className="border-t border-border pt-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-prose">
          <SectionLabel>Report</SectionLabel>
          <h2 id="report-title" className="sr-only">
            Report
          </h2>
          {prose?.summary && <p className="mt-2 font-heading text-[1.35rem] leading-snug tracking-[-0.02em]">{prose.summary}</p>}
        </div>
        <ReportDownloads runId={runId} markdown={markdown} prompt={prompt} />
      </div>
      {prose && (
        <dl className="mt-5 grid gap-6 border-t border-border pt-5 md:grid-cols-3 md:divide-x md:divide-border md:gap-0">
          {SECTIONS.map(([key, label]) => (
            <div key={key} className="md:px-5 md:first:pl-0 md:last:pr-0">
              <dt className="font-mono text-[11px] uppercase tracking-[0.08em] text-muted-foreground">{label}</dt>
              <dd className="mt-1.5 text-sm leading-relaxed">{prose[key]}</dd>
            </div>
          ))}
        </dl>
      )}
      <p className="mt-4 text-xs text-muted-foreground">
        Facts, tags and code come from the run record.{" "}
        {proseBy === "model" ? "Nexus wrote only the wording above." : proseBy === "template" ? "The wording above is built from the same facts." : ""}
      </p>
    </section>
  );
}

/** Reason-only runs: the exploit Nexus would fire, shown but never run. */
export function ProposedProof({ route, plan }: { route: string | undefined; plan: Plan }) {
  return (
    <section aria-labelledby="proposed-title" className="border-y border-dashed border-border py-6">
      <SectionLabel>Proposed proof</SectionLabel>
      <h2 id="proposed-title" className="mt-2 font-heading text-xl font-semibold tracking-[-0.03em]">
        Proposed proof for <code className="font-mono text-[0.86em] font-medium">{route}</code>, not run
      </h2>
      <p className="mt-1 max-w-prose text-sm text-muted-foreground">{plan.explanation}</p>
      <div className="mt-3 space-y-2">
        {plan.steps.map((s, i) => (
          <pre key={i} className="overflow-x-auto whitespace-pre-wrap break-words rounded-none border border-transparent dark:border-border bg-code px-3.5 py-3 font-mono text-[12.5px] text-[#f1f2f4]">
            {requestText(s)}
          </pre>
        ))}
      </div>
      <p className="mt-3 max-w-prose text-sm text-muted-foreground">
        If the flaw is real, the response would contain <code className="font-mono text-foreground">{plan.marker}</code>.
        Run proofpatch locally with Docker to prove it in the sandbox.
      </p>
    </section>
  );
}
