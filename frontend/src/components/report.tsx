"use client";

import { HugeiconsIcon } from "@hugeicons/react";
import { Download04Icon } from "@hugeicons/core-free-icons";
import { Button } from "@/components/ui/button";
import type { Plan } from "@/lib/api";
import { requestText } from "@/lib/format";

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

export function Report({
  runId,
  markdown,
  prose,
  proseBy,
}: {
  runId: string;
  markdown: string;
  prose: Record<string, string> | null;
  proseBy: string | null;
}) {
  return (
    <section aria-labelledby="report-title" className="rounded-lg border bg-card p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-prose">
          <h2 id="report-title" className="text-base font-semibold">
            Report
          </h2>
          {prose?.summary && <p className="mt-1 text-lg leading-snug">{prose.summary}</p>}
        </div>
        <Button variant="outline" onClick={() => download(markdown, runId)}>
          <HugeiconsIcon icon={Download04Icon} size={16} /> Download report
        </Button>
      </div>
      {prose && (
        <dl className="mt-4 grid gap-4 md:grid-cols-3">
          {SECTIONS.map(([key, label]) => (
            <div key={key}>
              <dt className="text-sm font-medium">{label}</dt>
              <dd className="mt-1 text-sm leading-relaxed text-muted-foreground">{prose[key]}</dd>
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
    <section aria-labelledby="proposed-title" className="rounded-lg border border-dashed bg-card p-5">
      <h2 id="proposed-title" className="text-base font-semibold">
        Proposed proof for <code className="font-mono">{route}</code>, not run
      </h2>
      <p className="mt-1 max-w-prose text-sm text-muted-foreground">{plan.explanation}</p>
      <div className="mt-3 space-y-2">
        {plan.steps.map((s, i) => (
          <pre key={i} className="overflow-x-auto whitespace-pre-wrap break-words rounded-md bg-code px-3.5 py-3 font-mono text-[12.5px] text-slate-100">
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
