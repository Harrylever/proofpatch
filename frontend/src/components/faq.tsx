"use client";

import Link from "next/link";
import { useState } from "react";
import { cn } from "@/lib/utils";

/*
  Common questions, on the landing page. A button + region per item (not <details>) so the answer
  can animate open *and* closed: the panel transitions grid-template-rows 0fr → 1fr over 700ms,
  with the plus turning into a close mark on the same clock. Answers stay in the HTML. Reduced
  motion turns the transitions off. Answers mirror README.md and /docs; keep them in step.
*/

const CONTAINER = "mx-auto w-full max-w-[1120px] px-5 sm:px-8";

type QA = { q: string; a: React.ReactNode };

const ITEMS: QA[] = [
  {
    q: "What does a run cost?",
    a: (
      <>
        Model spend is under one US cent on a small app (US$0.0039–0.0099 across the demo apps in the gallery) and
        about 15 cents for the full OWASP NodeGoat benchmark. Every call&apos;s cost is recorded in the run&apos;s
        routing trace. Docker and hosting are not included.
      </>
    ),
  },
  {
    q: "Which frameworks does it support?",
    a: (
      <>
        Thirteen, each mapped, proven in a sandbox and fixed: Express, Fastify, Hono, NestJS, Next.js, Remix,
        SvelteKit, Nuxt, Go (net/http, Gin, Echo, Fiber, Chi, gorilla/mux), FastAPI, Flask, Django and Laravel. Koa,
        Hapi, Sails, Bottle and others are recognised but not scanned yet — proofpatch stops early and says so.{" "}
        <Link href="/docs#frameworks" className="text-signal underline-offset-4 hover:underline">
          Full list
        </Link>
        .
      </>
    ),
  },
  {
    q: "What counts as proof, and what counts as fixed?",
    a: (
      <>
        Proof is a marker that can only appear in a response if the exploit actually ran — for code execution, bound
        to a per-run nonce the server computes. Fixed means the same exploit (plus bypass variants) is fired again in
        a fresh sandbox and no longer works, while an ordinary request to the same route still succeeds. Anything
        found but not proven is labelled “found, not yet proven”, never reported as a confirmed flaw.
      </>
    ),
  },
  {
    q: "Does it ever open a pull request, commit or merge?",
    a: (
      <>
        Only when you ask, and it never merges anything. From a run proven by a marker and fixed, a signed-in GitHub
        collaborator with write access can open the patch as a pull request when the worker is configured for it;
        otherwise the patch is shown as a diff you apply yourself. PR Guard posts a check and a comment on pull
        requests you open, and can block a merge only if you
        mark <code className="bg-chip px-1.5 py-0.5 font-mono text-[13.5px]">proofpatch / re-fire</code> as a required
        check in your repository&apos;s branch protection rules.
      </>
    ),
  },
  {
    q: "Can the model fake a verdict?",
    a: (
      <>
        No. The model proposes the exploit, the patch and the prose; code sets every verdict from what the sandbox
        observed. CWE and ASVS tags come from a fixed lookup, not a model, and a model&apos;s judgement never upgrades
        a finding to “proven”.
      </>
    ),
  },
  {
    q: "Where does my code run?",
    a: (
      <>
        On the public site, prepared demo targets run in the worker&apos;s Docker sandbox with no internet, no published
        ports and a read-only filesystem. Any other public repo runs in a throwaway Railway sandbox, created for the run
        and destroyed when it ends, if the worker has remote sandboxes enabled; otherwise it is only read and reasoned
        about. On a worker you host locally, runs use your own Docker sandbox. Pasted code is never run anywhere.
      </>
    ),
  },
  {
    q: "Can I use it on a private repository?",
    a: (
      <>
        Not yet. The site accepts public GitHub URLs only, so a private repo cannot get a proven exploit today. The
        proofpatch-guard GitHub App can be installed on one, but its pull requests get a neutral “no guarded exploits”
        check.
      </>
    ),
  },
  {
    q: "Does the public site keep other visitors' runs?",
    a: (
      <>
        Yes, but it does not list them. The code you submit and the run&apos;s report and results are saved on the
        worker, and anyone with the run link can open the run. The public ledger shows only the saved gallery runs. Each
        visitor is also capped at a few runs an hour.
      </>
    ),
  },
  {
    q: "How do I remove PR Guard?",
    a: (
      <>
        Uninstall the proofpatch-guard GitHub App from the repository&apos;s settings. Existing checks and comments
        stay on your pull requests as ordinary GitHub history, and nothing was ever written to your code.
      </>
    ),
  },
];

function FaqItem({ item, index }: { item: QA; index: number }) {
  const [open, setOpen] = useState(false);
  const panelId = `faq-panel-${index}`;
  return (
    <div className="border-b border-hairline">
      <h3 className="m-0">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={panelId}
          onClick={() => setOpen((v) => !v)}
          className="flex w-full cursor-pointer items-baseline justify-between gap-6 py-6 text-left text-[19px] font-medium tracking-[-0.015em] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <span>{item.q}</span>
          <span
            aria-hidden
            className={cn(
              "shrink-0 font-mono text-[20px] leading-none font-normal text-quiet transition-transform duration-700 motion-reduce:transition-none",
              open && "rotate-45",
            )}
          >
            +
          </span>
        </button>
      </h3>
      <div
        id={panelId}
        role="region"
        aria-hidden={!open}
        inert={!open}
        className={cn(
          "grid transition-[grid-template-rows] duration-700 ease-[cubic-bezier(0.32,0.72,0,1)] motion-reduce:transition-none",
          open ? "grid-rows-[1fr]" : "grid-rows-[0fr]",
        )}
      >
        <div className="min-h-0 overflow-hidden">
          <div
            className={cn(
              "max-w-[68ch] pr-8 pb-7 text-[16px] leading-[1.75] text-quiet transition-opacity duration-700 motion-reduce:transition-none",
              open ? "opacity-100" : "opacity-0",
            )}
          >
            {item.a}
          </div>
        </div>
      </div>
    </div>
  );
}

export function Faq() {
  return (
    <section id="faq" aria-labelledby="faq-title" className={`${CONTAINER} scroll-mt-8 py-20 sm:py-28`}>
      <p className="mb-5 text-[15px] font-medium text-quiet">Questions</p>
      <div className="flex flex-wrap items-end justify-between gap-x-16 gap-y-6">
        <h2
          id="faq-title"
          className="max-w-[760px] font-heading text-[clamp(2.25rem,5vw,4rem)] leading-[1.02] font-semibold tracking-[-0.045em] text-ink"
        >
          Before you point it at your repo.
        </h2>
        <p className="m-0 max-w-[360px] text-[17px] leading-[1.7] text-quiet">
          Short answers; the{" "}
          <Link href="/docs" className="text-signal underline-offset-4 hover:underline">
            docs
          </Link>{" "}
          have the details.
        </p>
      </div>

      <div className="mt-12 border-t border-hairline sm:mt-16">
        {ITEMS.map((item, i) => (
          <FaqItem key={item.q} item={item} index={i} />
        ))}
      </div>
    </section>
  );
}
