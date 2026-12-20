"use client";

import { useEffect, useRef, useState } from "react";
import { cn } from "@/lib/utils";

/*
  The pipeline as a tabbed product panel (CodeRabbit-style): numbered tabs, one large visual,
  one sentence. Every value is from the full OWASP NodeGoat run, gallery/20261218-053059-17ba:
  events.jsonl (routes, scores, the exploit plan and responses, the diff, the re-fire) and
  routing.jsonl (28 calls, all served by deepseek-v4p1-flash-1214-ultrafast).

  Tabs advance on their own while the panel is on screen, until someone picks one. Hover or
  focus pauses. Reduced motion never advances.
*/

const MODEL = "deepseek-v4p1-flash-1214-ultrafast";
const ADVANCE_MS = 6000;

type Tab = { key: string; label: string; title: string; line: string; fact: string };

const TABS: Tab[] = [
  {
    key: "map",
    label: "Map",
    title: "Every route where input meets a risky call",
    line: "Tree-sitter reads the code and follows request input into SQL, MongoDB, eval, shell and file calls.",
    fact: "33 files · 7 routes · 15 candidate paths",
  },
  {
    key: "triage",
    label: "Triage",
    title: "Nexus Auto ranks each path",
    line: "One model call per path, so the riskiest ones are attacked first.",
    fact: "13 paths scored · Nexus Auto",
  },
  {
    key: "exploit",
    label: "Exploit",
    title: "A real attack, fired in a sandbox",
    line: "The model writes the request; the app runs in Docker with no internet. Proof is a value only the payload can produce.",
    fact: "marker pp1337 = 'pp' + 7 × 191",
  },
  {
    key: "patch",
    label: "Patch",
    title: "The smallest fix that removes the cause",
    line: "Source files only, applied all or nothing, shown as a diff.",
    fact: "app/routes/contributions.js · +3 −5",
  },
  {
    key: "refire",
    label: "Re-fire",
    title: "Same request, byte for byte",
    line: "The patched app is rebuilt and the saved exploit is fired again. Normal use has to keep working.",
    fact: "pp1337 gone · normal use still passes",
  },
  {
    key: "report",
    label: "Report",
    title: "A report a two-person team can act on",
    line: "Plain language, tagged with its CWE and OWASP ASVS requirement by a fixed lookup, never by a model.",
    fact: "CWE-95 · ASVS v5.0.0-1.3.2",
  },
];

export function ProductTour() {
  const [active, setActive] = useState(0);
  const [auto, setAuto] = useState(true); // off once someone picks a tab
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [visible, setVisible] = useState(false);
  const [reduced, setReduced] = useState(false);
  const root = useRef<HTMLElement>(null);
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setReduced(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    const el = root.current;
    if (!el || typeof IntersectionObserver === "undefined") return () => mq.removeEventListener("change", sync);
    const io = new IntersectionObserver(([e]) => setVisible(e.isIntersecting), { threshold: 0.4 });
    io.observe(el);
    return () => {
      io.disconnect();
      mq.removeEventListener("change", sync);
    };
  }, []);

  // paused while the pointer is over the panel or keyboard focus is inside it, independently
  const running = auto && visible && !hovered && !focused && !reduced;
  useEffect(() => {
    if (!running) return;
    const t = setTimeout(() => setActive((i) => (i + 1) % TABS.length), ADVANCE_MS);
    return () => clearTimeout(t);
  }, [running, active]);

  const pick = (i: number, focus = false) => {
    setAuto(false);
    setActive(i);
    if (focus) tabs.current[i]?.focus();
  };
  const onKey = (e: React.KeyboardEvent) => {
    const n = TABS.length;
    if (e.key === "ArrowRight") pick((active + 1) % n, true);
    else if (e.key === "ArrowLeft") pick((active - 1 + n) % n, true);
    else if (e.key === "Home") pick(0, true);
    else if (e.key === "End") pick(n - 1, true);
    else return;
    e.preventDefault();
  };

  const tab = TABS[active];
  return (
    <section
      ref={root}
      id="how"
      aria-labelledby="how-title"
      className="mt-28 flex scroll-mt-8 flex-col gap-7"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      onFocusCapture={() => setFocused(true)}
      onBlurCapture={(e) => {
        // moving focus within the section is not leaving it
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setFocused(false);
      }}
    >
      <div className="flex max-w-[720px] flex-col gap-3.5">
        <span className="font-mono text-xs uppercase tracking-[0.1em] text-primary">How it works · OWASP/NodeGoat</span>
        <h2 id="how-title" className="font-heading text-[clamp(2rem,4vw,2.75rem)] leading-none font-black tracking-[-0.035em]">
          From repo to verified fix.
        </h2>
      </div>

      <div role="tablist" aria-label="Pipeline steps" className="grid grid-cols-3 gap-1.5 sm:grid-cols-6" onKeyDown={onKey}>
        {TABS.map((t, i) => {
          const on = i === active;
          return (
            <button
              key={t.key}
              ref={(el) => {
                tabs.current[i] = el;
              }}
              role="tab"
              id={`how-tab-${t.key}`}
              aria-selected={on}
              aria-controls="how-panel"
              tabIndex={on ? 0 : -1}
              onClick={() => pick(i)}
              className="group flex cursor-pointer flex-col gap-2 pb-1 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
            >
              <span className={cn("relative block h-1 overflow-hidden", on ? "bg-primary/15" : "bg-muted group-hover:bg-muted-foreground/30")}>
                {on && (
                  <span
                    key={`${active}-${running}`}
                    className={cn("absolute inset-y-0 left-0 block bg-primary", running ? "animate-[tour-fill_linear_forwards]" : "w-full")}
                    style={running ? { animationDuration: `${ADVANCE_MS}ms` } : undefined}
                  />
                )}
              </span>
              <span className="font-mono text-[11px] text-muted-foreground">{String(i + 1).padStart(2, "0")}</span>
              <span className={cn("text-sm", on ? "font-semibold text-foreground" : "text-muted-foreground group-hover:text-foreground")}>
                {t.label}
              </span>
            </button>
          );
        })}
      </div>

      <div
        role="tabpanel"
        id="how-panel"
        aria-labelledby={`how-tab-${tab.key}`}
        className="grid gap-6 lg:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)] lg:items-center"
      >
        <div className="bg-muted/60 p-2 shadow-card select-none sm:p-6 lg:p-8">
          <div
            key={tab.key}
            className="min-h-[300px] overflow-hidden bg-background p-5 font-mono text-[13px] leading-[1.8] shadow-popover motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-bottom-1 sm:p-7"
          >
            <Visual k={tab.key} />
          </div>
        </div>
        <div className="flex flex-col gap-3">
          <h3 className="font-heading text-2xl font-bold tracking-[-0.02em]">{tab.title}</h3>
          <p className="text-[15px] leading-[1.55] text-muted-foreground">{tab.line}</p>
          <p className="font-mono text-xs text-primary">{tab.fact}</p>
        </div>
      </div>
    </section>
  );
}

function Label({ children, tone = "text-muted-foreground" }: { children: React.ReactNode; tone?: string }) {
  return <span className={cn("mb-1 block font-sans text-[11px] font-semibold uppercase tracking-[0.1em]", tone)}>{children}</span>;
}

// One row per mapped route, with its strongest sink (result.json findings)
const ROUTES: [string, string, string][] = [
  ["POST /contributions", "eval", "contributions.js:32"],
  ["GET /allocations/:userId", "$where", "allocations-dao.js:78"],
  ["POST /login", "usersCol.findOne", "user-dao.js:91"],
  ["POST /signup", "usersCol.findOne", "user-dao.js:104"],
  ["POST /profile", "users.update", "profile-dao.js:78"],
  ["POST /benefits", "usersCol.update", "benefits-dao.js:24"],
  ["POST /memos", "memosCol.insert", "memos-dao.js:23"],
];

// The top six of the 13 triage scores, in the run's order
const SCORES: [string, string, number][] = [
  ["POST /contributions", "eval", 10],
  ["POST /login", "findOne", 9],
  ["GET /allocations/:userId", "$where", 9],
  ["GET /allocations/:userId", "find", 9],
  ["POST /signup", "findOne", 8],
  ["POST /contributions", "update", 2],
];

function Visual({ k }: { k: string }) {
  switch (k) {
    case "map":
      return (
        <div>
          <Label>Express · 7 routes · 15 candidate paths</Label>
          {ROUTES.map(([route, sink, where], i) => (
            <span
              key={`${route}-${sink}`}
              className="flex justify-between gap-4 motion-safe:animate-in motion-safe:fade-in-0"
              style={{ animationDelay: `${i * 60}ms`, animationFillMode: "both" }}
            >
              <span className="truncate">
                {route} <span className="text-muted-foreground">→ {sink}</span>
              </span>
              <span className="hidden shrink-0 text-muted-foreground sm:inline">{where}</span>
            </span>
          ))}
        </div>
      );
    case "triage":
      return (
        <div>
          <Label>Scored by Nexus Auto</Label>
          {SCORES.map(([route, via, score], i) => (
            <span key={`${route}-${via}`} className="grid grid-cols-[minmax(0,1fr)_96px_40px] items-center gap-3">
              <span className={cn("min-w-0 break-words", score < 5 && "text-muted-foreground")}>
                {route} <span className="text-muted-foreground">via {via}</span>
              </span>
              <span className="block h-1.5 bg-muted">
                <span
                  className={cn("block h-full origin-left motion-safe:animate-[tour-grow_0.6s_ease-out_both]", i === 0 ? "bg-exploit" : score >= 5 ? "bg-foreground/70" : "bg-muted-foreground/40")}
                  style={{ width: `${score * 10}%`, animationDelay: `${i * 70}ms` }}
                />
              </span>
              <span className="text-right tabular-nums">{score}/10</span>
            </span>
          ))}
          <span className="mt-3 inline-block bg-route-soft px-2 py-0.5 text-[11px] text-route">{MODEL} ×13</span>
        </div>
      );
    case "exploit":
      return (
        <div className="flex flex-col gap-3">
          <div>
            <Label>Request 1</Label>
            <span className="block">POST /login <span className="text-muted-foreground">userName=user1</span></span>
            <span className="block text-muted-foreground">← 302 /dashboard</span>
          </div>
          <div>
            <Label>Request 2</Label>
            <span className="block break-all">
              POST /contributions <span className="text-muted-foreground">preTax=</span>res.end(&apos;pp&apos;+(7*191))
            </span>
            <span className="block font-bold text-exploit">← HTTP 200</span>
            <span className="block">
              <mark className="bg-exploit-soft px-1 font-bold text-exploit">pp1337</mark>
            </span>
          </div>
          <Label tone="text-exploit">Proven · the server ran the input as code</Label>
        </div>
      );
    case "patch":
      return (
        <div className="overflow-x-auto">
          <Label>app/routes/contributions.js</Label>
          {[
            ["-", "/*jslint evil: true */"],
            ["-", "// Insecure use of eval() to parse inputs"],
            ["-", "const preTax = eval(req.body.preTax);"],
            ["-", "const afterTax = eval(req.body.afterTax);"],
            ["-", "const roth = eval(req.body.roth);"],
            ["+", "const preTax = parseInt(req.body.preTax, 10);"],
            ["+", "const afterTax = parseInt(req.body.afterTax, 10);"],
            ["+", "const roth = parseInt(req.body.roth, 10);"],
          ].map(([sign, line], i) => (
            <span
              key={i}
              className={cn(
                "block whitespace-pre px-2 motion-safe:animate-in motion-safe:fade-in-0",
                sign === "-" ? "bg-exploit-soft" : "bg-fixed-soft",
              )}
              style={{ animationDelay: `${i * 70}ms`, animationFillMode: "both" }}
            >
              {sign} {line}
            </span>
          ))}
        </div>
      );
    case "refire":
      return (
        <div className="flex flex-col gap-3">
          <div>
            <Label>Same request, patched app</Label>
            <span className="block break-all">
              POST /contributions <span className="text-muted-foreground">preTax=</span>res.end(&apos;pp&apos;+(7*191))
            </span>
            <span className="block font-bold text-fixed">← HTTP 200 · the normal page, no pp1337</span>
          </div>
          <div>
            <Label>Normal use</Label>
            <span className="block">POST /contributions <span className="text-muted-foreground">preTax=10 afterTax=5 roth=5</span></span>
            <span className="block text-fixed">← &quot;Contributions updated successfully.&quot;</span>
          </div>
          <Label tone="text-fixed">Fixed · exploit blocked, app still works</Label>
        </div>
      );
    case "report":
      return (
        <div className="flex flex-col gap-3 font-sans text-sm leading-[1.6]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-heading text-base font-semibold">Server-side code injection (eval) on POST /contributions</span>
          </div>
          <div className="flex flex-wrap gap-2 font-mono text-[11px]">
            <span className="bg-muted px-2 py-0.5">CWE-95</span>
            <span className="bg-muted px-2 py-0.5">ASVS v5.0.0-1.3.2</span>
            <span className="bg-fixed-soft px-2 py-0.5 text-fixed">Proven and fixed</span>
          </div>
          <p className="m-0">
            <span className="font-semibold">What was wrong. </span>
            <span className="text-muted-foreground">req.body.preTax, afterTax and roth went into eval, so input ran as code.</span>
          </p>
          <p className="m-0">
            <span className="font-semibold">How it was proven. </span>
            <span className="text-muted-foreground">preTax set to res.end(&apos;pp&apos;+(7*191)) returned pp1337.</span>
          </p>
          <p className="m-0">
            <span className="font-semibold">What changed. </span>
            <span className="text-muted-foreground">eval replaced with parseInt(…, 10); normal use still succeeds.</span>
          </p>
        </div>
      );
    default:
      return null;
  }
}
