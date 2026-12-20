import { cn } from "@/lib/utils";

// Prices read off each vendor's public pricing page on 20 Dec 2026 (screenshots kept outside the
// repo). proofpatch figures are model spend summed from usage.cost in the gallery runs'
// routing.jsonl; see "What a run costs" in the README. Update CHECKED when re-checking.
const CHECKED = "December 2026";

const ROWS: {
  what: string;
  gives: string;
  price: string;
  unit: string;
  ours?: boolean;
}[] = [
  {
    what: "A traditional pentest",
    gives: "Human-led security testing across an application's attack surface, followed by a report.",
    price: "$4,000",
    unit: "per assessment",
  },
  {
    what: "A paid code scanner",
    gives: "Automated vulnerability detection. Your team investigates findings and decides what to fix.",
    price: "From $30",
    unit: "per developer/month",
  },
  {
    what: "A web testing toolkit",
    gives: "Professional tools for security engineers to manually discover and investigate vulnerabilities.",
    price: "$499",
    unit: "per user/year",
  },
  {
    what: "proofpatch",
    gives:
      "Finds exploitable code paths, proves vulnerabilities in a sandbox, generates patches, and replays the same attack to verify the fix.",
    price: "Under $0.01",
    unit: "in model spend per run on a small app",
    ours: true,
  },
];

// Snyk Team ("from $25 / month") is not priced per developer, so it is not a source for this row.
const SOURCES = [
  { label: "Aikido pentest", href: "https://www.aikido.dev/pricing" },
  { label: "GitHub Code Security", href: "https://github.com/security/plans" },
  { label: "Semgrep Teams", href: "https://semgrep.dev/pricing" },
  { label: "Burp Suite Professional", href: "https://portswigger.net/buy/pro" },
];

// CodeRabbit-style stat strip: the numbers that carry the story, no prose around them.
const STATS: { value: string; label: string; ours?: boolean }[] = [
  { value: "<1¢", label: "model spend per run on a small app", ours: true },
  { value: "2 / 2", label: "OWASP NodeGoat flaws proven and fixed", ours: true },
  { value: "28", label: "Nexus Auto calls for the full NodeGoat run" },
  { value: "7", label: "frameworks mapped, exploited and patched" },
];

// Same linear scale for every bar (width = price / $4,000). The proofpatch bars are a few pixels
// wide on purpose: the sliver next to the full bar is the point.
const SPEND: { what: string; price: number; show: string; note?: string; tone: "exploit" | "muted" | "fixed" }[] = [
  { what: "One pentest", price: 4000, show: "$4,000", note: "one assessment", tone: "exploit" },
  { what: "Two scanner seats, one year", price: 720, show: "$720", note: "2 × $30 a month", tone: "muted" },
  { what: "proofpatch every week, one year", price: 0.4, show: "$0.40", note: "52 runs", tone: "fixed" },
  { what: "proofpatch, one run", price: 0.0075, show: "$0.0075", note: "Express demo", tone: "fixed" },
];
const MAX_SPEND = 4000;

/** The landing page's answer to "why not buy a security tool?": what proof costs elsewhere. */
export function Cost() {
  return (
    <section id="cost" aria-labelledby="cost-title" className="mt-24 flex scroll-mt-8 flex-col gap-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 id="cost-title" className="font-heading text-4xl font-black tracking-[-0.03em]">
          What proof costs
        </h2>
        <p className="max-w-[60ch] text-sm text-muted-foreground">
          Security scanners flag potential vulnerabilities. Pentests investigate them. proofpatch goes further: it
          exploits the flaw, generates a fix, and verifies that the same attack no longer works.
        </p>
      </div>

      <ul className="list-none bg-card p-0 shadow-card">
        {ROWS.map((r) => (
          <li
            key={r.what}
            className={cn(
              "grid gap-x-8 gap-y-2 border-t border-border px-6 py-5 first:border-t-0 md:grid-cols-[220px_minmax(0,1fr)_200px] md:items-center",
              r.ours && "bg-fixed-soft",
            )}
          >
            <span className={cn("font-heading text-lg font-semibold tracking-[-0.02em]", r.ours && "text-fixed")}>
              {r.what}
            </span>
            <span className="text-sm leading-normal text-muted-foreground">{r.gives}</span>
            <span className="flex flex-col md:items-end md:text-right">
              <span
                className={cn(
                  "font-heading text-2xl font-black tracking-[-0.03em] tabular-nums",
                  r.ours && "text-fixed",
                )}
              >
                {r.price}
              </span>
              <span className="font-mono text-[11px] text-muted-foreground">{r.unit}</span>
            </span>
          </li>
        ))}
      </ul>

      <ul className="grid list-none grid-cols-2 gap-px bg-border p-0 shadow-card lg:grid-cols-4">
        {STATS.map((st) => (
          <li key={st.label} className={cn("flex flex-col gap-1.5 bg-card px-6 py-5", st.ours && "bg-fixed-soft")}>
            <span
              className={cn(
                "font-heading text-4xl font-black tracking-[-0.03em] tabular-nums",
                st.ours && "text-fixed",
              )}
            >
              {st.value}
            </span>
            <span className="text-[13px] leading-snug text-muted-foreground">{st.label}</span>
          </li>
        ))}
      </ul>

      <figure className="m-0 flex flex-col gap-4 bg-card px-6 py-6 shadow-card">
        <figcaption className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <span className="font-mono text-xs uppercase tracking-[0.1em] text-muted-foreground">
            One year, in US dollars
          </span>
          <span className="font-mono text-[11px] text-muted-foreground">same scale for every bar</span>
        </figcaption>
        <ul className="flex list-none flex-col gap-4 p-0">
          {SPEND.map((row) => {
            const pct = (row.price / MAX_SPEND) * 100;
            return (
              <li key={row.what} className="grid gap-x-4 gap-y-1.5 sm:grid-cols-[minmax(0,220px)_minmax(0,1fr)_auto] sm:items-center">
                <span className={cn("text-sm font-medium", row.tone === "fixed" && "text-fixed")}>{row.what}</span>
                <span className="relative block h-5 overflow-hidden bg-background shadow-popover" aria-hidden>
                  <span
                    className={cn(
                      "absolute inset-y-0 left-0 block",
                      row.tone === "exploit" && "bg-exploit",
                      row.tone === "muted" && "bg-muted-foreground",
                      row.tone === "fixed" && "bg-fixed",
                    )}
                    style={{ width: `max(3px, ${pct}%)` }}
                  />
                </span>
                <span className="flex items-baseline gap-2 sm:justify-end">
                  <span
                    className={cn(
                      "font-heading text-lg font-black tracking-[-0.02em] tabular-nums",
                      row.tone === "fixed" && "text-fixed",
                    )}
                  >
                    {row.show}
                  </span>
                  {row.note && <span className="font-mono text-[11px] text-muted-foreground">{row.note}</span>}
                </span>
              </li>
            );
          })}
        </ul>
      </figure>

      <p className="text-xs leading-relaxed italic text-muted-foreground">
        Not direct replacements: pentests and commercial tools cover far more. proofpatch figures are model spend
        only. Vendor prices as of {CHECKED}:{" "}
        {SOURCES.map((s, i) => (
          <span key={s.href}>
            <a href={s.href} target="_blank" rel="noreferrer" className="underline underline-offset-2 hover:text-foreground">
              {s.label}
            </a>
            {i < SOURCES.length - 1 ? ", " : "."}
          </span>
        ))}
      </p>
    </section>
  );
}
