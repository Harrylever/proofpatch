import { CostChart } from "@/components/cost-chart";
import { cn } from "@/lib/utils";

// Prices read off each vendor's public pricing page on 20 Dec 2026 (screenshots kept outside the
// repo): Aikido pentest, GitHub Code Security, Semgrep Teams, Burp Suite Professional. Snyk Team
// ("from $25 / month") is not priced per developer, so it is not a source for the scanner row.
// proofpatch figures are model spend summed from usage.cost in the gallery runs' routing.jsonl;
// see "What a run costs" in the README.

// CodeRabbit-style stat strip: the numbers that carry the story, no prose around them.
const STATS: { value: string; label: string; ours?: boolean }[] = [
  { value: "<1¢", label: "model spend per run on a small app", ours: true },
  { value: "2 / 2", label: "documented OWASP NodeGoat benchmark flaws proven (+2 bonus exploits, 1 fixed)", ours: true },
  { value: "28", label: "model calls for the full NodeGoat run (US$0.15)" },
  { value: "7", label: "frameworks mapped, exploited and patched" },
];

/** The landing page's answer to "why not buy a security tool?": what proof costs elsewhere. */
export function Cost() {
  return (
    <section id="cost" aria-labelledby="cost-title" className="mt-24 flex scroll-mt-8 flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
        <div className="flex flex-col gap-3">
          <span className="font-mono text-xs uppercase tracking-[0.1em] text-primary">Built for small teams</span>
          <h2 id="cost-title" className="font-heading text-4xl font-black tracking-[-0.03em]">
            What proof costs
          </h2>
        </div>
        <p className="max-w-[50ch] text-sm text-muted-foreground">
          Scanners flag. Pentests investigate. proofpatch exploits the flaw, fixes it, and proves the same attack
          fails.
        </p>
      </div>

      {/* The price comparison as an animated chart (log scale), with a stop control. */}
      <CostChart />

      <p className="m-0 font-mono text-[11px] leading-relaxed text-muted-foreground">
        Typical list prices. Units differ by product: per assessment, per user, per developer, per run.
      </p>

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

      {/* The benchmark counts NodeGoat's own documented flaws, not every finding the run proved;
          say so here so "2 / 2" and the funnel's "4 exploited" read as the two different counts they are.
          The scope is the one the saved run (18 Dec) was scored against: the current mapper also covers
          SSRF and open redirect, which that run listed as not mapped yet. */}
      <p className="m-0 max-w-[90ch] text-xs leading-relaxed text-muted-foreground">
        NodeGoat benchmark, as scored when this run was recorded (18 Dec): the two documented flaws proofpatch mapped
        then, eval on POST /contributions and $where on GET /allocations/:userId, both proven by marker; the eval was
        patched and the same attack re-fired. The same run confirmed two more exploits (find on GET
        /allocations/:userId, findOne on POST /signup). The current build also maps SSRF and open redirect;
        NodeGoat&apos;s template-rendered XSS and its other non-mapped flaws stay outside the scope.
      </p>

    </section>
  );
}
