import { cn } from "@/lib/utils";

// Prices read off each vendor's public pricing page on 20 Dec 2026 (screenshots kept outside the
// repo): Aikido pentest, GitHub Code Security, Semgrep Teams, Burp Suite Professional. Snyk Team
// ("from $25 / month") is not priced per developer, so it is not a source for the scanner row.
// proofpatch figures are model spend summed from usage.cost in the gallery runs' routing.jsonl;
// see "What a run costs" in the README.

// CodeRabbit-style stat strip: the numbers that carry the story, no prose around them.
const STATS: { value: string; label: string; ours?: boolean }[] = [
  { value: "<1¢", label: "model spend per run on a small app", ours: true },
  { value: "2 / 2", label: "OWASP NodeGoat flaws proven and fixed", ours: true },
  { value: "28", label: "Nexus Auto calls for the full NodeGoat run" },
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

      {/* The price comparison as an animated chart (log scale). Reduced motion gets its final frame. */}
      <picture className="block">
        <source media="(prefers-reduced-motion: reduce)" srcSet="/images/proofpatch-cost-comparison-final.png" />
        <img
          src="/images/proofpatch-cost-comparison.gif"
          width={1600}
          height={709}
          loading="lazy"
          decoding="async"
          className="block h-auto w-full select-none"
          alt="Log-scale chart of what security testing costs: a traditional pentest $4,000 per assessment, a web testing toolkit $499 per user per year, a paid code scanner from $30 per developer per month, and proofpatch under $0.01 in model spend per run on a small app."
        />
      </picture>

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

    </section>
  );
}
