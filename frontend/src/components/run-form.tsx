"use client";

import { useState } from "react";
import { HugeiconsIcon } from "@hugeicons/react";
import { Loading03Icon } from "@hugeicons/core-free-icons";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { type Health, type Mode, normalizeRepoUrl, startRun } from "@/lib/api";

const EXAMPLES = [
  { label: "Demo app", url: "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express" },
  { label: "NestJS app", url: "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-nest" },
  { label: "Next.js app", url: "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-next" },
  { label: "Django app", url: "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-django" },
  { label: "Laravel app", url: "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-laravel" },
  { label: "OWASP NodeGoat", url: "https://github.com/OWASP/NodeGoat" },
];

export function RunForm({
  health,
  busy,
  offline = false,
  onStarted,
}: {
  health: Health | null;
  busy: boolean;
  /** The health check failed: say so, instead of "Connecting to the worker…" for ever. */
  offline?: boolean;
  onStarted: (runId: string) => void;
}) {
  const [tab, setTab] = useState<"repo" | "paste">("repo");
  const [url, setUrl] = useState("");
  const [code, setCode] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // The public worker proves its prepared repos, and any public repo when throwaway sandboxes are on;
  // the local worker proves anything when Docker is up.
  const prepared = (health?.full_sources ?? []).some((s) => normalizeRepoUrl(s.url) === normalizeRepoUrl(url));
  const provable = health?.public ? prepared || !!health.remote_sandbox : true;
  const canProve = !!health?.sandbox && provable;
  const mode: Mode = tab === "paste" || !canProve ? "reason" : "full";

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const input = tab === "repo" ? { source: url.trim() } : { code };
    if (tab === "repo" && !url.trim()) return setError("Paste the URL of a public GitHub repo.");
    if (tab === "paste" && !code.trim()) return setError("Paste some JavaScript or Express code.");
    setSending(true);
    try {
      const r = await startRun(input, mode);
      onStarted(r.run_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The worker did not answer.");
    } finally {
      setSending(false);
    }
  }

  return (
    <form onSubmit={submit}>
      <Tabs value={tab} onValueChange={(v) => setTab(v as "repo" | "paste")} className="gap-6">
        <div className="flex flex-wrap items-baseline justify-between gap-4">
          <h2 className="font-heading text-[clamp(2rem,4.5vw,3.5rem)] leading-[1.02] font-black tracking-[-0.04em]">Run a proof</h2>
          <TabsList>
            <TabsTrigger value="repo">GitHub repo</TabsTrigger>
            <TabsTrigger value="paste">Paste code</TabsTrigger>
          </TabsList>
        </div>

        <div className="flex flex-col gap-6 bg-card p-8 shadow-popover shadow-panel">
          <TabsContent value="repo" className="flex flex-col gap-5">
            <label htmlFor="repo-url" className="flex flex-col gap-2">
              <span className="text-xs font-semibold uppercase tracking-[0.1em] text-muted-foreground">
                Public GitHub repo URL
              </span>
              <Input
                id="repo-url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://github.com/owner/repo"
                className="h-12 px-0 font-mono text-lg"
                autoComplete="off"
                spellCheck={false}
              />
            </label>
            <p className="flex flex-wrap items-center gap-2 font-mono text-[13px] text-muted-foreground">
              Try
              {EXAMPLES.map((ex) => (
                <button
                  key={ex.label}
                  type="button"
                  onClick={() => setUrl(ex.url)}
                  className="px-2.5 py-1 text-foreground shadow-popover transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                >
                  {ex.label}
                </button>
              ))}
            </p>
          </TabsContent>
          <TabsContent value="paste">
            <label htmlFor="paste-code" className="flex flex-col gap-2">
              <span className="text-xs font-semibold uppercase tracking-[0.1em] text-muted-foreground">
                Code snippet
              </span>
              <Textarea
                id="paste-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder={"app.get('/files', (req, res) => {\n  res.sendFile(req.query.name);\n});"}
                className="min-h-40 font-mono text-sm leading-[1.7]"
                spellCheck={false}
              />
            </label>
          </TabsContent>

          <div className="flex flex-col gap-4 border-t border-border pt-5 sm:flex-row sm:items-center sm:justify-between sm:gap-5">
            <p className="flex-1 text-sm leading-relaxed text-muted-foreground sm:basis-80" aria-live="polite">
              {offline
                ? "The worker is offline right now, so a run can't start. Reload the page to check again."
                : health === null
                ? "Connecting to the worker…"
                : tab === "paste"
                  ? "A snippet is not a runnable app, so pasted code is read and reasoned about but never run. Its findings stay found, not yet proven."
                  : mode === "full"
                    ? health.public && !prepared
                      ? "Runs in a fresh sandbox that is destroyed afterwards: builds the repo, attacks it, patches it, re-fires the same attack."
                      : "Runs in a Docker sandbox with no internet access, then patches and re-fires the same attack."
                    : health.public
                      ? health.sandbox
                        ? "Only the example repos run in the sandbox here. Any other repo is read and reasoned about, never run."
                        : "This public version never runs code: it finds and reasons, but proves nothing."
                      : "Docker isn't running, so this run can find and reason but not prove."}
            </p>
            <Button type="submit" size="lg" disabled={sending || busy || health === null} className="shrink-0">
              {(sending || busy) && <HugeiconsIcon icon={Loading03Icon} size={16} className="motion-safe:animate-spin" />}
              {busy ? "Run in progress" : mode === "full" ? "Find, prove and fix" : "Find and reason"}
              <span aria-hidden className="ml-1 font-normal">↗</span>
            </Button>
          </div>
          {error && (
            <p role="alert" className="text-sm text-exploit">
              {error}
            </p>
          )}
        </div>
      </Tabs>
    </form>
  );
}
