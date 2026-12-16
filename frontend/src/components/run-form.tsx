"use client";

import { useState } from "react";
import { HugeiconsIcon } from "@hugeicons/react";
import { GithubIcon, Loading03Icon, SourceCodeIcon } from "@hugeicons/core-free-icons";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { type Health, type Mode, normalizeRepoUrl, startRun } from "@/lib/api";

const EXAMPLES = [
  { label: "Demo app", url: "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express" },
  { label: "NestJS app", url: "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-nest" },
  { label: "OWASP NodeGoat", url: "https://github.com/OWASP/NodeGoat" },
];

export function RunForm({
  health,
  busy,
  onStarted,
}: {
  health: Health | null;
  busy: boolean;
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
      <Tabs value={tab} onValueChange={(v) => setTab(v as "repo" | "paste")}>
        <TabsList className="w-full">
          <TabsTrigger value="repo">
            <HugeiconsIcon icon={GithubIcon} size={15} /> GitHub repo
          </TabsTrigger>
          <TabsTrigger value="paste">
            <HugeiconsIcon icon={SourceCodeIcon} size={15} /> Paste code
          </TabsTrigger>
        </TabsList>
        <TabsContent value="repo" className="pt-4">
          <label htmlFor="repo-url" className="sr-only">
            Public GitHub repo URL
          </label>
          <Input
            id="repo-url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://github.com/owner/repo"
            className="h-14 px-0.5 font-mono text-[15px]"
            autoComplete="off"
            spellCheck={false}
          />
          <p className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
            Try:
            {EXAMPLES.map((ex) => (
              <button
                key={ex.label}
                type="button"
                onClick={() => setUrl(ex.url)}
                className="rounded-[2px] font-mono text-[12px] text-foreground underline decoration-border underline-offset-4 hover:decoration-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
              >
                {ex.label}
              </button>
            ))}
          </p>
        </TabsContent>
        <TabsContent value="paste" className="pt-4">
          <label htmlFor="paste-code" className="sr-only">
            JavaScript or Express code
          </label>
          <Textarea
            id="paste-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder={"app.get('/files', (req, res) => {\n  res.sendFile(req.query.name);\n});"}
            className="min-h-40 font-mono text-[13px]"
            spellCheck={false}
          />
          <p className="mt-3 text-sm text-muted-foreground">
            A snippet is not a runnable app, so pasted code is read and reasoned about but never run. Its findings stay
            &ldquo;found, not yet proven&rdquo;.
          </p>
        </TabsContent>
      </Tabs>

      <div className="mt-5 flex flex-col gap-3 border-t border-border pt-4 sm:flex-row sm:items-center sm:justify-between">
        <p className="font-mono text-[11.5px] leading-relaxed text-muted-foreground">
          {health === null
            ? "Connecting to the worker…"
            : mode === "full"
              ? health.public && !prepared
                ? "Runs in a fresh sandbox that is destroyed afterwards: builds the repo, attacks it, patches it, re-fires the same attack."
                : "Runs in a Docker sandbox with no internet access, then patches and re-fires the same attack."
              : health.public
                ? health.sandbox
                  ? "Only the example repos run in the sandbox here. Any other repo is read and reasoned about, never run."
                  : "This public version never runs code: it finds and reasons, but proves nothing."
                : tab === "repo"
                  ? "Docker isn't running, so this run can find and reason but not prove."
                  : "Reasoning only: nothing is run."}
        </p>
        <Button type="submit" size="lg" disabled={sending || busy || health === null} className="shrink-0">
          {(sending || busy) && <HugeiconsIcon icon={Loading03Icon} size={16} className="motion-safe:animate-spin" />}
          {busy ? "Run in progress" : mode === "full" ? "Find, prove and fix" : "Find and reason"}
          <span aria-hidden className="ml-1 font-normal">↗</span>
        </Button>
      </div>
      {error && (
        <p role="alert" className="mt-3 text-sm text-exploit">
          {error}
        </p>
      )}
    </form>
  );
}
