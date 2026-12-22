"use client";

import { useState } from "react";
import Link from "next/link";
import { useAuth } from "@clerk/nextjs";
import { openPullRequest, type PullRequestResult } from "@/lib/api";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { SectionLabel } from "./section-label";

/** Open a run's verified patch as a GitHub PR. The worker checks identity and repository permission. */
export function OpenPullRequest({ runId, source, defaultTitle, configured, healthFailed, onRetryHealth }: {
  runId: string;
  source: string;
  defaultTitle: string;
  configured: boolean | undefined;
  healthFailed: boolean;
  onRetryHealth: () => void;
}) {
  const { isLoaded, isSignedIn, getToken } = useAuth();
  const [title, setTitle] = useState(defaultTitle);
  const [base, setBase] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [opened, setOpened] = useState<PullRequestResult | null>(null);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const token = await getToken();
      if (!token) throw new Error("Sign in again to open a pull request.");
      const result = await openPullRequest(runId, token, {
        title: title.trim(),
        base: base.trim() || undefined,
      });
      setOpened(result);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The pull request could not be opened.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="open-pr-title" className="bg-card px-5 py-6 shadow-card sm:px-7">
      <SectionLabel>Ship the fix</SectionLabel>
      <h2 id="open-pr-title" className="mt-1 font-heading text-xl font-semibold tracking-[-0.02em]">
        Open a pull request
      </h2>
      {opened ? (
        <div className="mt-3">
          <p className="text-[15px] leading-relaxed text-muted-foreground">
            Pull request #{opened.number} is open on <code>{opened.base}</code> from <code>{opened.branch}</code>.
          </p>
          <a href={opened.url} target="_blank" rel="noreferrer"
             className={buttonVariants({ variant: "outline", size: "sm", className: "mt-4" })}>
            View pull request on GitHub
          </a>
        </div>
      ) : healthFailed ? (
        <div className="mt-3">
          <p role="alert" className="text-[15px] leading-relaxed text-muted-foreground">
            The worker did not answer, so pull request availability is unknown.
          </p>
          <Button type="button" variant="outline" size="sm" className="mt-4" onClick={onRetryHealth}>
            Retry worker check
          </Button>
        </div>
      ) : configured === undefined ? (
        <p className="mt-2 text-[15px] text-muted-foreground">Checking whether this worker can open pull requests…</p>
      ) : !configured ? (
        <p className="mt-2 text-[15px] leading-relaxed text-muted-foreground">
          This worker is not configured to open pull requests yet. The patch above is still available as a diff.
        </p>
      ) : !isLoaded ? (
        <p className="mt-2 text-[15px] text-muted-foreground">Checking your session…</p>
      ) : !isSignedIn ? (
        <>
          <p className="mt-2 text-[15px] leading-relaxed text-muted-foreground">
            Sign in with a GitHub account that can write to the scanned repository.
          </p>
          <Link href={`/sign-in?returnUrl=${encodeURIComponent(`/?run=${runId}`)}`} className={buttonVariants({ variant: "outline", size: "sm", className: "mt-4" })}>
            Sign in to open a PR
          </Link>
        </>
      ) : (
        <form onSubmit={submit} className="mt-4 space-y-4">
          <p className="text-sm leading-relaxed text-muted-foreground">
            Creates a new branch and pull request on the scanned repository. proofpatch never merges it.
          </p>
          <p className="break-all font-mono text-xs text-quiet">{source}</p>
          <div className="space-y-2">
            <label htmlFor="pr-title" className="text-sm font-medium text-ink">Title</label>
            <Input id="pr-title" value={title} onChange={(event) => setTitle(event.target.value)}
                   maxLength={72} required disabled={busy} />
          </div>
          <div className="space-y-2">
            <label htmlFor="pr-base" className="text-sm font-medium text-ink">Base branch (optional)</label>
            <Input id="pr-base" value={base} onChange={(event) => setBase(event.target.value)}
                   placeholder="Use the run's branch or repository default" disabled={busy} />
          </div>
          {error && <p role="alert" className="text-sm text-fail-ink">{error}</p>}
          <Button type="submit" disabled={busy || !title.trim()} className="w-full">
            {busy ? "Opening pull request…" : "Open pull request"}
          </Button>
        </form>
      )}
    </section>
  );
}
