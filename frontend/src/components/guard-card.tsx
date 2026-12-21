"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { getGuardStatus, type GuardStatus } from "@/lib/api";
import { HugeiconsIcon } from "@hugeicons/react";
import { GithubIcon } from "@hugeicons/core-free-icons";
import { buttonVariants } from "@/components/ui/button";
import { SectionLabel } from "./section-label";

/** "owner/name" for a GitHub URL, or null for anything else. Mirrors guard.repo_of on the worker. */
function repoOf(source: string | null | undefined): string | null {
  const m = (source ?? "").match(/^https?:\/\/github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/[\w.-]+(?:\/.*)?)?\/?$/i);
  return m ? `${m[1]}/${m[2]}`.toLowerCase() : null;
}

/**
 * PR Guard on the run page: what happens to proven exploits when a pull request touches the repo.
 * Real state from the worker (/guard/status). Nothing is shown when PR Guard is not configured
 * there (installing the App cannot switch it on). The status is fetched again whenever the page
 * regains focus, so installing the App in the new tab updates the card on return; a failed request
 * is retried and offers a manual retry.
 */
export function GuardCard({ source, proof }: { source: string | null | undefined; proof: "marker" | "judged" }) {
  const repo = repoOf(source);
  const [status, setStatus] = useState<GuardStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const latest = useRef(0); // only the newest request may update the card (focus and visibility refreshes overlap)

  const load = useCallback(() => {
    if (!repo || proof !== "marker") return;
    const id = ++latest.current;
    getGuardStatus(repo)
      .then((s) => {
        if (id !== latest.current) return; // an older response arrived late: ignore it
        setStatus(s);
        setFailed(false);
      })
      .catch(() => {
        if (id !== latest.current) return;
        setFailed(true);
        setAttempt((n) => n + 1); // re-arm the retry timer after every failure
      });
  }, [repo, proof]);

  useEffect(() => {
    if (!repo || proof !== "marker") return;
    load();
    const onVisible = () => {
      if (document.visibilityState === "visible") load();
    };
    window.addEventListener("focus", load);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      latest.current += 1; // pending callbacks from this effect are now stale
      window.removeEventListener("focus", load);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [repo, proof, load]);

  useEffect(() => {
    if (!failed || status) return; // retry a failed first load every 5 s until the worker answers
    const id = window.setTimeout(load, 5000);
    return () => window.clearTimeout(id);
  }, [failed, status, attempt, load]);

  if (!repo || proof !== "marker") return null;
  if (!status) {
    if (!failed) return null;
    return (
      <section aria-labelledby="guard-title" className="bg-card px-5 py-6 shadow-card sm:px-7">
        <SectionLabel>PR Guard</SectionLabel>
        <h2 id="guard-title" className="mt-1 font-heading text-xl font-semibold tracking-[-0.02em]">
          Could not check PR Guard status
        </h2>
        <p className="mt-2 max-w-[62ch] text-[15px] leading-relaxed text-muted-foreground">
          The worker did not answer. Trying again shortly.
        </p>
        <button
          type="button"
          onClick={load}
          className={buttonVariants({ variant: "outline", size: "sm", className: "mt-4" })}
        >
          Retry
        </button>
      </section>
    );
  }
  if (!status.configured) return null;

  return (
    <section aria-labelledby="guard-title" className="bg-card px-5 py-6 shadow-card sm:px-7">
      <SectionLabel>PR Guard</SectionLabel>
      <h2 id="guard-title" className="mt-1 font-heading text-xl font-semibold tracking-[-0.02em]">
        {status.installed
          ? status.guarded > 0
            ? `${status.guarded} guarded ${status.guarded === 1 ? "exploit" : "exploits"} on ${repo}`
            : `The App is installed on ${repo}`
          : "Guard proven exploits on every pull request"}
      </h2>
      <p className="mt-2 max-w-[62ch] text-[15px] leading-relaxed text-muted-foreground">
        {status.installed && status.guarded > 0 ? (
          <>
            Every new pull request on {repo} re-fires its guarded exploits against the base branch and
            the branch. A branch that brings a flaw back fails the{" "}
            <code className="font-mono text-[13px]">proofpatch / re-fire</code> check; mark that check as
            required in the repository&apos;s branch protection rules to block the merge.
          </>
        ) : status.installed ? (
          <>
            The proofpatch-guard App is installed on {repo}. Run proofpatch on the repository again: every
            exploit it proves there is guarded and re-fired on each pull request. Mark{" "}
            <code className="font-mono text-[13px]">proofpatch / re-fire</code> as a required check to block
            the merge when a flaw comes back.
          </>
        ) : (
          <>
            Install the proofpatch-guard GitHub App on {repo}, then run proofpatch on it again: every exploit
            it proves is guarded and re-fired on each pull request, with a{" "}
            <code className="font-mono text-[13px]">proofpatch / re-fire</code> check that fails when a branch
            brings a flaw back. Mark that check as required to block the merge.
          </>
        )}
      </p>
      {!status.installed && (
        <a
          href={status.install_url}
          target="_blank"
          rel="noreferrer"
          className={buttonVariants({ variant: "outline", size: "sm", className: "mt-4" })}
        >
          <HugeiconsIcon icon={GithubIcon} size={16} strokeWidth={1.8} aria-hidden="true" />
          Install proofpatch-guard
        </a>
      )}
    </section>
  );
}
