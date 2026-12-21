"use client";

import { useEffect, useState } from "react";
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
 * PR Guard on the run page: what happens to a proven exploit when a pull request touches the repo.
 * Real state from the worker (/guard/status): the App is installed and the exploit is guarded, or
 * the install link. Nothing is claimed when the worker cannot say.
 */
export function GuardCard({ source, proof }: { source: string | null | undefined; proof: "marker" | "judged" }) {
  const repo = repoOf(source);
  const [status, setStatus] = useState<GuardStatus | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!repo || proof !== "marker") return;
    let live = true;
    getGuardStatus(repo)
      .then((s) => live && setStatus(s))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, [repo, proof]);

  if (!repo || proof !== "marker" || failed) return null;

  return (
    <section aria-labelledby="guard-title" className="bg-card px-5 py-6 shadow-card sm:px-7">
      <SectionLabel>PR Guard</SectionLabel>
      <h2 id="guard-title" className="mt-1 font-heading text-xl font-semibold tracking-[-0.02em]">
        {status?.installed
          ? status.guarded > 0
            ? `${status.guarded} guarded ${status.guarded === 1 ? "exploit" : "exploits"} on ${repo}`
            : `The App is installed on ${repo}`
          : "Guard this exploit on every pull request"}
      </h2>
      <p className="mt-2 max-w-[62ch] text-[15px] leading-relaxed text-muted-foreground">
        {status?.installed && status.guarded > 0 ? (
          <>
            Every new pull request on {repo} re-fires this exploit against its base branch and its
            branch. If the branch brings the flaw back, the <code className="font-mono text-[13px]">proofpatch / re-fire</code>{" "}
            check fails and blocks the merge.
          </>
        ) : (
          <>
            Install the proofpatch-guard GitHub App on {repo}. Every exploit proofpatch proves there
            is then re-fired on each pull request: red and merge-blocking when a branch brings the
            flaw back, green when a pull request fixes it.
          </>
        )}
      </p>
      {!status?.installed && (
        <a
          href={status?.install_url ?? "https://github.com/apps/proofpatch-guard/installations/new"}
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
