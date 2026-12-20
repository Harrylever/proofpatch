import type { Health } from "@/lib/api";

/**
 * The trust boundary, stated plainly next to the run form. Every line here describes what the
 * code does today: backend/proofpatch/ingest.py (shallow clone, pasted code kept as a one-file
 * repo), sandbox.py (prepared images, internal network, read-only rootfs, caps dropped, limits,
 * per-probe timeout), remote.py (throwaway Railway sandbox per run, destroyed on exit) and
 * server.py (the public worker lists only the featured gallery runs, never a visitor's run).
 * Keep it in step with those files if the sandbox changes. The "any other repo" line follows
 * the worker's own report: a throwaway sandbox only when REMOTE_SANDBOX=1 is on.
 */
export function TrustNote({ health }: { health: Health | null }) {
  // Until the worker answers, describe the public deployment; a local worker overrides it.
  const publicWorker = health === null || health.public;
  const remote = health === null || !!health.remote_sandbox;
  return (
    // native <details>: collapsed by default, keyboard and screen-reader accessible without JS
    <details className="group mt-6 border-l-2 border-border pl-5">
      <summary className="flex w-fit cursor-pointer list-none items-center gap-2 font-mono text-xs font-semibold uppercase tracking-[0.1em] text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
        What happens to your code
        <span
          aria-hidden
          className="inline-block text-sm font-normal text-muted-foreground transition-transform group-open:rotate-45"
        >
          +
        </span>
      </summary>
      <ul className="mt-3 flex list-none flex-col gap-2 p-0 text-sm leading-relaxed text-muted-foreground">
        <li>
          <span className="text-foreground">Pasted code is never run.</span> It is read and reasoned about, so its
          findings stay found, not yet proven.
        </li>
        <li>
          {publicWorker ? (
            <>
              <span className="text-foreground">A GitHub repo is shallow-cloned to the worker, then proved on a copy.</span>{" "}
              The example apps in this repo (Express, NestJS, FastAPI, Flask, Next.js, Django, Laravel) and OWASP
              NodeGoat run from an image built ahead of time: only the source is copied in, no build step of the repo
              runs, and the app has no internet. It runs on an internal Docker network, with a read-only filesystem,
              all capabilities dropped, memory and process limits, and a timeout on every request.
            </>
          ) : (
            <>
              <span className="text-foreground">A GitHub repo is shallow-cloned, then proved on a copy.</span> The app
              runs in a Docker sandbox with no internet, a read-only filesystem, all capabilities dropped, memory and
              process limits, and a timeout on every request.
            </>
          )}
        </li>
        {publicWorker &&
          (remote ? (
            <li>
              <span className="text-foreground">Any other public repo</span> is built and run on a throwaway Railway
              sandbox created for that run and destroyed when it ends. Its own install and build steps run there, with
              internet access to fetch dependencies, never on the worker.
            </li>
          ) : (
            <li>
              <span className="text-foreground">Any other public repo</span> is only read and reasoned about: never
              built, never run.
            </li>
          ))}
        <li>
          <span className="text-foreground">Exploits and patches only touch the sandbox copy.</span> Nothing is pushed
          to your repository and no pull request is opened.
        </li>
        <li>
          <span className="text-foreground">Code excerpts go to the models</span> through Fireworks Nexus Auto to rank
          findings and write the exploit, the patch and the report. The Nexus key stays on the worker.
        </li>
        {publicWorker && (
          <li>
            <span className="text-foreground">Runs started here are not listed publicly.</span> Only the saved runs in
            the gallery are.
          </li>
        )}
      </ul>
    </details>
  );
}
