"use client";

import { Badge } from "@/components/ui/badge";
import { whenCycleDoneIfVisible } from "@/components/motion/cycling-word";
import { usePlayOnView } from "@/components/motion/use-play-on-view";

const REQUEST = '{"username":"\' OR 1=1 --","password":"x"}';

/** Per-element start time for the .pv-* timeline. */
const at = (d: string) => ({ "--d": d }) as React.CSSProperties;

function RequestBlock({ typeAt }: { typeAt: string }) {
  return (
    <div>
      <span className="block text-muted-foreground">POST /login</span>
      <span className="pv-type block break-all" style={at(typeAt)}>
        {REQUEST}
      </span>
    </div>
  );
}

function Leak() {
  return (
    <mark className="pv-flash bg-no-surface font-bold whitespace-nowrap text-exploit" style={at("0.8s")}>
      admin
    </mark>
  );
}

/**
 * The split verdict, from a real run on the vuln-express demo target: one request,
 * fired at the original app and again at the patched one. Static — the live version
 * of this card is ProofBench, fed by the run record.
 *
 * On the landing page it plays once when scrolled well into view (after the hero word
 * has finished, if both are on screen), left then right, in about two seconds:
 *   0.1s   the request types out against the original app
 *   0.6s   it answers 200; 0.75s "Attack works"; 0.8s the leaked admin flashes
 *   1.0s   the same request types out against the patched app
 *   1.5s   it answers 401; 1.65s "Same attack fails"
 *   1.9s   the patch lines land one by one
 * Without JS, or under reduced motion, it stays the static card.
 */
export function ExampleProof() {
  // starts only once well into view, and never while the hero word is still cycling on screen
  const root = usePlayOnView<HTMLDivElement>({
    threshold: 0,
    insetBottom: 0.35,
    waitFor: whenCycleDoneIfVisible,
  });

  return (
    <div ref={root}>
      <section
        aria-label="Before and after the patch, from a real run"
        className="grid bg-card shadow-popover shadow-panel md:grid-cols-2"
      >
        <div className="flex flex-col">
          <div className="flex items-center justify-between gap-3 border-b border-border bg-no-surface px-6 py-4">
            <span className="text-xs font-semibold uppercase tracking-[0.1em]">Before the patch</span>
            <Badge variant="no" className="pv-pop" style={at("0.75s")}>
              Attack works
            </Badge>
          </div>
          <div className="flex flex-col gap-4 p-6 font-mono text-sm leading-[1.8]">
            <RequestBlock typeAt="0.1s" />
            <div className="pv-in border-t border-dashed border-border pt-4" style={at("0.6s")}>
              <span className="block font-bold text-exploit">← HTTP 200</span>
              <span className="block break-all">
                {'{"ok":true,"users":[…,{"id":2,"username":"'}
                <Leak />
                {'","role":"'}
                <Leak />
                {'"}]}'}
              </span>
            </div>
            <p className="pv-in font-sans text-sm leading-normal text-muted-foreground" style={at("0.9s")}>
              The response contains admin, which is not in the request. It only appears if the payload ran.
            </p>
          </div>
        </div>
        <div className="flex flex-col border-t border-border md:border-t-0 md:border-l">
          <div className="flex items-center justify-between gap-3 border-b border-border bg-yes-surface px-6 py-4">
            <span className="text-xs font-semibold uppercase tracking-[0.1em]">After the patch</span>
            <Badge className="pv-pop" style={at("1.65s")}>
              Same attack fails
            </Badge>
          </div>
          <div className="flex flex-col gap-4 p-6 font-mono text-sm leading-[1.8]">
            <RequestBlock typeAt="1s" />
            <div className="pv-in border-t border-dashed border-border pt-4" style={at("1.5s")}>
              <span className="block font-bold text-fixed">← HTTP 401</span>
              <span className="block">{'{"error":"invalid credentials"}'}</span>
            </div>
            <p className="pv-in font-sans text-sm leading-normal text-muted-foreground" style={at("1.75s")}>
              Same request, byte for byte. admin is gone.
            </p>
          </div>
        </div>
      </section>

      <section aria-label="The patch" className="mt-6 bg-card shadow-card">
        <div className="flex flex-wrap justify-between gap-4 border-b border-border px-6 py-3.5 font-mono text-xs text-muted-foreground">
          <span>server.js · vuln-express demo · CWE-89</span>
          <span>
            <span className="text-fixed">+2</span> <span className="text-exploit">−2</span>
          </span>
        </div>
        <div className="overflow-x-auto py-3 font-mono text-[13px] leading-[1.9]">
          <span className="pv-in block whitespace-pre bg-no-surface px-6" style={at("1.9s")}>
            {"− const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;"}
          </span>
          <span className="pv-in block whitespace-pre bg-yes-surface px-6" style={at("2s")}>
            {"+ const sql = 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';"}
          </span>
          <span className="pv-in block whitespace-pre bg-no-surface px-6" style={at("2.1s")}>
            − const rows = db.prepare(sql).all();
          </span>
          <span className="pv-in block whitespace-pre bg-yes-surface px-6" style={at("2.2s")}>
            + const rows = db.prepare(sql).all(username, password);
          </span>
        </div>
      </section>
    </div>
  );
}
