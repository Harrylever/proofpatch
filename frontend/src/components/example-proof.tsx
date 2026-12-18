import { Badge } from "@/components/ui/badge";

const REQUEST = '{"username":"\' OR 1=1 --","password":"x"}';

/**
 * The split verdict, from a real run on the vuln-express demo target: one request,
 * fired at the original app and again at the patched one. Static — the live version
 * of this card is ProofBench, fed by the run record.
 */
export function ExampleProof() {
  return (
    <>
      <section
        aria-label="Before and after the patch, from a real run"
        className="grid bg-card shadow-popover shadow-panel md:grid-cols-2"
      >
        <div className="flex flex-col">
          <div className="flex items-center justify-between gap-3 border-b border-border bg-no-surface px-6 py-4">
            <span className="text-xs font-semibold uppercase tracking-[0.1em]">Before the patch</span>
            <Badge variant="no">Attack works</Badge>
          </div>
          <div className="flex flex-col gap-4 p-6 font-mono text-sm leading-[1.8]">
            <div>
              <span className="block text-muted-foreground">POST /login</span>
              <span className="block break-all">{REQUEST}</span>
            </div>
            <div className="border-t border-dashed border-border pt-4">
              <span className="block font-bold text-exploit">← HTTP 200</span>
              <span className="block break-all">
                {'{"ok":true,"users":[…,{"id":2,"username":"'}
                <mark className="bg-no-surface font-bold whitespace-nowrap text-exploit">admin</mark>
                {'","role":"'}
                <mark className="bg-no-surface font-bold whitespace-nowrap text-exploit">admin</mark>
                {'"}]}'}
              </span>
            </div>
            <p className="font-sans text-sm leading-normal text-muted-foreground">
              The response contains admin, which is not in the request. It only appears if the payload ran.
            </p>
          </div>
        </div>
        <div className="flex flex-col border-t border-border md:border-t-0 md:border-l">
          <div className="flex items-center justify-between gap-3 border-b border-border bg-yes-surface px-6 py-4">
            <span className="text-xs font-semibold uppercase tracking-[0.1em]">After the patch</span>
            <Badge>Same attack fails</Badge>
          </div>
          <div className="flex flex-col gap-4 p-6 font-mono text-sm leading-[1.8]">
            <div>
              <span className="block text-muted-foreground">POST /login</span>
              <span className="block break-all">{REQUEST}</span>
            </div>
            <div className="border-t border-dashed border-border pt-4">
              <span className="block font-bold text-fixed">← HTTP 401</span>
              <span className="block">{'{"error":"invalid credentials"}'}</span>
            </div>
            <p className="font-sans text-sm leading-normal text-muted-foreground">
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
          <span className="block whitespace-pre bg-no-surface px-6">
            {"− const sql = `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`;"}
          </span>
          <span className="block whitespace-pre bg-yes-surface px-6">
            {"+ const sql = 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';"}
          </span>
          <span className="block whitespace-pre bg-no-surface px-6">− const rows = db.prepare(sql).all();</span>
          <span className="block whitespace-pre bg-yes-surface px-6">
            + const rows = db.prepare(sql).all(username, password);
          </span>
        </div>
      </section>
    </>
  );
}
