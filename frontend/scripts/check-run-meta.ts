// Checks the share-card copy for a run. Run: bun scripts/check-run-meta.ts
import { describeRun, isRunId } from "../src/lib/run-meta"
import type { FindingCard, RunSummary } from "../src/lib/api"

let failed = 0
function check(name: string, ok: boolean, got?: unknown) {
  if (!ok) failed++
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : `  got: ${JSON.stringify(got)}`}`)
}

const card = { route: "POST /login", label: "SQL injection", vuln_type: "SQL Injection", tags: null } as unknown as FindingCard
const base: RunSummary = {
  run_id: "20261215-153057-4432", featured: true, replayable: true,
  source: "https://github.com/Harrylever/proofpatch/tree/main/targets/vuln-express",
  mode: "full", files: 4, findings: 1, leads: 1, proven: card, proof: "marker", fixed: true,
  summary: "The audit found and fixed a SQL injection in POST /login at server.js:22.", error: null,
}

const fixed = describeRun(base)
check("fixed: verdict", fixed.verdict === "fixed", fixed.verdict)
check("fixed: title names the flaw and route", fixed.title === "SQL injection in POST /login, proven and patched", fixed.title)
check("fixed: description uses the report summary", fixed.description.startsWith("The audit found and fixed"), fixed.description)
check("fixed: repo drops the github prefix", fixed.repo.startsWith("Harrylever/proofpatch"), fixed.repo)

const proven = describeRun({ ...base, fixed: false, summary: null })
check("proven: verdict", proven.verdict === "proven", proven.verdict)
check("proven: title says proven, not patched", proven.title === "SQL injection in POST /login, proven" , proven.title)
check("proven: fallback description", /exploited in a sandbox/.test(proven.description) && !/patched/.test(proven.description), proven.description)

const leads = describeRun({ ...base, proven: null, proof: null, fixed: false, findings: 5, leads: 3, summary: null })
check("leads: verdict", leads.verdict === "leads", leads.verdict)
check("leads: title", leads.title.endsWith(": 3 leads, none proven"), leads.title)
check("leads: never claims proof", !/proven and|exploited/.test(leads.description), leads.description)
check("leads: singular", describeRun({ ...base, proven: null, proof: null, fixed: false, leads: 1, summary: null }).title.endsWith(": 1 lead, none proven"))

const none = describeRun({ ...base, proven: null, proof: null, fixed: false, findings: 0, leads: 0, summary: null })
check("none: verdict", none.verdict === "none", none.verdict)

const long = describeRun({ ...base, source: "https://github.com/" + "a".repeat(120) })
check("long source clipped to 60", long.repo.length <= 60 && long.repo.endsWith("…"), long.repo)
check("long title clipped to 110", describeRun({ ...base, proven: { ...card, route: "GET /" + "x".repeat(200) } }).title.length <= 110)

check("run id: gallery id", isRunId("20261215-153057-4432"))
check("run id: cli id", isRunId("20261215-153057"))
check("run id: rejects traversal", !isRunId("../../etc/passwd"))
check("run id: rejects junk", !isRunId("x"))

if (failed) {
  console.log(`${failed} failed`)
  process.exit(1)
}
console.log("all passed")
