import { readFile } from "node:fs/promises"
import { join } from "node:path"
import { ImageResponse } from "next/og"
import type { NextRequest } from "next/server"
import { BRAND, MARK_PATHS, MARK_VIEWBOX } from "@/lib/brand"
import { describeRun, fetchRunSummary, type RunMeta } from "@/lib/run-meta"
import { SITE_NAME, SITE_TAGLINE } from "@/lib/site"

// The share card: /og for the site, /og?run=<id> for one run. Same Swiss Instrument rules as the
// page: white, ink, hairlines; red and green only for the exploit and the fix.

const font = (file: string) => readFile(join(process.cwd(), "src/assets/fonts", file))
const fonts = Promise.all([font("Geist-SemiBold.ttf"), font("Geist-Medium.ttf"), font("IBMPlexMono-Medium.ttf")])

type Cell = { label: string; text: string; tone: "exploit" | "fixed" | "muted" }

function cells(meta: RunMeta | null): Cell[] {
  const before: Cell = { label: "BEFORE THE PATCH", text: "The attack worked", tone: "exploit" }
  const after: Cell = { label: "AFTER THE PATCH", text: "The same attack fails", tone: "fixed" }
  if (!meta || meta.verdict === "fixed") return [before, after]
  if (meta.verdict === "proven") return [before, { label: "AFTER THE PATCH", text: "No fix has held yet", tone: "muted" }]
  if (meta.verdict === "leads") return [{ label: "IN THE SANDBOX", text: "Leads only, nothing proven", tone: "muted" }]
  if (meta.verdict === "unsupported") return [{ label: "STACK", text: "Not supported yet", tone: "muted" }]
  return [{ label: "MAPPED", text: "No reachable risky call", tone: "muted" }]
}

const TONE = {
  exploit: { bg: BRAND.exploit, fg: BRAND.canvas, sub: "rgba(255,255,255,0.78)" },
  fixed: { bg: BRAND.fixed, fg: BRAND.canvas, sub: "rgba(255,255,255,0.78)" },
  muted: { bg: "#f6f6f7", fg: BRAND.ink, sub: BRAND.muted },
}

export async function GET(request: NextRequest) {
  const runId = request.nextUrl.searchParams.get("run")
  const summary = runId ? await fetchRunSummary(runId) : null
  const meta = summary ? describeRun(summary) : null
  const [semibold, medium, mono] = await fonts

  const eyebrow = meta
    ? { fixed: "PROVEN AND PATCHED", proven: "PROVEN IN THE SANDBOX", leads: "AUDIT", none: "AUDIT", unsupported: "NOT SUPPORTED YET" }[meta.verdict]
    : "SECURITY AUDITS WITH PROOF"
  const headline = meta?.finding ?? (meta ? meta.title : SITE_TAGLINE)
  const sub = meta ? meta.repo : "Paste a GitHub repo. Only exploited flaws are reported."

  return new ImageResponse(
    (
      <div style={{ display: "flex", flexDirection: "column", width: "100%", height: "100%", background: BRAND.canvas, color: BRAND.ink, padding: "56px 64px", fontFamily: "Geist" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <div style={{ display: "flex", alignItems: "center" }}>
            <svg width={34} height={34} viewBox={MARK_VIEWBOX}>
              <path d={MARK_PATHS.broken} fill={BRAND.ink} />
              <path d={MARK_PATHS.patched} fill={BRAND.ink} />
            </svg>
            <div style={{ marginLeft: 14, fontSize: 36, fontWeight: 600, letterSpacing: "-0.02em" }}>{SITE_NAME}</div>
          </div>
          <div style={{ fontFamily: "Plex Mono", fontSize: 20, color: BRAND.muted }}>{eyebrow}</div>
        </div>

        <div style={{ display: "flex", height: 1, background: BRAND.hairline, marginTop: 36 }} />

        <div style={{ display: "flex", flexDirection: "column", flexGrow: 1, justifyContent: "center" }}>
          <div style={{ fontSize: headline.length > 44 ? 64 : 80, fontWeight: 600, letterSpacing: "-0.045em", lineHeight: 1.02, maxWidth: 1060 }}>
            {headline}
          </div>
          <div style={{ marginTop: 24, fontFamily: meta ? "Plex Mono" : "Geist", fontWeight: 500, fontSize: 28, color: BRAND.muted }}>
            {sub}
          </div>
        </div>

        <div style={{ display: "flex", gap: 12 }}>
          {cells(meta).map((c) => (
            <div key={c.label} style={{ display: "flex", flexDirection: "column", flex: 1, background: TONE[c.tone].bg, color: TONE[c.tone].fg, padding: "20px 24px" }}>
              <div style={{ fontFamily: "Plex Mono", fontSize: 17, color: TONE[c.tone].sub }}>{c.label}</div>
              <div style={{ marginTop: 6, fontSize: 32, fontWeight: 600, letterSpacing: "-0.02em" }}>{c.text}</div>
            </div>
          ))}
        </div>
      </div>
    ),
    {
      width: 1200,
      height: 630,
      fonts: [
        { name: "Geist", data: semibold, weight: 600, style: "normal" },
        { name: "Geist", data: medium, weight: 500, style: "normal" },
        { name: "Plex Mono", data: mono, weight: 500, style: "normal" },
      ],
      // A finished run never changes; an unknown one may finish later, so it is only briefly cached.
      headers: { "Cache-Control": summary || !runId ? "public, max-age=86400, immutable" : "public, max-age=60" },
    },
  )
}
