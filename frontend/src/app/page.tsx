import type { Metadata } from "next"
import { connection } from "next/server"
import { Suspense } from "react"
import { Home } from "@/components/home"
import { describeRun, fetchRunSummary, isRunId } from "@/lib/run-meta"
import { SITE_NAME, SITE_OPEN_GRAPH, SITE_TWITTER } from "@/lib/site"

// A shared ?run= link gets its own title and preview card, read from the worker's run summary.
// Without a run the layout's site-wide metadata stands; if the worker can't answer in time, the
// run still gets its own canonical URL and card, with the generic copy.
export async function generateMetadata({ searchParams }: PageProps<"/">): Promise<Metadata> {
  const run = (await searchParams).run
  const runId = typeof run === "string" && isRunId(run) ? run : null
  if (!runId) return {}

  const url = `/?run=${runId}`
  const images = [{ url: `/og?run=${runId}`, width: 1200, height: 630 }]
  const summary = await fetchRunSummary(runId)
  if (!summary)
    return {
      alternates: { canonical: url },
      openGraph: { ...SITE_OPEN_GRAPH, url, images },
      twitter: { ...SITE_TWITTER, images },
    }

  const { title, description } = describeRun(summary)
  return {
    // The layout's title template skips its own segment's page, so the suffix is added here.
    title: { absolute: `${title} · ${SITE_NAME}` },
    description,
    alternates: { canonical: url },
    openGraph: { ...SITE_OPEN_GRAPH, type: "article", url, title, description, images: images.map((i) => ({ ...i, alt: title })) },
    twitter: { ...SITE_TWITTER, title, description, images },
  }
}

// Marks the page as reading the request on purpose (the metadata above needs ?run=), while the
// page itself stays in the prerendered shell.
async function RequestTime() {
  await connection()
  return null
}

export default function Page() {
  return (
    <>
      <Home />
      <Suspense fallback={null}>
        <RequestTime />
      </Suspense>
    </>
  )
}
