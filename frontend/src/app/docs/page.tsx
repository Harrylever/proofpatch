import type { Metadata } from "next"
import { Docs } from "@/components/docs"
import { SITE_NAME, SITE_OPEN_GRAPH, SITE_TWITTER } from "@/lib/site"

const TITLE = "Docs: setup, supported frameworks, worker API and PR Guard"
const DESCRIPTION =
  "How proofpatch works end to end: quick start, the command line, the 13 supported frameworks, the worker API, PR Guard, sandbox rules, limits and troubleshooting."

export const metadata: Metadata = {
  title: { absolute: `Docs · ${SITE_NAME}` },
  description: DESCRIPTION,
  alternates: { canonical: "/docs" },
  openGraph: { ...SITE_OPEN_GRAPH, url: "/docs", title: TITLE, description: DESCRIPTION },
  twitter: { ...SITE_TWITTER, title: TITLE, description: DESCRIPTION },
}

export default function DocsPage() {
  return <Docs />
}
