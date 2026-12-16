import type { Metadata } from "next"
import { Geist, IBM_Plex_Mono } from "next/font/google"
import { TooltipProvider } from "@/components/ui/tooltip"
import "./globals.css"

// Self-hosted by next/font: visitors' browsers never call Google.
const geist = Geist({
  variable: "--font-geist",
  subsets: ["latin"],
})

// Only for content that is code, labels and numbers: requests, responses, diffs.
const plexMono = IBM_Plex_Mono({
  variable: "--font-plex-mono",
  subsets: ["latin"],
  weight: ["400", "500"],
})

export const metadata: Metadata = {
  title: "proofpatch",
  description:
    "Paste a GitHub repo. proofpatch exploits a real flaw in a sandbox, patches it, and proves the same attack now fails.",
}

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html
      lang="en"
      className={`${geist.variable} ${plexMono.variable} h-full antialiased`}
    >
      <body className="min-h-full">
        <TooltipProvider delay={200}>{children}</TooltipProvider>
      </body>
    </html>
  )
}
