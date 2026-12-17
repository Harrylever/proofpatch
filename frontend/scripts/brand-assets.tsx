// Renders the static brand files from src/lib/brand.ts. Run after changing the mark:
//   bun scripts/brand-assets.tsx
// Writes public/brand/*, src/app/icon.svg, src/app/apple-icon.png and src/app/favicon.ico.
// The wordmark is outlined (text drawn as paths), so the SVGs render the same without Geist installed.

import { readFile, writeFile, mkdir } from "node:fs/promises"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import satori from "satori"
import { Resvg } from "@resvg/resvg-js"
import { BRAND, MARK_PATHS, MARK_VIEWBOX, markSvg } from "../src/lib/brand"

const root = fileURLToPath(new URL("..", import.meta.url))
const out = (p: string) => join(root, p)
const semibold = await readFile(out("src/assets/fonts/Geist-SemiBold.ttf"))

function png(svg: string, width: number) {
  return new Resvg(svg, { fitTo: { mode: "width", value: width } }).render().asPng()
}

// Rightmost painted column, so the lockup's viewBox hugs the wordmark.
function inkRight(svg: string, width: number) {
  const img = new Resvg(svg).render()
  const px = img.pixels
  for (let x = width - 1; x >= 0; x--)
    for (let y = 0; y < img.height; y++) if (px[(y * width + x) * 4 + 3] > 0) return x + 1
  return width
}

async function lockup(ink: string, width = 320) {
  const H = 40
  return satori(
    <div style={{ display: "flex", alignItems: "center", height: H, width }}>
      <svg width={28} height={28} viewBox={MARK_VIEWBOX}>
        <path d={MARK_PATHS.broken} fill={ink} />
        <path d={MARK_PATHS.patched} fill={ink} />
      </svg>
      <div style={{ marginLeft: 11, fontSize: 32, letterSpacing: "-0.02em", color: ink, fontFamily: "Geist", fontWeight: 600, lineHeight: 1 }}>
        proofpatch
      </div>
    </div>,
    { width, height: H, fonts: [{ name: "Geist", data: semibold, weight: 600, style: "normal" }] },
  )
}

// PNG-in-ICO (Vista+): a 6-byte header, a 16-byte entry per image, then the PNGs back to back.
function ico(images: { size: number; data: Uint8Array }[]) {
  const header = Buffer.alloc(6 + 16 * images.length)
  header.writeUInt16LE(0, 0)
  header.writeUInt16LE(1, 2)
  header.writeUInt16LE(images.length, 4)
  let offset = header.length
  images.forEach(({ size, data }, i) => {
    const e = 6 + 16 * i
    header.writeUInt8(size >= 256 ? 0 : size, e)
    header.writeUInt8(size >= 256 ? 0 : size, e + 1)
    header.writeUInt16LE(1, e + 4) // colour planes
    header.writeUInt16LE(32, e + 6) // bits per pixel
    header.writeUInt32LE(data.length, e + 8)
    header.writeUInt32LE(offset, e + 12)
    offset += data.length
  })
  return Buffer.concat([header, ...images.map((i) => Buffer.from(i.data))])
}

await mkdir(out("public/brand"), { recursive: true })

const files: Record<string, string | Uint8Array> = {
  "public/brand/mark.svg": markSvg(),
  "public/brand/mark-dark.svg": markSvg({ broken: BRAND.inkDark, patched: BRAND.inkDark }),
  "public/brand/mark-color.svg": markSvg({ broken: BRAND.exploit, patched: BRAND.fixed }),
}

for (const [name, ink] of [["lockup", BRAND.ink], ["lockup-dark", BRAND.inkDark]] as const) {
  const wide = await lockup(ink)
  files[`public/brand/${name}.svg`] = await lockup(ink, inkRight(wide, 320) + 1)
}

// App icons: ink tile with a canvas mark, inset so it survives rounded masks.
const tile = (size: number, inset: number) => {
  const s = 32 - inset * 2
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 32 32"><rect width="32" height="32" fill="${BRAND.ink}"/><g transform="translate(${inset} ${inset}) scale(${s / 32})"><path d="${MARK_PATHS.broken}" fill="${BRAND.canvas}"/><path d="${MARK_PATHS.patched}" fill="${BRAND.canvas}"/></g></svg>`
}
files["src/app/apple-icon.png"] = png(tile(180, 7), 180)
files["public/brand/icon-192.png"] = png(tile(192, 6), 192)
files["public/brand/icon-512.png"] = png(tile(512, 6), 512)
files["public/brand/icon-maskable-512.png"] = png(tile(512, 8), 512)

// Browser tab icon: the bare mark, ink on light tabs and light ink on dark ones.
files["src/app/icon.svg"] = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${MARK_VIEWBOX}"><style>path{fill:${BRAND.ink}}@media (prefers-color-scheme:dark){path{fill:${BRAND.inkDark}}}</style><path d="${MARK_PATHS.broken}"/><path d="${MARK_PATHS.patched}"/></svg>\n`
// favicon.ico is for old browsers and crawlers that ignore SVG: on its own tile, so it reads on any tab colour.
files["src/app/favicon.ico"] = ico([16, 32, 48].map((size) => ({ size, data: png(tile(size, 4), size) })))

for (const [path, data] of Object.entries(files)) {
  await writeFile(out(path), data)
  console.log("wrote", path)
}
