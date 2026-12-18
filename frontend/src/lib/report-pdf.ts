import { jsPDF } from "jspdf";
import { marked, type Token, type Tokens } from "marked";

/**
 * Renders a proofpatch markdown report into a print-quality PDF in the browser.
 * Typeset in IBM Plex (self-hosted from /fonts) to match the app's report page.
 */

type RGB = [number, number, number];

const INK: RGB = [16, 17, 20];
const MUTED: RGB = [107, 111, 120];
const BORDER: RGB = [227, 228, 232];
const SOFT: RGB = [246, 246, 247];
const CODE_BG: RGB = [246, 246, 247];
const CODE_SPAN_BG: RGB = [237, 239, 242];
const ROUTE: RGB = [57, 73, 171];
const EXPLOIT: RGB = [192, 38, 45];
const FIXED: RGB = [30, 122, 76];

const PAGE_W = 595.28; // A4 in pt
const PAGE_H = 841.89;
const M = { top: 58, right: 52, bottom: 68, left: 52 };
const CONTENT_W = PAGE_W - M.left - M.right;

const SANS = "PlexSans";
const MONO = "PlexMono";

const FONT_URLS = {
  sansRegular: "/fonts/IBMPlexSans-Regular.ttf",
  sansSemibold: "/fonts/IBMPlexSans-SemiBold.ttf",
  sansBold: "/fonts/IBMPlexSans-Bold.ttf",
  sansItalic: "/fonts/IBMPlexSans-Italic.ttf",
  monoRegular: "/fonts/IBMPlexMono-Regular.ttf",
  monoBold: "/fonts/IBMPlexMono-Bold.ttf",
} as const;

type FontKey = keyof typeof FONT_URLS;

let fontCache: Promise<Record<FontKey, string>> | null = null;

function toBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function loadFonts(): Promise<Record<FontKey, string>> {
  if (!fontCache) {
    fontCache = Promise.all(
      (Object.entries(FONT_URLS) as [FontKey, string][]).map(async ([key, url]) => {
        const res = await fetch(url);
        if (!res.ok) throw new Error(`Could not load report font (${res.status})`);
        return [key, toBase64(new Uint8Array(await res.arrayBuffer()))] as const;
      }),
    )
      .then((entries) => Object.fromEntries(entries) as Record<FontKey, string>)
      .catch((err) => {
        fontCache = null;
        throw err;
      });
  }
  return fontCache;
}

function registerFonts(doc: jsPDF, fonts: Record<FontKey, string>) {
  const add = (key: FontKey, file: string, family: string, style: string) => {
    doc.addFileToVFS(file, fonts[key]);
    doc.addFont(file, family, style);
  };
  add("sansRegular", "IBMPlexSans-Regular.ttf", SANS, "normal");
  add("sansSemibold", "IBMPlexSans-SemiBold.ttf", SANS, "bold");
  add("sansBold", "IBMPlexSans-Bold.ttf", SANS, "bolditalic");
  add("sansItalic", "IBMPlexSans-Italic.ttf", SANS, "italic");
  add("monoRegular", "IBMPlexMono-Regular.ttf", MONO, "normal");
  add("monoBold", "IBMPlexMono-Bold.ttf", MONO, "bold");
}

/* ---------------------------------------------------------------- inline */

type Run = {
  text: string;
  bold?: boolean;
  italic?: boolean;
  code?: boolean;
  strike?: boolean;
  link?: string;
};

type RunStyle = Omit<Run, "text">;

function runsFrom(tokens: Token[] | undefined, style: RunStyle = {}): Run[] {
  const out: Run[] = [];
  for (const token of tokens ?? []) {
    switch (token.type) {
      case "strong":
        out.push(...runsFrom((token as Tokens.Strong).tokens, { ...style, bold: true }));
        break;
      case "em":
        out.push(...runsFrom((token as Tokens.Em).tokens, { ...style, italic: true }));
        break;
      case "del":
        out.push(...runsFrom((token as Tokens.Del).tokens, { ...style, strike: true }));
        break;
      case "link":
        out.push(...runsFrom((token as Tokens.Link).tokens, { ...style, link: (token as Tokens.Link).href }));
        break;
      case "codespan":
        out.push({ ...style, code: true, text: (token as Tokens.Codespan).text });
        break;
      case "br":
        out.push({ ...style, text: "\n" });
        break;
      case "escape":
        out.push({ ...style, text: (token as Tokens.Escape).text });
        break;
      case "image":
        out.push({ ...style, text: (token as Tokens.Image).text });
        break;
      case "text": {
        const t = token as Tokens.Text;
        if (t.tokens?.length) out.push(...runsFrom(t.tokens, style));
        else out.push({ ...style, text: t.text });
        break;
      }
      default:
        break;
    }
  }
  return out;
}

function plainText(tokens: Token[] | undefined): string {
  return runsFrom(tokens)
    .map((r) => r.text)
    .join("");
}

type Word = { text: string; run: Run; w: number };
type Line = { words: Word[]; width: number };

function styleOf(run: Run): string {
  if (run.code) return run.bold ? "bold" : "normal";
  if (run.bold && run.italic) return "bolditalic";
  if (run.bold) return "bold";
  if (run.italic) return "italic";
  return "normal";
}

/* -------------------------------------------------------------- renderer */

class ReportRenderer {
  private doc: jsPDF;
  private y = M.top;
  private afterTitle = false;
  /** Left offset for block content nested in list items and blockquotes. */
  private indent = 0;
  private inQuote = false;

  constructor(doc: jsPDF) {
    this.doc = doc;
  }

  private bottom() {
    return PAGE_H - M.bottom;
  }

  private left() {
    return M.left + this.indent;
  }

  private width() {
    return CONTENT_W - this.indent;
  }

  private page() {
    return this.doc.getCurrentPageInfo().pageNumber;
  }

  private newPage() {
    this.doc.addPage();
    this.y = M.top;
  }

  /** Make room for a block; returns false when it was moved to a fresh page. */
  private ensure(height: number): boolean {
    if (this.y + height > this.bottom()) {
      this.newPage();
      return false;
    }
    return true;
  }

  private setRunFont(run: Run, size: number) {
    this.doc.setFont(run.code ? MONO : SANS, styleOf(run));
    this.doc.setFontSize(size);
  }

  private measure(text: string, run: Run, size: number): number {
    this.setRunFont(run, size);
    return this.doc.getTextWidth(text);
  }

  /** Flow inline runs into lines no wider than maxW. */
  private layout(runs: Run[], maxW: number, size: number): Line[] {
    const lines: Line[] = [];
    let words: Word[] = [];
    let width = 0;

    const flush = () => {
      while (words.length && words[words.length - 1].text.trim() === "") {
        width -= words[words.length - 1].w;
        words.pop();
      }
      lines.push({ words, width });
      words = [];
      width = 0;
    };

    const pushLongWord = (text: string, run: Run) => {
      // Prefer breaking paths, URLs and identifiers after a separator.
      const breakers = "/.:-_?&=";
      let chunk = "";
      let chunkW = 0;
      for (const ch of Array.from(text)) {
        const cw = this.measure(ch, run, size);
        if (chunk && chunkW + cw > maxW) {
          let cut = -1;
          for (let k = chunk.length - 1; k > 0; k--) {
            if (breakers.includes(chunk[k - 1])) {
              cut = k;
              break;
            }
          }
          if (cut > 0) {
            const head = chunk.slice(0, cut);
            const tail = chunk.slice(cut);
            words.push({ text: head, run, w: this.measure(head, run, size) });
            flush();
            chunk = tail + ch;
            chunkW = this.measure(chunk, run, size);
          } else {
            words.push({ text: chunk, run, w: chunkW });
            flush();
            chunk = ch;
            chunkW = cw;
          }
        } else {
          chunk += ch;
          chunkW += cw;
        }
      }
      if (chunk) {
        words.push({ text: chunk, run, w: chunkW });
        width += chunkW;
      }
    };

    for (const run of runs) {
      const segments = run.text.split("\n");
      segments.forEach((segment, si) => {
        if (si > 0) flush();
        if (!segment) return;
        for (const piece of segment.split(/(\s+)/)) {
          if (!piece) continue;
          if (/^\s+$/.test(piece)) {
            if (words.length) {
              const w = this.measure(" ", run, size);
              words.push({ text: " ", run, w });
              width += w;
            }
            continue;
          }
          const w = this.measure(piece, run, size);
          if (words.length && width + w > maxW) flush();
          if (w > maxW) {
            pushLongWord(piece, run);
          } else {
            words.push({ text: piece, run, w });
            width += w;
          }
        }
      });
    }
    if (words.length || lines.length === 0) flush();
    return lines;
  }

  private drawLine(line: Line, x: number, baseline: number, size: number, color: RGB = INK) {
    const doc = this.doc;
    let cx = x;
    let linkX: number | null = null;
    let linkW = 0;
    let linkUrl = "";

    const flushLink = () => {
      if (linkX === null) return;
      doc.setDrawColor(...ROUTE);
      doc.setLineWidth(0.5);
      doc.line(linkX, baseline + 1.8, linkX + linkW, baseline + 1.8);
      doc.link(linkX, baseline - size * 0.86, linkW, size * 1.16, { url: linkUrl });
      linkX = null;
      linkW = 0;
      linkUrl = "";
    };

    for (const word of line.words) {
      this.setRunFont(word.run, size);
      if (word.run.code && word.text.trim() !== "") {
        doc.setFillColor(...CODE_SPAN_BG);
        doc.rect(cx - 1.2, baseline - size * 0.88, word.w + 2.4, size * 1.18, "F");
      }
      if (word.run.link) {
        doc.setTextColor(...ROUTE);
        // adjacent links to different destinations each get their own annotation
        if (linkX !== null && word.run.link !== linkUrl) flushLink();
        if (linkX === null) {
          linkX = cx;
          linkW = word.w;
          linkUrl = word.run.link;
        } else {
          linkW += word.w;
        }
      } else {
        flushLink();
        doc.setTextColor(...color);
      }
      if (word.run.strike) {
        doc.setDrawColor(...color);
        doc.setLineWidth(0.5);
        doc.line(cx, baseline - size * 0.3, cx + word.w, baseline - size * 0.3);
      }
      doc.text(word.text, cx, baseline);
      cx += word.w;
    }
    flushLink();
  }

  private writeRuns(
    runs: Run[],
    o: {
      size: number;
      lineH: number;
      x?: number;
      maxW?: number;
      color?: RGB;
      before?: number;
      after?: number;
    },
  ) {
    const x = o.x ?? this.left();
    const maxW = o.maxW ?? this.width();
    this.y += o.before ?? 0;
    const lines = this.layout(runs, maxW, o.size);
    for (const line of lines) {
      if (this.y + o.lineH > this.bottom()) this.newPage();
      const baseline = this.y + (o.lineH - o.size) / 2 + o.size * 0.78;
      this.drawLine(line, x, baseline, o.size, o.color ?? INK);
      this.y += o.lineH;
    }
    this.y += o.after ?? 0;
  }

  private rule(color: RGB = BORDER, weight = 0.6) {
    this.doc.setDrawColor(...color);
    this.doc.setLineWidth(weight);
    this.doc.line(this.left(), this.y, PAGE_W - M.right, this.y);
  }

  /* ---------------------------------------------------------------- blocks */

  private heading(token: Tokens.Heading) {
    const depth = token.depth;
    const runs = runsFrom(token.tokens);
    const text = plainText(token.tokens);

    if (depth === 1) {
      const m = /^proofpatch report:\s*(.*)$/i.exec(text);
      if (m) {
        this.doc.setFont(MONO, "bold");
        this.doc.setFontSize(7.5);
        this.doc.setTextColor(...MUTED);
        this.doc.text("P R O O F P A T C H   R E P O R T", M.left, this.y + 8);
        this.y += 22;
        this.writeRuns([{ text: m[1] || "Report", bold: true }], { size: 19, lineH: 25, after: 8 });
      } else {
        this.writeRuns(runs.map((r) => ({ ...r, bold: true })), { size: 19, lineH: 25, after: 8 });
      }
      this.rule(INK, 1);
      this.y += 14;
      this.afterTitle = true;
      return;
    }

    if (depth === 2) {
      this.y += 20;
      if (this.y + 46 > this.bottom()) this.newPage();
      this.rule();
      this.y += 12;
      this.writeRuns(runs.map((r) => ({ ...r, bold: true })), { size: 13.5, lineH: 18.5, after: 6 });
      return;
    }

    // depth >= 3
    if (this.y + 52 > this.bottom()) this.newPage();
    this.writeRuns(runs.map((r) => ({ ...r, bold: true })), {
      size: 10.8,
      lineH: 15,
      before: 10,
      after: 4,
    });
  }

  private paragraph(tokens: Token[] | undefined) {
    const color = this.afterTitle || this.inQuote ? MUTED : INK;
    this.afterTitle = false;
    const runs = runsFrom(tokens).map((r) => (this.inQuote ? { ...r, italic: true } : r));
    this.writeRuns(runs, { size: 10, lineH: 15.6, color, after: 9 });
  }

  private list(token: Tokens.List) {
    const size = 10;
    const lineH = 15.6;
    const ordered = token.ordered;
    const start = typeof token.start === "number" ? token.start : 1;
    const bulletW = ordered ? 18 : 12;
    const x0 = this.left();

    token.items.forEach((item, index) => {
      const blocks = item.tokens.filter((t) => t.type !== "space");
      // the item's first paragraph sits beside the bullet; code, tables, quotes and nested lists follow, indented
      const first = blocks[0]?.type === "text" || blocks[0]?.type === "paragraph" ? blocks.shift() : undefined;
      const bullet = ordered ? `${start + index}.` : "\u2022";
      const drawBullet = (baseline: number) => {
        this.doc.setFont(ordered ? MONO : SANS, ordered ? "normal" : "bold");
        this.doc.setFontSize(ordered ? 9 : size);
        this.doc.setTextColor(...MUTED);
        this.doc.text(bullet, x0, baseline);
      };

      if (first) {
        const lines = this.layout(runsFrom((first as Tokens.Generic).tokens ?? [first]), this.width() - bulletW, size);
        lines.forEach((line, li) => {
          if (this.y + lineH > this.bottom()) this.newPage();
          const baseline = this.y + (lineH - size) / 2 + size * 0.78;
          if (li === 0) drawBullet(baseline);
          this.drawLine(line, x0 + bulletW, baseline, size, this.inQuote ? MUTED : INK);
          this.y += lineH;
        });
        this.y += 4;
      } else {
        if (this.y + lineH > this.bottom()) this.newPage();
        drawBullet(this.y + 6 + (lineH - size) / 2 + size * 0.78);
      }

      if (blocks.length) {
        this.indent += bulletW;
        this.renderBlocks(blocks);
        this.indent -= bulletW;
      }
    });
    this.y += 4;
  }

  private code(token: Tokens.Code) {
    const doc = this.doc;
    const lang = (token.lang || "").trim().split(/\s+/)[0].toLowerCase();
    const label = lang ? lang.toUpperCase() : "CODE";
    const size = 8.2;
    const lineH = 11.9;
    const padX = 11;
    const padY = 8;
    const accent = 2;
    const x0 = this.left();
    const w = this.width();

    this.y += 6;
    this.ensure(16);
    doc.setFont(MONO, "bold");
    doc.setFontSize(6.6);
    doc.setTextColor(...MUTED);
    doc.text(label.split("").join(" "), x0 + 1, this.y + 5);
    this.y += 12;

    doc.setFont(MONO, "normal");
    doc.setFontSize(size);
    const charW = doc.getTextWidth("M");
    const maxW = w - padX * 2 - accent;
    const maxChars = Math.max(8, Math.floor(maxW / charW));

    const rows: { text: string; color: RGB }[] = [];
    for (const raw of token.text.replace(/\t/g, "  ").split("\n")) {
      const color: RGB =
        lang === "diff"
          ? raw.startsWith("+")
            ? FIXED
            : raw.startsWith("-")
              ? EXPLOIT
              : raw.startsWith("@@")
                ? ROUTE
                : INK
          : INK;
      const chars = Array.from(raw);
      if (chars.length === 0) {
        rows.push({ text: "", color });
        continue;
      }
      for (let i = 0; i < chars.length; i += maxChars) {
        rows.push({ text: chars.slice(i, i + maxChars).join(""), color });
      }
    }

    let i = 0;
    while (i < rows.length) {
      if (this.bottom() - this.y < lineH + padY * 2 && this.y > M.top) this.newPage();
      const fit = Math.max(1, Math.floor((this.bottom() - this.y - padY * 2) / lineH));
      const chunk = rows.slice(i, i + fit);
      const h = chunk.length * lineH + padY * 2;

      doc.setFillColor(...CODE_BG);
      doc.rect(x0, this.y, w, h, "F");
      doc.setFillColor(...BORDER);
      doc.rect(x0, this.y, accent, h, "F");

      doc.setFont(MONO, "normal");
      doc.setFontSize(size);
      let ry = this.y + padY;
      for (const row of chunk) {
        if (row.text) {
          doc.setTextColor(...row.color);
          doc.text(row.text, x0 + padX, ry + (lineH - size) / 2 + size * 0.78);
        }
        ry += lineH;
      }
      this.y += h;
      i += fit;
      if (i < rows.length) this.newPage();
    }
    this.y += 12;
  }

  private table(token: Tokens.Table) {
    const size = 8.3;
    const lineH = 11.3;
    const padX = 6;
    const padY = 6;
    const x0 = this.left();
    const maxTableW = this.width();

    const header = token.header.map((c) => runsFrom(c.tokens).map((r) => ({ ...r, bold: true })));
    const body = token.rows.map((row) => row.map((c) => runsFrom(c.tokens)));
    const cols = token.header.length;

    const natural = new Array<number>(cols).fill(0);
    const measureCell = (runs: Run[]) =>
      runs.reduce((sum, r) => sum + this.measure(r.text, r, size), 0);
    header.forEach((runs, c) => (natural[c] = Math.max(natural[c], measureCell(runs) + padX * 2)));
    body.forEach((row) =>
      row.forEach((runs, c) => (natural[c] = Math.max(natural[c], measureCell(runs) + padX * 2))),
    );

    const minW = 44;
    const floored = natural.map((w) => Math.max(w, minW));
    let widths = floored;
    const total = widths.reduce((a, b) => a + b, 0);
    if (total > maxTableW) {
      const remaining = Math.max(0, maxTableW - minW * cols);
      const extra = natural.map((w) => Math.max(0, w - minW));
      const extraTotal = extra.reduce((a, b) => a + b, 0) || 1;
      widths = extra.map((w) => minW + (w / extraTotal) * remaining);
    }
    const tableW = widths.reduce((a, b) => a + b, 0);

    const layoutRow = (cells: Run[][]) =>
      cells.map((runs, c) => this.layout(runs, widths[c] - padX * 2, size));

    const drawRow = (lines: Line[][], rowH: number, headerRow: boolean) => {
      const doc = this.doc;
      const top = this.y;
      if (headerRow) {
        doc.setFillColor(...SOFT);
        doc.rect(x0, top, tableW, rowH, "F");
      }
      let cx = x0;
      lines.forEach((cellLines, c) => {
        const w = widths[c];
        cellLines.forEach((line, li) => {
          const baseline = top + padY + li * lineH + (lineH - size) / 2 + size * 0.78;
          this.drawLine(line, cx + padX, baseline, size);
        });
        cx += w;
      });
      doc.setDrawColor(...(headerRow ? INK : BORDER));
      doc.setLineWidth(headerRow ? 0.8 : 0.5);
      doc.line(x0, top + rowH, x0 + tableW, top + rowH);
      this.y = top + rowH;
    };

    const headerLines = layoutRow(header);
    const headerH = Math.max(...headerLines.map((l) => l.length)) * lineH + padY * 2;
    const rowHeights = body.map(
      (row) => Math.max(...layoutRow(row).map((l) => l.length)) * lineH + padY * 2,
    );

    this.y += 6;
    if (!this.ensure(headerH + (rowHeights[0] ?? 0))) {
      // header starts the fresh page
    }
    drawRow(headerLines, headerH, true);

    const linesThatFit = (top: number) => Math.floor((this.bottom() - top - padY * 2) / lineH);
    const freshPageLines = linesThatFit(M.top + headerH);

    body.forEach((row) => {
      let pending = layoutRow(row);
      let fresh = false;
      for (;;) {
        const need = Math.max(1, ...pending.map((cell) => cell.length));
        let fit = linesThatFit(this.y);
        // move the whole row when it fits on a fresh page but not here; split it only when it never fits
        if (!fresh && fit < need && (need <= freshPageLines || fit < 1)) {
          this.newPage();
          drawRow(headerLines, headerH, true);
          fresh = true;
          continue;
        }
        fit = Math.max(1, fit);
        const fragment = pending.map((cell) => cell.slice(0, fit));
        pending = pending.map((cell) => cell.slice(fit));
        drawRow(fragment, Math.max(1, ...fragment.map((cell) => cell.length)) * lineH + padY * 2, false);
        if (!pending.some((cell) => cell.length)) break;
        this.newPage();
        drawRow(headerLines, headerH, true);
        fresh = true;
      }
    });
    this.y += 12;
  }

  private blockquote(token: Tokens.Blockquote) {
    const bar = 14;
    const x = this.left();
    const startPage = this.page();
    const startY = this.y;
    const wasInQuote = this.inQuote;
    this.indent += bar;
    this.inQuote = true;
    this.renderBlocks(token.tokens);
    this.inQuote = wasInQuote;
    this.indent -= bar;

    // one border segment per page the quote spans
    const endPage = this.page();
    const endY = this.y - 8;
    this.doc.setDrawColor(...BORDER);
    this.doc.setLineWidth(2);
    for (let p = startPage; p <= endPage; p++) {
      this.doc.setPage(p);
      const top = p === startPage ? startY + 2 : M.top;
      const bottom = p === endPage ? endY : this.bottom();
      if (bottom > top) this.doc.line(x, top, x, bottom);
    }
    this.doc.setPage(endPage);
  }

  private hr() {
    this.y += 8;
    this.ensure(10);
    this.rule();
    this.y += 12;
  }

  private renderBlocks(tokens: Token[]) {
    for (const token of tokens) {
      switch (token.type) {
        case "heading":
          this.heading(token as Tokens.Heading);
          break;
        case "paragraph":
          this.paragraph((token as Tokens.Paragraph).tokens);
          break;
        case "text": {
          // block-level text, as in tight list items
          const t = token as Tokens.Text;
          this.paragraph(t.tokens ?? [t]);
          break;
        }
        case "list":
          this.list(token as Tokens.List);
          break;
        case "code":
          this.code(token as Tokens.Code);
          break;
        case "table":
          this.table(token as Tokens.Table);
          break;
        case "blockquote":
          this.blockquote(token as Tokens.Blockquote);
          break;
        case "hr":
          this.hr();
          break;
        case "html": {
          const text = (token as Tokens.HTML).text.replace(/<[^>]+>/g, "").trim();
          if (text) this.writeRuns([{ text }], { size: 10, lineH: 15.6, after: 9 });
          break;
        }
        default:
          break;
      }
    }
  }

  render(markdown: string) {
    this.renderBlocks(marked.lexer(markdown, { gfm: true }));
  }
}

function addFooters(doc: jsPDF, runId: string, date: string) {
  const pages = doc.getNumberOfPages();
  const fy = PAGE_H - 38;
  for (let p = 1; p <= pages; p++) {
    doc.setPage(p);
    doc.setDrawColor(...BORDER);
    doc.setLineWidth(0.6);
    doc.line(M.left, fy - 12, PAGE_W - M.right, fy - 12);
    doc.setFontSize(7.5);
    doc.setFont(SANS, "bold");
    doc.setTextColor(...INK);
    doc.text("proofpatch", M.left, fy);
    const w = doc.getTextWidth("proofpatch");
    doc.setFont(SANS, "normal");
    doc.setTextColor(...MUTED);
    doc.text(`   \u00b7   Report for run ${runId}   \u00b7   ${date}`, M.left + w, fy);
    doc.text(`Page ${p} of ${pages}`, PAGE_W - M.right, fy, { align: "right" });
  }
}

export async function buildReportPdf(markdown: string, runId: string): Promise<jsPDF> {
  const fonts = await loadFonts();
  const doc = new jsPDF({ unit: "pt", format: "a4", compress: true });
  registerFonts(doc, fonts);

  const source = /^#\s+proofpatch report:\s*(.+)$/im.exec(markdown)?.[1]?.trim();
  doc.setProperties({
    title: source ? `proofpatch report: ${source}` : "proofpatch report",
    author: "proofpatch",
    creator: "proofpatch",
    subject: "Security proof report",
  });

  doc.setFont(SANS, "normal");
  doc.setFontSize(10);
  doc.setTextColor(...INK);

  new ReportRenderer(doc).render(markdown);

  const today = new Date().toISOString().slice(0, 10);
  addFooters(doc, runId, today);
  return doc;
}

export async function downloadReportPdf(markdown: string, runId: string): Promise<void> {
  const doc = await buildReportPdf(markdown, runId);
  doc.save(`proofpatch-${runId}.pdf`);
}
