/** Sample file contents for preview mode: text/code bodies, real PDF bytes, audio peaks and raw headers for the hex viewer. */
import { rng } from "@/lib/seeded";

export const TEXT_SAMPLES: Record<string, { language: "markdown" | "json" | "typescript" | "rust" | "plain" | "csv"; text: string }> = {
  "README.md": {
    language: "markdown",
    text: `# Harbor Studio site

Static portfolio for Harbor Studio, built with Vite and React.

## Getting started

\`\`\`sh
pnpm install
pnpm dev
\`\`\`

The dev server runs on **http://localhost:5173**. Images are read from
\`/public/galleries\` and resized at build time.

## Deploying

1. \`pnpm build\`
2. Upload \`dist/\` to the bucket
3. Invalidate the CDN cache for \`/index.html\`

> Galleries over 400 images should be split; the lightbox preloads
> every thumbnail on open.

- [x] Iceland gallery
- [x] Dolomites gallery
- [ ] Lisbon gallery (waiting on final selects)
`,
  },
  "notes.md": {
    language: "markdown",
    text: `# Lisbon shoot notes

**Client:** Harbor Studio
**Dates:** March 14–18

## Shot list

- Alfama rooftops at blue hour
- Tram 28 at Graça, slow shutter
- Miradouro de Santa Luzia, wide + 85mm
- LX Factory interiors (permit confirmed)

## Gear

| Body | Lens | Notes |
| --- | --- | --- |
| A7 IV | 24-70 GM II | main |
| A7C II | 85 f/1.8 | portraits |

Backup every night to the T7 *and* the WD.
`,
  },
  "package.json": {
    language: "json",
    text: `{
  "name": "harbor-studio-site",
  "version": "2.3.0",
  "private": true,
  "type": "module",
  "scripts": {
    "dev": "vite",
    "build": "tsc -b && vite build",
    "preview": "vite preview"
  },
  "dependencies": {
    "react": "^19.0.0",
    "react-dom": "^19.0.0",
    "photoswipe": "^5.4.4"
  },
  "devDependencies": {
    "typescript": "~5.7.2",
    "vite": "^6.0.5"
  }
}
`,
  },
  "Gallery.tsx": {
    language: "typescript",
    text: `import { useMemo, useState } from "react";
import type { Photo } from "../types";

interface GalleryProps {
  photos: Photo[];
  columns?: number;
}

/** Masonry-style gallery that keeps each row's height consistent. */
export function Gallery({ photos, columns = 3 }: GalleryProps) {
  const [active, setActive] = useState<number | null>(null);

  const rows = useMemo(() => {
    const out: Photo[][] = [];
    for (let i = 0; i < photos.length; i += columns) {
      out.push(photos.slice(i, i + columns));
    }
    return out;
  }, [photos, columns]);

  return (
    <div className="gallery">
      {rows.map((row, r) => (
        <div key={r} className="gallery-row">
          {row.map((photo, c) => (
            <button key={photo.id} onClick={() => setActive(r * columns + c)}>
              <img src={photo.thumb} alt={photo.caption ?? ""} loading="lazy" />
            </button>
          ))}
        </div>
      ))}
      {active !== null && <Lightbox photo={photos[active]} onClose={() => setActive(null)} />}
    </div>
  );
}
`,
  },
  "app.ts": {
    language: "typescript",
    text: `import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./styles.css";

const el = document.getElementById("root");
if (!el) throw new Error("#root missing");

createRoot(el).render(<App />);

// Register the offline cache in production builds only.
if (import.meta.env.PROD && "serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch((err) => {
    console.warn("service worker registration failed", err);
  });
}
`,
  },
  "main.rs": {
    language: "rust",
    text: `use std::fs::File;
use std::io::{self, BufReader, Read};

/// Reads the APFS container superblock (block 0) and checks its magic.
fn main() -> io::Result<()> {
    let path = std::env::args().nth(1).expect("usage: nxsb <device>");
    let mut reader = BufReader::new(File::open(&path)?);
    let mut block = vec![0u8; 4096];
    reader.read_exact(&mut block)?;

    let magic = &block[32..36];
    if magic != b"NXSB" {
        eprintln!("{path}: not an APFS container (magic {magic:02x?})");
        std::process::exit(1);
    }
    let block_size = u32::from_le_bytes(block[36..40].try_into().unwrap());
    let block_count = u64::from_le_bytes(block[40..48].try_into().unwrap());
    println!("block size {block_size}, {block_count} blocks");
    Ok(())
}
`,
  },
  "Gear inventory.csv": {
    language: "csv",
    text: `item,serial,purchased,value_usd
Sony A7 IV,4012873,2023-02-11,2498
Sony A7C II,5520194,2024-05-02,2198
FE 24-70 GM II,1820433,2023-02-11,2298
FE 85 f/1.8,2210987,2022-08-19,598
DJI Mini 4 Pro,1581F6Q,2024-03-30,959
Samsung T7 Shield 2TB,S6SKNS0W,2024-01-08,179
`,
  },
  "Edit notes.txt": {
    language: "plain",
    text: `Wedding edit — Sam + Jo

Ceremony: use cam B for the vows, cam A drifts focus at 00:14:22.
Speech audio: Jo's mic clipped around 01:02:10, use the room mic.
First dance: slow the intro 80%, cut on the second chorus.

Deliver by Oct 30. Client wants 4 min highlight + full ceremony.
`,
  },
  "Journal.md": {
    language: "markdown",
    text: `# 2026

## November

Finally moved the old photo archive off the laptop. The T7 is the
working copy, the WD is the cold backup. Next: second offsite copy.

Remember to export the Lightroom catalog *before* the OS upgrade.
`,
  },
  "recovery-codes.txt": {
    language: "plain",
    text: `These are placeholder sample codes for preview mode.

1. 0000-SAMPLE-0001
2. 0000-SAMPLE-0002
3. 0000-SAMPLE-0003
`,
  },
  "Cargo.toml": {
    language: "plain",
    text: `[package]
name = "nxsb"
version = "0.1.0"
edition = "2021"

[dependencies]
`,
  },
};

export function textSampleFor(name: string) {
  if (TEXT_SAMPLES[name]) return TEXT_SAMPLES[name];
  const ext = name.split(".").pop()?.toLowerCase();
  if (ext === "md") return TEXT_SAMPLES["notes.md"]!;
  if (ext === "json") return TEXT_SAMPLES["package.json"]!;
  if (ext === "ts" || ext === "tsx") return TEXT_SAMPLES["Gallery.tsx"]!;
  if (ext === "rs") return TEXT_SAMPLES["main.rs"]!;
  if (ext === "csv") return TEXT_SAMPLES["Gear inventory.csv"]!;
  return TEXT_SAMPLES["Edit notes.txt"]!;
}

/* ------------------------------------------------------------------------- */
/* Minimal but valid PDF writer (Helvetica, text + rules, multiple pages).     */
/* ------------------------------------------------------------------------- */

interface PdfLine {
  text: string;
  size: number;
  bold?: boolean;
  gap?: number;
  rule?: boolean;
}

const esc = (s: string) => s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");

export function buildPdf(title: string, pages: PdfLine[][]): Uint8Array {
  const objs: string[] = [];
  const add = (s: string) => {
    objs.push(s);
    return objs.length;
  };
  const catalog = add(""); // placeholder 1
  const pagesObj = add(""); // placeholder 2
  const font = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
  const fontBold = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
  const kids: number[] = [];
  pages.forEach((lines, pi) => {
    let y = 760;
    let stream = "";
    for (const l of lines) {
      y -= l.gap ?? l.size * 1.5;
      if (l.rule) {
        stream += `0.8 0.8 0.8 RG 0.6 w 56 ${y + l.size * 0.4} m 556 ${y + l.size * 0.4} l S\n`;
        continue;
      }
      stream += `BT /${l.bold ? "F2" : "F1"} ${l.size} Tf 0.12 0.12 0.14 rg 56 ${y} Td (${esc(l.text)}) Tj ET\n`;
    }
    stream += `BT /F1 8 Tf 0.5 0.5 0.5 rg 56 40 Td (${esc(title)}  -  page ${pi + 1} of ${pages.length}) Tj ET\n`;
    const content = add(`<< /Length ${stream.length} >>\nstream\n${stream}endstream`);
    const page = add(
      `<< /Type /Page /Parent ${pagesObj} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${font} 0 R /F2 ${fontBold} 0 R >> >> /Contents ${content} 0 R >>`,
    );
    kids.push(page);
  });
  objs[catalog - 1] = `<< /Type /Catalog /Pages ${pagesObj} 0 R >>`;
  objs[pagesObj - 1] = `<< /Type /Pages /Kids [${kids.map((k) => `${k} 0 R`).join(" ")}] /Count ${kids.length} >>`;
  const info = add(`<< /Title (${esc(title)}) /Producer (BringItBack preview sample) >>`);

  let out = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
  const offsets: number[] = [];
  objs.forEach((body, i) => {
    offsets.push(out.length);
    out += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xref = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) out += `${String(off).padStart(10, "0")} 00000 n \n`;
  out += `trailer\n<< /Size ${objs.length + 1} /Root ${catalog} 0 R /Info ${info} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  // Latin-1 encode (all characters above are < 256)
  const bytes = new Uint8Array(out.length);
  for (let i = 0; i < out.length; i++) bytes[i] = out.charCodeAt(i) & 0xff;
  return bytes;
}

export function pdfFor(name: string): Uint8Array {
  const base = name.replace(/\.pdf$/i, "");
  if (/invoice/i.test(name)) {
    return buildPdf(base, [
      [
        { text: "Invoice", size: 26, bold: true, gap: 30 },
        { text: base, size: 11, gap: 22 },
        { text: "", size: 10, rule: true, gap: 22 },
        { text: "Billed to", size: 9, bold: true, gap: 22 },
        { text: "Harbor Studio", size: 11 },
        { text: "14 Rua das Flores, Lisboa", size: 11 },
        { text: "", size: 10, rule: true, gap: 28 },
        { text: "Lisbon editorial shoot, 4 days                         EUR 6,400.00", size: 11, gap: 26 },
        { text: "Retouching, 60 selects                                  EUR 1,200.00", size: 11 },
        { text: "Travel and permits                                         EUR 640.00", size: 11 },
        { text: "", size: 10, rule: true, gap: 26 },
        { text: "Total due                                               EUR 8,240.00", size: 12, bold: true, gap: 24 },
        { text: "Payment within 30 days. Thank you!", size: 10, gap: 40 },
      ],
    ]);
  }
  if (/tax|statement|1040|w-?2/i.test(name)) {
    return buildPdf(base, [
      [
        { text: base, size: 20, bold: true, gap: 30 },
        { text: "Sample document for BringItBack preview mode", size: 10, gap: 20 },
        { text: "", size: 10, rule: true, gap: 24 },
        { text: "Summary", size: 13, bold: true, gap: 26 },
        { text: "Gross income                               84,200.00", size: 11, gap: 20 },
        { text: "Deductions                                 12,950.00", size: 11 },
        { text: "Taxable income                             71,250.00", size: 11 },
        { text: "", size: 10, rule: true, gap: 22 },
        { text: "All figures are illustrative.", size: 9, gap: 24 },
      ],
      [
        { text: "Schedule details", size: 15, bold: true, gap: 30 },
        { text: "Line 1   Wages                                   84,200.00", size: 11, gap: 22 },
        { text: "Line 2   Interest                                   312.40", size: 11 },
        { text: "Line 3   Business expenses                       12,637.60", size: 11 },
      ],
    ]);
  }
  return buildPdf(base, [
    [
      { text: base, size: 22, bold: true, gap: 30 },
      { text: "Photography services agreement", size: 12, gap: 20 },
      { text: "", size: 10, rule: true, gap: 24 },
      { text: "1. Scope", size: 13, bold: true, gap: 28 },
      { text: "The Photographer will provide editorial photography for the", size: 11, gap: 18 },
      { text: "Client's spring campaign, including up to 60 retouched selects.", size: 11 },
      { text: "2. Delivery", size: 13, bold: true, gap: 28 },
      { text: "Final images are delivered as full-resolution JPEG and DNG files", size: 11, gap: 18 },
      { text: "within 14 days of the final shoot day.", size: 11 },
      { text: "3. Usage", size: 13, bold: true, gap: 28 },
      { text: "The Client receives a non-exclusive licence for web and print use", size: 11, gap: 18 },
      { text: "for a period of two years from delivery.", size: 11 },
    ],
    [
      { text: "4. Fees and payment", size: 13, bold: true, gap: 30 },
      { text: "A 30% deposit secures the dates. The balance is due on delivery.", size: 11, gap: 18 },
      { text: "5. Cancellation", size: 13, bold: true, gap: 28 },
      { text: "Cancellations within 7 days of the shoot forfeit the deposit.", size: 11, gap: 18 },
      { text: "", size: 10, rule: true, gap: 60 },
      { text: "Signed for the Client                     Signed for the Photographer", size: 10, gap: 18 },
    ],
  ]);
}

/* ------------------------------------------------------------------------- */

export function audioPeaks(seed: string, n = 240): number[] {
  const r = rng(seed);
  const peaks: number[] = [];
  let env = 0.4;
  for (let i = 0; i < n; i++) {
    env += (r() - 0.5) * 0.12;
    env = Math.min(0.95, Math.max(0.15, env));
    const beat = i % 16 === 0 ? 0.25 : 0;
    peaks.push(Math.min(1, env * (0.6 + r() * 0.5) + beat));
  }
  return peaks;
}

const enc = new TextEncoder();

function header(ext: string): number[] {
  const s = (t: string) => Array.from(enc.encode(t));
  switch (ext) {
    case "jpg":
    case "jpeg":
      return [0xff, 0xd8, 0xff, 0xe1, 0x2a, 0x96, ...s("Exif"), 0, 0, ...s("MM"), 0x00, 0x2a, 0, 0, 0, 8, 0, 0x0c, 0x01, 0x0f, 0, 2, 0, 0, 0, 6, 0, 0, 0, 0x9e, ...s("SONY"), 0, 0, ...s("ILCE-7M4"), 0];
    case "arw":
    case "dng":
      return [...s("II"), 0x2a, 0, 8, 0, 0, 0, 0x16, 0, 0xfe, 0, 4, 0, 1, 0, 0, 0, 1, 0, 0, 0, ...s("SONY"), 0, 0, ...s("ILCE-7M4"), 0];
    case "png":
      return [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, ...s("IHDR"), 0, 0, 0x0f, 0, 0, 0, 0x0a, 0, 8, 6, 0, 0, 0, 0x5c, 0x72, 0xa8, 0x66];
    case "heic":
      return [0, 0, 0, 0x18, ...s("ftypheic"), 0, 0, 0, 0, ...s("mif1heic"), 0, 0, 0x01, 0x0c, ...s("meta"), 0, 0, 0, 0];
    case "mp4":
    case "mov":
      return [0, 0, 0, 0x20, ...s(ext === "mov" ? "ftypqt  " : "ftypisom"), 0, 0, 2, 0, ...s(ext === "mov" ? "qt  " : "isomiso2avc1mp41"), 0, 0, 0, 8, ...s("free"), 0x1c, 0x6f, 0x3a, 0x10, ...s("mdat")];
    case "m4a":
      return [0, 0, 0, 0x20, ...s("ftypM4A "), 0, 0, 2, 0, ...s("M4A isomiso2"), 0, 0, 0, 8, ...s("free")];
    case "wav":
      return [...s("RIFF"), 0x24, 0x80, 0x5d, 0x02, ...s("WAVEfmt "), 0x10, 0, 0, 0, 1, 0, 2, 0, 0x80, 0xbb, 0, 0, 0, 0xee, 2, 0, 4, 0, 0x10, 0, ...s("data")];
    case "mp3":
      return [...s("ID3"), 4, 0, 0, 0, 0, 0x23, 0x76, ...s("TIT2"), 0, 0, 0, 0x0e, 0, 0, 3];
    case "zip":
    case "docx":
    case "xlsx":
    case "lrcat":
      return [...s("PK"), 3, 4, 0x14, 0, 0, 0, 8, 0, 0x5c, 0x7a, 0x72, 0x59, ...s(ext === "docx" ? "[Content_Types].xml" : "selects/")];
    case "sqlite":
    case "db":
      return [...s("SQLite format 3"), 0, 0x10, 0, 1, 1, 0, 0x40, 0x20, 0x20];
    default:
      return [];
  }
}

export function fileBytes(name: string, size: number, seed: string, zeroFill: boolean, overwrittenFrom: number | null, offset: number, length: number): Uint8Array {
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  const safeOffset = Math.max(0, offset);
  const len = Math.max(0, Math.min(length, size - safeOffset));
  const out = new Uint8Array(len);
  let body: Uint8Array | null = null;
  if (ext === "pdf") body = pdfFor(name);
  else if (["md", "txt", "json", "ts", "tsx", "rs", "csv", "toml"].includes(ext)) body = enc.encode(textSampleFor(name).text);
  const head = header(ext);
  const r = rng(`${seed}:${Math.floor(safeOffset / 4096)}`);
  for (let i = 0; i < len; i++) {
    const pos = safeOffset + i;
    if (overwrittenFrom !== null && pos >= overwrittenFrom) {
      // TRIMmed SSD blocks read back as zeros; reused HDD blocks hold other data.
      out[i] = zeroFill ? 0 : pos % 4096 < 24 ? enc.encode("<?xml version=\"1.0\" enc")[pos % 4096] ?? 0 : Math.floor(r() * 256);
      continue;
    }
    if (body) out[i] = pos < body.length ? body[pos]! : 0;
    else if (pos < head.length) out[i] = head[pos]!;
    else out[i] = Math.floor(r() * 256);
  }
  return out;
}
