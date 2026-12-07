#!/usr/bin/env node
// Writes the social preview image (DESIGN.md §7 + §21): 1200x630, Fog background, the company lockup
// with the product wordmark to its right, the one-line tagline in Ink 70 %. Run once after a brand
// change and commit the PNGs; Next's file convention (src/app/opengraph-image.png, twitter-image.png)
// emits the meta tags. Colours come from docs/brand/tokens.css, names from src/lib/brand.ts, the font
// from the vendored Noto Sans, so nothing here restates the brand.
// Usage: node scripts/generate-og-image.mjs   (needs Playwright's chromium: npx playwright install chromium)
import { readFileSync, writeFileSync, copyFileSync } from "node:fs";
import { chromium } from "@playwright/test";

const root = new URL("..", import.meta.url);
const read = (path, enc = "utf8") => readFileSync(new URL(path, root), enc);
const brand = read("src/lib/brand.ts");
const str = (name) => {
  const m = new RegExp(`export const ${name}\\s*=\\s*\\n?\\s*"([^"]+)"`).exec(brand);
  if (!m) throw new Error(`${name} not found in src/lib/brand.ts`);
  return m[1];
};
const product = str("PRODUCT_NAME");
const tagline = str("TAGLINE");
const font = read("src/fonts/noto-sans-latin-wght-normal.woff2", null).toString("base64");
// The lockup's own artwork spans roughly x 110-1510, y 150-490 of its 2400x640 canvas; crop to that.
const lockup = read("public/brand/lockup-light.svg").replace(/viewBox="[^"]*" width="\d+" height="\d+"/, 'viewBox="110 150 1400 340"');

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
${read("docs/brand/tokens.css")}
@font-face { font-family: "Noto Sans"; src: url(data:font/woff2;base64,${font}) format("woff2"); font-weight: 100 900; }
html, body { margin: 0; width: 1200px; height: 630px; }
body { background: var(--fog); color: var(--ink); font-family: "Noto Sans", sans-serif;
  display: flex; flex-direction: column; justify-content: center; padding: 0 80px; box-sizing: border-box; gap: 48px; }
.row { display: flex; align-items: center; gap: 44px; }
.row svg { height: 150px; width: auto; }
.divider { width: 2px; height: 110px; background: color-mix(in srgb, var(--mist) 60%, transparent); }
/* §21: the lockup stays dominant; the wordmark matches its 'bancroftway' cap height, not larger. */
.product { font-weight: 700; font-size: 64px; letter-spacing: -0.02em; line-height: 1; }
.tagline { font-weight: 400; font-size: 34px; line-height: 1.35; color: var(--text-muted); max-width: 1040px; text-wrap: balance; margin: 0; }
</style></head><body>
<div class="row">${lockup}<span class="divider"></span><span class="product">${product}</span></div>
<p class="tagline">${tagline}</p>
</body></html>`;

const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 } });
  await page.setContent(html, { waitUntil: "load" });
  await page.evaluate(() => document.fonts.ready);
  const overflow = await page.evaluate(() => document.body.scrollWidth > 1200 || document.body.scrollHeight > 630);
  if (overflow) throw new Error("the composition overflows 1200x630; shrink a size above");
  const out = new URL("src/app/opengraph-image.png", root);
  await page.screenshot({ path: out.pathname.replace(/^\/([A-Za-z]:)/, "$1"), type: "png" });
  copyFileSync(out, new URL("src/app/twitter-image.png", root));
  const alt = `${product} — ${tagline}`;
  writeFileSync(new URL("src/app/opengraph-image.alt.txt", root), alt + "\n");
  writeFileSync(new URL("src/app/twitter-image.alt.txt", root), alt + "\n");
  console.log("wrote src/app/opengraph-image.png and twitter-image.png (1200x630)");
} finally {
  await browser.close();
}
