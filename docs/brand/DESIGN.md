# Bancroftway Systems — Design System (DESIGN.md)

**Version 2.0.1 — 2026-11-06.** Canonical copy: `https://bancroftway.com/DESIGN.md`.
Machine-readable tokens: `https://bancroftway.com/tokens.css`. Change log in §27.

**For coding agents and engineers building anything on the Bancroftway brand** — the
marketing site, product applications (web apps, dashboards, admin tools), documents, and
generated reports. This is the single source of truth for the visual identity and for the
UI conventions every Bancroftway product follows. Follow it exactly; when in doubt, choose
the simpler option.

The document has two parts:

- **Part I — Brand (§0–§10):** the mark, the palette, type, voice. Applies everywhere.
- **Part II — Product applications (§11–§27):** semantic tokens, layout, components,
  accessibility, dark mode, co-branding, and the checklist a product must pass. Applies to
  every app Bancroftway ships. Where Part II refines a Part I number for app use (radius,
  density, text tiers), Part II wins inside an application.

**All asset paths below are live URLs, not local file paths.** Every logo, icon, and
image referenced in this document is hosted at `https://bancroftway.com/...` and can be
fetched directly — `curl`, `fetch()`, or your assistant's own file-download tool all work.
No local checkout of this repo is required. (If `bancroftway.com` isn't resolving yet
because the custom domain hasn't been connected, use the project's current deployment URL
as the host instead — the paths after the host stay the same.) Products **vendor** a copy
of the files they use rather than hotlinking at runtime; see §25.

## 0. The one rule

There is **exactly one brand mark**: *The Bay Badge* — a circular emblem with layered
waves, a minimal bridge, and one ember sun-dot. Every logo file in this package renders
that mark and nothing else. **Never invent, redraw, or substitute a different logo.**
No letter-B monograms, no alternate concepts — those were retired explorations and are
not part of the brand. Products do not get their own logo either (§21).

---

# Part I — Brand

## 1. Brand essence

Bancroftway Systems is a software/AI development company named after Bancroft Way in
Berkeley, California. The identity is minimal, artistic, and warm: sunset ember against
deep ink and soft fog. It is deliberately decoupled from UC Berkeley — no blue and
gold, no Campanile, no dome, and **no "Berkeley" or "Bay Bridge" wording in any logo
or lockup**. The story lives in the shapes, not in words.

---

## 2. Logo system

### 2.1 File manifest

Every file is fetchable at `https://bancroftway.com/<path>`.

| File | URL | Use it for |
|---|---|---|
| `logo/mark.svg` | `https://bancroftway.com/logo/mark.svg` | Default mark (color, transparent bg). Header, hero, general use on **light** backgrounds. Prefer SVG everywhere. |
| `logo/mark-mono-black.svg` | `https://bancroftway.com/logo/mark-mono-black.svg` | Single-color black version. Print, engraving, legal footers, fax-from-1997 contexts. |
| `logo/mark-mono-white.svg` | `https://bancroftway.com/logo/mark-mono-white.svg` | Single-color white version. On photography, video, or any busy background. |
| `logo/lockup-light.svg` | `https://bancroftway.com/logo/lockup-light.svg` | Badge + `bancroftway / systems` wordmark for **light** backgrounds. Site header, documents. |
| `logo/lockup-dark.svg` | `https://bancroftway.com/logo/lockup-dark.svg` | Same lockup for **dark** backgrounds. Footer, dark hero sections. |
| `logo/app-icon.svg` | `https://bancroftway.com/logo/app-icon.svg` | Rounded-square app icon master (vector). |
| `png/mark-*.png` (32–1024) | `https://bancroftway.com/png/mark-{size}.png` | Pre-rendered rasters when SVG is impractical (email, canvas, legacy). |
| `png/mark-rev-*.png` (256–1024) | `https://bancroftway.com/png/mark-rev-{size}.png` | Mark in light colors for **dark** backgrounds (PNG only). |
| `png/lockup-light.png`, `png/lockup-dark.png` | `https://bancroftway.com/png/lockup-{light,dark}.png` | Raster lockups. |
| `webp/*.webp` | `https://bancroftway.com/webp/{file}.webp` | **WebP versions of everything above** — mark, reversed mark, both lockups, app icon. Use these for the live site (smaller, faster). |
| `png/app-icon-*.png` (180/192/512/1024) | `https://bancroftway.com/png/app-icon-{size}.png` | App icons, PWA manifest, product surfaces. |
| `favicon.ico`, `png/favicon-16.png`, `png/favicon-32.png`, `png/favicon-48.png` | `https://bancroftway.com/favicon.ico` etc. | Browser tab icons. Put `favicon.ico` at your site root. |
| `png/apple-touch-icon-180.png` | `https://bancroftway.com/png/apple-touch-icon-180.png` | iOS home-screen icon (`<link rel="apple-touch-icon">`). |
| `tokens.css` | `https://bancroftway.com/tokens.css` | The design tokens of §3 and §12 as CSS custom properties. Vendor it, don't hotlink (§25). |

### 2.2 Which file, when

- **Site header (light):** `https://bancroftway.com/logo/lockup-light.svg`, height ~32–40px.
- **Site footer (dark ink):** `https://bancroftway.com/logo/lockup-dark.svg`.
- **Dark hero / dark section:** `https://bancroftway.com/logo/mark.svg` works only if the
  section is light; on dark use `https://bancroftway.com/png/mark-rev-1024.png` (or
  `.webp`) or the mono-white SVG.
- **Favicon:** `https://bancroftway.com/favicon.ico` + PNG fallbacks (see §7).
- **Social / OG image:** compose with `https://bancroftway.com/logo/lockup-light.svg` on Fog (see §7).
- **Product header:** lockup-light + hairline + product wordmark (§21). Never a product-only header.
- **Never** typeset the word "bancroftway" yourself as a logo — always use a lockup file.

### 2.3 Clearspace & minimum size

- **Clearspace:** keep empty space on all sides equal to **25% of the mark's width**.
  Nothing — text, edges, other logos — may enter it. A product wordmark placed beside the
  lockup (§21) sits outside the clearspace, separated by a hairline divider.
- **Minimum sizes (digital):** mark `32px`; lockup `120px` wide. Below that, use the
  favicon files, which are pre-optimized.
- **Minimum sizes (print):** mark `12mm`; lockup `35mm` wide.

### 2.4 Don'ts

- Don't recolor the mark (Ember/Ink/Fog/Mist only — never Berkeley blue, never gold).
- Don't stretch, condense, rotate, outline, or add effects (shadows, gradients, bevels).
- Don't add taglines, slogans, or location words to the lockup. **"Berkeley" and
  "Bay Bridge" must not appear in or under the logo.** (A product wordmark beside the
  lockup is an *endorsement* pattern, not a lockup modification — see §21 for the one
  allowed form.)
- Don't place the color mark on clashing or low-contrast backgrounds; use the `-rev`
  or mono-white version on dark surfaces.
- Don't use retired concepts (any letter-B mark, ribbon, or sun-lines artwork) anywhere.
- Don't animate the mark beyond a fade-in; no spinning badges as loading indicators.

---

## 3. Design tokens

### 3.1 Colors (primitives)

Five primitives. Everything else in this document is derived from them with
`color-mix()` or a documented hex, so the brand stays one palette.

| Token | Hex | RGB | HSL | Role |
|---|---|---|---|---|
| `--ember` | `#E4572E` | `228, 87, 46` | `14°, 76%, 54%` | **Primary brand color.** Accents, highlights, active states, large display text, focus rings. |
| `--ember-deep` | `#B5431F` | `181, 67, 31` | `14°, 71%, 42%` | Text-safe ember. Links, small text, buttons on light backgrounds. |
| `--ink` | `#1A2332` | `26, 35, 50` | `213°, 32%, 15%` | Dark surfaces, body text on light, footer/hero-dark backgrounds. |
| `--fog` | `#F6F3EC` | `246, 243, 236` | `40°, 29%, 95%` | Default page background, light surfaces. |
| `--mist` | `#B9B3A6` | `185, 179, 166` | `43°, 12%, 69%` | Decorative hairlines and dividers; secondary text on dark only. Never text on light. |

```css
:root {
  --ember: #E4572E;
  --ember-deep: #B5431F;
  --ink: #1A2332;
  --fog: #F6F3EC;
  --mist: #B9B3A6;
}
```

Tailwind (v4 theme extension):

```css
@theme {
  --color-ember: #E4572E;
  --color-ember-deep: #B5431F;
  --color-ink: #1A2332;
  --color-fog: #F6F3EC;
  --color-mist: #B9B3A6;
}
```

### 3.2 Contrast (measured, WCAG 2.2)

The bar is **WCAG 2.2 Level AA**: 4.5:1 for text, 3:1 for large text (≥24px regular or
≥18.66px bold) and for non-text UI boundaries and focus indicators (SC 1.4.11).
Ratios below are computed with the WCAG relative-luminance formula; mixes are sRGB
composites over the named background.

| Pair | Ratio | Verdict |
|---|---|---|
| Fog text on Ink / Ink text on Fog | 14.24 | AAA — body text, the workhorse pair |
| Ink on white | 15.78 | AAA — text on cards |
| White on Ember-deep | 5.54 | AA — buttons, badges |
| Ember-deep on Fog | 5.00 | AA — links, small ember text |
| Ember-deep on white | 5.54 | AA — links on cards |
| Ink 70% on Fog (`#5C616A`) | 5.62 | AA — the muted text tier (§13.2) |
| Ink 60% on Fog (`#72767C`) | 4.12 | **Fails AA for small text** — do not use as a text colour |
| Ember on Ink | 4.29 | AA-large only — display text ≥24px, UI accents; passes 3:1 as a focus ring on dark |
| Ember on Fog | 3.32 | Fails AA text — **don't set body text in Ember on Fog**; passes 3:1 as a focus ring / boundary |
| White on Ember | 3.68 | Fails AA — **don't set body text in white on Ember** |
| Mist on Ink | 7.56 | AAA — secondary text on dark is fine |
| Mist on Fog | 1.88 | Decorative only — hairlines, never text, never the sole boundary of a control |
| Border-strong (`#898883`) on Fog / white | 3.20 / 3.55 | Passes SC 1.4.11 — the control-border tier (§13.3) |
| Fog 70% on Ink | 7.67 | AAA — footer links, muted text on dark |
| Fog 50% on Ink | 4.61 | AA — footer bottom bar; the lightest allowed text on dark |

**Rules derived from this table:**
- Body text is **Ink on Fog** (light theme) or **Fog on Ink** (dark theme). No exceptions.
- Secondary/meta text is **Ink at 70%**, never 60% or lighter (the older "Ink/60%" note
  failed AA and is withdrawn).
- Links and small ember-colored text use **Ember-deep**, never Ember.
- Ember is for large headlines (≥24px bold), icons, underlines, dots, active nav states,
  and focus rings.
- Primary buttons: **Ink background + Fog text** (14.24 ✓). The alternative **Ember-deep
  background + white text** (5.54 ✓) is for exactly one hero CTA per page. Pick one and
  stay consistent.
- Borders that *define* a control (inputs, selects, checkboxes) use the border-strong tier,
  not Mist; Mist stays decorative.

### 3.3 Typography

The wordmark inside lockups is pre-rendered — never re-typeset it.

- **Wordmark (inside lockups):** always lowercase — `bancroftway` in Noto Sans
  Bold (700) with tight tracking; `systems` subline in Noto Sans Regular (400),
  Ember, wide-tracked. Never set the wordmark in capitals or in another typeface.

For site and product text:

- **Display / headlines:** a geometric humanist sans. Required: **"Noto Sans"**
  (Google Fonts, weights 600–700, `letter-spacing: -0.02em` for headlines). Fallback:
  `"Inter"`, then system stack. This echoes the lockup's construction.
- **Body / UI:** system stack — `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
  "Helvetica Neue", Arial, sans-serif`. Fast, native, invisible.
- **Mono (code, labels, numbers in tables):** `ui-monospace, "SF Mono", "Cascadia Code",
  Menlo, monospace` for eyebrow labels, specs, IDs, and code.

Type scale (1.25 ratio). **Author in `rem`**; the px column is for reference at the 16px
default.

| Step | rem | px | Typical role |
|---|---|---|---|
| xs | `0.75rem` | 12 | eyebrow labels, table meta, badges |
| sm | `0.875rem` | 14 | UI text, captions, footer links |
| base | `1rem` | 16 | body, inputs, buttons |
| lg | `1.25rem` | 20 | card titles, lead paragraphs |
| xl | `1.5625rem` | 25 | section headings (app) |
| 2xl | `1.9375rem` | 31 | page titles (app), h2 (site) |
| 3xl | `2.4375rem` | 39 | h1 (site, mobile) |
| 4xl | `3.0625rem` | 49 | h1 (site, desktop) |

Body `1rem–1.125rem`, `line-height: 1.6`. Headlines tight (`1.1–1.2`). Fluid headlines on
marketing pages: `font-size: clamp(2.4375rem, 5vw, 3.0625rem)`. Never set body text below
`0.875rem`; `0.75rem` is for labels and badges only.

### 3.4 Shape, space, elevation

- **Radius:** controls (inputs, buttons, chips in dense UI) `0.75rem` (12px);
  marketing cards `1.25rem–1.5rem` (20–24px); app panels `0.75rem` (§16); pills `9999px`.
  Buttons are either pill or 12px — pick one per product and never mix.
- **Spacing:** 8pt grid, authored in rem — `0.25 / 0.5 / 1 / 1.5 / 2 / 3 / 4 / 6rem`
  (4 / 8 / 16 / 24 / 32 / 48 / 64 / 96px).
- **Shadows:** subtle, warm-tinted. Card: `0 0.125rem 0.75rem rgb(26 35 50 / 0.08)`;
  raised: `0 0.5rem 2rem rgb(26 35 50 / 0.14)`. Never colored shadows except a faint ember
  glow on the primary CTA hover.
- **Borders:** decorative hairlines are `1px` Mist at 40–60% opacity on light surfaces and
  `1px` white at 12% on dark. Control borders use `--border-strong` (§13.3). `1px` is the
  one place px is correct — a hairline must stay one device pixel.

---

## 4. Color usage

**Default theme is light** (Fog background). Dark Ink sections are used sparingly for
contrast and drama — footer, one hero band, or a feature section. Not the whole page.

**The 60 / 30 / 10 rule:**
- 60% Fog (air, backgrounds)
- 30% Ink (text, structure, dark bands)
- 10% Ember family (accents — the dot, the CTA, the active state, one headline word)

Ember is a spice, not a sauce. If more than ~10% of any viewport is ember, pull back.

**Dark sections:** background Ink, text Fog, hairlines white/12%, accents Ember
(large text/icons only), links Ember at ≥18px bold or Ember-deep on any lighter panel.
Inside applications, small links on dark use `--ember-soft` (§20).

**Ember is never a status colour.** Success, warning, danger and info have their own
tokens (§13.5) so that "selected" and "broken" never share a hue.

---

## 5. Components (marketing site)

Application components are specified in §18; this section is the public website.

### Header (light)
Translucent Fog (`color-mix(in srgb, var(--fog) 85%, transparent)`) + `backdrop-filter: blur(12px)`,
1px Mist/50% bottom border. Left: `https://bancroftway.com/logo/lockup-light.svg` at
32–36px height. Nav links Ink, 15px, medium; active link gets an Ember dot or 2px Ember
underline. Right: primary button (Ink bg / Fog text).

### Hero
Fog background, generous whitespace (96–128px vertical). Eyebrow label in mono,
Ember-deep, uppercase, tracked. Headline in Noto Sans 700, Ink, with **one** ember
word or phrase max. Subcopy Ink at 70%. One primary CTA (Ember-deep bg, white text)
+ one secondary (1px Ink/30% border, Ink text). The badge mark may appear large,
right-aligned or as a faint watermark (≤8% opacity) — never competing with the headline.

### Buttons
- **Primary:** Ink bg, Fog text, pill or 12px radius, 14–16px padding. Hover: lift
  1px + shadow. (Alternative allowed: Ember-deep bg, white text — use for exactly one
  hero CTA if you want the ember pop.)
- **Secondary:** transparent, 1px Ink/30% border, Ink text. Hover: border → Ink.
- **Focus state (all interactives):** `2px solid var(--ember)` outline, offset 2px.
  Non-negotiable for a11y.
- Disabled: Fog+Ink 6% bg, Ink/45% text, no shadow, `cursor: not-allowed` is not required
  but `aria-disabled` or `disabled` is.

### Cards
White (`#FFFFFF`) or Fog fill, 1px Mist/50% border, 20px radius, `0 2px 12px
rgba(26,35,50,.08)`. Card titles Ink 20px semibold; meta text Ink/70%.

### Footer (dark)
Ink background. Left: `https://bancroftway.com/logo/lockup-dark.svg`. Columns of
Fog/70% links, 14px. Bottom bar: © line + "bancroftway.com" in Fog/50%. No
Berkeley/UC references anywhere.

### Forms
Inputs: Fog/white fill, 1px `--border-strong` border, 12px radius, 16px text Ink. Focus:
border → Ember-deep + 2px Ember focus ring. Labels 13–14px medium Ink/70% above the field.

---

## 6. Imagery & iconography

- Favor **abstract, warm, minimal** visuals: gradients in Fog→white with ember accents,
  soft grain, geometric line work echoing the badge's waves.
- UI icons: 1.5px stroke, round caps, Ink (or Fog on dark). No emoji as UI icons.
  Recommended set: **Lucide** (matches stroke/caps; MIT). Sizes `1rem / 1.25rem / 1.5rem`,
  colour `currentColor`.
- **Avoid:** stock photos of the UC Berkeley campus, the Campanile, graduation imagery,
  blue-and-gold anything. If photography is needed, use neutral Bay-Area landscapes
  without identifiable university landmarks.
- Decorative images get `alt=""`; meaningful images get a real description.

---

## 7. Web implementation

```html
<!-- Favicon & icons -->
<link rel="icon" href="https://bancroftway.com/favicon.ico" sizes="any">
<link rel="icon" type="image/png" sizes="32x32" href="https://bancroftway.com/png/favicon-32.png">
<link rel="apple-touch-icon" href="https://bancroftway.com/png/apple-touch-icon-180.png">
<meta name="theme-color" content="#F6F3EC" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#1A2332" media="(prefers-color-scheme: dark)">
<meta name="color-scheme" content="light">
```

If you're building **bancroftway.com itself**, download these once and reference them
as root-relative paths (`/favicon.ico`) instead — no reason to fetch your own domain's
assets over the network on every page load. The absolute URLs above are for **other**
projects pulling the Bancroftway brand assets in — and those projects should vendor the
files (§25), so the absolute URL is where you *fetch from*, not what you *ship*.

- **Fonts:** load Noto Sans (600, 700) with `font-display: swap`; system stack for body.
  Prefer self-hosting or a framework font loader (e.g. `next/font`) over a runtime Google
  Fonts `<link>`: no third-party request, no layout shift, works offline. If you must use
  Google Fonts, preconnect to `fonts.gstatic.com`.
- **Logo format:** fetch `https://bancroftway.com/logo/*.svg` and inline it or use as
  an `<img>`; use `https://bancroftway.com/webp/*.webp` for raster needs (`<picture>`
  with the equivalent `.png` from `/png/` as fallback for very old clients).
- **OG/social image (1200×630):** Fog background, badge mark left, `bancroftway /
  systems` lockup, one-line tagline in Ink/70%. Generate once, cache forever. Products add
  their wordmark (§21).
- **PWA manifest:** `https://bancroftway.com/png/app-icon-192.png` +
  `https://bancroftway.com/png/app-icon-512.png`, `theme_color` `#1A2332`,
  `background_color` `#F6F3EC`.

---

## 8. Voice & tone

Minimal, confident, plain-spoken. Short sentences. No hype adjectives, no "cutting-edge
synergy." Say what the software does. The brand looks warm and precise; the words
should too. Product microcopy rules are in §24.

---

## 9. Implementation checklist (brand)

Every Bancroftway surface — site or app — passes this list. Applications also pass §26.

- [ ] `favicon.ico` at site root + PNG icon links in `<head>`
- [ ] `apple-touch-icon` link present
- [ ] `theme-color` metas for light/dark; `color-scheme` meta matches the themes you ship
- [ ] Header uses `lockup-light.svg` (~32–40px); footer uses `lockup-dark.svg`
- [ ] Body text is Ink-on-Fog / Fog-on-Ink only — no Ember body text, no white-on-Ember text
- [ ] Secondary text is Ink/70% (or Fog/70% on dark), never lighter
- [ ] Links/small ember text use `--ember-deep`, not `--ember`
- [ ] One button style, consistent radius; visible Ember focus rings everywhere
- [ ] Control borders pass 3:1 (`--border-strong`); Mist is decorative only
- [ ] Clearspace respected around every logo instance; minimum sizes honored
- [ ] No "Berkeley"/"Bay Bridge" wording in or under any logo; no UC landmarks in imagery
- [ ] OG image generated from the lockup on Fog
- [ ] Only the Bay Badge appears anywhere — no alternate marks, no product logos

---

## 10. File inventory (all live at `https://bancroftway.com/`)

```
/DESIGN.md              this file — the design source of truth (versioned, §27)
/tokens.css             design tokens as CSS custom properties (§12) — vendor it
/README.md              package overview
/brand-guide.html        visual brand guide — open directly in a browser
/logo/                   vector masters — mark, mono variants, light/dark lockups, app icon
/png/                    pre-rendered rasters (marks 32–1024px, lockups, app icons,
                         favicons incl. .ico, apple-touch-icon, stationery)
/webp/                   ★ WebP versions: mark, reversed mark, both lockups, app icon —
                         use these on the live site
/favicon.ico             site-root favicon
```

**Fetching the whole set at once:** every path above is a normal HTTPS GET — no auth,
no API, no rate limit beyond normal hosting. An agent can `curl -O` each file it needs,
or mirror the three asset folders (`logo/`, `png/`, `webp/`) wholesale with any
recursive-download tool for a full local vendor copy.

**WebP is here — unmissable:** every WebP in the package lives in
`https://bancroftway.com/webp/` (`mark-1024.webp`, `mark-rev-1024.webp`,
`lockup-light.webp`, `lockup-dark.webp`, `app-icon-1024.webp`).

---

# Part II — Product applications

## 11. Scope and principles

Part II governs every Bancroftway **application**: signed-in web apps, dashboards, admin
and settings screens, generated HTML reports, and any UI an agent builds for a Bancroftway
product. It exists because a product has needs a marketing page does not — dense data,
many states, status semantics, long sessions, keyboards and screen readers — and the
brand must answer those needs without each product inventing its own answers.

Principles, in priority order:

1. **Accessible by default.** WCAG 2.2 AA is the floor (§19), not a later pass.
2. **Semantic tokens, never raw colours.** Components reference roles (`--surface-raised`,
   `--text-muted`, `--status-danger`), roles reference the five primitives. A raw hex or a
   framework palette class (`slate-500`, `gray-200`) in product code is a defect.
3. **Light theme, full width, fluid.** Fog canvas edge to edge; content widths are set by
   readable measure, not by a centred fixed box (§15).
4. **Relative units.** `rem` for type, spacing, radius, breakpoints and component sizes;
   `%`/`vw`/`fr`/`ch` for layout; `px` only for `1px` hairlines and the `2px` focus outline.
5. **Ember is for emphasis, never for meaning.** Status colours carry meaning (§13.5).
   Ember marks "this is active / this is the brand", nothing else.
6. **One source of styling.** Tokens live in one stylesheet; typography roles live in one
   module; a view never hand-codes a size, weight or colour that a role already defines.
7. **Boring beats clever.** Native controls, native dialogs, native dates, CSS before JS.

---

## 12. Token architecture

Three tiers, named by *role*, not by *value*:

```
primitive  (--ember, --ink, --fog, --mist, --ember-deep)           § 3.1  — never change
semantic   (--surface, --text-muted, --border-strong, --status-*)  § 12.1 — what a thing IS
component  (--button-primary-bg, --input-border)                    optional, local, derived
```

Only the semantic tier appears in component code. Framework mapping (Tailwind, shadcn) is
a thin alias layer over the semantic tier (§12.3). The complete sheet is published as
`https://bancroftway.com/tokens.css`; this section is the specification it implements.

### 12.1 Semantic tokens — light theme (default)

| Token | Value | Resolved | Role |
|---|---|---|---|
| `--surface` | `var(--fog)` | `#F6F3EC` | Page canvas |
| `--surface-raised` | `#FFFFFF` | | Cards, panels, popovers, dialogs, table bodies |
| `--surface-sunken` | `color-mix(in srgb, var(--fog) 94%, var(--ink))` | `#E9E7E1` | Wells, code blocks, inactive tab strips, zebra rows |
| `--surface-hover` | `color-mix(in srgb, var(--fog) 92%, var(--ink))` | `#E4E2DD` | Hover on rows, menu items, ghost buttons |
| `--surface-selected` | `color-mix(in srgb, var(--ember) 10%, var(--fog))` | `#F4E3D9` | Selected row / active list item (with a 2px Ember left bar or Ember text) |
| `--surface-inverse` | `var(--ink)` | `#1A2332` | Footer band, dark hero, tooltips, primary buttons |
| `--text` | `var(--ink)` | `#1A2332` | Body text, headings, values |
| `--text-muted` | `color-mix(in srgb, var(--ink) 70%, var(--fog))` | `#5C616A` | Labels, meta, descriptions, placeholders (5.62:1) |
| `--text-disabled` | `color-mix(in srgb, var(--ink) 45%, var(--fog))` | `#939598` | Disabled control text only (contrast-exempt) |
| `--text-inverse` | `var(--fog)` | `#F6F3EC` | Text on `--surface-inverse` |
| `--text-inverse-muted` | `color-mix(in srgb, var(--fog) 70%, var(--ink))` | `#B4B5B4` | Secondary text on dark (7.67:1) |
| `--text-link` | `var(--ember-deep)` | `#B5431F` | Inline links (5.00:1 on Fog) |
| `--text-brand` | `var(--ember)` | `#E4572E` | Large display text ≥24px bold only |
| `--border` | `color-mix(in srgb, var(--mist) 50%, transparent)` | | Decorative hairlines: card edges, dividers, table rules |
| `--border-strong` | `color-mix(in srgb, var(--mist) 70%, var(--ink))` | `#898883` | Control boundaries: inputs, selects, checkboxes, outline buttons (3.20:1) |
| `--border-inverse` | `rgb(255 255 255 / 12%)` | | Hairlines on dark |
| `--focus-ring` | `var(--ember)` | `#E4572E` | `outline: 2px solid`, offset 2px, every interactive |
| `--primary` | `var(--ink)` | | Primary button fill, active tab underline fill, switches on |
| `--primary-foreground` | `var(--fog)` | | Text on primary |
| `--brand-cta` | `var(--ember-deep)` | | The single hero CTA (marketing only) |
| `--brand-cta-foreground` | `#FFFFFF` | | |
| `--shadow-card` | `0 0.125rem 0.75rem rgb(26 35 50 / 0.08)` | | Cards, popovers |
| `--shadow-raised` | `0 0.5rem 2rem rgb(26 35 50 / 0.14)` | | Dialogs, hover-lift, drag |
| `--radius-sm` | `0.5rem` | 8px | Chips inside dense tables, nested controls |
| `--radius-md` | `0.75rem` | 12px | Inputs, buttons, app panels, menus |
| `--radius-lg` | `1.25rem` | 20px | Marketing cards, large dialogs, hero media |
| `--radius-full` | `9999px` | | Pills, avatars, switches |
| `--font-heading` | `"Noto Sans", "Inter", <system stack>` | | h1–h3, tab titles, card titles |
| `--font-sans` | system stack (§3.3) | | Body and UI |
| `--font-mono` | mono stack (§3.3) | | Code, IDs, eyebrows, numbers in data tables |
| `--duration-fast` / `-base` / `-slow` | `150ms / 220ms / 320ms` | | §17 |
| `--ease-standard` | `cubic-bezier(0.2, 0.8, 0.2, 1)` | | §17 |
| `--ease-exit` | `cubic-bezier(0.4, 0, 1, 1)` | | §17 |

Status tokens are in §13.5; dark-theme values in §20.

### 12.2 Naming rules

- `--<role>[-<variant>][-<state>]`, lowercase, hyphenated: `--surface-hover`,
  `--status-danger-tint`, `--text-inverse-muted`.
- The word after `--` is *what it is for*: `surface`, `text`, `border`, `status`, `focus`,
  `shadow`, `radius`, `font`, `duration`, `ease`. No colour names in semantic tokens
  (`--text-grey` is wrong; `--text-muted` is right).
- A component tier is allowed only when a component needs a value no semantic token
  provides *and* two or more components would share it. Otherwise use the semantic token
  directly.

### 12.3 Framework mapping

**Tailwind v4** — expose semantic tokens through `@theme inline` so utilities like
`bg-surface-raised`, `text-muted`, `border-strong`, `shadow-card`, `rounded-md` resolve to the
variables above and follow a theme switch live:

```css
@theme inline {
  --color-surface: var(--surface);
  --color-surface-raised: var(--surface-raised);
  --color-surface-sunken: var(--surface-sunken);
  --color-surface-hover: var(--surface-hover);
  --color-surface-selected: var(--surface-selected);
  --color-text: var(--text);
  --color-text-muted: var(--text-muted);
  --color-border: var(--border);
  --color-border-strong: var(--border-strong);
  --color-ember: var(--ember);           /* brand primitives stay reachable */
  --color-ember-deep: var(--ember-deep);
  --color-ink: var(--ink);
  --color-fog: var(--fog);
  --color-mist: var(--mist);
  --radius-sm: var(--radius-sm);  --radius-md: var(--radius-md);  --radius-lg: var(--radius-lg);
  --shadow-card: var(--shadow-card);  --shadow-raised: var(--shadow-raised);
  --font-heading: var(--font-heading);  --font-sans: var(--font-sans);  --font-mono: var(--font-mono);
}
```

Never use Tailwind's built-in palette (`slate-*`, `gray-*`, `zinc-*`, `red-*`, `green-*`,
`amber-*`) in product code. Map status colours through §13.5 tokens instead.

**shadcn/ui (and any library using the same variable contract)** — alias, don't restyle:

| shadcn variable | Bancroftway token | Note |
|---|---|---|
| `--background` / `--foreground` | `--surface` / `--text` | |
| `--card`, `--popover` / `*-foreground` | `--surface-raised` / `--text` | |
| `--primary` / `--primary-foreground` | `--primary` / `--primary-foreground` | Ink / Fog |
| `--secondary` / `--secondary-foreground` | `--surface-sunken` / `--text` | |
| `--muted` / `--muted-foreground` | `--surface-sunken` / `--text-muted` | |
| `--accent` / `--accent-foreground` | `--surface-hover` / `--text` | **Not Ember.** shadcn paints menu/dropdown hover with `accent`; an Ember accent turns every hover into a brand flash |
| `--destructive` | `--status-danger` | Crimson, not Ember |
| `--border` | `--border` | hairline |
| `--input` | `--border-strong` | control boundary, 3:1 |
| `--ring` | `--focus-ring` | Ember |
| `--radius` | `--radius-md` | 0.75rem |
| `--chart-1…5` | §22 | |
| `--sidebar*` | `--surface-sunken`, `--text`, `--border`; `--sidebar-primary` = `--primary` | |

Component libraries keep their structure and behaviour; only the variables change.
Do not fork library components to recolour them.

---

## 13. Colour roles in applications

### 13.1 Surfaces

Four light surfaces, ordered by elevation: **sunken → canvas (Fog) → raised (white) →
inverse (Ink)**. Hover and selected are *state overlays* on whichever surface they sit on.

- Page canvas is Fog. Content panels, cards, dialogs and table bodies are white, so data
  reads on the highest-contrast light surface available (Ink on white 15.78:1).
- Sunken surfaces hold things that are "behind" the content: code blocks, wells, inactive
  tab strips, zebra striping, disabled fields.
- Hover is a 6–8% Ink mix; it must be visible on both Fog and white, so on white use
  `color-mix(in srgb, white 92%, var(--ink))` (`#EDEDEF`) — expose it as the same
  `--surface-hover` token scoped to the raised container if your framework allows, or
  apply the Ink/8% overlay directly.
- Selected uses the Ember 10% tint *plus* one non-colour cue (a 2px Ember left bar, bold
  text, or a check icon). Colour is never the only indicator (SC 1.4.1).
- Inverse (Ink) surfaces inside an app are limited to: the footer band, tooltips, the
  primary button, and at most one hero/empty-state band. Not sidebars, not headers.

### 13.2 Text

Two live tiers plus disabled:

| Tier | Light | Dark | Use |
|---|---|---|---|
| `--text` | Ink | Fog | Values, headings, body, input text |
| `--text-muted` | Ink 70% (`#5C616A`, 5.62:1) | Fog 70% (7.67:1) | Labels, helper text, timestamps, descriptions, placeholders |
| `--text-disabled` | Ink 45% | Fog 45% | Disabled controls only; never for content a user must read |

There is deliberately no third "subtle" tier: Ink 60% fails AA (4.12:1), Ink 65% passes by
a hair (4.77:1) and reads as muddy. If text is less important than muted, make it smaller
(not below `0.75rem`) or move it, don't fade it.

Placeholders use `--text-muted` and never carry the only copy of a label.

### 13.3 Borders

| Token | Light | Dark | Passes 3:1? | Use |
|---|---|---|---|---|
| `--border` | Mist 50% | white 12% | No (decorative) | Card edges on a different surface, dividers, table rules, section separators |
| `--border-strong` | `#898883` (Mist 70% + Ink) | white 40% (`#767B84`, 3.71:1) | Yes | Inputs, selects, textareas, checkboxes, radios, outline buttons, anything whose border *is* the control |
| `--focus-ring` | Ember | Ember | Yes (3.32 / 4.29) | Focus outline only |

A card on Fog may use the decorative hairline because its white fill already separates it.
An input on white has nothing but its border, so it must use `--border-strong`.

### 13.4 Interactive states

Every interactive element has all five states; the table is the contract.

| State | Primary button (Ink) | Outline / secondary | Ghost / menu item / row | Link |
|---|---|---|---|---|
| Rest | Ink bg, Fog text | transparent, `--border-strong`, Ink text | transparent, Ink text | Ember-deep, underline on hover (or always, in prose) |
| Hover | `color-mix(in srgb, var(--ink) 90%, var(--fog))` bg (10.66:1), lift 1px + `--shadow-raised` on marketing; no lift in dense UI | border → Ink, bg `--surface-hover` | bg `--surface-hover` | underline, colour unchanged |
| Active / pressed | translate-y 1px, no shadow | bg `--surface-sunken` | bg `--surface-sunken` | — |
| Focus-visible | `outline: 2px solid var(--focus-ring); outline-offset: 2px` — identical for every element; uses `outline`, not `box-shadow`, so it survives Windows High Contrast / `forced-colors` | same | same | same (offset 0.125rem, radius inherits) |
| Disabled | bg `--surface-sunken`, text `--text-disabled`, no shadow, `disabled` attribute | border `--border`, text `--text-disabled` | text `--text-disabled` | render as plain text, not a link |
| Selected / current | — | — | bg `--surface-selected` + 2px Ember bar or `aria-current` underline | `aria-current="page"`: Ember 2px underline, offset 0.5rem |
| Loading | keep size; replace label with spinner + visually-hidden "Loading…"; `aria-busy="true"` | same | — | — |

Transitions: `background-color, border-color, color, box-shadow, transform` over
`--duration-fast` with `--ease-standard`; none under `prefers-reduced-motion`.

### 13.5 Status colours

Four semantic hues, chosen to sit with the warm palette and to stay distinct from Ember
at a glance (danger is crimson, not orange). Each has a solid value (text on Fog/white,
icons, solid badges with white text), a tint (surfaces), and a dark-theme "soft" value
(§20). All text pairs below are measured.

| Role | `--status-*` | On Fog / white | White on solid | `--status-*-tint` (12% over Fog) | Meaning |
|---|---|---|---|---|---|
| success | `#237A4A` | 4.79 / 5.31 AA | 5.31 AA | `#DDE4D9` | Passed, merged, healthy, complete |
| warning | `#8F5F00` | 4.98 / 5.52 AA | 5.52 AA | `#EAE1D0` | Needs attention, degraded, pending human action |
| danger | `#B01E3C` | 6.12 / 6.78 AA | 6.78 AA | `#EED9D7` | Failed, blocked, destructive action |
| info | `#1D6B82` | 5.45 / 6.04 AA | 6.04 AA | `#DCE3DF` | Neutral notice, in progress, informational |
| neutral | `--text-muted` | 5.62 | — | `--surface-sunken` | Not started, skipped, unknown |

Rules:

- **On a tint, body text is Ink** (≥11.6:1). The status colour carries the icon, the
  left border/bar, and the title only when the title is ≥18.66px bold (3:1 is enough
  for large text). Status-coloured *small* text on its own tint fails AA for success,
  warning and info (4.09 / 4.25 / 4.63) — don't do it.
- **Never colour alone** (SC 1.4.1). Every status also has an icon or a text label:
  ✓ success, ⚠ warning, ✕ danger, ℹ info (Lucide `check-circle`, `alert-triangle`,
  `x-circle`, `info`).
- A "score" or "grade" uses the same four hues on fixed thresholds that the *server*
  decides; the UI only maps `tone → class`.
- Ember-deep is **not** a fifth status. "Active", "selected", "current" are Ember;
  "good/bad" are never Ember.
- Info is a desaturated teal-blue, chosen so nothing in the UI reads as Berkeley blue.

```css
:root {
  --status-success: #237A4A; --status-success-tint: color-mix(in srgb, var(--status-success) 12%, var(--fog));
  --status-warning: #8F5F00; --status-warning-tint: color-mix(in srgb, var(--status-warning) 12%, var(--fog));
  --status-danger:  #B01E3C; --status-danger-tint:  color-mix(in srgb, var(--status-danger) 12%, var(--fog));
  --status-info:    #1D6B82; --status-info-tint:    color-mix(in srgb, var(--status-info) 12%, var(--fog));
}
```

---

## 14. Typography in applications

### 14.1 Roles

Products define typography as **roles**, in one module, and views use roles only. A view
that writes `text-sm font-semibold` directly has bypassed the system. The role set:

| Role | Font | Size | Weight | Tracking | Use |
|---|---|---|---|---|---|
| `pageTitle` | heading | `1.9375rem` | 700 | -0.02em | One per page |
| `sectionTitle` | heading | `1.5625rem` | 600 | -0.01em | h2 |
| `tabTitle` / `panelTitle` | heading | `1.125rem` | 600 | -0.01em | Panel and tab headings |
| `cardTitle` | heading | `0.875rem`–`1rem` | 600 | 0 | Card / list item title |
| `body` | sans | `1rem` | 400 | 0 | Default |
| `bodySmall` | sans | `0.875rem` | 400 | 0 | Dense tables, secondary copy |
| `label` | sans | `0.875rem` | 500 | 0 | Form labels, column headers |
| `meta` | sans | `0.75rem` | 400 | 0 | Timestamps, counts, helper text (colour `--text-muted`) |
| `eyebrow` | mono | `0.75rem` | 500 | 0.18em, uppercase | Section eyebrows, kickers (colour `--ember-deep`) |
| `code` | mono | `0.875rem` | 400 | 0 | Inline code, IDs, paths |
| `numeric` | mono or `font-variant-numeric: tabular-nums` | inherits | inherits | 0 | Numbers in tables, metrics, durations |

Colour is **not** part of a role: roles set size, weight, family, tracking and line-height;
the site applies `--text`, `--text-muted`, `--text-link` per use.

### 14.2 Rules

- Headings (`pageTitle`, `sectionTitle`, `tabTitle`, `cardTitle`) use `--font-heading`
  (Noto Sans). Everything else uses the system stack. Never load more than the two Noto
  weights (600, 700).
- Line-height: body `1.6`, dense UI text `1.5`, headings `1.1–1.2`.
- Measure: prose blocks `max-width: 65ch–75ch`. Tables and dashboards are not prose and
  have no such cap (§15).
- Numbers that line up (tables, metrics) get `font-variant-numeric: tabular-nums`.
- Truncate with `text-overflow: ellipsis` only when the full value is reachable (tooltip,
  expand, detail view). Wrap IDs and paths with `overflow-wrap: anywhere`.
- Sentence case for all UI text (titles, buttons, labels, tabs). Title Case only in the
  company name and proper nouns. Product names are lowercase wordmarks (§21).
- Minimum body text `0.875rem`; `0.75rem` is for `meta`/`eyebrow` only, never paragraphs.

---

## 15. Layout and responsiveness

### 15.1 App shell

```
┌──────────────────────────────────────────────────────────────┐
│ header: sticky, translucent Fog, hairline bottom, ~3.3rem    │  lockup · divider · product wordmark · nav · account
├──────────────────────────────────────────────────────────────┤
│ main: Fog canvas, full width, fluid gutters, scrolls         │  (optional) left rail / tabs
│                                                              │
├──────────────────────────────────────────────────────────────┤
│ footer: Ink band, compact (one row), dark lockup + attribution│
└──────────────────────────────────────────────────────────────┘
```

- **Full width.** The shell spans the viewport; there is no centred `max-width` box around
  an application. Fixed caps belong to *content types*, not pages: prose `65–75ch`, a form
  column `28–36rem`, a dialog `32–48rem`. Data tables, boards, grids and dashboards use the
  width they are given.
- **Gutters** are fluid: `padding-inline: clamp(1rem, 4vw, 3rem)` on the main region;
  marketing sections may go to `clamp(1.5rem, 6vw, 6rem)`.
- **Header** ≈`3.3rem` tall (≈`3rem` on narrow screens), `position: sticky; top: 0`,
  Fog at 85% + `backdrop-filter: blur(0.75rem)`, `1px` `--border` bottom. Contents per §21.
- **Footer** is compact in apps: one row, `padding-block: 0.375rem`, lockup-dark at `2rem`
  (its 120px minimum width), total ≈ `2.75rem`; wraps to stacked on narrow screens. The
  marketing footer's columns are for the site.
- **Safe areas:** pad fixed/sticky bars with `env(safe-area-inset-*)`.

### 15.2 Breakpoints and approach

Mobile-first. Tailwind's defaults, in rem:

| Name | Min width | Typical change |
|---|---|---|
| (base) | 0 | single column; nav collapses to a menu; tables scroll horizontally inside their panel |
| `sm` | `40rem` | two-up cards, inline form rows |
| `md` | `48rem` | tab strips show all tabs; side-by-side form columns |
| `lg` | `64rem` | optional left rail; watermark/decorative art appears |
| `xl` | `80rem` | three-up cards; settings sections tile two-wide |
| `2xl` | `96rem` | denser dashboards; nothing *new*, just more columns |

- Prefer **container queries** (`@container`) for components that live in both a wide
  panel and a narrow rail, and viewport breakpoints for the shell only.
- Grids use `repeat(auto-fit, minmax(<min>rem, 1fr))` where a fixed column count isn't
  required; the content, not the breakpoint, decides the count.
- **No horizontal page scroll** at any width ≥ `20rem` (320px). Wide tables scroll inside
  their own container with the first column sticky when it is the row identity.
- Text zoom to 200% and viewport 320px must not hide content or controls (SC 1.4.4, 1.4.10).

### 15.3 Target size and spacing

- Interactive targets are at least `1.5rem × 1.5rem` (24px, SC 2.5.8 minimum); primary
  actions on touch layouts aim for `2.75rem` (44px). Icon-only buttons are `2rem`+ with
  padding making up the difference.
- Vertical rhythm: `1.5rem` between form fields, `1.5rem–2rem` between sections,
  `0.75rem–1rem` inside cards (dense) or `1.5rem` (comfortable).

---

## 16. Shape, elevation and density

Applications are denser than marketing pages. The brand's shapes stay; their scale drops.

| Property | Marketing (§3.4 / §5) | Application |
|---|---|---|
| Card / panel radius | `1.25rem–1.5rem` | `0.75rem` (`--radius-md`) |
| Card padding | `1.5rem–2rem` | `1rem` (dense) / `1.5rem` (comfortable) |
| Control radius | `0.75rem` or pill | `0.75rem` — same token as panels, so a button inside a panel never has a bigger radius than its container |
| Section air | `6rem–8rem` | `1.5rem–2rem` |
| Shadow | card + raised | panels on Fog: hairline **or** `--shadow-card`, not both; dialogs/popovers `--shadow-raised` |
| Dense table rows | — | `2.25rem` tall, `bodySmall`, `tabular-nums`, zebra `--surface-sunken` at 50% |

One radius per nesting level: a `0.75rem` panel holds `0.75rem` controls and `0.5rem`
chips. Never a `1.25rem` card around a `0.75rem` button in product UI.

Provide a density switch only when users ask for it; default is "dense" for data screens
and "comfortable" for forms and settings.

---

## 17. Motion

- Durations: `--duration-fast` 150ms (hover, focus, toggles), `--duration-base` 220ms
  (menus, popovers, tab content), `--duration-slow` 320ms (dialogs, drawers, page-level
  reveals). Nothing in an app animates longer than 400ms.
- Easing: enter and move with `--ease-standard` `cubic-bezier(0.2, 0.8, 0.2, 1)`; exit
  with `--ease-exit` `cubic-bezier(0.4, 0, 1, 1)`.
- Animate `opacity` and `transform` only; never `width/height/top/left`. Use
  `@starting-style` / `transition-behavior: allow-discrete` for dialogs and popovers.
- `@media (prefers-reduced-motion: reduce)`: remove transforms and parallax, keep opacity
  fades ≤150ms or none. Never auto-play, never loop decoratively. Spinners may rotate; that
  is the one allowed infinite animation, and it stops when content arrives.
- Skeletons pulse at ≤1.5s cycle and respect reduced motion (static block).

---

## 18. Application components

Specifications below are behaviour + tokens; use the product's component library
(shadcn, Radix/Base UI, native elements) for structure.

### 18.1 Header
Per §15.1 and §21. Left: `lockup-light.svg` at `4rem` (64px) height (`3.5rem` below `sm`),
`1px × 3rem` Mist/60% divider, product wordmark in `--font-heading` 600 `1rem` Ink lowercase.
The lockup is the dominant element: at `4rem` the badge inside it renders at ~30px and the
`bancroftway` wordmark at ~1rem, so Bancroftway reads first and the product second. The
product wordmark is never larger than the company wordmark. The lockup file is 27% empty above
and below its artwork (content rows 172–469 of 640), so render it at `4rem` inside a
`2.75rem` `overflow: hidden` box offset `-0.625rem`: the artwork keeps its 7.5px clearspace and
the header lands at ≈`3.3rem` with `0.25rem` vertical padding. The lockup files carry ~7.5% of
their width as built-in left margin; offset it with a negative margin so the badge sits
~10px from the viewport edge rather than behind a double gutter (clearspace is 25% of the
mark, ~7px at this size, so 10px still clears). Centre
or right: primary nav links in `bodySmall`/`label` weight 500; current page gets a 2px
Ember underline offset `0.5rem` via `aria-current="page"`; hover `--text-link`. Far right:
account/organisation controls. Nav collapses to a menu button below `md`. Never put a page
title in the header; titles live in `main`.

### 18.2 Navigation and tabs
- Tabs: `role="tablist"`, arrow-key navigation, `aria-selected`. Active tab: Ink text,
  2px Ember underline; inactive: `--text-muted`; hover `--text` + `--surface-hover`.
  Tab strips scroll horizontally below `md` with fade edges; never wrap to two rows.
- Side rail (if any): `--surface-sunken`, `1px` `--border` right edge, items per §13.4
  "ghost / row"; selected item uses `--surface-selected` + 2px Ember bar.
- Breadcrumbs: `bodySmall`, `--text-muted`, current crumb `--text`, separator `/` in Mist.

### 18.3 Buttons
Variants: **primary** (one per view region), **secondary/outline**, **ghost**,
**destructive** (`--status-danger` fill, white text; or outline danger when not the main
action), **link**. Sizes `2rem` (dense), `2.25rem` (default), `2.75rem` (touch). Icon +
label, icon `1rem`. Loading state per §13.4. Destructive actions always confirm (§18.7)
unless they are undoable within the UI.

### 18.4 Forms
- Label above the field (`label` role, `--text-muted`), optional helper text below in
  `meta`. Required fields marked in the label with text ("required") or the group marked
  "all fields required"; never an asterisk alone.
- Inputs: white fill on Fog, `1px` `--border-strong`, `--radius-md`, `1rem` text, `2.5rem`
  tall. Focus: `--focus-ring` outline; border may also go Ember-deep.
- Validation: on blur and on submit, not on every keystroke before the first blur. Error
  state: `1px` `--status-danger` border + error message in `meta` coloured
  `--status-danger` with an icon, linked via `aria-describedby`, `aria-invalid="true"`.
  Success state is silent (no green borders).
- Group related fields in a panel with a `cardTitle`; two columns at `md`+ only for short
  fields (first/last, city/postcode). Max form column `36rem`; settings pages may tile
  independent sections two-wide at `xl` instead of stacking them in one narrow column.
- Use native `<select>`, `<input type="date">`, `<input type="number">` unless a tested
  need (search, multi-select, ranges) requires a custom control.
- Secrets: masked, with an explicit reveal toggle and an `aria-pressed` state.

### 18.5 Tables and data
- Header row `label` role, `--text-muted`, `--surface-sunken` background, sticky at the
  top of the scroll container. Rows `2.25rem` (dense) with `1px` `--border` rules; hover
  `--surface-hover`; selected `--surface-selected`.
- Numbers right-aligned, `tabular-nums`; status cells use a badge (§18.6), never bare
  colour; IDs/hashes in `code` role, truncated with the full value in `title` or copy
  button.
- Empty cell is an en dash `–`, not blank, not "N/A" unless literally not applicable.
- Sorting via header buttons with `aria-sort`; filters above the table; pagination or
  virtualisation beyond ~200 rows.
- Metrics/KPIs: value in `--font-heading` 600 `1.5625rem` `tabular-nums`, label in `meta`
  above; delta uses success/danger with an arrow icon *and* a sign.

### 18.6 Badges, chips and status
- **Status badge:** `--status-*-tint` background, Ink text, status-coloured icon,
  `0.75rem` text, `--radius-full`, `0.125rem 0.5rem` padding. Solid variant
  (status fill + white text) for a single prominent verdict only.
- **Count/neutral chip:** `--surface-sunken`, `--text-muted`.
- **Brand/active chip:** Ember 10% tint + Ember-deep text — for "current", "selected",
  "you are here" only.
- Removable chips show an `×` button with a label ("Remove <value>").

### 18.7 Dialogs, sheets and confirmation
- Use the native `<dialog>` (or the library's accessible equivalent): focus trap, `Esc`
  closes, focus returns to the opener, backdrop `rgb(26 35 50 / 0.4)`.
- Dialog panel: white, `--radius-lg`, `--shadow-raised`, width `min(32rem, 100% - 2rem)`;
  destructive confirmations state the object by name and use a destructive primary button
  labelled with the verb ("Delete repository"), never "OK".
- Side sheets for secondary editing; full-screen on narrow viewports.

### 18.8 Feedback: alerts, toasts, inline notices
- **Inline alert** (in the content flow): status tint background, `1px` status-coloured
  left border (`0.25rem`), icon, title (Ink, 600), body (Ink). Dismissible only if the
  information is also available elsewhere.
- **Toast** (transient, bottom-right/centre on mobile): `--surface-inverse` with
  `--text-inverse`, status icon coloured with the dark "soft" value (§20), auto-dismiss
  ≥5s for info/success, never auto-dismiss for danger; `role="status"` (polite) or
  `role="alert"` (danger).
- Error messages say what happened, what to do, and preserve the user's input. No stack
  traces in the UI; offer "Copy details" for support.

### 18.9 Empty, loading and error states
- **Empty:** mark watermark allowed at ≤8% opacity, `sectionTitle` in Ink, one sentence in
  `--text-muted`, one primary action. No illustrations outside the brand.
- **Loading:** skeletons shaped like the content (not spinners) for regions; a spinner for
  inline actions. Show skeletons after 200ms, not immediately, to avoid flash.
- **Error:** inline alert (danger) with retry; a full-page error keeps the shell (header,
  footer) so the user is never stranded.
- **Paused / disconnected** (long-running work): neutral or warning tone with a
  "Reconnect"/"Resume" action — not danger. Danger is reserved for failures.

### 18.10 Tooltips and popovers
Tooltips: Ink background, Fog text `0.75rem`, `--radius-sm`, appear after 300ms on hover
*and* focus, never contain interactive content, dismiss on `Esc`. Popovers: white,
`--radius-md`, `--shadow-raised`, `1px` `--border`.

### 18.11 Code and logs
`--surface-sunken` background, `--font-mono` `0.875rem`, `1rem` padding, `--radius-md`,
line-height 1.5, horizontal scroll inside, copy button top-right. Syntax colours, if any,
come from the four status hues plus Ember-deep and Ink; never a third-party theme's palette.

---

## 19. Accessibility (WCAG 2.2 AA)

Non-negotiable. Automated checks (axe, Lighthouse) are necessary, not sufficient; the
keyboard walk and the zoom test are manual.

- **Contrast:** text 4.5:1, large text and non-text boundaries 3:1 (§3.2, §13). Status and
  selection never conveyed by colour alone.
- **Keyboard:** everything operable by keyboard; visible focus everywhere (§13.4);
  focus not obscured by sticky bars (SC 2.4.11); logical tab order; a "Skip to content"
  link is the first focusable element.
- **Landmarks and names:** one `<main>`, `<header>`, `<footer>`, `<nav aria-label>`;
  every control has a name (visible label, `aria-label`, or `aria-labelledby`); icon-only
  buttons have `aria-label`; images per §6.
- **Headings:** one `h1` per page (the page title), no skipped levels, tab/panel titles
  are headings.
- **Forms:** labels associated (`for`/`id`), errors via `aria-describedby` and
  `aria-invalid`, no redundant entry (SC 3.3.7), no cognitive-function-test
  authentication (SC 3.3.8) — use SSO/passkeys/OTP, never CAPTCHAs that require puzzles.
- **Target size:** ≥24×24 CSS px (SC 2.5.8); no drag-only interactions without a
  click/keyboard alternative (SC 2.5.7).
- **Motion:** honour `prefers-reduced-motion` (§17); no flashing > 3 Hz.
- **Zoom and reflow:** usable at 200% zoom and 320px width, no two-dimensional scrolling
  for text content (SC 1.4.10); `rem` units make this work by default.
- **Live regions:** toasts and async status updates announced (`role="status"` /
  `aria-live="polite"`; `role="alert"` for errors).
- **Forced colours:** use `outline` for focus, real borders for controls, `currentColor`
  icons; test once in Windows High Contrast.
- **Language and title:** `<html lang>`, unique `<title>` per route
  ("<page> · <product> — Bancroftway Systems").
- **Timeouts:** warn before session expiry; preserve unsaved input.

---

## 20. Dark mode

**Stance:** applications ship **light by default** and are not required to offer dark.
Do not flip the whole app on `prefers-color-scheme: dark` automatically — Ink is a
*section* colour in this brand, and an unrequested dark theme contradicts §4. If a product
offers dark mode, it is a user setting (`.dark` on `<html>`, persisted), it may *default*
from the OS preference, and `<meta name="color-scheme">` lists both.

Dark values (mirror of §12.1; everything measured on Ink):

| Token | Dark value | Resolved / ratio |
|---|---|---|
| `--surface` | `var(--ink)` | `#1A2332` |
| `--surface-raised` | `color-mix(in srgb, var(--ink) 94%, white)` | `#28303E` |
| `--surface-sunken` | `color-mix(in srgb, var(--ink) 96%, black)` | |
| `--surface-hover` | `color-mix(in srgb, var(--ink) 90%, white)` | `#313946` |
| `--surface-selected` | `color-mix(in srgb, var(--ember) 12%, var(--ink))` | `#322932` (Fog on it 12.64) |
| `--surface-inverse` | `var(--fog)` | |
| `--text` | `var(--fog)` | 14.24 |
| `--text-muted` | `color-mix(in srgb, var(--fog) 70%, var(--ink))` | `#B4B5B4`, 7.67 |
| `--text-disabled` | `color-mix(in srgb, var(--fog) 45%, var(--ink))` | |
| `--text-link` | `--ember-soft` = `#F28B6A` | 6.52 AA (Ember itself is 4.29 — large text only) |
| `--text-brand` | `var(--ember)` | ≥24px bold only |
| `--border` | `rgb(255 255 255 / 12%)` | decorative |
| `--border-strong` | `rgb(255 255 255 / 40%)` | `#767B84`, 3.71 |
| `--focus-ring` | `var(--ember)` | 4.29 |
| `--primary` / `--primary-foreground` | `var(--fog)` / `var(--ink)` | 14.24 |
| `--status-success` / `-tint` | `#7BD39A` / `color-mix(in srgb, #7BD39A 16%, var(--ink))` | 8.74 / Fog on tint 10.02 |
| `--status-warning` / `-tint` | `#E9B949` / 16% mix | 8.64 / 10.16 |
| `--status-danger` / `-tint` | `#F58C9B` / 16% mix | 6.85 / 10.70 |
| `--status-info` / `-tint` | `#7FCDD6` / 16% mix | 8.72 / 10.02 |
| `--shadow-*` | same geometry, `rgb(0 0 0 / 0.4)` / `0.6` | |

Rules: the lockup becomes `lockup-dark.svg`; the mark becomes `mark-rev` or mono-white;
solid status badges in dark use the soft value as fill with Ink text (all ≥6.5:1); Ember
stays for focus rings and large text; small ember text uses `--ember-soft`.

---

## 21. Co-branding: products of Bancroftway

Bancroftway products (e.g. **ratifyr**) are *endorsed brands*: the company mark is the
only mark, the product has a **wordmark only**.

- **Product name:** one lowercase word, set in `--font-heading` (Noto Sans) 600–700, Ink on
  light / Fog on dark, `letter-spacing: -0.02em`. Never a product logo, icon, monogram or
  colour of its own. Product names are lowercase in UI and prose except at the start of a
  sentence in long-form documents, where the lowercase form is still preferred.
- **Header pattern (the one allowed form):**
  `[lockup-light.svg 4rem, cropped to a 2.75rem box] [1px × 2rem Mist/60% divider, 1rem gaps] [product wordmark 1rem 600]`
  — the wordmark's baseline aligns with `bancroftway`'s baseline; the divider sits outside
  the lockup clearspace. The whole group is one link to the product home.
- **Footer attribution (required, every page):** `lockup-dark.svg` at `2rem`, then
  "<product> · Built by Bancroftway Systems · © <year>", links to `bancroftway.com`, the
  source/GitHub (if public) and the licence. Attribution is part of the product's licence
  terms and must not be removed or hidden.
- **Metadata:** `<title>` "<product> — Bancroftway Systems"; route titles
  "<page> · <product> — Bancroftway Systems"; `description` is the product's one-line
  tagline in the §8 voice; OG image per §7 with the product wordmark added right of the
  lockup; favicon/app icons are the Bancroftway set unchanged.
- **Eyebrow / hero:** marketing or landing pages inside a product use the eyebrow
  "<product> · by Bancroftway Systems" in mono Ember-deep uppercase.
- **Internal identifiers** (env var prefixes, directory names, database names, package
  names) follow engineering conventions and are *not* brand surfaces; renaming them for
  brand reasons is unnecessary and discouraged.
- **Generated artefacts** (reports, PDFs, emails) carry the lockup top-left and the
  footer attribution line; mono-black lockup for print.

---

## 22. Data visualisation

- **Categorical (up to 5):** Ember `#E4572E`, Ink `#1A2332`, info teal `#1D6B82`,
  warning amber `#8F5F00`, Mist `#B9B3A6`. Beyond five, aggregate into "Other".
  Order: brand series first (Ember), comparison series Ink.
- **Status-bound series** (pass/fail/pending) use the §13.5 hues, never the categorical
  order.
- **Sequential ramp:** Fog → Ember-deep via `color-mix(in oklch, ...)` in 5–7 steps;
  **diverging:** info teal → Fog → Ember-deep.
- Each series also distinguishable without colour: direct labels, markers, or patterns;
  legends list text, not just swatches.
- Gridlines `--border`, axes `--text-muted` `meta` role `tabular-nums`, no 3-D, no
  gradients on bars, no dual y-axes.
- Charts respect `prefers-reduced-motion` (no draw-in animations) and expose a data table
  or `aria-label` summary.

---

## 23. Iconography and imagery in applications

- **Lucide** icons, `1.5px` stroke (the default), round caps, `currentColor`; sizes `1rem`
  inline / `1.25rem` buttons / `1.5rem` empty states. No emoji, no mixed icon sets.
- Status icons are fixed (§13.5). Brand mark appears only as: header lockup, footer lockup,
  favicon, ≤8% watermark in hero/empty states. Never as a bullet, spinner or avatar.
- Avatars: `--radius-full`, initials in `--font-heading` 600 on `--surface-sunken`; no
  generated geometric identicons in brand colours.
- Screenshots in docs/reports get a `1px` `--border` and `--radius-md`.

---

## 24. Content and microcopy

- Sentence case everywhere in UI. Buttons are verbs ("Save changes", "Run tests"),
  never "Submit"/"OK". Destructive verbs name the object ("Delete repository").
- Errors: what happened + what to do, in one or two sentences, without blame or jargon.
  Keep the user's input.
- Empty states: one sentence of orientation and one action; no apologies.
- Dates: absolute ISO-like in tables (`2026-11-04 14:32`), relative in feeds ("3 min ago")
  with the absolute value in `title`. Durations `1m 32s`. Numbers with thousands
  separators, units after a thin space.
- Avoid "please", "oops", exclamation marks, and hype adjectives. Say what the software
  does (§8).
- Pipeline/domain facts shown in the UI (labels, stage names, policies) come from the
  server as ready-to-render text; the front end does not hardcode them.

---

## 25. Consuming this system from another project

The canonical, always-current specification is **`https://bancroftway.com/DESIGN.md`**;
the token sheet is **`https://bancroftway.com/tokens.css`**; assets are under `/logo`,
`/png`, `/webp`. Any agent or engineer can read the URL directly, and *should* read it at
the start of a brand-related task.

What to ship, though, is a **vendored copy**:

1. Copy the files you use into the project (`public/brand/{lockup-light,lockup-dark,mark,
   mark-mono-white}.svg`, favicon set, `tokens.css` or its content merged into the
   project's global stylesheet, and this `DESIGN.md` under `docs/brand/`).
2. Record provenance in `docs/brand/README.md`: source URL, DESIGN.md version (§27),
   and date. Mark the copies "re-copy, don't edit".
3. Do not hotlink at runtime: it adds a third-party request to every page, a privacy
   leak, a CSP entry, a single point of failure and an LCP dependency, and it lets an
   upstream change restyle a shipped product without a release.
4. Re-sync deliberately: when DESIGN.md's version changes, diff, re-copy, run the §26
   checklist, and ship the change as a reviewed commit.
5. Fonts are loaded by the product (self-hosted or framework font loader), never from
   bancroftway.com.

Automation hint: a build step may `curl -fsSL https://bancroftway.com/tokens.css` and
fail the build if the vendored copy differs **and** the pinned version in the README has
been bumped — i.e. drift detection, not auto-update.

---

## 26. Application checklist

Run after §9. A product passes when every line is true in the deployed build.

**Tokens and colour**
- [ ] No raw hex / framework palette classes in product UI code; all colour via semantic tokens
- [ ] `--accent`-style hover variables map to `--surface-hover`, not Ember
- [ ] Status uses §13.5 hues with icon or label; Ember never signals good/bad
- [ ] Secondary text is `--text-muted` (Ink 70%); nothing lighter is used for readable text
- [ ] Control borders are `--border-strong` (≥3:1); hairlines are decorative only

**Type, units, layout**
- [ ] Typography through roles in one module; no ad-hoc size/weight in views
- [ ] Headings in Noto Sans 600/700; body system stack; numbers `tabular-nums` in tables
- [ ] All sizes in `rem`/relative units; `px` only for 1px hairlines and 2px focus outline
- [ ] App occupies full viewport width; caps only on prose/forms/dialogs
- [ ] No horizontal page scroll at 320px; usable at 200% zoom; tables scroll inside panels
- [ ] Header ≈3.3rem sticky with the lockup artwork at 4rem cropped to 2.75rem (dominant) + divider + 1rem product wordmark; compact Ink footer with attribution

**Interaction and a11y**
- [ ] Every interactive element shows the 2px Ember `outline` on `:focus-visible`
- [ ] Targets ≥ 24×24 CSS px; keyboard-complete; skip link present
- [ ] Forms: visible labels, `aria-describedby` errors, validation on blur/submit
- [ ] Toasts/async updates announced via live regions; danger toasts persist
- [ ] `prefers-reduced-motion` honoured; no animation > 400ms
- [ ] axe/Lighthouse accessibility pass with zero serious/critical issues; one manual keyboard walk recorded

**Brand**
- [ ] Product has a wordmark only — no product logo/icon; Bancroftway icon set used for favicon/app icons
- [ ] Footer attribution present on every route; `<title>` pattern per §21
- [ ] Light theme default; dark (if offered) is a user setting, not an OS auto-flip
- [ ] Vendored assets + DESIGN.md version recorded in `docs/brand/README.md`
- [ ] Screenshots of landing, a data screen, a form, mobile width, and a focus state attached to the release

---

## 27. Governance and change log

- **Source of truth:** `bw_com_website` repository → `DESIGN.md`, `tokens.css`,
  `brand-guide.html`, `logo/`, `png/`, `webp/`. Published at `https://bancroftway.com/`.
  Copies in product repos are read-only mirrors (§25).
- **Versioning:** semantic. *Major* = a primitive colour, the mark, or a rule a shipped
  product would have to change to stay compliant; *minor* = new tokens, sections,
  components; *patch* = clarifications, measurements, typos. The version is the first line
  of this file and a comment at the top of `tokens.css`.
- **Changing the system:** open a change in `bw_com_website` with the measured contrast for
  any new colour pair, the affected sections, and the version bump; update
  `brand-guide.html` when a visible token changes; then re-sync products.
- **Precedence:** DESIGN.md > brand-guide.html > any product's local styling. Where a
  product must deviate (platform constraint, legal), it records the deviation and the
  reason in its `docs/brand/README.md`.

| Version | Date | Change |
|---|---|---|
| 2.0.1 | 2026-11-06 | Product header: lockup 4rem (was 2.25rem) so the Bay Badge inside it is legible and Bancroftway leads; product wordmark 1rem 600; header ≈3.3rem (lockup cropped to its artwork); compact 2.75rem app footer; lockup edge offset. |
| 2.0.0 | 2026-11-04 | Part II added: semantic tokens, status colours, surfaces/text/border tiers, app layout (full width, rem, breakpoints, container queries), density, motion, app components, WCAG 2.2 checklist, dark-mode table, product co-branding (wordmark-only, header/footer/metadata patterns), data-viz palette, vendoring/versioning rules. Part I corrections: meta text Ink/70% (Ink/60% failed AA), control borders `--border-strong` (Mist fails 3:1), type scale in rem, `color-scheme` meta, font self-hosting, `favicon-48` and `tokens.css` added to the manifest. |
| 1.x | 2026 | Brand package v3: Bay Badge mark, five primitives, contrast table, site components, live asset URLs. |
