# Brand release checklist — DESIGN.md §9 (walked 2026-11-04 against v1) and §26 (walked 2026-11-22 against v2.0.1)

Screenshots in `docs/screenshots/` were taken from the local dev stack (`npm run dev` in E2E
auth-bypass mode + the agent) at 1440×900 unless noted. The Next.js dev route badge (dev-only;
moved bottom-right in `next.config.ts`) was removed from the DOM before each capture.

| § 9 line | Status | Evidence |
|---|---|---|
| `favicon.ico` at site root + PNG icon links in `<head>` | ✅ | `src/app/favicon.ico` (brand .ico) → `<link rel="icon" href="/favicon.ico">`; `src/app/icon.png` (favicon-32) → `sizes="32x32"`. Verified in the rendered `<head>`. |
| `apple-touch-icon` link present | ✅ | `src/app/apple-icon.png` (app-icon-180) → `<link rel="apple-touch-icon" sizes="180x180">`. |
| `theme-color` metas for light/dark | ✅ | `viewport.themeColor` in `src/app/layout.tsx`: `#F6F3EC` light / `#1A2332` dark. Verified in `<head>`. |
| Header uses `lockup-light.svg` (~32–40px); footer uses `lockup-dark.svg` | ✅ | Header lockup rendered at 36×135 px (`landing.png`, header close-up checked at 3×); footer lockup 32 px on Ink (`select.png`). Borders: Mist/50 (`border-border`) as decorative hairlines on panes/dividers; inputs/selects/textareas use `border-input` = `--border-strong` (Mist 70% + Ink, `#898883`, 3.20:1 — DESIGN.md v2 §13.3; plain Mist is 1.88:1 and fails SC 1.4.11). |
| Body text is Ink-on-Fog / Fog-on-Ink only | ✅ | `--background` Fog, `--foreground` Ink; body computed `rgb(26,35,50)` on `rgb(246,243,236)`. Footer Fog/70 on Ink. No Ember body text, no white-on-Ember. |
| Links / small ember text use `--ember-deep`, not `--ember` | ✅ | Eyebrow + step numbers computed `rgb(181,67,31)`; nav hover `text-ember-deep`. Ember only on the 49 px bold headline phrase (`rgb(228,87,46)`), focus rings and the gate/active accents. |
| One button style, consistent radius; visible Ember focus rings everywhere | ✅ | `--radius: 0.75rem`; every button and input in `src/` is `rounded-lg` = 12 px (`rounded-md` removed in the final-review pass; computed radii on org settings = one value). Keyboard focus on the hero link: `outline: solid 2px rgb(228,87,46)`, offset 2 px (global `:focus-visible`). shadcn `Button` keeps its own ring, which is now `--ring` = Ember. |
| Clearspace respected around every logo instance; minimum sizes honored | ✅ | Lockup 135 px wide ≥ 120 px minimum; mark inside it ≈ 22 px → 25 % clearspace ≈ 6 px, header gives ≥ 16 px (gap-4) and 4 px vertical + bar padding; footer lockup has `p-1` + `gap-8`. |
| No "Berkeley"/"Bay Bridge" wording in or under any logo; no UC landmarks | ✅ | `git grep -i "berkeley\|bay bridge" -- src public` → no hits. |
| OG image generated from the lockup on Fog | ✅ | 2026-11-22: `src/app/opengraph-image.png` / `twitter-image.png` (1200×630, Fog, lockup + `ratifyr` wordmark right of it, tagline Ink/70) from `scripts/generate-og-image.mjs` (tokens.css, brand.ts, vendored Noto Sans). `generateMetadata` adds `openGraph`/`twitter` and a request-time `metadataBase` (`AUTH_URL`, else the request host); rendered `og:image` with width/height verified on a built app. |
| Only the Bay Badge appears anywhere — no alternate marks | ✅ | `public/brand/` holds only the four brand SVGs; Next starter SVGs deleted; the old default favicon replaced. |

## DESIGN.md §26 application checklist (walked 2026-11-22, v2.0.1)

Walked against the source and a production build (`next build` + start, no network); rows that need a
signed-in browser or a release artefact are marked open, not passed.

| § 26 line | Status | Evidence |
|---|---|---|
| No raw hex / palette classes; colour via semantic tokens | ✅ | `scripts/check-design-system.mjs` (CI + Stop hook) fails on a palette class or colour literal; `// design-ok:` only on the two `theme-color` metas. |
| `--accent`-style hovers map to `--surface-hover`, not Ember | ✅ | `globals.css`: `--accent` = Fog 92 % + Ink (the `--surface-hover` mix), `--accent-foreground` Ink. |
| Status uses §13.5 hues with icon or label; Ember never signals good/bad | ✅ | Four status tokens only (design check); server tone maps → `ui-notice-*` roles. |
| Secondary text is `--text-muted`; nothing lighter for readable text | ✅ fixed | 7 uses of `text-muted-foreground/70` (lighter than the muted role) in `src/a2ui/catalog.tsx` (retired items, "unchanged" chip, "fulfils" meta) → `text-muted-foreground` (5.62:1). |
| Control borders `--border-strong`; hairlines decorative | ✅ | `ui-input` / `border-input` = `--border-strong` (#898883, 3.20:1). |
| Typography through roles in one module | ✅ | `src/lib/typography.ts` (`typo`); off-scale sizes fail the design check. |
| Headings Noto Sans 600/700; body system stack; `tabular-nums` in tables | ✅ fixed | Noto Sans self-hosted (`next/font/local`, `src/fonts/`, OFL in `public/fonts/OFL.txt`); body system stack. `tabular-nums` on every `<table>` (globals.css base layer) and in `typo.tableCell` for div-built grids (`typography.test.ts` pins it). |
| `rem` units; `px` only for hairlines / focus outline | ✅ | Design check fails on `px` outside 1–2px hairlines. |
| Full viewport width; caps only on prose/forms/dialogs | ✅ | Root layout `w-full`; §9 screenshots. |
| No horizontal scroll at 320px; usable at 200 % zoom; tables scroll in panels | open | Needs a signed-in browser pass at 320px and 200 % on every tab. |
| Header ≈ 3.3rem with the lockup at 4rem cropped to 2.75rem + divider + 1rem wordmark; compact Ink footer | ✅ | `header.png`, `footer.png` (2026-11-06); `WorkspaceHeader.test.tsx`, `BrandFooter.test.tsx`. |
| 2px Ember `outline` on `:focus-visible` everywhere | ✅ | Global `:focus-visible { outline: 0.125rem solid var(--ember) }` in `globals.css`. |
| Targets ≥ 24px; keyboard-complete; skip link present | ◐ targets ✅ | Skip link (root layout, first Tab stop, targets `#main`). Every button now carries a control role with a 24 CSS px minimum (WCAG 2.2 2.5.8): `ui-button`, `ui-button-primary`, `ui-input`, plus `ui-button-danger`, `ui-button-ghost` (icon/row/nav buttons), `ui-button-link` (link-styled actions), `ui-tab` (tabs, segmented options) and `ui-chip` (pills), all in globals.css. `scripts/check-design-system.mjs` `[target]` fails any `<button>`/`role="button"` without one (one `design-ok`: the wireframe thumbnail card, far above 24px). The global `:focus-visible` outline is untouched on every role; MetricsBar's chip override that replaced it was removed. Open: the full keyboard walk in a signed-in browser. |
| Forms: visible labels, `aria-describedby` errors, validation on blur/submit | open | Not audited this pass. |
| Toasts / async updates announced via live regions; danger toasts persist | ✅ fixed | `role="alert"` on save/submit errors (org settings ×4, advanced load, new ticket, repo settings `SaveStatus`, tech-stack submission verification); `role="status"` on "✓ Saved", the run notice, the reattach and paused-workspace bars, provisional spec/plan, the e2e-stuck notice, the last verification failure and the recovery panel; AppShell's run indicator is a persistent `role="status"` region (start, stage change, stop). Danger notices stay until the state changes (none auto-dismiss). |
| `prefers-reduced-motion` honoured; no animation > 400ms | ✅ fixed | Global reduced-motion rule added to `globals.css`; no `duration-*` above 300 in `src/`. |
| axe/Lighthouse zero serious/critical; one manual keyboard walk recorded | open | Needs a signed-in browser run. |
| Wordmark only; Bancroftway icon set for favicon/app icons | ✅ | §9 rows above. |
| Footer attribution on every route; `<title>` per §21 | ✅ fixed | Footer in the root layout (every route). Title: default `ratifyr — Bancroftway Systems`, template `%s · ratifyr — Bancroftway Systems`; every route but the landing page sets one ("Choose a repository", "New ticket", "Tickets · owner/repo", "Session · owner/repo", ...) through a metadata-only segment layout (`src/lib/route-title.ts`); `route-title.test.ts` fails on a route without one. |
| Light default; dark only as a user setting | ✅ | `.dark` class only; OS preference does not flip the app. |
| Vendored assets + DESIGN.md version in `docs/brand/README.md` | ✅ | Table: DESIGN.md 2.0.1, tokens.css 2.0.1, brand package v3. |
| Screenshots of landing, a data screen, a form, mobile width and a focus state attached to the release | open | Release-time item (Phase 11/13 screenshots under the demo persona). |

Also done 2026-11-22: `X-Powered-By: ratifyr` (`poweredByHeader: false` + a `headers()` rule reading
`PRODUCT_NAME`), verified on the built app; the PR description carries the `generator:` line with the
provenance token (the PR body is the rendered Metrics Report; `metrics_report`'s self-check now asserts
the line).

## Screenshots

| File | What it shows |
|---|---|
| `header.png` | 2026-11-06: header 53px (3.3rem). Lockup artwork at 4rem cropped to a 2.75rem box (Bay Badge ~30px, ~10px from the viewport edge, 7px clearspace) · Mist divider · `ratifyr` 1rem 600; Next dev badge disabled (`devIndicators: false`). |
| `footer.png` | Compact Ink footer, 2.75rem: dark lockup 2rem, attribution line, links. |
| `landing.png` | Hero: Fog, mono Ember-deep eyebrow ("ratifyr · by Bancroftway Systems"), Noto Sans 700 headline (computed `font-weight: 700`) with one Ember phrase, Ink/70 subcopy, Ink primary CTA + secondary link to bancroftway.com, badge watermark. |
| `landing-cards.png` | White cards, Mist/50 hairline, 20 px radius, warm shadow; Fog-mixed section band. |
| `landing-mobile.png`, `landing-tablet.png` | 375×812 / 768×1024: fluid gutters, headline clamps, footer wraps. |
| `select.png`, `select-mobile.png` | `/select` on the semantic tokens (Fog page, muted text, Mist borders). |
| `workflow-tabs.png`, `workflow-specification.png` | Workflow page: tab strip, metrics bar, Report + Specification tabs. Status tones (green/amber/red) stay semantic. |
| `workflow-gate.png` | Tech Stack verification gate screen. |
| `org-settings.png` | Org settings, sections tiled across the full width. |

## Contrast spot-check (pairs actually used)

| Pair | Ratio | Where |
|---|---|---|
| Ink on Fog | 14.24 AAA | body text everywhere |
| Fog/70 on Ink | > 7 AAA | footer |
| Ember-deep on Fog | 5.00 AA | eyebrow, step numbers, nav hover |
| Ink/70 (muted-foreground) on Fog | ≈ 5.6 AA | tab descriptions, meta |
| Fog on Ink | 14.24 AAA | primary buttons, active tab |
| Ember on Fog, 49 px bold | 3.32 AA-large | the one headline phrase only |

## One look, enforced (2026-11-06)

- Every bordered box is a role from `src/app/globals.css` (`ui-panel`, `ui-inset`, `ui-input`, `ui-button`,
  `ui-button-primary`, `ui-notice-*`); panels are white on the Fog canvas on every tab and page.
- Status colours are the DESIGN.md §13.5 tokens (success / warning / danger / info); no raw Tailwind
  palette class or colour literal is left in `src/`.
- `scripts/check-design-system.mjs` fails CI and the Stop hook on a hand-rolled box, a raw palette
  colour, a colour literal, a px value or off-scale type. Rule text: AGENTS.md.
- Verified against the compiled CSS with a specimen of every role (authenticated tabs need a signed-in
  browser, so they were not captured headlessly).

## Known gaps / not for Friday

- The CopilotKit announcement bubble + inspector button on the workflow page (`workflow-tabs.png`,
  top right) are the library's dev-mode UI, not part of the app; `showDevConsole` is already false.
- `text-white` on Ink buttons left as-is (white on Ink ≈ 15:1); DESIGN.md's Fog-on-Ink rule is for body text.
- Dark mode is opt-in via the `.dark` class only (DESIGN.md: light is the default; Ink is a section
  colour, not a page colour). The OS dark preference no longer flips the whole app.
- Container/image identifiers (`ai-dev-workflow-*`) untouched — plan step 0B, main plan Phase 5.
