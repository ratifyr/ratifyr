/**
 * The single source of truth for typographic SCALE (font size + weight) across every workflow tab.
 *
 * Why this exists: each tab view used to hand-code its own `text-sm`/`text-xs`/`font-medium`/
 * `font-semibold` per element, and they drifted -- a card title was `font-semibold` on one tab and
 * `font-medium` on another, a stray `text-[0.6875rem]` showed up on two tabs and nowhere else, equivalent
 * body text was `text-sm` here and `text-xs` there. Same idea as `ViewContainer` centralising width
 * and padding: one place to set the type scale so the tabs can't drift again.
 *
 * Contract:
 *  - A token carries ONLY font size + weight (+ `font-heading`/tracking on the heading roles, per
 *    DESIGN.md §3.3). Colour (`text-muted-foreground`, `text-foreground`, ...), spacing, italics,
 *    `font-mono`, and every other utility stay at the call site -- compose them:
 *    `className={`${typo.cardTitle} mb-2 text-foreground`}`.
 *  - Pick the ROLE a piece of text plays, not the pixel size you happen to want. That is what keeps
 *    the same role identical on every tab. Change a role's size here and it re-scales everywhere.
 *  - `font-mono` on ids / paths / code is intentional and NOT drift -- it is left at the call site,
 *    not folded into a token. Font family is global (system stack for body, Noto Sans via
 *    `font-heading` for headings; both set in globals.css).
 */
export const typo = {
  /** The one `<h1>` at the top of a tab. */
  tabTitle: "font-heading text-lg font-semibold tracking-tight",
  /** The muted sentence under a tab title (colour `text-muted-foreground` stays at the site). */
  tabDesc: "text-sm",
  /** A card / section heading (`<h2>`). */
  cardTitle: "font-heading text-sm font-semibold",
  /** A sub-section label inside a card (`<h3>`). */
  cardSubtitle: "text-xs font-medium",
  /** A story / step / finding / row title that is itself the sized element. */
  itemTitle: "text-sm font-medium",
  /** A readable paragraph or list item. */
  body: "text-sm",
  /** Secondary meta, hints, dense supporting rows. */
  meta: "text-xs",
  /** A chip / pill / inline label. */
  label: "text-xs font-medium",
  /** A table header cell (`<th>`). */
  tableHeader: "text-xs font-medium",
  /** A table body cell / dense table (`<td>`, `<table>`). Tabular figures so numbers line up
   *  (globals.css also sets them on every `<table>`; this covers grid "tables" built from divs). */
  tableCell: "text-xs tabular-nums",
} as const;

export type TypoRole = keyof typeof typo;
