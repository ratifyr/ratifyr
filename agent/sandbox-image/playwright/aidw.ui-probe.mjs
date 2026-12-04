// PLATFORM-OWNED -- baked root-owned at /opt/aidw/playwright, so the generated app's model cannot edit
// it. The deterministic runtime UI gate: opens every route at every viewport in real Chromium and
// reports what a user would actually see go wrong (layout escaping the viewport, clipped text,
// overlapping controls) plus whether the page really wears the brand in the run's DESIGN.md snapshot.
//
//   NODE_PATH=<global node_modules> node aidw.ui-probe.mjs <input.json>
//
// input:  {baseUrl, routes:[{path, storageState|null, touched}], viewports:[{width,height,mobile}],
//          perRouteTimeoutMs, findingsMax,
//          design: null | {tokens:{name:value}, families:[...], leadFamilies:[...], undeliveredFamilies:[...],
//                          colors:[...], logo:{sha256, svgPathData|null}|null, favicon:{sha256}|null}}
//         families: every name in every typography stack. leadFamilies: the first name of each stack.
//         undeliveredFamilies: a family whose font file the platform could not fetch, so no app can load it.
// stdout: {findings:[{check, route, viewport:"WxH", severity, selector, rect, message, fix,
//                     cause:{sourceURL,line,property,value}|null}], routesChecked,
//          viewportsChecked:{"WxH":routes scanned there}, errors:[...]}
//
// Always exits 0 with that JSON: a route it could not check is an entry in `errors`, never a crash.
// routesChecked counts routes scanned at one viewport or more; every miss is in `errors`.
//
// svgPathData is the `d` of every <path> in the logo svg in document order, joined with a space.
// Both sides are normalized here (whitespace and comma runs become one space), so a host only has
// to concatenate them.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const TOLERANCE_PX = 1; // sub-pixel layout rounding, and the 1px negative margin of joined button groups
// Same cap as aidw.lighthouse.mjs. A page that polls never goes idle and would otherwise pay
// perRouteTimeoutMs on every route x viewport.
const NETWORK_IDLE_TIMEOUT_MS = 10_000;
const CLOSE_TIMEOUT_MS = 5_000;
const DEFAULT_FINDINGS_MAX = 12; // scanPage stops collecting at the cap, so a missing one would collect nothing
const TOKENS_SHOWN = 5; // token mismatches named in a page's one `tokens` finding; the rest are counted
const LOGO_BODY_MAX_BYTES = 5 * 1024 * 1024;
const LOGO_BODY_TIMEOUT_MS = 5_000;
const CAUSE_PROPERTIES = new Set(['width', 'min-width', 'flex-basis', 'grid-template-columns']);
// The most text nodes one route sends to CDP (3 round trips each), so a huge page keeps its budget.
const FONT_NODES_MAX = 1000;
// A family that comes with an operating system, or a CSS generic that names none, so a sandbox can
// lack it without the app being at fault. Any other brand family is a web font, and the app has to
// actually load it.
const SYSTEM_FONT_FAMILIES = [
  'serif', 'sans-serif', 'monospace', 'cursive', 'fantasy', 'math', 'emoji', 'fangsong',
  '-apple-system', 'BlinkMacSystemFont', 'system-ui', 'ui-sans-serif', 'ui-serif', 'ui-monospace', 'ui-rounded',
  'Segoe UI', 'Helvetica Neue', 'Helvetica', 'Arial', 'Georgia', 'Times New Roman', 'Times', 'Courier New', 'Courier',
  'Menlo', 'Monaco', 'Consolas', 'Cascadia Code', 'SF Mono', 'SF Pro', 'Verdana', 'Tahoma', 'Trebuchet MS',
  'Lucida Grande', 'Geneva', 'Avenir', 'Avenir Next', 'Optima', 'Gill Sans', 'Baskerville', 'Palatino', 'Cambria', 'Calibri',
];

const FIX = {
  overflow: 'Make the named element fit this width (max-width:100%, min-width:0, flex-wrap, or its own overflow-x:auto wrapper). Hiding it with overflow-x:hidden on html or body does not fix it.',
  straddle: 'Keep the element inside the viewport at this width, or give it a scrollable overflow-x:auto wrapper. overflow-x:hidden on html or body only cuts it off.',
  'text-clip': 'Let the box grow with its text (no fixed height or width), or truncate on purpose with text-overflow:ellipsis or line-clamp.',
  'target-overlap': 'Separate the two controls at this width so neither sits over the other.',
  'meta-viewport': 'Use <meta name="viewport" content="width=device-width, initial-scale=1"> and allow zoom: no user-scalable=no, no maximum-scale below 2.',
  tokens: 'Load the design tokens stylesheet on this page and do not redefine this property. A stylesheet behind sign-in never reaches a signed-out page: brand files must be reachable signed out, so exclude them from any auth matcher or proxy.',
  font: 'Use the brand font stack from DESIGN.md here, and make sure any web font file it declares actually loads.',
  logo: 'Serve the logo file from design/ byte-identical with no image optimizer: no resizing, re-encoding or inlining through a transform (for next/image, set unoptimized).',
  favicon: 'Serve the favicon from design/ as is and point link[rel=icon] at it. A file behind sign-in answers with the sign-in page instead: brand files must be reachable signed out, so exclude them from any auth matcher or proxy.',
  color: 'Use a palette color from DESIGN.md.',
};

const bounded = (promise, ms, what) => {
  let timer;
  const expiry = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} timed out after ${Math.round(ms)}ms`)), ms);
  });
  return Promise.race([promise, expiry]).finally(() => clearTimeout(timer));
};

const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

// Runs in the page, so it must stay self-contained. Keeps the nodes CDP needs in window.__aidwNodes
// and returns their indexes: a DOM node cannot cross this boundary.
function scanPage({ tolerance, findingsMax, fontNodesMax, systemFonts, svgPathData, brand }) {
  // A scroller this big is the app's page, not a component inside one.
  const SHELL_MIN_WIDTH = 0.9;
  const SHELL_MIN_HEIGHT = 0.6;
  const COLOR_STEP_TOLERANCE = 1; // a bundler and the browser round a converted channel apart by one 8-bit step
  const html = document.documentElement;
  // The LAYOUT viewport, not innerWidth: mobile emulation zooms out to fit an overflowing page, so
  // innerWidth grows to match the overflow (measured 600 at a 375 viewport) and overflow would never
  // fire on the viewports it exists for. A page with no meta viewport lays out at 980 here, which is
  // that page's real width and leaves the complaint to meta-viewport alone.
  const vw = html.clientWidth;
  const nodes = (window.__aidwNodes = []);

  const selectorOf = (el) => {
    const parts = [];
    for (let n = el; n && n !== html; n = n.parentElement) {
      const testid = n.getAttribute('data-testid');
      if (testid) {
        parts.unshift(`[data-testid="${testid.replace(/["\\]/g, '\\$&')}"]`);
        break;
      }
      if (n.id) {
        parts.unshift(`#${CSS.escape(n.id)}`);
        break;
      }
      const sameTag = n.parentElement ? [...n.parentElement.children].filter((c) => c.localName === n.localName) : [n];
      parts.unshift(sameTag.length > 1 ? `${n.localName}:nth-of-type(${sameTag.indexOf(n) + 1})` : n.localName);
    }
    return parts.join(' > ') || 'html';
  };

  const at = (el, node = el) => {
    const r = el.getBoundingClientRect();
    return {
      node: nodes.push(node) - 1,
      selector: selectorOf(el),
      rect: { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) },
    };
  };

  // checkVisibility also sees an ancestor's opacity:0, which the element's own computed style does
  // not. A 1x1 box is the visually-hidden (sr-only) pattern: there for screen readers, never seen.
  const isShown = (el) => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && (r.width > 1 || r.height > 1)
      && el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true });
  };

  const clips = (overflow) => overflow === 'hidden' || overflow === 'clip';
  const scrolls = (overflow) => overflow === 'auto' || overflow === 'scroll';

  // The overflow the author wrote on one axis. Computed style hides it: overflow-y:auto alone makes
  // overflow-x compute to auto too. Pinning the other axis to visible undoes that.
  const specifiedOverflow = (el, axis) => {
    const other = axis === 'x' ? 'overflow-y' : 'overflow-x';
    const value = el.style.getPropertyValue(other);
    const priority = el.style.getPropertyPriority(other);
    const hadStyle = el.hasAttribute('style');
    el.style.setProperty(other, 'visible', 'important');
    try {
      return getComputedStyle(el).getPropertyValue(`overflow-${axis}`);
    } finally {
      el.style.removeProperty(other);
      if (value) el.style.setProperty(other, value, priority);
      // removeProperty leaves style="". The hasAttribute is not redundant: Chromium writes the attribute
      // lazily, so without this read the remove finds nothing and the empty attribute appears later.
      if (!hadStyle && el.hasAttribute('style')) el.removeAttribute('style');
    }
  };

  // An app shell scrolls its whole page in one box (the overflow:auto shorthand), so that box is the
  // viewport as far as the user can tell, and sideways scrolling in it is the same defect.
  const isShell = (el) => {
    const cs = getComputedStyle(el);
    if (!scrolls(cs.overflowX) || !scrolls(cs.overflowY)) return false;
    const r = el.getBoundingClientRect();
    return r.width >= SHELL_MIN_WIDTH * vw && r.height >= SHELL_MIN_HEIGHT * html.clientHeight
      && scrolls(specifiedOverflow(el, 'x')) && scrolls(specifiedOverflow(el, 'y'));
  };

  // Only a deliberate sideways scroller excuses what is inside it.
  const scrollerVerdicts = new Map();
  const excusedBy = (scroller) => {
    if (!scrollerVerdicts.has(scroller)) {
      scrollerVerdicts.set(scroller, scrolls(specifiedOverflow(scroller, 'x')) && !isShell(scroller));
    }
    return scrollerVerdicts.get(scroller);
  };

  // Is el inside something that scrolls it or clips it? html and body never count, in either role:
  // overflow on them moves to the viewport, which is exactly the cover-up straddle exists to catch.
  // The walk stops at a fixed element, because its ancestors neither scroll nor clip it.
  const contained = (el) => {
    for (let n = el; ;) {
      if (getComputedStyle(n).position === 'fixed') return false;
      n = n.parentElement;
      if (!n || n === document.body || n === html) return false;
      const overflow = getComputedStyle(n).overflowX;
      if (scrolls(overflow) && excusedBy(n)) return true;
      if (clips(overflow)) {
        const r = n.getBoundingClientRect();
        if (r.left >= -tolerance && r.right <= vw + tolerance) return true;
      }
    }
  };

  const shown = [...document.querySelectorAll('body, body *')].filter(isShown);

  // Outermost offenders only: every descendant of a too-wide box straddles too, and would use up
  // findingsMax saying the same thing. `widest` is the box that reaches furthest right.
  const findStraddlers = () => {
    const found = [];
    let widestEl = null;
    let widestRight = vw + tolerance;
    for (const el of shown) {
      const r = el.getBoundingClientRect();
      if ((r.left >= -tolerance && r.right <= vw + tolerance) || contained(el)) continue;
      if (r.right > widestRight) {
        widestEl = el;
        widestRight = r.right;
      }
      if (found.length < findingsMax && r.right > 0 && r.left < vw && !found.some((s) => s.contains(el))) {
        found.push(el);
      }
    }
    return { straddlers: found, widest: widestEl };
  };
  const { straddlers, widest } = findStraddlers();

  // Measures the text, not the box: scrollHeight also counts a child with no text, like the absolute
  // ripple span in a button.
  const range = document.createRange();
  const textIsCut = (el, cs) => {
    const box = el.getBoundingClientRect();
    const left = box.left + el.clientLeft;
    const top = box.top + el.clientTop;
    return [...el.childNodes].some((n) => {
      if (n.nodeType !== Node.TEXT_NODE || !n.data.trim()) return false;
      range.selectNodeContents(n);
      const text = range.getBoundingClientRect();
      return (clips(cs.overflowX) && (text.left < left - tolerance || text.right > left + el.clientWidth + tolerance))
        || (clips(cs.overflowY) && (text.top < top - tolerance || text.bottom > top + el.clientHeight + tolerance));
    });
  };
  const findTextClips = () => {
    const clipped = [];
    for (const el of shown) {
      if (clipped.length >= findingsMax) break;
      const cs = getComputedStyle(el);
      const cut = (clips(cs.overflowX) && el.scrollWidth > el.clientWidth + tolerance)
        || (clips(cs.overflowY) && el.scrollHeight > el.clientHeight + tolerance);
      // A line clamp is deliberate truncation, the multi-line spelling of text-overflow:ellipsis.
      if (cut && el !== document.body && cs.textOverflow !== 'ellipsis' && cs.webkitLineClamp === 'none' && textIsCut(el, cs)) {
        clipped.push(el);
      }
    }
    return clipped;
  };
  const textClips = findTextClips();

  // The part of a control a user can reach: its line boxes, cut down by the viewport's width and every
  // clipping ancestor. A collapsed panel or a parked drawer leaves nothing to overlap. Only a fixed box
  // is cut by the viewport's height: below the fold is reachable by scrolling.
  const reachable = (el) => {
    let [left, right, top, bottom] = [0, vw, -Infinity, Infinity];
    let pinned = false;
    let fixed = false;
    for (let n = el; n && n !== document.body && n !== html && !fixed; n = n.parentElement) {
      const cs = getComputedStyle(n);
      if (n !== el) {
        const r = n.getBoundingClientRect();
        if (cs.overflowX !== 'visible') [left, right] = [Math.max(left, r.left), Math.min(right, r.right)];
        if (cs.overflowY !== 'visible') [top, bottom] = [Math.max(top, r.top), Math.min(bottom, r.bottom)];
      }
      fixed = cs.position === 'fixed';
      pinned ||= fixed || cs.position === 'sticky';
    }
    if (fixed) [top, bottom] = [Math.max(top, 0), Math.min(bottom, html.clientHeight)];
    const rects = [...el.getClientRects()].map((r) => ({
      left: Math.max(r.left, left), right: Math.min(r.right, right), top: Math.max(r.top, top), bottom: Math.min(r.bottom, bottom),
    })).filter((r) => r.right > r.left && r.bottom > r.top);
    return {
      el,
      pinned,
      rects,
      box: el.getBoundingClientRect(),
      top: Math.min(...rects.map((r) => r.top)),
      bottom: Math.max(...rects.map((r) => r.bottom)),
    };
  };
  const targets = [...document.querySelectorAll(
    'a[href], button, input:not([type=hidden]), select, textarea, [role=button], [tabindex]:not([tabindex="-1"])',
  )].filter(isShown).map(reachable).filter((target) => target.rects.length).sort((a, b) => a.top - b.top);
  const within = (a, b) => a.left >= b.left && a.right <= b.right && a.top >= b.top && a.bottom <= b.bottom;
  const crosses = (a, b) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > tolerance
    && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > tolerance;
  // Do two controls overlap where a user can reach them?
  const overlapping = (a, b) => (
    // Per line box: an inline link that wraps has a bounding box far bigger than the text it paints.
    a.rects.some((ra) => b.rects.some((rb) => crosses(ra, rb)))
    // Content scrolling under a fixed or sticky bar crosses it at some scroll position by design.
    && a.pinned === b.pinned && !a.el.contains(b.el) && !b.el.contains(a.el)
    // One box wholly inside the other is a sited control (the clear button in a search field).
    // Equal boxes are not: within() holds both ways, so those still report.
    && within(a.box, b.box) === within(b.box, a.box)
  );
  const findOverlaps = () => {
    const pairs = [];
    for (let i = 0; i < targets.length && pairs.length < findingsMax; i += 1) {
      const a = targets[i];
      // Sorted by top, so the first target starting below a ends the search: a long clean page costs
      // about n comparisons, not n squared.
      for (let j = i + 1; j < targets.length && targets[j].top < a.bottom && pairs.length < findingsMax; j += 1) {
        if (overlapping(a, targets[j])) pairs.push({ a: at(a.el), b: at(targets[j].el) });
      }
    }
    return pairs;
  };
  const overlaps = findOverlaps();

  const viewportMetaProblem = () => {
    const viewportMeta = ([...document.querySelectorAll('meta[name=viewport i]')].at(-1)?.content ?? '')
      .toLowerCase().replace(/\s/g, '');
    const maxScale = /maximum-scale=([\d.]+)/.exec(viewportMeta)?.[1];
    if (!/(^|[,;])width=device-width/.test(viewportMeta)) return 'no meta viewport with width=device-width';
    if (/user-scalable=(no|0)/.test(viewportMeta)) return 'meta viewport disables zoom with user-scalable';
    if (maxScale !== undefined && Number(maxScale) < 2) return `meta viewport caps zoom at maximum-scale=${maxScale}`;
    return null;
  };
  const meta = viewportMetaProblem();

  // overflow means the page scrolls sideways. overflow-x:hidden on html or body moves to the viewport
  // and stops that, though scrollWidth still counts the content: straddle reports such a page when it
  // can. It can't when the content is plain text or wholly past the edge, and that stays an overflow.
  const findOverflows = () => {
    const viewportOverflow = getComputedStyle(getComputedStyle(html).overflowX === 'visible' ? document.body : html).overflowX;
    const wide = [];
    if (html.scrollWidth > vw + tolerance && (!clips(viewportOverflow) || straddlers.length === 0)) {
      wide.push({ scope: 'Page', scrollWidth: html.scrollWidth, width: vw, ...at(widest ?? html) });
    }
    for (const shell of shown.filter((el) => el !== document.body && isShell(el))) {
      if (shell.scrollWidth > shell.clientWidth + tolerance) {
        const culprit = widest && shell.contains(widest) ? widest : shell;
        wide.push({ scope: selectorOf(shell), scrollWidth: shell.scrollWidth, width: shell.clientWidth, ...at(culprit) });
      }
    }
    return wide;
  };
  const overflows = findOverflows();

  const flatten = (d) => d.trim().split(/[\s,]+/).join(' ');
  const found = {
    overflows,
    straddles: straddlers.map((el) => at(el)),
    textClips: textClips.map((el) => ({ text: el.textContent.trim().slice(0, 40), ...at(el) })),
    overlaps,
    meta,
    vw,
    inlineLogo: Boolean(svgPathData) && [...document.querySelectorAll('svg')].some((svg) => flatten(
      [...svg.querySelectorAll('path')].map((path) => path.getAttribute('d') ?? '').join(' '),
    ) === flatten(svgPathData)),
  };
  if (!brand) return found;

  const norm = (family) => family.trim().replace(/^['"]|['"]$/g, '').toLowerCase();
  const computedColor = (color) => {
    if (!CSS.supports('color', color)) return null;
    const sample = document.createElement('i');
    document.body.append(sample);
    sample.style.color = color;
    const computed = getComputedStyle(sample).color;
    sample.remove();
    return computed;
  };
  // A bundler rewrites a custom property's value, so its text proves nothing: Lightning CSS turns
  // #FFFFFF into #fff, oklch() into lab() under @supports, and color-mix() into hex. Computed text keeps
  // each color's own space, so two spellings of one color only meet as the sRGB pixel they paint.
  const pen = Object.assign(document.createElement('canvas'), { width: 1, height: 1 }).getContext('2d', { willReadFrequently: true });
  const pixel = (color) => {
    pen.clearRect(0, 0, 1, 1);
    pen.fillStyle = color;
    pen.fillRect(0, 0, 1, 1);
    return pen.getImageData(0, 0, 1, 1).data;
  };
  const sameColor = (a, b) => {
    const [left, right] = [computedColor(a), computedColor(b)];
    if (left === null || right === null) return false;
    const [wanted, painted] = [pixel(left), pixel(right)];
    return wanted.every((channel, i) => Math.abs(channel - painted[i]) <= COLOR_STEP_TOLERANCE);
  };
  const sameStack = (a, b) => a.split(',').map(norm).join() === b.split(',').map(norm).join();
  const rootStyle = getComputedStyle(html);
  found.tokens = Object.entries(brand.tokens ?? {})
    .map(([name, want]) => ({ name, want: String(want).trim(), got: rootStyle.getPropertyValue(name).trim() }))
    .filter(({ name, want, got }) => got.toLowerCase() !== want.toLowerCase()
      && !(name.startsWith('--font-') ? sameStack(want, got) : sameColor(want, got)));

  // Text NODES, not elements: on an element CDP also counts its children, so a <code> inside a <p>
  // would blame the paragraph for a monospace font.
  const families = new Set((brand.families ?? []).map(norm));
  const leads = new Set((brand.leadFamilies ?? brand.families ?? []).map(norm)); // absent: fail open
  const fontFaces = [...document.fonts];
  const faces = new Set(fontFaces.map((face) => norm(face.family)));
  const loadedFaces = new Set(fontFaces.filter((face) => face.status === 'loaded').map((face) => norm(face.family)));
  const system = new Set([...systemFonts, ...(brand.undeliveredFamilies ?? [])].map(norm));
  const brandHasMono = [...families].some((family) => /mono|code|courier|consol|menlo/.test(family));
  found.families = [...families];
  // No letter or digit: PUA icon glyphs, emoji, arrows. The brand font was never going to draw those,
  // so whatever font did proves nothing. Code is exempt unless the brand names a monospace family.
  const fontCheckable = (text, el) => /[\p{L}\p{N}]/u.test(text.data) && isShown(el)
    && (brandHasMono || !el.closest('code, pre, kbd, samp'));
  const brandFontNodes = () => {
    const picked = [];
    if (!families.size) return picked;
    const seen = new Set();
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const text = walker.currentNode;
      const el = text.parentElement;
      if (!fontCheckable(text, el)) continue;
      const cs = getComputedStyle(el);
      const first = norm(cs.fontFamily.split(',')[0]);
      // A brand lead SYSTEM font this sandbox lacks: the app asked for the brand's own first choice,
      // and no fallback the sandbox picks can be held against it. Only a lead earns this, or a bare
      // sans-serif from the end of a stack would stand in for the brand. Only a system font earns it,
      // or a web font that never loaded would pass; a family the platform could not deliver counts as
      // one, since no app can load a file that never arrived. With a face present the font SHOULD have
      // rendered.
      if (leads.has(first) && system.has(first) && !faces.has(first)) continue;
      // What a node renders with depends on its style and its characters, so a repeat of both can
      // only repeat the result. Style alone can't say that: a unicode-range face draws "A", not "Bye".
      const key = `${cs.fontFamily}|${cs.fontWeight}|${cs.fontStyle}|${[...new Set(text.data)].sort().join('')}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (picked.length >= fontNodesMax) break;
      picked.push({
        computed: cs.fontFamily,
        brandFaceLoaded: families.has(first) && loadedFaces.has(first),
        ...at(el, text),
      });
    }
    return picked;
  };
  found.fontNodes = brandFontNodes();

  const offPaletteColors = () => {
    if (!brand.colors?.length) return [];
    const palette = new Set(brand.colors.map(computedColor).filter(Boolean));
    const alpha = (color) => {
      const match = /\/\s*([\d.]+)\s*\)$|^rgba\(.*,\s*([\d.]+)\)$/.exec(color);
      return match ? Number(match[1] ?? match[2]) : 1;
    };
    const offPalette = new Map();
    for (const el of shown) {
      const cs = getComputedStyle(el);
      // A border with no width paints nothing, whatever a `* { border-color }` reset says.
      const borders = ['top', 'right', 'bottom', 'left']
        .filter((side) => parseFloat(cs.getPropertyValue(`border-${side}-width`)) > 0)
        .map((side) => cs.getPropertyValue(`border-${side}-color`));
      for (const color of [cs.color, cs.backgroundColor, ...borders]) {
        if (alpha(color) >= 1 && !palette.has(color) && !offPalette.has(color)) offPalette.set(color, el);
      }
    }
    return [...offPalette].slice(0, findingsMax).map(([value, el]) => ({ value, ...at(el) }));
  };
  found.colors = offPaletteColors();
  return found;
}

const openCdp = async (context, page) => {
  const cdp = await context.newCDPSession(page);
  const sheets = new Map();
  cdp.on('CSS.styleSheetAdded', ({ header }) => sheets.set(header.styleSheetId, header));
  await cdp.send('DOM.enable');
  await cdp.send('CSS.enable');
  await cdp.send('DOM.getDocument', { depth: 0 }); // DOM.requestNode returns nothing until this ran

  const nodeId = async (index) => {
    const { result } = await cdp.send('Runtime.evaluate', { expression: `window.__aidwNodes[${index}]` });
    return (await cdp.send('DOM.requestNode', { objectId: result.objectId })).nodeId;
  };
  const setsWidth = (property) => CAUSE_PROPERTIES.has(property.name) && property.value && !property.disabled;

  return {
    fonts: async (index) => (await cdp.send('CSS.getPlatformFontsForNode', { nodeId: await nodeId(index) })).fonts,
    // Which rule made this node the width it is. Best effort: a finding is worth reporting without it.
    cause: async (index) => {
      try {
        const matched = await cdp.send('CSS.getMatchedStylesForNode', { nodeId: await nodeId(index) });
        const inline = matched.inlineStyle?.cssProperties.find(setsWidth);
        if (inline) return { sourceURL: page.url(), line: null, property: inline.name, value: inline.value };
        for (const { rule } of [...(matched.matchedCSSRules ?? [])].reverse()) { // highest priority last
          const property = rule.origin === 'user-agent' ? null : rule.style.cssProperties.find(setsWidth);
          if (!property) continue;
          const sheet = sheets.get(rule.style.styleSheetId);
          const range = rule.style.range;
          return {
            sourceURL: sheet?.sourceURL || page.url(),
            line: range ? (sheet?.startLine ?? 0) + range.startLine + 1 : null,
            property: property.name,
            value: property.value,
          };
        }
      } catch {
        return null;
      }
      return null;
    },
  };
};

const settle = async (page, deadline) => {
  const left = () => Math.max(deadline - Date.now(), 1);
  await page.waitForLoadState('networkidle', { timeout: Math.min(left(), NETWORK_IDLE_TIMEOUT_MS) }).catch(() => {});
  // Half of what is left, so the scan still gets its turn. An infinite animation never finishes:
  // one spinner must not spend the whole budget.
  await bounded(page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.allSettled(document.getAnimations()
      .filter((a) => a.effect?.getComputedTiming().endTime !== Infinity)
      .map((a) => a.finished));
  }), left() / 2, 'settle').catch(() => {});
};

const probe = async (out, chromium) => {
  const input = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const { baseUrl, routes, viewports, perRouteTimeoutMs, design } = input;
  const findingsMax = input.findingsMax ?? DEFAULT_FINDINGS_MAX;
  const origin = new URL(baseUrl).origin;
  const finding = (check, route, viewport, { selector = null, rect = null, cause = null }, message) => ({
    check,
    route: route.path,
    viewport,
    severity: check !== 'color' && route.touched ? 'blocking' : 'advisory',
    selector,
    rect,
    message,
    fix: FIX[check],
    cause,
  });
  const logoHash = design?.logo?.sha256?.toLowerCase();
  let logoFound = false;
  let brandScanned = false;
  let faviconChecked = false;

  const matchLogo = async (response) => {
    if (logoFound) return;
    const headers = response.headers();
    if (response.request().resourceType() !== 'image' && !(headers['content-type'] ?? '').startsWith('image/')) return;
    if (Number(headers['content-length'] ?? 0) > LOGO_BODY_MAX_BYTES) return;
    if (sha256(await bounded(response.body(), LOGO_BODY_TIMEOUT_MS, 'logo body')) === logoHash) logoFound = true;
  };

  const checkFavicon = async (context, page, report) => {
    const want = design.favicon.sha256.toLowerCase();
    const hrefs = await page.evaluate(() => [...document.querySelectorAll('link[rel~=icon i]')].map((link) => link.href));
    const urls = hrefs.length ? hrefs : [new URL('/favicon.ico', page.url()).href];
    for (const url of urls) { // apps commonly declare several sizes: any one of them can be the brand's
      const response = await context.request.get(url, { timeout: perRouteTimeoutMs }).catch(() => null);
      if (response?.ok() && sha256(await response.body()) === want) return;
    }
    report('favicon', { selector: 'link[rel~=icon]' }, `no favicon matches the brand file (tried ${urls.join(', ')})`);
  };

  // Opens one route and waits for it to settle; throws (wholeRoute) when a saved session no longer
  // reaches it. Starts hashing every response for the logo, since a logo hidden at 320 loads at 768.
  const openRoute = async (context, route) => {
    const deadline = Date.now() + perRouteTimeoutMs;
    const page = await context.newPage();
    const hashing = [];
    if (logoHash) page.on('response', (response) => hashing.push(matchLogo(response).catch(() => {})));

    const response = await page.goto(new URL(route.path, baseUrl).href, { timeout: perRouteTimeoutMs });
    if (response && response.status() >= 400) throw new Error(`HTTP ${response.status()}`);
    await settle(page, deadline);
    // A saved session that no longer opens the route ends on the identity provider or the app's own
    // sign-in page. That page says nothing about the route, and every viewport would end up there too.
    const landed = new URL(page.url());
    const requested = new URL(route.path, baseUrl);
    const path = (url) => url.pathname.replace(/\/$/, '');
    if (landed.origin !== origin || (route.storageState && path(landed) !== path(requested))) {
      // Origin and path only: an identity provider's URL carries state and a nonce, and this reaches the report.
      throw Object.assign(new Error(`${requested.pathname} ended on ${landed.origin}${landed.pathname}, so it was not scanned`), { wholeRoute: true });
    }
    return { page, hashing };
  };

  // The layout findings: overflow, straddle, clipped text, overlapping targets, meta viewport.
  const reportLayout = async (scan, cdp, report) => {
    for (const { scope, scrollWidth, width, node, ...at } of scan.overflows) {
      report('overflow', { ...at, cause: await cdp.cause(node) }, `${scope} is ${scrollWidth}px wide in ${width}px of space; ${at.selector} reaches furthest.`);
    }
    for (const { node, ...at } of scan.straddles) {
      report('straddle', { ...at, cause: await cdp.cause(node) }, `${at.selector} runs past the viewport edge (x ${at.rect.x} to ${at.rect.x + at.rect.width} of ${scan.vw}px).`);
    }
    for (const { node, text, ...at } of scan.textClips) {
      report('text-clip', { ...at, cause: await cdp.cause(node) }, `Text "${text}" in ${at.selector} is cut off by its box.`);
    }
    for (const { a, b } of scan.overlaps) {
      report('target-overlap', { selector: a.selector, rect: a.rect }, `${a.selector} overlaps ${b.selector}: a tap can land on the wrong control.`);
    }
    if (scan.meta) report('meta-viewport', { selector: 'meta[name=viewport]' }, `${scan.meta}.`);
  };

  // One finding per font family that is not the brand's, once per page.
  const reportFonts = async (scan, cdp, report) => {
    const allowed = new Set(scan.families);
    const offending = new Set();
    for (const { node, computed, brandFaceLoaded, ...at } of scan.fontNodes) {
      const fonts = await cdp.fonts(node).catch(() => []); // a re-render can remove the node after the scan
      // The brand family's own web font drew this, whatever name the file carries inside it.
      if (brandFaceLoaded && fonts.some((font) => font.isCustomFont)) continue;
      // Any font of the brand in the node is enough: the rest is per-glyph fallback, for a character
      // the brand font has no glyph for, not the wrong font.
      if (fonts.some((font) => allowed.has(font.familyName.toLowerCase()))) continue;
      for (const { familyName } of fonts) {
        if (offending.has(familyName)) continue;
        offending.add(familyName);
        report('font', at, `${at.selector} renders in "${familyName}" (font-family: ${computed}), which is not a brand font.`);
      }
    }
  };

  // The brand findings: tokens, fonts, palette colors, and the favicon once per run.
  const reportBrand = async (scan, cdp, report, context, page) => {
    brandScanned = true;
    // One finding per page: a stylesheet that failed to load misses every token at once, and one
    // finding each would fill findingsMax and crowd out the overflow findings on the same page.
    if (scan.tokens.length) {
      const shown = scan.tokens.slice(0, TOKENS_SHOWN).map(({ name, want, got }) => `${name} is "${got}", expected "${want}"`);
      const rest = scan.tokens.length - shown.length;
      const more = rest ? `; and ${rest} more` : '';
      report('tokens', { selector: ':root' }, `${shown.join('; ')}${more}.`);
    }
    await reportFonts(scan, cdp, report);
    for (const { value, node, ...at } of scan.colors) {
      report('color', at, `${value} on ${at.selector} is not in the palette.`);
    }
    if (design.favicon?.sha256 && !faviconChecked) {
      faviconChecked = true;
      await checkFavicon(context, page, report);
    }
  };

  const scanRoute = async (context, route, viewport, brand) => {
    const report = (check, at, message) => out.findings.push(finding(check, route, viewport, at, message));
    const { page, hashing } = await openRoute(context, route);
    const scan = await page.evaluate(scanPage, {
      tolerance: TOLERANCE_PX,
      findingsMax,
      fontNodesMax: FONT_NODES_MAX,
      systemFonts: SYSTEM_FONT_FAMILIES,
      svgPathData: design?.logo?.svgPathData ?? null,
      brand,
    });
    await Promise.allSettled(hashing); // before the context closes and takes the response bodies with it
    const cdp = await openCdp(context, page);

    if (scan.inlineLogo) logoFound = true;
    await reportLayout(scan, cdp, report);
    if (brand) await reportBrand(scan, cdp, report, context, page);
  };

  // One route at every viewport; the brand pass runs on the first. A route a saved session no longer
  // reaches (wholeRoute) is not tried at the other viewports.
  const scanRouteEverywhere = async (browser, route) => {
    let checked = false;
    for (const [index, { width, height, mobile }] of viewports.entries()) {
      const viewport = `${width}x${height}`;
      let context;
      try {
        context = await browser.newContext({
          viewport: { width, height },
          reducedMotion: 'reduce',
          ignoreHTTPSErrors: true, // the IdP's cert is this run's own self-signed CA
          storageState: route.storageState ?? undefined,
          ...(mobile ? { isMobile: true, hasTouch: true, deviceScaleFactor: 2 } : {}),
        });
        await bounded(scanRoute(context, route, viewport, index === 0 ? design : null), perRouteTimeoutMs, 'route');
        checked = true;
        out.viewportsChecked[viewport] = (out.viewportsChecked[viewport] ?? 0) + 1;
      } catch (error) {
        out.errors.push(`${route.path} at ${viewport}: ${error.message}`);
        if (error.wholeRoute) break;
      } finally {
        await bounded(context?.close(), CLOSE_TIMEOUT_MS, 'context close').catch(() => {});
      }
    }
    if (checked) out.routesChecked += 1;
  };

  const browser = await chromium.launch();
  try {
    for (const route of routes) await scanRouteEverywhere(browser, route);
  } finally {
    await bounded(browser.close(), CLOSE_TIMEOUT_MS, 'browser close').catch(() => {});
  }

  // Once for the whole run, and only with evidence: if no route ever loaded, `errors` says so.
  if (logoHash && brandScanned && !logoFound) {
    const route = routes.find((candidate) => candidate.touched) ?? routes[0];
    out.findings.push(finding('logo', route, `${viewports[0].width}x${viewports[0].height}`, {}, 'The brand logo appeared on no route, neither as a byte-identical response nor as an inline svg.'));
  }
  const rank = (item) => (item.severity === 'blocking' ? 0 : 1);
  out.findings = out.findings.sort((a, b) => rank(a) - rank(b)).slice(0, findingsMax);
};

const out = { findings: [], routesChecked: 0, viewportsChecked: {}, errors: [] };
try {
  await probe(out, createRequire(import.meta.url)('playwright').chromium);
} catch (error) {
  out.errors.push(`probe failed: ${error.message}`);
}
console.log(JSON.stringify(out));
process.exit(0); // a browser that outlived its close timeout would otherwise hold the process open
