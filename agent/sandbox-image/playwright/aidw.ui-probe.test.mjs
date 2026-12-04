// Fixture tests for aidw.ui-probe.mjs. Needs the image's Playwright and DejaVu fonts, so it runs inside
// the sandbox image, with this directory mounted instead of a rebuild:
//   docker run --rm -v <repo>/agent/sandbox-image/playwright:/probe:ro --entrypoint node \
//     ratifyr-sandbox:latest --test --test-reporter=spec /probe/aidw.ui-probe.test.mjs
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const PROBE = fileURLToPath(new URL('./aidw.ui-probe.mjs', import.meta.url));
const VIEWPORTS = [
  { width: 320, height: 640, mobile: true },
  { width: 768, height: 1024, mobile: true },
  { width: 1280, height: 800, mobile: false },
];
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
const OTHER_PNG = Buffer.concat([PNG, Buffer.from([0])]);
const FONT = fs.readFileSync('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf');
const sha = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

const META = '<meta name="viewport" content="width=device-width, initial-scale=1">';
const doc = (body, head = '', meta = META) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title>${meta}${head}</head><body style="margin:0">${body}</body></html>`;
const design = (overrides) => ({ tokens: {}, families: [], colors: [], logo: null, favicon: null, ...overrides });
const HIDE = '<style>body{overflow-x:hidden}</style>';

const ASSETS = {
  '/logo.png': ['image/png', PNG],
  '/other.png': ['image/png', OTHER_PNG],
  '/hashed.ttf': ['font/ttf', FONT],
  '/site.css': ['text/css', Buffer.from('p { color: black; }\n.wide {\n  width: 600px;\n  height: 40px;\n}\n')],
};

const SYSTEM_STACK = ['-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'Helvetica Neue', 'Arial', 'sans-serif'];
const MIXED_BRAND = design({ families: ['Noto Sans', 'sans-serif', ...SYSTEM_STACK], leadFamilies: ['Noto Sans', '-apple-system'] });
const LOGO_D = 'M0 0 L10,10   Z';

// DESIGN.md's tokens, then what Lightning CSS 1.32 (Turbopack's minifier) really printed for them at
// Next's browser targets, verbatim. Chromium takes the @supports branch, so --color-ember reads lab().
const AUTHORED_TOKENS = {
  '--color-white': '#FFFFFF',
  '--color-veil': 'rgb(1 2 3 / 50%)',
  '--color-soft': 'rgba(1, 2, 3, 0.33)',
  '--color-warm': 'hsl(10 50% 50%)',
  '--color-ember': 'oklch(0.6 0.2 30)',
  '--color-mix': 'color-mix(in srgb, red 40%, blue)',
  '--color-clay': 'lab(50% 40 59.5)',
  '--color-sky': 'hwb(194 0% 0%)',
  '--font-body-family': "'Source Sans 3', sans-serif",
  '--font-ui-family': "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto",
};
const BUNDLED_TOKENS = ':root{--color-white:#fff;--color-veil:#01020380;--color-soft:#01020354;--color-warm:#bf5540;--color-ember:#de3e2d;--color-mix:#609;--color-clay:#bf5700;--color-sky:#00c4ff;--font-body-family:"Source Sans 3", sans-serif;--font-ui-family:-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto}@supports (color:lab(0% 0 0)){:root{--color-ember:lab(51.6908% 61.9679 48.0969);--color-clay:lab(50% 40 59.5)}}';

// [name, html, blocking checks expected across all viewports, design]
const ROWS = [
  // The brief's fixture table.
  ['600px div', doc('<div data-testid="wide" style="width:600px;height:40px"></div>'), ['overflow', 'straddle']],
  ['body overflow-x hidden with a straddling element', doc('<div style="width:600px;height:40px"></div>', '<style>body{overflow-x:hidden}</style>'), ['straddle']],
  ['off-canvas drawer translateX(-100%)', doc('<nav style="position:fixed;top:0;left:0;width:280px;height:100%;transform:translateX(-100%)"><a href="/x">Item</a></nav><main>Content</main>'), []],
  ['carousel in overflow hidden', doc('<div style="overflow:hidden"><div style="display:flex;width:1600px"><div style="flex:0 0 800px;height:40px">a</div><div style="flex:0 0 800px;height:40px">b</div></div></div>'), []],
  ['table in an overflow-x auto wrapper', doc('<div style="overflow-x:auto"><table style="width:1600px"><tr><td>a</td><td>b</td></tr></table></div>'), []],
  ['fixed-height button with wrapped text', doc('<button style="width:80px;height:24px;overflow:hidden">a long label that wraps onto several lines</button>'), ['text-clip']],
  ['overlapping buttons', doc('<button style="position:absolute;left:10px;top:10px;width:100px;height:40px">A</button><button style="position:absolute;left:50px;top:20px;width:100px;height:40px">B</button>'), ['target-overlap']],
  ['missing meta viewport', doc('<p>Hello</p>', '', ''), ['meta-viewport']],
  ['tokens mismatch', doc('<p>Hello</p>', '<style>:root{--color-brand:#445566}</style>'), ['tokens'], design({ tokens: { '--color-brand': '#112233' } })],
  ['wrong font', doc('<p style="font-family:\'DejaVu Serif\'">Hello</p>', '<style>body{font-family:\'DejaVu Sans\'}</style>'), ['font'], design({ families: ['DejaVu Sans'] })],
  ['a family served under a hashed @font-face name', doc('<p>Hello</p>', '<style>@font-face{font-family:\'__Hashed_abc123\';src:url(/hashed.ttf)}body{font-family:\'__Hashed_abc123\',serif}</style>'), [], design({ families: ['DejaVu Sans'] })],
  ['PUA icon text', doc('<p>Hello</p><span style="font-family:\'DejaVu Serif\'"></span>', '<style>body{font-family:\'DejaVu Sans\'}</style>'), [], design({ families: ['DejaVu Sans'] })],
  ['favicon mismatch', doc('<p>Hello</p>', '<link rel="icon" href="/other.png">'), ['favicon'], design({ favicon: { sha256: sha(PNG) } })],
  ['logo served byte-identical', doc('<img alt="logo" src="/logo.png">'), [], design({ logo: { sha256: sha(PNG), svgPathData: null } })],
  ['logo absent', doc('<img alt="other" src="/other.png">'), ['logo'], design({ logo: { sha256: sha(PNG), svgPathData: null } })],

  // The controller's amendment to the font rule.
  ['brand stack of system fonts not installed in the image', doc('<p>Hello</p>', `<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}</style>`), [], design({ families: SYSTEM_STACK, leadFamilies: ['-apple-system'] })],
  ['declared web font whose file 404s', doc('<p>Hello</p>', '<style>@font-face{font-family:\'Brand Sans\';src:url(/missing.woff2)}body{font-family:\'Brand Sans\',serif}</style>'), ['font'], design({ families: ['Brand Sans', 'serif'], leadFamilies: ['Brand Sans'] })],
  ['off-brand first family with a brand fallback listed', doc('<p>Hello</p>', '<style>body{font-family:Comic Neue,"Segoe UI",sans-serif}</style>'), ['font'], design({ families: SYSTEM_STACK, leadFamilies: ['-apple-system'] })],

  // The controller's second round: a web font's internal name, and lead families.
  ['loaded @font-face as the brand family, internal name differs', doc('<p>Hello</p>', '<style>@font-face{font-family:\'Brand Sans\';src:url(/hashed.ttf)}body{font-family:\'Brand Sans\',serif}</style>'), [], design({ families: ['Brand Sans', 'serif'], leadFamilies: ['Brand Sans'] })],
  ['a loaded brand face that did not draw this text', doc('<p>Bye</p><p>A</p>', '<style>@font-face{font-family:\'Brand Sans\';src:url(/hashed.ttf);unicode-range:U+0041}body{font-family:\'Brand Sans\',serif}</style>'), ['font'], design({ families: ['Brand Sans', 'serif'], leadFamilies: ['Brand Sans'] })],
  ['brand stack leads with a web font, element uses bare sans-serif', doc('<p>Hello</p>', '<style>body{font-family:sans-serif}</style>'), ['font'], MIXED_BRAND],
  ['brand fallback name Arial used on its own', doc('<p>Hello</p>', '<style>body{font-family:Arial}</style>'), ['font'], MIXED_BRAND],
  ['element uses the lead system family', doc('<p>Hello</p>', '<style>body{font-family:-apple-system,sans-serif}</style>'), [], MIXED_BRAND],
  ['absent leadFamilies falls back to families', doc('<p>Hello</p>', '<style>body{font-family:Arial}</style>'), [], design({ families: SYSTEM_STACK })],

  // Review round: a clipped viewport must not hide what straddle cannot see.
  ['long nowrap heading under body overflow-x hidden', doc('<h1 style="white-space:nowrap;margin:0">A very long heading that never wraps and runs off the right edge of a screen entirely, however wide that screen turns out to be</h1>', HIDE), ['overflow']],
  ['200-char unbroken word under body overflow-x hidden', doc(`<p>${'a'.repeat(200)}</p>`, HIDE), ['overflow']],
  ['second full-width column past the edge under body overflow-x hidden', doc('<div style="display:flex"><div style="flex:0 0 100%;height:40px">first</div><div style="flex:0 0 100%;height:40px">second</div></div>', HIDE), ['overflow']],
  ['absolute child of a static clipper under body overflow-x hidden', doc('<div style="overflow:hidden;height:40px"><div style="position:absolute;left:0;width:600px;height:40px">wide</div></div>', HIDE), ['overflow']],
  ['carousel under body overflow-x hidden', doc('<div style="overflow:hidden"><div style="display:flex;width:1600px"><div style="flex:0 0 800px;height:40px">a</div><div style="flex:0 0 800px;height:40px">b</div></div></div>', HIDE), []],
  ['fixed drawers under body overflow-x hidden', doc('<nav style="position:fixed;top:0;left:0;width:280px;height:100%;transform:translateX(-100%)"><a href="/x">L</a></nav><nav style="position:fixed;top:0;right:0;width:280px;height:100%;transform:translateX(100%)"><a href="/y">R</a></nav><main>Content</main>', HIDE), []],

  // Review round: only a deliberate sideways scroller excuses its content.
  ['600px div in a main{overflow-y:auto} shell', doc('<main style="height:100vh;overflow-y:auto"><div style="width:600px;height:40px">wide</div></main>'), ['straddle']],
  ['two 300px inputs in a sidebar shell at 320', doc('<div style="display:flex;height:100vh"><aside style="flex:0 0 40px"></aside><main style="flex:1;overflow-y:auto;min-width:0"><div style="display:flex;gap:8px"><input style="flex:0 0 300px"><input style="flex:0 0 300px"></div></main></div>'), ['straddle']],
  ['600px div in an overflow:auto page shell', doc('<main style="height:100vh;overflow:auto"><div style="width:600px;height:40px">wide</div></main>'), ['overflow', 'straddle']],
  ['800px table in an overflow-x:auto wrapper', doc('<div style="overflow-x:auto"><table style="width:800px"><tr><td>a</td></tr></table></div>'), []],
  ['overflow-x:auto wrapper the size of the page', doc('<div style="height:100vh;overflow-x:auto"><table style="width:1600px"><tr><td>a</td></tr></table></div>'), []],
  ['overflow:auto component smaller than a shell', doc('<pre style="height:80px;overflow:auto;margin:0">a line of code that runs on well past the edge of any box it was ever given, on purpose, and carries on past 1280 as well because it just has that much left to say about it</pre>'), []],

  // Review round: an overlap has to be one a user can reach.
  ['fixed bottom nav over a long link list', doc(`<div>${Array.from({ length: 40 }, (_, i) => '<a href="/x' + i + '" style="display:block;height:44px">item ' + i + '</a>').join('')}</div><nav style="position:fixed;left:0;right:0;bottom:0;height:60px;display:flex"><a href="/a" style="flex:1">A</a><a href="/b" style="flex:1">B</a></nav>`), []],
  ['sticky header over page links', doc('<header style="position:sticky;top:0;height:60px"><a href="/a" style="display:block;height:60px">Home</a></header><a href="/b" style="display:block;height:44px;margin-top:-30px">below</a>'), []],
  ['collapsed max-height:0 accordion', doc('<div style="max-height:0;overflow:hidden"><a href="/1" style="display:block;height:40px">one</a><a href="/2" style="display:block;height:40px">two</a></div><button style="display:block;width:100%;height:44px">Next section</button><button style="display:block;width:100%;height:44px">Last section</button>'), []],
  ['two off-canvas drawers overlapping off screen', doc('<nav style="position:fixed;top:0;left:0;width:280px;height:100%;transform:translateX(-100%)"><a href="/x" style="display:block;height:40px">L</a></nav><nav style="position:fixed;top:0;left:0;width:280px;height:100%;transform:translateX(-100%)"><a href="/y" style="display:block;height:40px">R</a></nav><main>Content</main>'), []],
  ['two controls overlapping inside one fixed bar', doc('<nav style="position:fixed;left:0;right:0;bottom:0;height:60px"><button style="position:absolute;left:10px;top:10px;width:100px;height:40px">A</button><button style="position:absolute;left:50px;top:10px;width:100px;height:40px">B</button></nav>'), ['target-overlap']],
  ['overlapping buttons below the fold', doc('<div style="height:3000px"></div><div style="position:relative;height:60px"><button style="position:absolute;left:10px;top:10px;width:100px;height:40px">A</button><button style="position:absolute;left:50px;top:10px;width:100px;height:40px">B</button></div>'), ['target-overlap']],

  // Review round: a web font has to actually load.
  ['brand lead web font with no @font-face', doc('<p>Hello</p>', '<style>body{font-family:\'Brand Sans\',serif}</style>'), ['font'], design({ families: ['Brand Sans', 'serif'], leadFamilies: ['Brand Sans'] })],
  ['font stylesheet 404', doc('<p>Hello</p>', '<link rel="stylesheet" href="/missing-fonts.css"><style>body{font-family:\'Brand Sans\',serif}</style>'), ['font'], design({ families: ['Brand Sans', 'serif'], leadFamilies: ['Brand Sans'] })],
  ['a miss after a hit in the same style', doc('<p>A</p><p>Bye</p>', '<style>@font-face{font-family:\'Brand Sans\';src:url(/hashed.ttf);unicode-range:U+0041}body{font-family:\'Brand Sans\',serif}</style>'), ['font'], design({ families: ['Brand Sans', 'serif'], leadFamilies: ['Brand Sans'] })],

  // Review round: the remaining false failures.
  ['logo hidden and lazy below 768px', doc('<img class="logo" alt="logo" loading="lazy" src="/logo.png">', '<style>.logo{display:none}@media(min-width:768px){.logo{display:block}}</style>'), [], design({ logo: { sha256: sha(PNG), svgPathData: null } })],
  ['ripple-style child with no text cut', doc('<button style="position:relative;overflow:hidden;width:120px;height:40px">Save<span style="position:absolute;width:200px;height:200px;left:-40px;top:-80px;background:rgba(0,0,0,.1)"></span></button>'), []],

  // Final review: a bundler rewrites the tokens, and the rule has to see through that and no further.
  ['tokens as Lightning CSS rewrites them', doc('<p>Hello</p>', `<style>${BUNDLED_TOKENS}</style>`), [], design({ tokens: AUTHORED_TOKENS })],
  ['a rewritten color that really is another color', doc('<p>Hello</p>', `<style>${BUNDLED_TOKENS}</style>`), ['tokens'], design({ tokens: { ...AUTHORED_TOKENS, '--color-warm': '#445566' } })],
  ['a color token nothing declares', doc('<p>Hello</p>', `<style>${BUNDLED_TOKENS}</style>`), ['tokens'], design({ tokens: { '--color-absent': '#FFFFFF' } })],
  // Live: a stylesheet that failed to load missed every token, and 12 findings hid the overflow beside them.
  ['every token missing leaves room for what else is wrong', doc('<div style="width:600px">wide</div>'), ['overflow', 'straddle', 'tokens'],
    design({ tokens: Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`--color-t${i}`, '#112233'])) })],
  ['a rewritten font stack that really is another stack', doc('<p>Hello</p>', `<style>${BUNDLED_TOKENS}</style>`), ['tokens'], design({ tokens: { '--font-body-family': "'Source Sans 3', serif" } })],
  ['a color only this text matches, past what the browser parses', doc('<p>Hello</p>', '<style>:root{--color-odd:color(nope)}</style>'), [], design({ tokens: { '--color-odd': 'color(nope)' } })],

  // Final review: a font file the platform could not deliver, and a stack led by a CSS generic.
  ['a brand lead whose font file was never delivered', doc('<p>Hello</p>', '<style>body{font-family:\'Brand Sans\',serif}</style>'), [], design({ families: ['Brand Sans', 'serif'], leadFamilies: ['Brand Sans'], undeliveredFamilies: ['Brand Sans'] })],
  ['an undelivered family does not excuse another font', doc('<p>Hello</p>', '<style>body{font-family:\'DejaVu Serif\'}</style>'), ['font'], design({ families: ['Brand Sans', 'sans-serif'], leadFamilies: ['Brand Sans'], undeliveredFamilies: ['Brand Sans'] })],
  ['an undelivered family the app gave its own broken face', doc('<p>Hello</p>', '<style>@font-face{font-family:\'Brand Sans\';src:url(/missing.woff2)}body{font-family:\'Brand Sans\',serif}</style>'), ['font'], design({ families: ['Brand Sans', 'serif'], leadFamilies: ['Brand Sans'], undeliveredFamilies: ['Brand Sans'] })],
  ['a brand stack led by a CSS generic', doc('<p>Hello</p>', '<style>body{font-family:serif}</style>'), [], design({ families: ['serif'], leadFamilies: ['serif'] })],

  // Everything else the rules must let through.
  ['font family compares across quoting and case', doc('<p>Hello</p>', '<style>body{font-family:"SEGOE UI",serif}</style>'), [], design({ families: ['\'Segoe UI\''] })],
  ['code in a monospace font when the brand has none', doc('<p>Hello <code>x</code></p>', '<style>body{font-family:\'DejaVu Sans\'}code{font-family:\'DejaVu Sans Mono\'}</style>'), [], design({ families: ['DejaVu Sans'] })],
  ['code in a stray font when the brand has a mono', doc('<p>Hello <code>x</code></p>', '<style>body{font-family:\'DejaVu Sans\'}code{font-family:\'DejaVu Serif\'}</style>'), ['font'], design({ families: ['DejaVu Sans', 'DejaVu Sans Mono'] })],
  ['a symbol the brand font lacks falls back per glyph', doc('<p>Next \u{1F600}</p><button>\u{1F600}</button>', '<style>@font-face{font-family:\'__Hashed_abc123\';src:url(/hashed.ttf)}body{font-family:\'__Hashed_abc123\'}</style>'), [], design({ families: ['DejaVu Sans'] })],
  ['visually hidden text', doc('<span style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)">Skip to content</span>'), []],
  ['line-clamped text', doc('<p style="display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:1;overflow:hidden;width:100px">a long paragraph that runs well past one line</p>'), []],
  ['ellipsis text', doc('<p style="overflow:hidden;white-space:nowrap;text-overflow:ellipsis;width:100px">a long paragraph that runs well past one line</p>'), []],
  ['clear button sited inside a search field', doc('<div style="position:relative;width:200px"><input style="width:200px;height:40px;box-sizing:border-box"><button style="position:absolute;right:4px;top:8px;width:24px;height:24px">x</button></div>'), []],
  ['joined button group overlapping by a pixel', doc('<button style="width:80px;height:40px">A</button><button style="width:80px;height:40px;margin-left:-1px">B</button>'), []],
  ['a wrapped inline link beside the next link', doc('<p style="width:150px;margin:0"><a href="/a">a link long enough that it wraps to the next</a> <a href="/b">and a second link that also wraps to the next line</a></p>'), []],
  ['user-scalable=no', doc('<p>Hello</p>', '', '<meta name="viewport" content="width=device-width, user-scalable=no">'), ['meta-viewport']],
  ['maximum-scale=1', doc('<p>Hello</p>', '', '<meta name="viewport" content="width=device-width, maximum-scale=1">'), ['meta-viewport']],
  ['matching favicon among several', doc('<p>Hello</p>', '<link rel="icon" href="/other.png"><link rel="icon" href="/logo.png">'), [], design({ favicon: { sha256: sha(PNG) } })],
  ['no declared favicon falls back to /favicon.ico', doc('<p>Hello</p>'), ['favicon'], design({ favicon: { sha256: sha(PNG) } })],
  ['logo as inline svg path data', doc(`<svg width="10" height="10"><path d="${LOGO_D}"/></svg>`), [], design({ logo: { sha256: sha(PNG), svgPathData: 'M0 0 L10 10 Z' } })],
];

const REDIRECTS = { '/protected': '/login', '/slash': '/slash/' };
const pages = new Map();
const beacons = [];
const server = http.createServer((request, response) => {
  const url = new URL(request.url, 'http://x').pathname;
  if (url === '/beacon') {
    let body = '';
    request.on('data', (chunk) => { body += chunk; });
    request.on('end', () => {
      beacons.push(JSON.parse(body));
      response.writeHead(204);
      response.end();
    });
  } else if (REDIRECTS[url]) {
    response.writeHead(302, { location: REDIRECTS[url] });
    response.end();
  } else if (pages.has(url)) {
    const page = pages.get(url);
    response.writeHead(page.status ?? 200, { 'content-type': 'text/html' });
    response.end(page.html);
  } else if (ASSETS[url]) {
    response.writeHead(200, { 'content-type': ASSETS[url][0] });
    response.end(ASSETS[url][1]);
  } else {
    response.writeHead(404);
    response.end();
  }
});
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ui-probe-'));
let baseUrl;
let runs = 0;

before(async () => {
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});
after(() => {
  server.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

const addPage = (html, status) => {
  const route = `/page-${pages.size}`;
  pages.set(route, { html, status });
  return route;
};

const runProbe = async (input) => {
  runs += 1;
  const file = path.join(dir, `input-${runs}.json`);
  fs.writeFileSync(file, JSON.stringify({ baseUrl, viewports: VIEWPORTS, perRouteTimeoutMs: 20_000, findingsMax: 100, design: null, ...input }));
  const { stdout } = await promisify(execFile)(process.execPath, [PROBE, file], {
    env: { ...process.env, NODE_PATH: process.env.NODE_PATH ?? '/usr/lib/node_modules' },
    maxBuffer: 10 * 1024 * 1024,
  });
  return JSON.parse(stdout);
};
const touched = (route) => ({ path: route, storageState: null, touched: true });
const blocking = (result) => [...new Set(result.findings.filter((f) => f.severity === 'blocking').map((f) => f.check))].sort();

for (const [name, html, expected, brand = null] of ROWS) {
  test(name, async () => {
    const result = await runProbe({ routes: [touched(addPage(html))], design: brand });
    assert.deepEqual(result.errors, []);
    assert.equal(result.routesChecked, 1);
    assert.deepEqual(blocking(result), [...expected].sort(), JSON.stringify(result.findings, null, 1));
  });
}

test('mobile zoom-out does not hide overflow, and only the too-narrow viewport reports', async () => {
  const { findings } = await runProbe({ routes: [touched(addPage(ROWS[0][1]))] });
  assert.deepEqual([...new Set(findings.map((f) => f.viewport))], ['320x640']);
  const straddle = findings.find((f) => f.check === 'straddle');
  assert.equal(straddle.selector, '[data-testid="wide"]');
  assert.equal(straddle.rect.width, 600);
});

test('a route not touched this run reports advisory and keeps its check name', async () => {
  const { findings } = await runProbe({ routes: [{ ...touched(addPage(ROWS[0][1])), touched: false }] });
  assert.deepEqual([...new Set(findings.map((f) => f.check))].sort(), ['overflow', 'straddle']);
  assert.ok(findings.every((f) => f.severity === 'advisory'));
});

test('cause names the stylesheet rule, line and property', async () => {
  const route = addPage(doc('<div class="wide"></div>', '<link rel="stylesheet" href="/site.css">'));
  const { findings } = await runProbe({ routes: [touched(route)] });
  const { cause } = findings.find((f) => f.check === 'straddle');
  assert.deepEqual(cause, { sourceURL: `${baseUrl}/site.css`, line: 2, property: 'width', value: '600px' });
  assert.deepEqual(findings.find((f) => f.check === 'overflow').cause, cause);
});

test('cause names an inline style and a <style> block', async () => {
  const inline = await runProbe({ routes: [touched(addPage(ROWS[0][1]))] });
  assert.equal(inline.findings[0].cause.property, 'width');
  assert.equal(inline.findings[0].cause.line, null);
  const route = addPage('<!doctype html><html><head>\n<meta name="viewport" content="width=device-width">\n<style>\n.w { min-width: 600px; }\n</style></head><body><div class="w">x</div></body></html>');
  const { findings } = await runProbe({ routes: [touched(route)] });
  assert.deepEqual(findings.find((f) => f.check === 'straddle').cause, { sourceURL: `${baseUrl}${route}`, line: 4, property: 'min-width', value: '600px' });
});

test('color is always advisory, normalized, and skips alpha and transparent', async () => {
  const route = addPage(doc('<p style="color:#123456;background:rgba(1,2,3,0.5)">Hello</p>', '<style>html,body{color:red;background:transparent}</style>'));
  const { findings } = await runProbe({ routes: [touched(route)], design: design({ colors: ['#FF0000'] }) });
  assert.deepEqual(findings.map((f) => [f.check, f.severity]), [['color', 'advisory']], JSON.stringify(findings));
  assert.match(findings[0].message, /rgb\(18, 52, 86\)/);
});

test('a font offender is reported once per route', async () => {
  const route = addPage(doc('<p>one</p><div>two</div><h1>three</h1>', '<style>body{font-family:\'DejaVu Serif\'}</style>'));
  const { findings } = await runProbe({ routes: [touched(route)], design: design({ families: ['DejaVu Sans'] }) });
  assert.equal(findings.filter((f) => f.check === 'font').length, 1);
});

test('a brand file behind sign-in is named as the cause in the fix text', async () => {
  const { findings } = await runProbe({
    routes: [touched(addPage(doc('<p>Hello</p>', '<link rel="icon" href="/other.png">')))],
    design: design({ tokens: { '--color-brand': '#112233' }, favicon: { sha256: sha(PNG) } }),
  });
  for (const check of ['tokens', 'favicon']) {
    assert.match(findings.find((f) => f.check === check).fix, /reachable signed out, so exclude them from any auth matcher or proxy/, check);
  }
});

test('logo is reported once across routes, and found on any route', async () => {
  const brand = design({ logo: { sha256: sha(PNG), svgPathData: null } });
  const plain = () => touched(addPage(doc('<p>Hello</p>')));
  const absent = await runProbe({ routes: [plain(), plain()], design: brand });
  assert.equal(absent.findings.filter((f) => f.check === 'logo').length, 1);
  assert.match(absent.findings[0].fix, /byte-identical with no image optimizer/);
  const present = await runProbe({ routes: [plain(), touched(addPage(doc('<img alt="logo" src="/logo.png">')))], design: brand });
  assert.deepEqual(present.findings, []);
});

test('findingsMax keeps blocking findings first', async () => {
  const route = addPage(ROWS[0][1]);
  const { findings } = await runProbe({
    routes: [{ path: route, storageState: null, touched: false }, touched(route)],
    findingsMax: 2,
  });
  assert.deepEqual(findings.map((f) => f.severity), ['blocking', 'blocking']);
});

test('a route that fails goes to errors and the others still run', async () => {
  const result = await runProbe({
    routes: [touched(addPage('boom', 500)), touched(addPage(ROWS[0][1]))],
  });
  assert.equal(result.routesChecked, 1);
  assert.equal(result.errors.length, VIEWPORTS.length);
  assert.match(result.errors[0], /HTTP 500/);
  assert.ok(result.findings.length > 0);
});

test('a signed-in route that redirects is not scanned, and reports once', async () => {
  pages.set('/login', { html: ROWS[0][1] });
  const state = path.join(dir, 'state.json');
  fs.writeFileSync(state, JSON.stringify({ cookies: [], origins: [] }));
  const result = await runProbe({ routes: [{ ...touched('/protected'), storageState: state }] });
  assert.deepEqual([result.findings, result.routesChecked, result.errors.length], [[], 0, 1]);
  assert.deepEqual(result.viewportsChecked, {}, 'it broke at the first viewport: no viewport was measured');
  assert.match(result.errors[0], /\/protected ended on .*\/login/);
});

test('a route with no session keeps scanning where it landed', async () => {
  pages.set('/login', { html: ROWS[0][1] });
  const result = await runProbe({ routes: [touched('/protected')] });
  assert.deepEqual([result.errors, result.routesChecked], [[], 1]);
  assert.deepEqual(result.viewportsChecked, { '320x640': 1, '768x1024': 1, '1280x800': 1 });
  assert.deepEqual(blocking(result), ['overflow', 'straddle']);
});

test('a trailing-slash redirect on a signed-in route is the same route', async () => {
  pages.set('/slash/', { html: doc('<p>Hello</p>') });
  const state = path.join(dir, 'state.json');
  fs.writeFileSync(state, JSON.stringify({ cookies: [], origins: [] }));
  const result = await runProbe({ routes: [{ ...touched('/slash'), storageState: state }] });
  assert.deepEqual([result.errors, result.routesChecked], [[], 1]);
});

test('1500 stacked links finish in time, with findings', async () => {
  const route = addPage(doc(Array.from({ length: 1500 }, (_, i) => `<a href="/x${i}" style="position:absolute;left:0;top:0;width:100px;height:40px">l</a>`).join('')));
  const { findings, errors, routesChecked } = await runProbe({ routes: [touched(route)], viewports: [VIEWPORTS[0]], findingsMax: 12 });
  assert.deepEqual([errors, routesChecked], [[], 1]);
  assert.deepEqual(findings.map((f) => f.check), Array(12).fill('target-overlap'));
});

test('reading specified overflow leaves the page styles as they were', async () => {
  // The observer runs right after the scan's own style writes, and reports what they left behind.
  const route = addPage(doc(`<main id="bare"><div style="width:600px;height:40px"></div></main><section id="inline" style="overflow:auto;height:100vh"></section><section id="partial" style="height:100vh"></section><script>
    const bare = document.getElementById('bare');
    const partial = document.getElementById('partial');
    const { style } = document.getElementById('inline');
    new MutationObserver(() => navigator.sendBeacon('/beacon', JSON.stringify({
      bare: bare.getAttribute('style'), partial: partial.style.cssText, x: style.overflowX, y: style.overflowY, priority: style.getPropertyPriority('overflow-y'),
    }))).observe(document.body, { attributes: true, subtree: true, attributeFilter: ['style'] });
  </script>`, '<style>#bare{overflow:auto;height:100vh}#partial{overflow:auto}</style>'));
  await runProbe({ routes: [touched(route)], viewports: [VIEWPORTS[0]] });
  assert.ok(beacons.length > 0, 'the scan never touched a style, so this proved nothing');
  for (const beacon of beacons) assert.deepEqual(beacon, { bare: null, partial: 'height: 100vh;', x: 'auto', y: 'auto', priority: '' });
});

test('a missing findingsMax still collects, at the default cap', async () => {
  const route = addPage(doc(Array.from({ length: 20 }, () => '<div style="width:600px;height:10px"></div>').join('')));
  const { findings } = await runProbe({ routes: [touched(route)], viewports: [VIEWPORTS[0]], findingsMax: undefined });
  assert.equal(findings.length, 12);
});

test('an endless animation and a never-idle page do not stall the route', async () => {
  const route = addPage(doc('<p style="animation:s 1s linear infinite">Hello</p><script>setInterval(()=>fetch("/logo.png"),200)</script>', '<style>@keyframes s{to{opacity:.5}}</style>'));
  const result = await runProbe({ routes: [touched(route)], viewports: [VIEWPORTS[2]], perRouteTimeoutMs: 15_000 });
  assert.deepEqual(result.errors, []);
  assert.equal(result.routesChecked, 1);
});

test('unreadable input still yields JSON', async () => {
  const { stdout } = await promisify(execFile)(process.execPath, [PROBE, path.join(dir, 'missing.json')], {
    env: { ...process.env, NODE_PATH: process.env.NODE_PATH ?? '/usr/lib/node_modules' },
  });
  const result = JSON.parse(stdout);
  assert.deepEqual([result.findings, result.routesChecked], [[], 0]);
  assert.match(result.errors[0], /probe failed/);
});
