// PLATFORM-OWNED -- baked root-owned at /opt/aidw/playwright (see aidw.config.mts). Lighthouse for a
// SIGNED-IN page. e2e_nodes._run_lighthouse calls this per route once the suite's global setup saved
// a persona's session. Lighthouse cannot load a Playwright storage state itself, so: launch the
// image's browser the same way lighthouse's own CLI already does (via its bundled chrome-launcher,
// so lighthouse is the ONLY CDP client driving navigation), attach Playwright to that same browser
// only LONG ENOUGH to copy the saved cookies and localStorage into it and prove the page opens
// signed in, then fully disconnect before calling lighthouse's own Node API against the same port.
//
// Earlier attempt, recorded here because it looks like the obvious design: Playwright
// launchPersistentContext() + handing its --remote-debugging-port to the external `lighthouse` CLI
// via --port. Measured in-image: lighthouse then took ~44s and still exited non-zero, on a page as
// trivial as a static well-formed HTML file -- reproducible independent of page content, auth, or
// categories requested. Root cause: launchPersistentContext also passes
// --remote-debugging-pipe, which Playwright uses as its OWN primary CDP control channel; a SECOND,
// independent CDP client (lighthouse, over --port) attaching to Target/Page domains on the same
// browser while Playwright's own session is still attached is a known dual-CDP-client conflict, not
// a bug in this file's cookie/localStorage logic. The fix is ownership, not retrying the connection:
// whoever drives the actual audit navigation must be the ONLY CDP client attached when it does.
// chrome-launcher + connectOverCDP + full disconnect-before-audit measured reliable and fast
// (single-digit seconds) against the same page that hung the other way.
//
//   node aidw.lighthouse.mjs <storageState.json> <idpOrigin> <url> <report.json> [lighthouse flags...]
//   exit 0: report written. exit 3: the session did not open the page signed in ("signed-out:" on
//   stderr, no report) -- e2e_nodes reports that route as a failure, never as a score.
// Resolves playwright/lighthouse through NODE_PATH (e2e sets it to the image's global node_modules).
import fs from 'node:fs';
import { createRequire } from 'node:module';

const [stateFile, idpOrigin, url, reportFile, ...lighthouseFlags] = process.argv.slice(2);
const NAV_TIMEOUT_MS = 60_000;
const SETTLE_TIMEOUT_MS = 10_000;
const SIGNED_OUT = 3;
const req = createRequire(import.meta.url);
const { chromium } = req('playwright');
// lighthouse's own bundled chrome-launcher: the SAME launch path its CLI already uses for the
// plain (signed-out) route, so "the one baked browser lighthouse already uses" stays literally true.
const { launch: launchChrome } = req('lighthouse/node_modules/chrome-launcher');
const lighthouse = req('lighthouse').default ?? req('lighthouse');

// The CLI's `--only-categories=a,b` is the only flag this platform ever passes; parsed here because
// the API takes it as a real array, not a string. Anything else is intentionally ignored: `--quiet`
// and `--output=json` describe CLI-only behavior this API call already matches (silent; JSON).
const onlyCategories = lighthouseFlags
  .find((f) => f.startsWith('--only-categories='))
  ?.slice('--only-categories='.length).split(',');

const onIdp = (u) => Boolean(idpOrigin) && new URL(u).origin === idpOrigin;

const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const chrome = await launchChrome({
  chromePath: process.env.CHROME_PATH || undefined,
  // --ignore-certificate-errors (not Playwright's context-level ignoreHTTPSErrors): the probe
  // reuses chrome-launcher's own default context, which Playwright's connectOverCDP cannot pass
  // per-context options into, and the SAME browser-level flag also covers lighthouse's own later
  // navigation. The IdP's cert is this run's own self-signed CA.
  chromeFlags: ['--headless', '--no-sandbox', '--disable-gpu', '--ignore-certificate-errors'],
});
let code = 0;
try {
  const browser = await chromium.connectOverCDP(`http://localhost:${chrome.port}`);
  try {
    const context = browser.contexts()[0] ?? await browser.newContext();
    await context.addCookies(state.cookies || []);
    // localStorage is written on each origin behind a stub page, so the app's own scripts never run
    // half-seeded (MSAL would start a sign-in before its cache exists).
    for (const { origin, localStorage = [] } of state.origins || []) {
      const seed = await context.newPage();
      await seed.route(`${origin}/**`, (r) => r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>seed</title>' }));
      await seed.goto(`${origin}/`);
      await seed.evaluate((items) => { for (const { name, value } of items) window.localStorage.setItem(name, value); }, localStorage);
      await seed.close();
    }

    // Prove the session opens THIS page signed in before measuring it: any main-frame trip to the
    // identity provider means it did not, and lighthouse would score the sign-in page. A silent
    // re-sign-in (the saved state also carries the IdP's own session cookie) returns through the
    // provider as a pure server-side 3xx chain with no document ever committing there, so
    // 'framenavigated' never fires for it -- only 'response' sees every hop. Still the main frame's
    // own navigation, not a sub-resource, so isNavigationRequest() + frame identity keeps this to
    // that trip only (same detector as aidw.global-setup.ts's own session-survival recheck).
    const probe = context.pages()[0] ?? await context.newPage();
    let bounced = false;
    probe.on('response', (r) => {
      if (r.request().frame() === probe.mainFrame() && r.request().isNavigationRequest() && onIdp(r.url())) bounced = true;
    });
    await probe.goto(url, { timeout: NAV_TIMEOUT_MS });
    await probe.waitForLoadState('networkidle', { timeout: SETTLE_TIMEOUT_MS }).catch(() => {});

    if (bounced) {
      console.error(`signed-out: ${url} went to the identity provider -- the saved session did not open it signed in`);
      code = SIGNED_OUT;
    }
  } finally {
    // Disconnects only -- browser.close() on a connectOverCDP attachment never kills the underlying
    // process it doesn't own. Must happen BEFORE lighthouse drives the same browser: see the module
    // comment above for why a second attached CDP client makes the actual audit unreliable.
    await browser.close();
  }

  if (code === 0) {
    const result = await lighthouse(url, { port: chrome.port, output: 'json', onlyCategories, disableStorageReset: true });
    const lhr = result?.lhr;
    if (!lhr) {
      code = 1; // lighthouse itself failed (tool/infra gap) -- fail-open at the Python caller, not signed-out
    } else if (onIdp(lhr.finalDisplayedUrl || lhr.finalUrl || url)) {
      // Belt and braces: lighthouse itself must also have ended on the app, not the sign-in page.
      console.error(`signed-out: lighthouse ended on the identity provider for ${url}`);
      code = SIGNED_OUT;
    } else {
      fs.writeFileSync(reportFile, result.report);
    }
  }
} finally {
  await chrome.kill();
}
process.exit(code);
