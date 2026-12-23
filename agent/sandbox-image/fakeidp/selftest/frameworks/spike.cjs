// Drives the SPA as each persona through the fake IdP and asserts per-role API results, session
// survival in a fresh context (MSAL localStorage), and that nothing calls login.microsoftonline.com.
const { chromium } = require("playwright");

const PERSONAS = [
  { button: "login-ada@example.test", name: "Ada Admin", me: "200", admin: "200", adminCtl: "200" },
  { button: "login-Nora NoRole", name: "Nora NoRole", me: "200", admin: "403", adminCtl: "403" },
];
const IDP_ORIGIN = new URL(process.env.E2E_IDP_URL).origin;
const ok2xx = (s) => /^2\d\d$/.test(s);

(async () => {
  const browser = await chromium.launch();
  const hosts = new Set();
  try {
    for (const p of PERSONAS) {
      const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await ctx.newPage();
      page.on("request", (r) => hosts.add(new URL(r.url()).host));
      await page.goto("http://localhost:3000/");
      await page.locator(`[data-testid="${p.button}"]`).click({ timeout: 60000 });
      await page.waitForSelector('[data-testid="me"], [data-testid="error"]', { timeout: 60000 });
      const err = await page.locator('[data-testid="error"]').textContent().catch(() => null);
      if (err) throw new Error(`${p.name}: ${err}`);
      const text = (id) => page.getByTestId(id).textContent();
      const got = {
        who: await text("who"), me: await text("me"), admin: await text("admin"), adminCtl: await text("admin-ctl"),
        idtokenMe: await text("idtoken-me"), idtokenAdminCtl: await text("idtoken-admin-ctl"),
      };
      if (got.who !== p.name || got.me !== p.me || got.admin !== p.admin || got.adminCtl !== p.adminCtl) {
        throw new Error(`${p.name}: got ${JSON.stringify(got)}`);
      }
      if (ok2xx(got.idtokenMe) || ok2xx(got.idtokenAdminCtl)) {
        throw new Error(`${p.name}: an ID token was accepted as an API token: ${JSON.stringify(got)}`);
      }
      const state = await ctx.storageState();
      await ctx.close();
      // Fresh context: the saved state also holds the IdP's own session cookie, so a lost APP session
      // would silently re-sign-in. A silent re-sign-in returns through the IdP as a pure server-side
      // 3xx chain with no document ever committing there, so 'framenavigated' never fires for it --
      // only 'response' sees every hop. Still the main frame's own navigation, not a sub-resource, so
      // isNavigationRequest() + frame identity keeps this to that trip only (same detector as
      // aidw.global-setup.ts's own session-survival recheck and appscan's lighthouse.mjs signed-in probe).
      const again = await browser.newContext({ ignoreHTTPSErrors: true, storageState: state });
      const page2 = await again.newPage();
      let bounced = false;
      page2.on("response", (r) => {
        if (r.request().frame() === page2.mainFrame() && r.request().isNavigationRequest() && new URL(r.url()).origin === IDP_ORIGIN) bounced = true;
      });
      await page2.goto("http://localhost:3000/");
      await page2.waitForSelector('[data-testid="me"]', { timeout: 30000 });
      if (bounced) throw new Error(`${p.name}: the session did not survive a fresh context (re-signed in through the IdP)`);
      await again.close();
      console.log(`persona ok: ${p.name} me=${got.me} admin=${got.admin} (session survived a fresh context)`);
    }
    const leaked = [...hosts].filter((h) => h.includes("microsoftonline") || h.includes("login.microsoft"));
    if (leaked.length) throw new Error(`requests went to real Microsoft hosts: ${leaked}`);
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
