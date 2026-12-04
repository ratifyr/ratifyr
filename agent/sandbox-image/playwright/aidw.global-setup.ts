// PLATFORM-OWNED -- baked root-owned at /opt/aidw/playwright (see aidw.config.mts). Signs every test
// persona in through the run's local identity provider the way a person would -- open the app, get
// redirected, pick the user -- and saves that session to the storageState file its project loads.
// Anything thrown here is reported as "e2e suite setup" and fed to the fix loop.
import { createRequire } from 'node:module';
import path from 'node:path';
import type { FullConfig, Page } from '@playwright/test';

// From config.AIDW_E2E_SIGN_IN_TIMEOUT_SECONDS via the suite command: the first request may
// compile a cold dev server, which a slow sandbox host stretches.
const SIGN_IN_TIMEOUT_MS = Number(process.env.E2E_SIGN_IN_TIMEOUT_MS) || 90_000;
const SETTLE_TIMEOUT_MS = 10_000;

async function failure(page: Page, persona: string, what: string, cause?: unknown): Promise<Error> {
  const title = await page.title().catch(() => '');
  const detail = cause instanceof Error ? `\n${cause.message}` : '';
  return new Error(`signing in test persona "${persona}": ${what} (browser ended at ${page.url()}${title ? ' "' + title + '"' : ''})${detail}`);
}

export default async function globalSetup(config: FullConfig): Promise<void> {
  const personaProjects = config.projects.filter((p) => p.metadata?.persona);
  if (!personaProjects.length) return;
  // The repo's own @playwright/test (or, via NODE_PATH, the image's) -- never one beside this file.
  const { chromium } = createRequire(path.join(process.cwd(), 'package.json'))('@playwright/test');
  const idpOrigin = process.env.E2E_IDP_URL ? new URL(process.env.E2E_IDP_URL).origin : '';
  const idp = idpOrigin || 'the identity provider';
  const browser = await chromium.launch();
  try {
    for (const project of personaProjects) {
      const { name, email } = project.metadata.persona as { name: string; email: string };
      const storageState = project.use.storageState as string;
      const baseURL = process.env.BASE_URL || (project.use.baseURL as string);
      const appOrigin = new URL(baseURL).origin;
      const start = new URL(process.env.E2E_LOGIN_PATH || '/', baseURL).href;
      const pickUser = `[data-testid=${JSON.stringify('login-' + (email || name))}]`; // CSS, not getByTestId: immune to testIdAttribute

      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await context.newPage();
      try {
        await page.goto(start, { timeout: SIGN_IN_TIMEOUT_MS });
        await page.locator(pickUser).click({ timeout: SIGN_IN_TIMEOUT_MS });
      } catch (err) {
        throw await failure(page, name, `${start} never reached the sign-in page at ${idp} -- a visitor who is not signed in must be redirected to the identity provider automatically`, err);
      }
      try {
        await page.waitForURL((u) => u.origin === appOrigin && !/[?#&](code|id_token)=/.test(u.href), { timeout: SIGN_IN_TIMEOUT_MS });
      } catch (err) {
        throw await failure(page, name, `after picking the user on the sign-in page the browser never came back to ${appOrigin}`, err);
      }
      // Give a browser-side app (MSAL) time to redeem the code into storage before it is captured.
      await page.waitForLoadState('networkidle', { timeout: SETTLE_TIMEOUT_MS }).catch(() => {});
      await context.storageState({ path: storageState });
      await context.close();

      // Every test starts from that file in a FRESH context: prove the APP's session survives the trip.
      // The file also holds the identity provider's own session cookie, so an app that lost its session
      // would silently sign back in without showing the user picker -- any main-frame trip to the
      // provider is the failure signal, not the picker.
      const check = await browser.newContext({ ignoreHTTPSErrors: true, storageState });
      const again = await check.newPage();
      let bounced = false;
      // A silent re-sign-in (the IdP's own session cookie still valid) returns through the provider
      // as a pure server-side 3xx chain with no document ever committing there, so 'framenavigated'
      // never fires for it -- only 'response' sees every hop. Still the main frame's own navigation,
      // not a sub-resource, so isNavigationRequest() + frame identity keeps this to that trip only.
      again.on('response', (r) => {
        if (idpOrigin && r.request().frame() === again.mainFrame() && r.request().isNavigationRequest()
            && new URL(r.url()).origin === idpOrigin) {
          bounced = true;
        }
      });
      await again.goto(start, { timeout: SIGN_IN_TIMEOUT_MS });
      await again.waitForLoadState('networkidle', { timeout: SETTLE_TIMEOUT_MS }).catch(() => {});
      if (bounced) {
        throw await failure(again, name, 'the session saved after sign-in did not carry over to a new browser context (it went back to the identity provider) -- keep it in a cookie, or for MSAL use cacheLocation: "localStorage" (sessionStorage is not saved)');
      }
      await check.close();
    }
  } finally {
    await browser.close();
  }
}
