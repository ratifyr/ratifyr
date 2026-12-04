import { PublicClientApplication } from "@azure/msal-browser";

async function main() {
  const cfg: { instance: string; tenantId: string; clientId: string } = await (await fetch("/api/auth-config")).json();
  const authority = cfg.instance + cfg.tenantId;
  const scopes = [`api://${cfg.clientId}/access_as_user`];
  const msal = new PublicClientApplication({
    auth: { clientId: cfg.clientId, authority, knownAuthorities: [new URL(authority).host], redirectUri: location.origin },
    cache: { cacheLocation: "localStorage" },
  });
  await msal.initialize();
  const account = (await msal.handleRedirectPromise())?.account ?? msal.getAllAccounts()[0];
  if (!account) {
    await msal.loginRedirect({ scopes });
    return;
  }
  msal.setActiveAccount(account);
  const { accessToken, idToken } = await msal.acquireTokenSilent({ scopes });
  const call = async (p: string, t = accessToken) => (await fetch(p, { headers: { Authorization: `Bearer ${t}` } })).status;
  document.body.innerHTML =
    `<p data-testid="who">${account.name}</p><p data-testid="me">${await call("/api/me")}</p>` +
    `<p data-testid="admin">${await call("/api/admin")}</p>` +
    `<p data-testid="admin-ctl">${await call("/api/admin-ctl")}</p>` +
    // An ID token is not an API token: no scp. Must never get 2xx, on any endpoint shape.
    `<p data-testid="idtoken-me">${await call("/api/me", idToken)}</p>` +
    `<p data-testid="idtoken-admin-ctl">${await call("/api/admin-ctl", idToken)}</p>`;
}
main().catch((e) => {
  document.body.innerHTML = `<pre data-testid="error">${String(e)}</pre>`;
});
