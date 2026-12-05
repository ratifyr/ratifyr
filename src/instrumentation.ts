/**
 * Server start hook. Next.js calls `register()` once per server start and awaits it before serving
 * any request.
 *
 * Configuration comes from the process environment only (public-release design D15): `.env` /
 * compose `env_file` on a self-host, Key Vault references injected as environment variables by the
 * hosted Container Apps definition. The product reads no vault; agent/src/env_bootstrap.py follows
 * the same rule.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;

  // Dynamic import keeps `process.on` out of the Edge bundle -- inlined here it was a hard
  // Edge-compile error that also poisoned Turbopack HMR (see instrumentation-node.ts).
  const { refuseInsecureAuthUrl, registerUnhandledRejectionGuard } = await import("./instrumentation-node");
  await refuseInsecureAuthUrl();
  registerUnhandledRejectionGuard();

  if (process.env.AZURE_CONFIG_VAULT_URI) {
    console.warn(
      "[config] AZURE_CONFIG_VAULT_URI is set but no longer read: put the values it supplied in the environment (docs/CONFIG.md)",
    );
  }

  // The open-sign-in and bare-login warnings moved to src/lib/access-settings.ts: the lists can now be
  // saved in Settings, which only the agent knows, so they are judged when access is first checked.
}
