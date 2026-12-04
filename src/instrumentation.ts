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

  // R1 (public-release design): sign-in is open by default -- deliberate, but never silent.
  if (!process.env.AIDW_ALLOWED_GITHUB_ORGS?.trim() && !process.env.AIDW_ALLOWED_GITHUB_LOGINS?.trim()) {
    console.warn(
      "[auth] WARNING: sign-in is OPEN to any GitHub account that can reach this URL, and every " +
        "signed-in user can run code as the agent host's Docker daemon owner. Restrict it with " +
        "AIDW_ALLOWED_GITHUB_ORGS and/or AIDW_ALLOWED_GITHUB_LOGINS (comma-separated), or keep the " +
        "service on a private network (docs/CONFIG.md).",
    );
  }

  // A bare login in an access list matches whoever owns that name: GitHub frees a renamed login for
  // anyone to register. Ids never change. Warn, don't resolve: looking the login up here would bind
  // to whoever owns it today -- the same risk -- and spend the API rate limit on every start.
  const { bareLogins } = await import("./lib/github-access.mjs");
  for (const name of ["AIDW_ADMIN_GITHUB_LOGINS", "AIDW_ALLOWED_GITHUB_LOGINS"]) {
    const bare = bareLogins(process.env[name]);
    if (bare.length) {
      console.warn(
        `[auth] WARNING: ${name} lists bare logins (${bare.join(", ")}). A renamed login can be ` +
          "registered by someone else, who would then match. Use the immutable id form instead, " +
          "id:<number>; find a number with: gh api users/<login> --jq .id",
      );
    }
  }
}
