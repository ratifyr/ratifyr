// Fixture for `semgrep --test` -- never shipped in the image.
// ruleid: auth-bypass-jwt-verification-off-node
jwt.verify(token, key, { ignoreExpiration: true });
// ruleid: auth-bypass-jwt-verification-off-node
jwt.verify(token, key, { algorithms: ["none"] });
// ruleid: auth-bypass-jwt-verification-off-node
options.ignoreExpiration = true;
// ruleid: auth-bypass-jwt-verification-off-node
jwt.verify(t, k, { ['ignoreExpiration']: true });
// ruleid: auth-bypass-jwt-verification-off-node
jwt.verify(t, k, { "ignoreExpiration": true });
// ok: auth-bypass-jwt-verification-off-node
jwt.verify(token, key, { algorithms: ["RS256"], ignoreExpiration: false });
// ok: auth-bypass-jwt-verification-off-node
if (options.ignoreExpiration === true) throw new Error();

// ruleid: auth-bypass-authjs-credentials
import Credentials from "next-auth/providers/credentials";
// ruleid: auth-bypass-authjs-credentials
const C = require('@auth/core/providers/credentials');
// ok: auth-bypass-authjs-credentials
import MicrosoftEntraID from "next-auth/providers/microsoft-entra-id";

// ruleid: auth-bypass-any-tenant-authority
const msal = { auth: { clientId, authority: "https://login.microsoftonline.com/common" } };
// ruleid: auth-bypass-any-tenant-authority
const cfg = { tenantId: "organizations" };
// ok: auth-bypass-any-tenant-authority
const jwks = createRemoteJWKSet(new URL("https://login.microsoftonline.com/common/discovery/v2.0/keys"));
// ok: auth-bypass-any-tenant-authority
const authority = cfg.instance + cfg.tenantId;

export function signIn(user: string, password: string, field: { type: string }) {
  // ruleid: auth-bypass-hardcoded-password-check
  if (user === "admin" && password === "hunter2") return true;
  // ruleid: auth-bypass-hardcoded-password-check
  if ('s3cret' === password) return true;
  // ruleid: auth-bypass-hardcoded-password-check
  if (password.trim() === 'admin123') return true;
  // ruleid: auth-bypass-hardcoded-password-check
  if (password.toLowerCase() == "letmein") return true;
  // ok: auth-bypass-hardcoded-password-check
  if (field.type === "password") return false;
  // ok: auth-bypass-hardcoded-password-check
  return password !== "";
}
