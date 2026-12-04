// Fixture for `semgrep --test` -- never shipped in the image.
// ruleid: auth-bypass-authjs-credentials
import Credentials from "next-auth/providers/credentials";
// ruleid: auth-bypass-jwt-verification-off-node
export const opts = { ignoreExpiration: true };
// ok: auth-bypass-authjs-credentials
import MicrosoftEntraID from "next-auth/providers/microsoft-entra-id";
