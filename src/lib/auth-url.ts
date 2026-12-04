/**
 * The sign-in cookie and the GitHub OAuth callback travel over AUTH_URL. Plain http is acceptable only
 * when the browser and the server share a machine (a loopback address); anywhere else it hands the
 * session cookie to anyone on the network path. The server refuses to start on such a value
 * (instrumentation-node.ts). Unset is allowed: Auth.js then derives the URL from the request
 * (AUTH_TRUST_HOST, set by the hosted deployment behind its TLS ingress).
 */
const LOOPBACK = /^(localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\])$/i;

export function authUrlProblem(value: string | undefined): string | null {
  const raw = value?.trim();
  if (!raw) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return `AUTH_URL "${raw}" is not a URL`;
  }
  if (url.protocol === "https:") return null;
  if (url.protocol === "http:" && LOOPBACK.test(url.hostname)) return null;
  return (
    `AUTH_URL "${raw}" must use https:// -- plain http is allowed only on a loopback address ` +
    "(localhost, 127.0.0.1, [::1]). Put a TLS-terminating reverse proxy in front (SELF_HOSTING.md)."
  );
}
