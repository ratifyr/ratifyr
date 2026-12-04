import { NextResponse } from "next/server";
import { getServerAuthToken } from "@/auth";
import { githubApiBase } from "@/lib/github-access.mjs";

/**
 * Disconnect GitHub for the signed-in user: revoke the app's grant on GitHub's side, which ends
 * every token of this app for the user -- the agent's stored copy included. The client signs out
 * afterward (GitHub is the only sign-in, so nothing is left to keep the session alive).
 */
export async function POST() {
  const token = await getServerAuthToken();
  if (!token?.githubId) {
    return NextResponse.json({ detail: "not signed in" }, { status: 401 });
  }

  const clientId = process.env.AUTH_GITHUB_ID;
  const clientSecret = process.env.AUTH_GITHUB_SECRET;
  if (!token.accessToken || !clientId || !clientSecret) {
    return NextResponse.json({ detail: "no GitHub authorization to revoke" }, { status: 409 });
  }
  const basic = Buffer.from(`${clientId}:${clientSecret}`).toString("base64");
  const api = githubApiBase(process.env.AUTH_GITHUB_ENTERPRISE_URL);
  try {
    const res = await fetch(`${api}/applications/${clientId}/grant`, {
      method: "DELETE",
      headers: { Authorization: `Basic ${basic}`, Accept: "application/vnd.github+json" },
      body: JSON.stringify({ access_token: token.accessToken }),
    });
    if (!res.ok && res.status !== 404) {
      return NextResponse.json({ detail: `GitHub refused the revocation (${res.status})` }, { status: 502 });
    }
  } catch {
    return NextResponse.json({ detail: "could not reach GitHub to revoke the authorization" }, { status: 502 });
  }
  return NextResponse.json({ ok: true });
}
