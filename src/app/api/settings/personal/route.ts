import { NextResponse } from "next/server";
import { auditIdentity, getServerAuthToken } from "@/auth";
import { agentFetch } from "@/lib/agent-client";
import { E2E_GITHUB_ID, E2E_MODE } from "@/lib/e2e";

/**
 * The signed-in person's own settings (agent's /personal-settings, agent/src/personal_settings.py):
 * their own Claude subscription token. Any signed-in user, for themselves only: the GitHub id comes
 * from the session JWT, never from the request. The token is write-only; GET returns the page's view
 * model (whether one is saved, when, and whether sessions they start can run).
 */

async function identity(): Promise<{ id?: string; by?: string }> {
  const token = await getServerAuthToken();
  return { id: token?.githubId ?? (E2E_MODE ? E2E_GITHUB_ID : undefined), by: auditIdentity(token) };
}

async function relay(response: Response): Promise<NextResponse> {
  return NextResponse.json(await response.json().catch(() => ({})), { status: response.status });
}

const UNAUTHORIZED = { detail: "Unauthorized" };

export async function GET() {
  const { id } = await identity();
  if (!id) return NextResponse.json(UNAUTHORIZED, { status: 401 });
  return relay(await agentFetch(`personal-settings/${encodeURIComponent(id)}`));
}

export async function PUT(request: Request) {
  const { id, by } = await identity();
  if (!id) return NextResponse.json(UNAUTHORIZED, { status: 401 });
  const { token } = (await request.json().catch(() => ({}))) as { token?: unknown };
  // The agent judges the value (a 422 says why); only its shape is checked here.
  return relay(
    await agentFetch(`personal-settings/${encodeURIComponent(id)}/claude-token`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: typeof token === "string" ? token : "", updated_by: by ?? null }),
    }),
  );
}

export async function DELETE() {
  const { id } = await identity();
  if (!id) return NextResponse.json(UNAUTHORIZED, { status: 401 });
  return relay(await agentFetch(`personal-settings/${encodeURIComponent(id)}/claude-token`, { method: "DELETE" }));
}
