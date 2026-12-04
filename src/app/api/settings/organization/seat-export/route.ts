import { NextResponse } from "next/server";
import { isAdminRequest } from "@/auth";
import { agentFetch } from "@/lib/agent-client";
import { E2E_MODE } from "@/lib/e2e";

/**
 * Admin-only seat history download (agent's GET /org-settings/seat-export): each month's seat count
 * for the annual certification of the highest month, CSV or JSON as the agent writes it. Same admin
 * rule as the sibling org-settings route; the agent builds the file and its name.
 */
export async function GET(request: Request) {
  if (!E2E_MODE && !(await isAdminRequest())) {
    return NextResponse.json({ detail: "Admin role required" }, { status: 403 });
  }
  const format = new URL(request.url).searchParams.get("format") ?? "csv";
  const response = await agentFetch(`org-settings/seat-export?format=${encodeURIComponent(format)}`);
  if (!response.ok) {
    return NextResponse.json(await response.json().catch(() => ({ detail: `export failed (${response.status})` })), {
      status: response.status,
    });
  }
  return new Response(await response.text(), {
    headers: {
      "Content-Type": response.headers.get("content-type") ?? "text/plain",
      "Content-Disposition": response.headers.get("content-disposition") ?? "attachment",
    },
  });
}
