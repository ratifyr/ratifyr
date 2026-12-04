import { agentFetch } from "@/lib/agent-client";
import { proxyAdminWrite, sendJson } from "@/lib/api-proxy";

/**
 * Single Org Settings ("Advanced") field write/reset (agent's /runtime-settings/{name}). Sibling
 * of ../route.ts (the list), gated the same way. `updated_by` is always server-derived from the
 * signed-in session, same audit-trail rule ../../organization/route.ts's PUT already follows —
 * never trusted from the client body/query.
 */
export async function PUT(request: Request, { params }: { params: Promise<{ name: string }> }) {
  return proxyAdminWrite(async (updatedBy) => {
    const { name } = await params;
    const { value } = (await request.json()) as { value?: unknown };
    return sendJson(`runtime-settings/${encodeURIComponent(name)}`, "PUT", { value, updated_by: updatedBy });
  });
}

export async function DELETE(_request: Request, { params }: { params: Promise<{ name: string }> }) {
  return proxyAdminWrite(async (updatedBy) => {
    const { name } = await params;
    return agentFetch(`runtime-settings/${encodeURIComponent(name)}?updated_by=${encodeURIComponent(updatedBy)}`, {
      method: "DELETE",
    });
  });
}
