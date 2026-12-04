import { blankToNull, proxyAdminWrite, sendJson } from "@/lib/api-proxy";

/**
 * Deployment-wide default DESIGN.md (agent's /org-settings/design-md) — the fallback a repo uses
 * when it has no override of its own (../../../repos/design-md/route.ts). Sibling of
 * ../support-repo/route.ts: same admin gate, its own endpoint so saving this never
 * re-probes a provider credential.
 */
export async function PUT(request: Request) {
  return proxyAdminWrite(async (updatedBy) => {
    const { design_md } = (await request.json()) as { design_md?: string | null };
    return sendJson("org-settings/design-md", "PUT", { design_md: blankToNull(design_md), updated_by: updatedBy });
  });
}
