import { blankToNull, proxyAdminWrite, sendJson } from "@/lib/api-proxy";

/**
 * Org-wide support-repo pointer (agent's /org-settings/support-repo) — where the support-issue
 * action files failed-run issues. Sibling of ../route.ts, gated the same way: the admin rule,
 * server-side (see that file's comment). Separate from the provider/credential PUT so
 * saving this never re-probes a credential.
 */
export async function PUT(request: Request) {
  return proxyAdminWrite(async (updatedBy) => {
    const { support_repo } = (await request.json()) as { support_repo?: string | null };
    return sendJson("org-settings/support-repo", "PUT", {
      support_repo: blankToNull(support_repo)?.trim() ?? null,
      updated_by: updatedBy,
    });
  });
}
