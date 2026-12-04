import { blankToNull, proxyAdminWrite, sendJson } from "@/lib/api-proxy";

/**
 * Org-wide extra gitleaks allowlist entries (agent's /org-settings/gitleaks-allowlist) -- lets an
 * admin suppress known-false-positive secret findings (e.g. e2e/smoke-test fixture values)
 * without touching every scanned repo's own git history. Sibling of ../design-md/route.ts: same
 * admin gate, its own endpoint so saving this never re-probes a provider credential.
 */
export async function PUT(request: Request) {
  return proxyAdminWrite(async (updatedBy) => {
    const { gitleaks_extra_stopwords, gitleaks_extra_allow_paths } = (await request.json()) as {
      gitleaks_extra_stopwords?: string | null;
      gitleaks_extra_allow_paths?: string | null;
    };
    return sendJson("org-settings/gitleaks-allowlist", "PUT", {
      gitleaks_extra_stopwords: blankToNull(gitleaks_extra_stopwords),
      gitleaks_extra_allow_paths: blankToNull(gitleaks_extra_allow_paths),
      updated_by: updatedBy,
    });
  });
}
