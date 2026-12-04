import { cache } from "react";
import { agentFetch } from "@/lib/agent-client";

/** The agent's GET /org-settings/license-status (agent/src/license.py writes the copy): `banner`
 * is the evaluation-mode text (null when licensed or a free use is declared), `footer` is "Licensed
 * to <licensee>" or the declared free use (null in
 * evaluation). The layout paints them; it decides nothing. */
export interface LicenseStatusView {
  banner: string | null;
  footer: string | null;
}

// Every page awaits this in the root layout (behind Suspense): a hung agent must not hold a page.
const LICENSE_STATUS_TIMEOUT_MS = 3000;

/** Server-only. The banner and the footer both call it; React.cache shares one agent call per
 * request. An unreachable agent paints nothing. */
export const getLicenseStatus = cache(async (): Promise<LicenseStatusView> => {
  try {
    const res = await agentFetch("org-settings/license-status", { signal: AbortSignal.timeout(LICENSE_STATUS_TIMEOUT_MS) });
    if (!res.ok) return { banner: null, footer: null };
    const body = (await res.json()) as Partial<LicenseStatusView>;
    return { banner: body.banner ?? null, footer: body.footer ?? null };
  } catch {
    return { banner: null, footer: null };
  }
});
