import { getLicenseStatus } from "@/lib/license-status";
import { typo } from "@/lib/typography";

/** The evaluation-mode banner on every page (design D6, R4): the agent's copy, painted
 * as given. Nothing when the deployment holds a license. Rendered by the root layout. */
export async function LicenseBanner() {
  const { banner } = await getLicenseStatus();
  if (!banner) return null;
  return (
    <div role="status" data-testid="license-banner" className={`ui-notice-warning rounded-none border-x-0 border-t-0 px-3 py-1.5 text-center ${typo.body}`}>
      {banner}
    </div>
  );
}

/** "Licensed to <licensee>" for the brand footer's license slot, from the same agent call. */
export async function LicenseFooterLine() {
  const { footer } = await getLicenseStatus();
  if (!footer) return null;
  return <span data-testid="license-footer"> · {footer}</span>;
}
