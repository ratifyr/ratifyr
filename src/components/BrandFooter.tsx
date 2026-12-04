import Image from "next/image";
import { COMPANY, COMPANY_URL, GITHUB_URL, PRODUCT_NAME } from "@/lib/brand";

// Brand lockup + attribution are Bancroftway's trademarks (TRADEMARKS.md); keep them in ratifyr builds.
const LINK = "rounded-sm text-fog/70 underline-offset-4 hover:text-fog hover:underline";

/** DESIGN.md §5 footer: Ink band, dark lockup left, Fog/70 % links. Pinned under the scrolling
 * body by the root layout; compact (one row on desktop, wraps on narrow screens). `license` is the
 * layout's "Licensed to <licensee>" slot (LicenseFooterLine, agent copy), after the attribution. */
export function BrandFooter({ license }: { license?: React.ReactNode }) {
  return (
    <footer
      data-testid="brand-footer"
      className="flex shrink-0 flex-wrap items-center justify-between gap-x-8 gap-y-1 bg-ink px-2 py-1.5 text-sm text-fog/70 sm:px-2.5"
    >
      {/* §2.3 clearspace: the footer padding (6px) + the lockup file's own margin is ≥ 25 % of the
          mark's width (~15px mark -> 4px). Lockup stays 2rem: 120px minimum width = 32px tall. */}
      <a href={COMPANY_URL} target="_blank" rel="noreferrer" className="shrink-0 rounded-lg">
        <Image src="/brand/lockup-dark.svg" alt={COMPANY} width={120} height={32} className="h-8 w-auto" />
      </a>
      <p className="order-last basis-full text-center sm:order-none sm:basis-auto">
        {PRODUCT_NAME} · Built by {COMPANY} · © {new Date().getFullYear()}
        {license}
      </p>
      <nav aria-label="Brand links" className="flex flex-wrap gap-x-6 gap-y-1">
        <a className={LINK} href={COMPANY_URL} target="_blank" rel="noreferrer">
          bancroftway.com
        </a>
        <a className={LINK} href={GITHUB_URL} target="_blank" rel="noreferrer">
          GitHub
        </a>
        <a className={LINK} href={COMPANY_URL} target="_blank" rel="noreferrer">
          License
        </a>
        <a className={LINK} href="/third-party-notices.txt" target="_blank" rel="noreferrer">
          Third-party notices
        </a>
      </nav>
    </footer>
  );
}
