import type { Metadata } from "next";
import { COMPANY, PRODUCT_NAME } from "@/lib/brand";
import { typo } from "@/lib/typography";

export const metadata: Metadata = { title: "Coming soon" };

// Shown for every route while the proxy's AIDW_COMING_SOON switch is on (the frozen hosted site).
export default function ComingSoonPage() {
  return (
    <main className="mx-auto flex max-w-xl flex-col gap-3 px-4 py-16">
      <div className="ui-panel p-8">
        <h1 className={typo.tabTitle}>{PRODUCT_NAME}.com is coming</h1>
        <p className={`${typo.body} mt-2 text-muted-foreground`}>
          {COMPANY} is preparing the hosted {PRODUCT_NAME} service. Check back soon.
        </p>
      </div>
    </main>
  );
}
