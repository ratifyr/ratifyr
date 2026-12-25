import type { Metadata } from "next";
import Link from "next/link";
import { typo } from "@/lib/typography";

export const metadata: Metadata = { title: "Page not found" };

// The app's own 404, in its roles: Next's default page styles itself with style attributes, which the CSP blocks.
export default function NotFound() {
  return (
    <main className="mx-auto flex max-w-xl flex-col gap-3 px-4 py-16">
      <div className="ui-panel p-8">
        <h1 className={typo.tabTitle}>Page not found</h1>
        <p className={`${typo.body} mt-2 text-muted-foreground`}>There is no page at this address.</p>
        <Link href="/" className="ui-button mt-4 inline-flex">
          Go to the start page
        </Link>
      </div>
    </main>
  );
}
