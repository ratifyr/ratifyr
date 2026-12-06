"use client";

import { useState } from "react";
import Image from "next/image";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useSession, signOut } from "next-auth/react";
import { COMPANY, PRODUCT_NAME } from "@/lib/brand";

// Brand lockup + attribution are Bancroftway's trademarks (TRADEMARKS.md); keep them in ratifyr builds.

/** DESIGN.md §5 header nav: Ink, 15px medium, hover Ember-deep; the active link carries a 2px
 * Ember underline. The one text-button style used by every control in this bar. */
const NAV_CLASS =
  "ui-button-ghost px-2 py-1 text-[0.9375rem] font-medium text-foreground transition-colors hover:text-ember-deep disabled:opacity-40 aria-[current=page]:underline aria-[current=page]:decoration-ember aria-[current=page]:decoration-[0.125rem] aria-[current=page]:underline-offset-[0.5rem]";

/** App-wide header (DESIGN.md §5): translucent Fog bar, the Bancroftway lockup + ratifyr wordmark
 * (doubles as "back to repositories" nav) and account controls. Mounted on every page by the root
 * layout. The sandbox connection indicator lives in AppShell's tab row: this header mounts
 * OUTSIDE the workflow page's SandboxStatusProvider, so a pill here always read null context. */
export function WorkspaceHeader() {
  const { data: session } = useSession();
  const pathname = usePathname();
  return (
    <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1 border-b border-border bg-fog/85 px-2 py-1 backdrop-blur-md sm:px-2.5">
      {/* §2.3 clearspace: nothing within 25 % of the mark's width of the lockup -- the gap-4 and
          the lockup box below keeps 7px above and below the mark (64px lockup -> 30px mark -> 7.5px).
          DESIGN.md §21: the lockup is the dominant element; the product wordmark stays smaller.
          lockup-light.svg carries ~7 % of its width as built-in left margin and ~27 % of its height
          above and below the artwork (content is y 172-469 of 640). The negative margins cancel
          both: the badge sits ~10px from the viewport edge and the overflow-hidden box crops the
          empty rows so the header is ~3.3rem instead of 4.5rem at the same artwork size. */}
      <Link href="/select" data-testid="brand-lockup" className="-ml-3.5 flex shrink-0 items-center gap-4 rounded-lg sm:-ml-[1.125rem]">
        <span className="flex h-10 overflow-hidden sm:h-11">
          <Image src="/brand/lockup-light.svg" alt={COMPANY} width={240} height={64} priority className="-mt-2 h-14 w-auto sm:-mt-[0.625rem] sm:h-16" />
        </span>
        <span aria-hidden className="h-8 w-px bg-mist/60" />
        <span className="font-heading text-base font-semibold leading-none tracking-tight text-foreground">{PRODUCT_NAME}</span>
      </Link>
      <div className="flex flex-wrap items-center justify-end gap-x-3 gap-y-1 text-sm">
        {session?.user && (
          <>
            {/* Admin-only surface (Entra App Role): hiding the link is courtesy -- the page's
                layout 404s and the API routes 403 non-admins server-side regardless. */}
            {session.isAdmin && (
              <Link
                href="/settings/organization"
                aria-current={pathname.startsWith("/settings/organization") ? "page" : undefined}
                className={NAV_CLASS}
              >
                Org settings
              </Link>
            )}
            <Link
              href="/settings/personal"
              aria-current={pathname.startsWith("/settings/personal") ? "page" : undefined}
              className={NAV_CLASS}
            >
              My settings
            </Link>
            <span className="text-muted-foreground">{session.user.name ?? session.user.email}</span>
            <DisconnectGithubButton />
            <button onClick={() => signOut({ redirectTo: "/" })} className={NAV_CLASS}>
              Sign out
            </button>
          </>
        )}
      </div>
    </header>
  );
}

/** Disconnect GitHub: revoke this app's authorization on GitHub (every token, the agent's copy
 * included), then sign out -- GitHub is the only sign-in. Signing out alone keeps the
 * authorization, so the next sign-in is one click. */
function DisconnectGithubButton() {
  const { data: session } = useSession();
  const [busy, setBusy] = useState(false);
  if (!session?.githubConnected) return null;
  return (
    <button
      type="button"
      disabled={busy}
      title="Revokes this app's GitHub authorization and signs you out. Signing out alone keeps the authorization."
      onClick={async () => {
        if (!window.confirm("Disconnect GitHub? This revokes the app's authorization and signs you out. Runs still in progress can no longer push.")) return;
        setBusy(true);
        try {
          const res = await fetch("/api/github/disconnect", { method: "POST" });
          if (res.ok) await signOut({ redirectTo: "/" });
        } finally {
          setBusy(false);
        }
      }}
      className={NAV_CLASS}
    >
      {busy ? "Disconnecting…" : "Disconnect GitHub"}
    </button>
  );
}
