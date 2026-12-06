import type { Session } from "next-auth";

/**
 * Detects missing settings the user should fix, for SettingsBanner to render. Deliberately a
 * flat list of checks, not a framework: adding a check = one more block in runSettingsChecks
 * returning a MissingSetting with whatever fix action applies.
 */
export type MissingSetting = {
  id: "github-connected" | "org-credential";
  label: string;
  description: string;
  fix: { kind: "link"; href: string; label: string } | { kind: "signin-github" };
};

// The "not ready" finding (M-9 fix: also pushed on a non-2xx or a thrown fetch -- fail CLOSED). The
// agent's readiness_detail says why and who fixes it when it answered; this text covers "couldn't tell".
function credentialFinding(detail?: string | null): MissingSetting {
  return {
    id: "org-credential",
    label: "No usable coding-agent credential",
    description: detail ?? "Could not check whether sessions you start get a coding-agent credential.",
    fix: { kind: "link", href: "/settings/personal", label: "Open my settings" },
  };
}

export async function runSettingsChecks(ctx: { session: Session | null }): Promise<MissingSetting[]> {
  const missing: MissingSetting[] = [];
  if (!ctx.session) return missing;

  if (!ctx.session.githubConnected) {
    missing.push({
      id: "github-connected",
      label: "GitHub session expired",
      description: "Your GitHub token could not be renewed. Sign in again to list repositories, read branches, and push work.",
      fix: { kind: "signin-github" },
    });
  }

  // Per person, no owner/repo needed: /api/settings/personal (agent/src/personal_settings.py) answers
  // "would a session THIS person starts get a usable credential" -- the org's (an env-var-only
  // deployment counts) or their own Claude subscription token. Any signed-in user may read it; the
  // org endpoint this used to read is admin-only, so every non-admin got a false "not ready" and the
  // New Ticket form stayed disabled for them. Everyone gets the same link: My settings explains the
  // detail and shows admins the way to organization settings.
  //
  // try/catch scoped to just this check: it runs unconditionally on every call, so a network failure here must
  // not reject the whole runSettingsChecks promise -- that would also discard the two synchronous,
  // unrelated findings above at the SettingsBanner call site, which has no .catch().
  //
  // Fails CLOSED, on both a thrown fetch and a non-2xx response: this banner exists specifically
  // to catch "sessions can't actually run" before a user wastes container-minutes discovering that
  // themselves (sessions_api.py's own provision-time 409 is the backstop; this is the advisory
  // version of the same check) -- staying silent on "couldn't tell" is exactly the wrong default
  // for that job. A transient blip reaching our own same-origin BFF route is rare enough that an
  // occasional false-positive banner is the cheaper mistake here, not the reverse.
  try {
    const res = await fetch("/api/settings/personal");
    if (res.ok) {
      const personal = (await res.json()) as { session_ready?: boolean; readiness_detail?: string | null };
      if (!personal.session_ready) {
        missing.push(credentialFinding(personal.readiness_detail));
      }
    } else {
      missing.push(credentialFinding());
    }
  } catch {
    missing.push(credentialFinding());
  }

  return missing;
}
