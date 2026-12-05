import { agentFetch } from "@/lib/agent-client";
import { bareLogins, parseList } from "@/lib/github-access.mjs";

/**
 * Who may sign in and who is an admin (the four lists github-access.mjs applies). Two sources:
 * - a value an admin saved in Settings (the agent stores it: GET /runtime-settings/access), which wins;
 * - this process's own .env, the fallback -- in compose and Azure only the frontend holds these vars.
 * Admins are the .env admins PLUS the saved list: the .env admins can never be removed from the UI, so
 * nobody can lock the deployment out.
 */
export type AccessSettings = {
  allowedOrgs?: string;
  allowedLogins?: string;
  adminLogins?: string;
  adminOrg?: string;
};

type Saved = {
  allowed_orgs: string | null;
  allowed_logins: string | null;
  admin_logins: string | null;
  admin_org: string | null;
};

/** How long a fetched answer is reused: every request checks access, and a change in Settings must still
 * apply within seconds (a save through this process clears it at once). */
const CACHE_MS = 15_000;

let cached: { at: number; saved: Saved } | null = null;
let warnedFor = "";

/** Called after a Settings write so the next check reads the new value. */
export function clearAccessSettingsCache(): void {
  cached = null;
}

async function savedSettings(): Promise<Saved | null> {
  if (cached && Date.now() - cached.at < CACHE_MS) return cached.saved;
  const response = await agentFetch("runtime-settings/access");
  if (response.ok) {
    try {
      cached = { at: Date.now(), saved: (await response.json()) as Saved };
      return cached.saved;
    } catch {
      // fall through to the stale answer
    }
  }
  // ponytail: agent unreachable -> the last answer, or the .env values alone before the first one. A
  // removed person could get back in only while the agent has been down since this process started,
  // when nothing works anyway; fail closed here would sign everyone out on every agent restart.
  return cached?.saved ?? null;
}

/** The lists as they apply right now. */
export async function accessSettings(): Promise<AccessSettings> {
  const saved = await savedSettings();
  const env = process.env;
  const settings: AccessSettings = {
    allowedOrgs: saved?.allowed_orgs ?? env.AIDW_ALLOWED_GITHUB_ORGS,
    allowedLogins: saved?.allowed_logins ?? env.AIDW_ALLOWED_GITHUB_LOGINS,
    adminLogins: [env.AIDW_ADMIN_GITHUB_LOGINS, saved?.admin_logins].filter(Boolean).join(","),
    adminOrg: saved?.admin_org ?? env.AIDW_ADMIN_GITHUB_ORG,
  };
  warnOnChange(settings);
  return settings;
}

/** R1: sign-in is open by default -- deliberate, but never silent. Logged when the lists first apply and
 * again whenever what is wrong with them changes. A bare login matches whoever owns that name: GitHub
 * frees a renamed login for anyone to register; ids never change. */
function warnOnChange(settings: AccessSettings): void {
  const open = !parseList(settings.allowedOrgs).length && !parseList(settings.allowedLogins).length;
  const bare = [...new Set([...bareLogins(settings.adminLogins), ...bareLogins(settings.allowedLogins)])];
  const key = `${open}|${bare.join(",")}`;
  if (key === warnedFor) return;
  warnedFor = key;
  if (open) {
    console.warn(
      "[auth] WARNING: sign-in is OPEN to any GitHub account that can reach this URL, and every " +
        "signed-in user can run code as the agent host's Docker daemon owner. Restrict it under " +
        "Settings > Advanced > Sign-in and admins (or AIDW_ALLOWED_GITHUB_ORGS / AIDW_ALLOWED_GITHUB_LOGINS " +
        "in .env), or keep the service on a private network.",
    );
  }
  if (bare.length) {
    console.warn(
      `[auth] WARNING: the sign-in or admin list names bare logins (${bare.join(", ")}). A renamed login ` +
        "can be registered by someone else, who would then match. Use id:<number> instead; find a " +
        "number with: gh api users/<login> --jq .id",
    );
  }
}
