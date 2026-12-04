import { NextResponse } from "next/server";
import { sessionGet } from "@/lib/session-route";

/**
 * Single-session lookup. Two callers: the workflow page's ownership check (a session id is a
 * random UUID now, not derived from (owner, repo, user), so landing on someone else's session id
 * is no longer structurally impossible -- see session-access.ts) and the report page's
 * work_branch resolution.
 *
 * Returns 404 (never a distinguishable "exists but you can't see it") for both "no such session"
 * and "session exists but you lack GitHub access to its repo" -- getAuthorizedSession is the one
 * place both checks happen (lib/session-route.ts runs it), so this route does no authorization of
 * its own.
 */
export const GET = sessionGet(async (_params, session) => NextResponse.json(session));
