import type { Metadata } from "next";

/**
 * A route's `<title>` (§21): the root layout's template turns it into
 * "<title> · ratifyr — Bancroftway Systems". Most routes are client components and cannot export
 * metadata, so each route segment carries a tiny server layout that exports one of these.
 */
type RepoParams = { params: Promise<{ owner: string; repo: string }> };

/** "<label> · owner/repo" for a route under [owner]/[repo]. */
export function repoTitle(label: string) {
  return async ({ params }: RepoParams): Promise<Metadata> => {
    const { owner, repo } = await params;
    return { title: `${label} · ${decodeURIComponent(owner)}/${decodeURIComponent(repo)}` };
  };
}

/** Pass-through layout body: the segment layout exists only for its metadata. */
export function Passthrough({ children }: { children: React.ReactNode }) {
  return children;
}
