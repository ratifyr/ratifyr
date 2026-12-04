SIGN-IN POLICY (repo setting -- the requirements record conflicts with it; they never change it):

This repository's sign-in policy:
- Posture: <<posture>> -- `enforce`: every user signs in with Microsoft Entra ID, and every route requires sign-in except the allowlist below; `preserve`: the app keeps the sign-in it already has, unchanged; `off`: sign-in is off by this repository's setting -- the platform neither adds nor checks it.
- Reachable without signing in (`enforce` only):
<<anonymous_routes>>
- Role catalog -- the only roles a requirement may rely on:
<<roles>>

While merging this round's requirements, also fill these two fields of `changes.json`:
- `policy_conflicts`: one entry per requirement that conflicts with this policy -- `{"requirement": "<its exact words>", "policy": "<the policy line above it conflicts with>", "conflict": "<one sentence: what cannot be built as asked>"}`. For example: a page or API the requirements want public that the policy keeps behind sign-in; a role the catalog does not have; another way of signing in (social login, magic links, a password form, guest access). Keep the requirement in the PRD as written -- a reviewer settles the conflict at the Specification review. Never invent a conflict: an empty list is the right answer when nothing conflicts.
- `auth_change_requested`: `true` when this round's text asks to change how users sign in (add, remove or switch a sign-in method or identity provider, or change who may sign in at all), else `false`.
