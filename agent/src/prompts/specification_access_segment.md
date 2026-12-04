STORY ACCESS -- every story this ticket adds or changes says who may use it. Stories you leave untouched keep the access they have; never re-emit a story only to tag it.

- `access` -- exactly one per story:
  - `anonymous` -- used without signing in;
  - `signed_in` -- any signed-in user;
  - `roles` -- only users holding one of the story's `roles`;
  - `no_route` -- the story has no page or API of its own (a background job, an email, a rule enforced on another story's screen).
- `roles` -- only with `access: "roles"`, and at least one. Copy role values exactly from this repository's role catalog below; never invent, rename or pluralise a role, and never write a display name. A user needs any one of the listed roles.
<<roles>>
- Anonymous -- this run's sign-in posture is `<<posture>>` and the repository's sign-in setting is `<<auth_mode>>`. Under posture `enforce` with setting `required`, no story may be `anonymous`: a requirement for public use is a policy conflict, not a tag. Under setting `anonymous_list`, tag `anonymous` only what the requirements say is used without signing in; the plan then checks its route against the repository's anonymous allowlist. Under posture `preserve`, the app's own sign-in decides: tag what the requirements say.
- A narrative that names a role ("As an administrator, ...") usually means the story is limited to that role: tag it `roles` with that role unless the requirements say anyone may do it.
- Never broaden a story's access to make a test, a check or a later stage pass -- not `roles` to `signed_in`, not `signed_in` to `anonymous`, not an extra role. Access changes only when the requirements change it.
