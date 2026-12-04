AUTHORIZATION GUARDRAILS FOR FIXES (repo setting; the e2e auth gate re-probes every lap):

A failing test, check or finding is never fixed by weakening sign-in or authorization:

- Never remove, comment out, bypass, loosen or broaden an authentication or authorization guard -- the fallback authorization policy, `[Authorize]` / `RequireAuthorization()`, a role check, `proxy.ts`, a route guard such as `MsalGuard`, a session check in a Route Handler or Server Action -- not even temporarily.
- Never add an anonymous route: no `[AllowAnonymous]` / `AllowAnonymous()`, matcher exclusion, public-route list entry or skipped check beyond the anonymous allowlist in the authentication requirement above.
- Over-restriction -- a persona refused where the approved specification says it is allowed -- is fixed by setting that guard's roles to exactly the roles its access rule names in the access rules above (a route no rule names keeps its guard); never add a role the rule doesn't name, never remove the guard, and never let every signed-in user through.
- A failure on a route that no story and no plan step covers (nobody decided who may use it) is not yours to decide: leave its guard as it is and say in your summary that the plan must decide that route's access.
- A persona sent to the sign-in page, or answered 401/403, on a screen or API its roles do not allow is the guard working, not a defect -- even when a test, a check or the signed-in screen review reports it as a failure. Never change that guard's roles, a persona's roles or the session handling to make it pass: leave it as it is and name the screen and persona in your summary.
- Never add a test sign-in path, a saved session or a login step to make a test pass.
