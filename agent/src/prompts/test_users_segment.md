TEST USERS -- the end-to-end suite must prove role-based authorization as each persona in the Test
personas table of the authentication requirement above, not just that a page renders.

Requirements this places on your work:

- **The platform signs these personas in, not you.** They live in the platform's identity provider
  (Entra-shaped tokens carrying `oid`, `preferred_username` and `roles`). Before the suite runs, the
  platform logs each persona in through the app's real sign-in redirect and hands Playwright that
  persona's session. Do NOT write a `globalSetup`, a login helper, `storageState` files, per-persona
  Playwright projects, passwords, seeded users, or any test sign-in path in the app. Read roles from
  the token's `roles` claim exactly as you would from real Entra.
- **Tag every test with the persona it runs as: `@as:<slug>`** -- use the exact tag in the table
  above. Use Playwright's tag option:

      test('[US-0001.2] admin opens settings', { tag: '@as:ada-test-local' }, async ({ page }) => { ... });

  A tag naming no persona in the table runs the test as the no-role persona -- use the exact tags
  in the table. An untagged test runs as the persona in the table with no roles. To test as a
  signed-out visitor (an
  allowlisted route, or that a protected page sends you to sign-in), put
  `test.use({ storageState: { cookies: [], origins: [] } })` in that spec file.
- **Write role-boundary tests, not just happy-path.** For each declared role, prove both what it MAY
  do and what it MAY NOT: an admin-only screen or endpoint must render/200 for the admin persona and
  403/redirect/hide for a lesser persona. Name each test with its acceptance-criterion id as usual.
- **When several personas share the SAME expected outcome on one surface** (two elevated roles that
  can both see a page), declare their tests from ONE loop and pair it with the excluded persona's
  negative test:

      for (const slug of ['ada-test-local', 'cy-test-local']) {
        test(`[US-0003.1] sees the report as ${slug}`, { tag: `@as:${slug}` }, async ({ page }) => { ... });
      }

  Hand-copied near-identical per-persona tests collapse to one under the duplicate-test check and
  waste a redraft -- the paired negative is what gives the criterion two genuinely distinct
  assertion targets.
