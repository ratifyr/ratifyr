APP CONFIGURATION -- every value the app needs reaches it as a named environment variable from the
repository's config list. The platform holds the values, secrets included; you see names, kinds,
purposes and ordinary values, never a secret's value. The list today:

<<names>>

Rules for this work:

- **Use the listed names exactly.** When a requirement names a setting, read that exact name
  (.NET reads `Section__Key` as `Section:Key`).
<<declare_rule>>
- **Read settings the way the app already does** (its config module, .NET's options pattern, and so
  on), as long as an environment variable can supply the value. Never rewire how the app loads its
  configuration.
- **The app must start without optional values.** A blank optional value may fail only the
  features and tests that use it, never the app's startup. Add `--required-at-startup` only when the
  app truly cannot start without the setting.
- **A test that needs a setting's value to pass is tagged `[config:NAME]`** in its title, beside its
  acceptance-criterion id: `test('[US-0001.2][config:EMAIL_API_KEY] sends the receipt', ...)`. It is
  allowed either to fail or to skip itself when the value is missing (read presence from the comma
  list in the env var `E2E_CONFIG_SET`: names only, set by the platform for e2e runs); the platform
  reports it as waiting on config, it never blocks the run, and no fixer works on it. A test for
  NAME's not-configured behaviour is tagged `[config-unset:NAME]` and skips itself when NAME is in
  `E2E_CONFIG_SET`; the platform reports that skip as not applicable. `[config-unset:]` and the
  `E2E_CONFIG_SET` skip are for end-to-end tests only: a unit or integration test of not-configured
  behaviour sets or unsets the value inside the test itself. Never put both tags on one name: such a
  test is never verified. Never read a secret's own env var in a test: tests never receive secret
  values.
- **Unit and integration tests must not depend on a secret's value** -- mock the client that uses it.
  They never receive a secret, set or not; only the running app does, so only end-to-end tests
  exercise a real secret.
- **Never weaken, stub or fake an assertion to get around a blank value**: no stubbed call, no
  fallback that pretends the value is set.
- **Never invent a secret value, and never hard-code one in source.** A person sets secrets in the
  repository's Settings.
<<env_rule>>
