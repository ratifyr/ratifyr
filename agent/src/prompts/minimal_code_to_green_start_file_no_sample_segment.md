The start file, `appscan.json` at the repository root, tells the platform how to build and start every process of
this app. This stack has no proven sample: when the repository has no `appscan.json`, do not write one (the
platform drafts it from what it finds and proves it by booting the app). When the repository has one, keep it true
to the code you write and change only what this app does differently:

- `env` holds wiring only, as placeholders: `{url:<process>}`, `{origin:<process>}` and `{port}`, a URL path after one
  at most. Never a
  value, a secret or a setting. A name the platform sets itself (NODE_ENV, ASPNETCORE_ENVIRONMENT and the like) makes
  the file unusable.
- `config` lists the settings the app reads, by name only, never a value.
- A framework with a production server starts it in `start.prod`, with its `build.prod`.
