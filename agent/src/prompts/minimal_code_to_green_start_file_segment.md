The start file, `appscan.json` at the repository root, tells the platform how to build and start every process of
this app. The end-to-end stage boots the app from it, in development and in production, and the app scan scans what
it starts. This stack's proven start file:

```json
<<sample>>
```

Write it to `appscan.json` as it is, unless the repository already has one: then keep that file. Change only what
this app does differently (a process's folder, its commands, the settings it needs), and keep every change true to
the code you write:

- `env` holds wiring only, as placeholders: `{url:<process>}` (the address one process calls another at),
  `{origin:<process>}` (the browser's origin) and `{port}`, a URL path after one at most. Never a value, a secret
  or a setting. A name the platform sets itself (NODE_ENV, ASPNETCORE_ENVIRONMENT and the like) makes the file
  unusable.
- `config` lists the settings the app reads, by name only, never a value: `{"name": "<name>", "required_at_startup":
  true}` for one the app cannot start without.
- A framework with a production server starts it in `start.prod`, with its `build.prod`. `start.prod` equal to
  `start.dev` is only for a framework that has none.
