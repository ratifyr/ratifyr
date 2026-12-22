<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

# No hardcoded magic numbers or strings in `agent/src/**`

A runtime-tunable value (a char/line/item cap, a timeout, a threshold, a retry count, a
sandbox-relative path, a format/allowlist) belongs in `agent/src/config.py`'s declarative
`_SETTINGS` table — live-editable via the DB-backed Org Settings system, not a bare
`NAME = int(os.environ.get(...))` line, and not scattered into whichever file happens to use the
value. Never hand-write a new module-level `os.environ.get(...)`-backed constant outside
`config.py`, and never re-export/snapshot one of `config.py`'s settings into another module's own
constant (a plain module-level assignment reads the value once, at import time, and then never
sees a live override again — see the "stays live, never snapshotted" rule below).

Adding a new setting means adding one entry to `config.py`'s `_SETTINGS` dict:

- A `_Setting(parser, env_var, default_raw, category, purpose, effect, value_range)` — the
  `parser` key (`"int"`/`"float"`/`"str"`/`"bool"`/`"csv"`/`"csv_int"`/`"csv_float"`/
  `"frozenset_csv"`) must have a matching `_FORMATTERS` entry that round-trips back to an equal
  value; add a new parser/formatter pair together if the existing ones don't fit.
- `purpose`/`effect`/`value_range` are real content, not filler — the Settings UI shows them
  verbatim next to the field's edit control. `purpose`: one line, what this knob controls.
  `effect`: one line, what raising/lowering/changing it actually does, and any tradeoff.
  `value_range`: the valid range/format, or `None` if not meaningfully bounded.
- New constant, never previously an env var: prefix it `AIDW_`. Relocating a value that already
  reads its own env var today: keep that exact env var name — renaming it silently breaks anyone's
  existing `.env`/deploy config for zero functional benefit (see `MIN_COVERAGE_PERCENT` and
  `TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS` in `config.py` for both cases).
- If several call sites already share one literal for the same purpose, give them ONE setting, not
  one each — don't invent independent knobs for values that were never meant to move independently
  (e.g. `GIT_OPS_HTTP_TIMEOUT_SECONDS` is reused by every short-lived outbound `httpx.AsyncClient`
  in this codebase, not one setting per call site).
- A tail-only slice (`text[-N:]`) that captures output which could be a multi-item list (test
  output, build logs, findings) and feeds back into a model's next attempt is its own bug, not just
  a magic number: it silently drops the START of the list every time. Use
  `agent/src/text_truncate.py`'s `truncate_middle(text, head_chars, tail_chars)` instead, sized
  from two settings (a `_HEAD_CHARS`/`_TAIL_CHARS` pair), so both ends survive.

**Every call site reads the setting live, never snapshots it.** `config.NAME` /
`workflow_config.NAME` resolves dynamically via `config.py`'s own module `__getattr__` (PEP 562)
— this session's DB-backed override if one is pinned, else the env/default fallback. That means:

- Read it at the point of use (inside a function body), never bake it into a module-level global,
  a function's default-argument value, a dataclass field default, or any other structure built
  once at import/def time — those snapshot whatever the value was when the process started and
  never see a later override. If the value feeds a module-level collection built once at import
  (e.g. a list of dataclass instances, a static command-string tuple), wrap the field in a
  zero-arg `Callable`/defer it to a function called at point of use instead of a plain value —
  `graph.py`'s `StageSpec.max_cycles`/`max_verify_cycles` and `repo_scan.py`'s `TOOLS`/
  `_build_jscpd_command` are the established patterns for a dataclass field and a static
  command-string tuple respectively.
  - Corollary for import-time re-exports: `some_module._NAME = other_module.SOME_SETTING` at
    module scope has the identical bug (and breaks entirely once the source constant moves into
    `config.py` — there is no more bare attribute to re-export). Import `config` directly and read
    `config.NAME` at point of use instead.
- Never do a plain `config.NAME = value` assignment (including in a test/self-check) to stub or
  override a setting — that creates a real, permanent module-`__dict__` entry that silently and
  irreversibly defeats `__getattr__`-based live resolution for that name for the rest of the
  process's life. Use `unittest.mock.patch.object(config, "NAME", value)` instead, which tears
  down correctly (`delattr`s on exit, restoring dynamic resolution).
- The one exception: a value read before any session is pinned (e.g. `run_lock.py`'s
  `acquire_run_lock`, called before the event loop starts) always resolves env/default and can
  never see a live override — document that explicitly on the setting and at the call site rather
  than silently letting it look live when it isn't.

**Sandbox-copied leaf modules are a separate case, not exempt.** A handful of files
(`agent/src/gates/coverage_parsing.py`, `test_quality_checks.py`, `wireframe_linkage_checks.py`,
and the others the sandbox Dockerfile takes with `COPY --from=src` through its `src` build context —
`agent/src/pipeline_layout.py` lists and checks them) are deliberately dependency-free and copied
into the sandbox image as they are — they must never import `config.py` (or anything else project-local), so
their own `os.environ.get(...)`-backed constants stay exactly as they are today, outside
`_SETTINGS`. Any operator-tunable value in one of these files still needs a deploy operator's
override to actually reach the sandboxed container: add (or extend) the container-boot env-var
passthrough in `agent/src/sandbox/local_docker.py` and `azure_aci.py` (disabled; kept in sync for re-enabling -- which must also port local_docker.py's O4 ownership guards: the reaper, the PR-target stop, the declined reattach) (search for "Final-review
Fix Round 2, Item 5") using a literal copy of that file's own default — do not assume adding the
constant alone is sufficient, since the host's `os.environ` never automatically reaches a separate
container.

**Not everything that looks like a magic string belongs in `config.py`.** Its whole point is
*operator-tunable runtime knobs* — something a person deploying this agent might reasonably want
to change without editing code. That excludes:

- Internal state-machine/status tags compared only within the file that sets them (e.g.
  `rebuild.py`'s `rb["status"]` values `"clean"/"failed"/"fixing"`) — not operator settings, and
  grepping confirms no other file reads them.
- Sentinel/reason-code constants already named and imported by reference elsewhere (e.g.
  `test_coverage_gate.py`'s `REASON_*` constants) — callers import the name, never retype the
  literal, so there's no duplication risk to fix.
- Prompt-name identifiers passed to `load_prompt_pair`/`load_prompt` (e.g. `"rebuild_build_fix"`)
  — 1:1 coupled to a file under `agent/src/prompts/`; moving the identifier into `config.py` while
  the prompt file itself stays hardcoded achieves nothing.
- Log/error message text, f-string templates, and docstrings.
- A real platform/OS ceiling, not a preference (e.g. Windows `CreateProcess`'s ~32767-char argv
  limit behind `EXEC_CMD_BUDGET_CHARS`) — raising it past the actual limit breaks things, so it
  isn't a tunable knob even though it's a number with a name.
- A value with no realistic operator-tunability case: a test fixture's own polling/timing
  constant, an untuned formula/weight table with zero observed retuning history, or anything else
  where a deploy operator would have no real reason to override it independent of a code change.
  Give it a normal named code constant and stop there — a number living in `config.py` doesn't
  make it more configurable if nobody would ever plausibly configure it.

Putting these in `config.py` anyway doesn't make them more configurable — it just buries an
internal protocol detail in a module whose entire contract is "safe for an operator to change."
When in doubt: would a deploy operator ever plausibly want to override this via an env var,
independent of a code change? If not, it isn't config.

# Keep business logic on the server, not in the frontend

The frontend (`src/**`) must do as little business-logic processing as possible; offload it to the
server (`agent/src/**`). The server decides; the frontend renders what it is given.

**The server builds view models** — JSON shaped for the screen that paints it (sections, rows,
cells, labels, tones, enabled/selected flags), ready to consume without interpretation. The
frontend iterates and paints; it never reshapes raw graph state or looks up rules to decide what to
show. `agent/src/gate_view.py` (gate screens) is the reference pattern.

- Deciding a status, a verdict, a color/tone, whether something passed, what applies under a
  code-gen mode, which items to show, or how stages/gates/checks relate is business logic. Compute
  it in Python and send the frontend a ready-to-render shape (rows, cells, labels, tones), not raw
  state for it to interpret.
- The frontend may hold presentation only: layout, Tailwind classes, a tone→class map, icons, and
  user interaction (selection, open/close, fetch-on-change).
- User-visible copy comes from the server too. No pipeline facts (stage keys, labels, order,
  policies, check lists) are hardcoded in `src/` — `scripts/check-no-stage-literals.mjs` enforces
  the stage-key part.
- When adding a feature that needs a rule, put the rule in the agent and expose it via an endpoint
  or the pipeline descriptor; a rule duplicated in TypeScript will drift from the one the graph
  actually runs.

# One look across the app: shared tokens and roles, never hand-rolled styling in `src/**`

Every screen must look like the same product: same surfaces, same controls, same status colours, same
type scale, same brand. `docs/brand/DESIGN.md` (Part II) is the specification; three files implement
it, and nothing else in `src/` may restate what they define:

- `src/app/globals.css` — the tokens (`--fog`, `--status-danger`, ...) and the **design roles**:
  `ui-panel` (a card / section / row: white on the Fog canvas), `ui-inset` (a well or quiet neutral
  notice), `ui-input`, `ui-button`, `ui-button-primary`, `ui-notice-success|warning|danger|info`.
- `src/lib/typography.ts` — the type roles (`typo.tabTitle`, `typo.body`, ...).
- `src/lib/brand.ts` — product and company names.

Rules (`scripts/check-design-system.mjs` enforces them in CI and as a Stop hook):

- A bordered box is a role, composed with layout only: `className="ui-panel p-4"`. Never
  `rounded-lg border border-border [bg-...]` by hand — that is exactly how one tab ended up with Fog
  cards and the next with white ones.
- Colour is a semantic token: `bg-card`, `bg-secondary`, `text-muted-foreground`, `text-danger`,
  `bg-warning-tint`, `border-success/40`. Never a raw Tailwind palette class (`bg-red-50`,
  `text-amber-900`, `border-slate-200`, `text-white`) and never a colour literal in code.
- Status is one of four hues — success, warning, danger, info — and never Ember. On a tinted surface
  (`ui-notice-*`, `bg-*-tint`) body text is Ink (`text-foreground`); the status hue is for text on
  white/Fog, icons and hairlines. On an Ink surface use the `-soft` variant (`text-success-soft`).
- A per-file tone map keeps the **server's** vocabulary as keys and maps to roles/tokens as values
  (`{ warn: "ui-notice-warning", error: "ui-notice-danger" }`); the server still decides the tone.
- Type stays on the scale: a `typo` role, or `text-xs` / `text-sm` with `font-medium` /
  `font-semibold`. No `text-base`, `text-xl`+, arbitrary sizes or `font-bold` outside the marketing
  page and the brand header/footer. Sizes are `rem`; `px` only for a 1–2px hairline.
- A new kind of surface or control gets a new role in `globals.css` (and a line in DESIGN.md if it
  is brand-level), not a one-off class string. A genuine one-off takes
  `// design-ok: <reason>` on that line or the line above.

# The scan core and the Code Health report live in ratifyr/images (codescan)

The scanner parsers, deduplication, path rules, gating, scan-policy validation, the Code Health scorer
(`health_score`) and the Code Health section of the Metrics Report are the `ratifyr-codescan` package: MIT,
`images/codescan/src/codescan`. The report page every scanner shares (display helpers, `category.html.j2`, gauges,
the branded page), the badges, SARIF, redaction, report text and the generic scoring (`Row`, `Category`, `row`,
`category`) are the `ratifyr-report` package beside it (`images/report/src/ratifyr_report`). Both are pinned in
`agent/pyproject.toml` (`[tool.uv.sources]`) to one images commit. Change them there, never by copying them back
into `agent/src`; ratifyr imports them (`repo_scan`, `repo_scan_policy`, `report_scores`, `code_health`,
`metrics_report`, `gates/quick_scan`, `gates/remediation_evaluate_checks`). codescan reads its settings through
`codescan.settings`, which `config.py` binds to ratifyr's live config (strict: `_demo_codescan_binding`).

- Developing against a local images checkout: `cd agent && uv pip install -e ../../images/report -e
  ../../images/codescan` (a later `uv sync` returns to the pinned commit).
- Both packages at the pinned commit must be byte-identical to the ones inside the image
  `.github/codescan.digest` pins (ci.yml's codescan-pin check). Renovate's daily digest moves pass while codescan's
  code is unchanged; when it changes, move the commit (usually to the image's `org.opencontainers.image.revision`
  label, then `uv lock`). The sandbox Dockerfile's `codescan-src` stage names the same commit (pipeline_layout's
  self-check).
