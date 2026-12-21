# Contributing to ratifyr

Thank you for helping. This page covers the agreement you sign, how to set up, the hooks this
repository runs, and the rules every change follows.

## Contributor license agreement

Every contributor signs a contributor license agreement (CLA) once, through cla-assistant. Its check
appears on your first pull request and links the agreement text. There are two texts:

- the [individual CLA](docs/legal/individual-cla.md), for work you own;
- the [entity CLA](docs/legal/entity-cla.md), for work your employer owns, signed once by someone who
  can bind it and who lists the GitHub accounts allowed to contribute; you then sign "on behalf of my
  employer". If your employer could claim your work, it must have signed the entity CLA or approved
  your individual one.

Both are the Harmony agreements with outbound Option Five: you keep the copyright in your
contribution, and Bancroftway may license it under any license, commercial ones included, as long as
it also licenses it under the Business Source License the project uses. cla-assistant records who
signed which version. This repository uses a CLA, not the Developer Certificate of Origin, so your
commits need no `Signed-off-by` line.

### Code you did not write

Contribute only work you own, or that your employer owns and has signed the entity CLA for. Code
from somewhere else may come in only under a license that [license-policy.json](license-policy.json)
classes as permissive: keep its copyright and license notice in the file, and name its source and
license in the pull request description. Code an AI assistant wrote is welcome when you have
reviewed it and submit it as your own; say in the pull request description which parts it wrote,
and never paste in code the assistant reproduced from another project. Ask in an issue first if
you are unsure.

## Setup

You need Node.js, Python with [uv](https://docs.astral.sh/uv/) 0.13 or later (`uv self update`; agent/pyproject.toml
pins psycopg's build dependencies by hash, which older uv cannot read), Docker and PostgreSQL 18. On Windows,
`dev.ps1` sets the database up by itself: it runs a `postgres:18` container (`ratifyr-dev-postgres`), adds the
`AIDW_DB_*` values to `.env` the first time, and applies migrations on every start. Elsewhere, a `postgres:18`
container works: set the `AIDW_DB_*` values docs/CONFIG.md lists and run
`cd agent && uv run python -m src.db_bootstrap --apply` (again after a pull that adds a migration). On Linux,
`uv sync` builds psycopg's C module from source: it needs a C compiler and libpq's headers with `pg_config` (Debian and Ubuntu: `gcc libpq-dev`).

```sh
npm ci
cd agent && uv sync && cd ..
cp .env.example .env    # then fill in the values docs/CONFIG.md describes
```

Run the web app and the agent in two terminals:

```sh
npm run dev                                          # http://localhost:3000
cd agent && uv run uvicorn main:app --port 8123      # the API the web app calls
```

Sessions need the sandbox image; [agent/sandbox-image/README.md](agent/sandbox-image/README.md)
explains how to build it.

Tests:

```sh
npm test                                   # vitest and the node:test suites
npm run lint
cd agent && uv run pytest                  # includes every module's _demo() self-check
```

**The `_demo()` convention.** Most agent modules end with a `_demo()` self-check that runs offline
with plain `assert`s, for example `cd agent && uv run python -m src.repo_scan_policy`. Run a module
through `-m` with its package name, not by file path. A change to a module's logic updates or extends
its `_demo()`. `agent/demo-skip.txt` lists the few modules whose self-check needs a live service.

## Hooks this repository runs

Know what runs on your machine before you work here:

- **Claude Code Stop hooks.** If you open this repository in Claude Code, `.claude/settings.json`
  runs `scripts/check-no-stage-literals.mjs` and `scripts/check-design-system.mjs` with Node at the
  end of each turn. They read the changed files, and call `git` and `uv run python` to list them
  and the pipeline's stage keys.
- **Git pre-commit hook, opt-in.** `scripts/hooks/install.sh` sets `core.hooksPath` to
  `scripts/hooks`. Before every commit the hook then runs gitleaks, and checks each image you have
  built locally with the `imagescan` image under the release's policy files
  (`scripts/security-checks/imagescan.sh`; set `AIDW_IMAGESCAN_IMAGE` if yours is not
  `ratifyr-imagescan:dev`). Images you have not built are skipped. Nothing is installed unless you
  run that script.
- **Sandbox hooks.** `agent/sandbox-image/hooks/` holds the Stop hooks baked into the sandbox image.
  They run inside session containers, not on your machine.

## Rules every change follows

[AGENTS.md](AGENTS.md) is the full rule book; it is also what coding agents read. In short:

- **Keep it lean.** Reuse what the codebase already has. Prefer the standard library and the
  platform over a new dependency, and add no abstraction a second caller does not need yet. Images
  have size budgets; a change that grows one says why.
- **A new dependency must pass `scripts/license-policy.mjs`.** Every package must classify under
  [license-policy.json](license-policy.json). Copyleft needs a reviewed exception entry with a
  version range. CI runs the same check over the repository and image SBOMs.
- **Tunable values live in `agent/src/config.py`.** A cap, timeout or threshold an operator might
  change is a setting there, read at the point of use, never a bare constant.
- **The server decides, the web app renders.** Business rules stay in `agent/src/`; `src/` paints
  view models it is given.
- **One look.** Styling uses the roles and tokens in `src/app/globals.css` and
  `src/lib/typography.ts`; `scripts/check-design-system.mjs` enforces it.
- **Every prompt is a file** under `agent/src/prompts/`.
- **No telemetry.** Every tool we ship is opted out of vendor telemetry in `telemetry-optouts.env`,
  and `scripts/check-telemetry-env.mjs` keeps the opt-outs complete.
- **Nothing private.** `scripts/check-public-tree.mjs` fails on personal emails, user-profile
  paths, tenant ids and private resource names.

## Pull requests

Open pull requests against the default branch. Fill in the template, keep each pull request to one change, and
make sure CI is green. Report security problems privately as [SECURITY.md](SECURITY.md) describes,
never in an issue. Everyone here follows the [Code of Conduct](CODE_OF_CONDUCT.md).
