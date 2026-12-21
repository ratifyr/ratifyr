# Deploying ratifyr on Azure

Bancroftway's own hosted deployment lives in a private operations repository and is not part of
this repository. This page is for anyone running ratifyr in their own Azure subscription.

## The compose stack on an Azure VM

Follow [SELF_HOSTING.md](../SELF_HOSTING.md) on a Linux x86-64 VM of the size it asks for. Every
session's sandbox is a Docker container on that VM, which is the only sandbox provider that works
today.

The compose file wires the agent to its bundled PostgreSQL 18. Azure Database for PostgreSQL
should serve as well through the `AIDW_DB_*` settings (see [CONFIG.md](CONFIG.md)), but using it
from the compose stack needs your own compose override and is not a tested path.

## No Container Apps template

This repository no longer ships an Azure Container Apps template. The one it had (`infra/main.bicep`)
provisioned Azure SQL Database, where releases up to the last SQL Server release kept their data, and
its sandbox provider, Azure Container Instances, runs no sessions (`az container exec` passes no
arguments or stdin and returns no exit code). That release's tag still carries it under `infra/`.

## Runs in flight during an upgrade

An agent restart interrupts any run that is in the middle of a stage, and nothing resumes it
automatically. A run paused at a human gate is safe: its approved stages live in the repository's
`.ai-dev-workflow/` files, and the open gate's checkpoint is kept in the database. The one
exception is a freshly drafted tech-stack waiting at its gate, which is re-detected on the next run.

After a restart, mark the interrupted runs so their owners see a clear message instead of a stale
"in progress":

```sh
cd agent && uv run python -m src.deploy_drain --run
```

It marks every session that is in progress and not waiting at a gate as failed with "interrupted by
deploy -- resubmit to retry". Without `--run`, the module runs its own self-check instead.
