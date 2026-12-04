"""SandboxProvider selection (architecture plan Section E: SANDBOX_PROVIDER=local|azure).

A single process-wide provider instance, not one per request/session -- LocalDockerProvider
owns its own bookkeeping (running sandboxes, the idle reaper task) that needs to persist across
calls. `azure` (Azure Container Instances) is disabled since 2026-10-17: it selects the stub below.
"""

from __future__ import annotations

import asyncio
import logging
import os

from . import registry
from .. import run_activity
from .local_docker import LocalDockerProvider
from .provider import ExecResult, SandboxProvider, SandboxSession

logger = logging.getLogger(__name__)

_provider: SandboxProvider | None = None
# Teardown tasks in flight (R2): schedule_teardown adds, a done-callback discards. Run f59ccb32:
# an untracked task was cancelled 23 ms into `docker stop` when run_headless's asyncio.run ended.
_teardowns: set[asyncio.Task[None]] = set()

ACI_DISABLED_MESSAGE = (
    "The Azure Container Instances provider is disabled: `az container exec` passes no arguments or stdin "
    "and returns no exit code, so it can't run the sandbox's commands. "
    "Run the agent with SANDBOX_PROVIDER=local on a Docker host. See docs/CONFIG.md."
)


class DisabledSandboxProvider(SandboxProvider):
    """What SANDBOX_PROVIDER=azure selects while ACI is disabled (2026-10-17). It exists so the
    session list and detail paths, the health job and the liveness probe keep working on a
    deployment still set to `azure`: provision() raises the message (sessions_api turns it into the
    502 detail SandboxSessionBoot renders; the health job into its mark_failed), nothing is ever
    running, and every teardown is a no-op. azure_aci.py stays on disk for re-enabling."""

    async def provision(self, **_kwargs: object) -> SandboxSession:
        """Always raises with the ACI-disabled message."""
        raise RuntimeError(ACI_DISABLED_MESSAGE)

    async def terminate(self, session_id: str) -> None:
        """Nothing is ever running, so there is nothing to stop."""
        return None

    async def touch(self, session_id: str) -> None:
        """Nothing is ever running, so there is nothing to keep alive."""
        return None

    async def list_active(self) -> list[str]:
        """No sandbox is ever active."""
        return []

    async def exec_in_sandbox(self, session_id: str, command: str, **_kwargs: object) -> ExecResult:
        """Always raises: there is no sandbox to run the command in."""
        raise RuntimeError(f"no active sandbox: {ACI_DISABLED_MESSAGE}")

    async def is_session_alive(self, session_id: str) -> bool:
        """No session is ever alive."""
        return False


async def end_session_container(thread_id: str) -> None:
    """Best-effort immediate teardown of a session's container, if this process holds one.

    Run as a tracked task (schedule_teardown) from session_store.close_session -- the single choke
    point every terminal transition (failed OR completed) passes through -- so an errored/escalated/finished
    run frees its per-repo cap slot in seconds instead of waiting on the idle reaper (10 minutes by default).
    No-ops harmlessly when the registry has no entry: off-process callers of close_session (the
    CI runner's deploy_drain) and already-torn-down sessions land here with nothing to do.
    terminate() itself routes through registry.pop, so no extra eviction is needed here. Skipped
    while another process owns the thread (O4): the container is that process's live run."""
    if registry.get(thread_id) is None:
        return
    if run_activity.driven_elsewhere(thread_id):
        logger.info("leaving the container of ended session thread_id=%s: another process owns the thread", thread_id)
        return
    try:
        await get_sandbox_provider().terminate(thread_id)
        logger.info("terminated container for ended session thread_id=%s", thread_id)
    except Exception:  # noqa: BLE001 -- teardown is a cleanup courtesy; never fail the caller
        logger.warning("container teardown failed for thread_id=%s", thread_id, exc_info=True)


def schedule_teardown(thread_id: str) -> asyncio.Task[None]:
    """Starts end_session_container(thread_id) as a task drain_teardowns can await. Not awaited
    here: a terminal close must not wait on `docker stop`."""
    task = asyncio.get_running_loop().create_task(end_session_container(thread_id))
    _teardowns.add(task)
    task.add_done_callback(_teardowns.discard)
    return task


async def drain_teardowns() -> int:
    """Awaits every teardown scheduled so far (a snapshot of the set) and returns how many. Called
    before a process's loop ends -- run_headless's _run_pipeline, the server's shutdown -- which
    would otherwise cancel a `docker stop` midway. No time bound of its own: every docker call in a
    teardown is already bounded by SANDBOX_DOCKER_TIMEOUT_SECONDS."""
    tasks = list(_teardowns)
    await asyncio.gather(*tasks, return_exceptions=True)
    logger.info("drained %d sandbox teardown task(s)", len(tasks))
    return len(tasks)


def get_sandbox_provider() -> SandboxProvider:
    """The process-wide provider SANDBOX_PROVIDER selects, created on first call: local Docker, or the disabled
    stub for azure. Raises ValueError on any other value."""
    global _provider
    if _provider is not None:
        return _provider

    kind = os.environ.get("SANDBOX_PROVIDER", "local")
    if kind == "local":
        _provider = LocalDockerProvider()
    elif kind == "azure":
        _provider = DisabledSandboxProvider()
    else:
        raise ValueError(f"Unknown SANDBOX_PROVIDER={kind!r}, expected 'local' or 'azure'")
    return _provider


def _demo() -> None:
    """`cd agent && uv run python -m src.sandbox.factory` -- offline, no Docker."""
    import asyncio
    import sys
    from unittest.mock import AsyncMock, patch

    # O4: end_session_container leaves a container another process owns; with no owner elsewhere it
    # still terminates (negative control).
    module = sys.modules[__name__]
    for elsewhere in (True, False):
        provider = AsyncMock(spec=SandboxProvider)
        with patch.object(module, "_provider", provider), patch.object(registry, "get", lambda _t: object()), \
                patch.object(run_activity, "driven_elsewhere", lambda _t, e=elsewhere: e):
            asyncio.run(end_session_container("t-ended"))
        assert provider.terminate.await_count == (0 if elsewhere else 1), (elsewhere, provider.terminate.await_args_list)

    # D1: `azure` selects the stub -- its probes don't raise, provision() carries the message, an unknown
    # value raises, `local` still builds, and the factory never imports azure_aci.
    assert "src.sandbox.azure_aci" not in sys.modules, "factory must not import azure_aci"
    for kind, expected in (("azure", DisabledSandboxProvider), ("local", LocalDockerProvider)):
        with patch.dict(os.environ, {"SANDBOX_PROVIDER": kind}), patch.object(module, "_provider", None):
            chosen = get_sandbox_provider()
            assert type(chosen) is expected, (kind, chosen)
    with patch.dict(os.environ, {"SANDBOX_PROVIDER": "azure"}), patch.object(module, "_provider", None):
        stub = get_sandbox_provider()
        assert asyncio.run(stub.is_session_alive("t")) is False and asyncio.run(stub.list_active()) == []
        assert asyncio.run(stub.terminate("t")) is None and asyncio.run(stub.touch("t")) is None
        asyncio.run(stub.discard_workspace("t"))  # the base default: forgets secrets, no I/O
        for call in (stub.provision(session_id="t"), stub.exec_in_sandbox("t", "true", runs_as="platform")):
            try:
                asyncio.run(call)
                raise AssertionError("the stub must raise")
            except RuntimeError as exc:
                assert ACI_DISABLED_MESSAGE in str(exc), exc
    with patch.dict(os.environ, {"SANDBOX_PROVIDER": "gcp"}), patch.object(module, "_provider", None):
        try:
            get_sandbox_provider()
            raise AssertionError("an unknown provider must raise")
        except ValueError as exc:
            assert "gcp" in str(exc), exc
    print("factory self-check: all assertions passed")


if __name__ == "__main__":  # pragma: no cover
    _demo()
