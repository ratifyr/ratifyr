"""Characterization of the database store modules on a live database (step 1 safety net, E5).

Each case records TODAY's behaviour of a store module through its public API only, never SQL, so a later
task can port the module and run these cases unchanged on another engine. The exceptions are `_reset()`,
which drops the store pools between cases, as main.py's 503 handler does after a database error, the
provenance case's portable SQL that empties and restores dbo.provenance_keys, and the checkpoint cases, which
count a thread's blobs in the saver's tables.

Point AIDW_DB_TESTS=1 at a THROWAWAY database only (ci.yml's `db` job): `AIDW_DB_TESTS=1 uv run pytest -m db
tests/test_db_contract.py`, with the AIDW_DB_* connection variables set. Cases use unique ids and delete what
they created where the module has a delete; tables with none keep their rows under unique repo names. Some
cases act on the whole database: the running-lock case rekeys every sealed secret (and back), deploy_drain
fails every in-progress session, the org_settings case rewrites the one org row (restoring what it can), the
provenance case empties dbo.provenance_keys (SQL: there is no delete) and puts its rows back, and the checkpoint
cases prune every thread's checkpoints and delete every thread with no session row.
"""

from __future__ import annotations

import asyncio
import base64
import multiprocessing
import operator
import os
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from multiprocessing.connection import Connection
from multiprocessing.process import BaseProcess
from types import SimpleNamespace
from typing import Annotated, Any, Awaitable, Callable, Coroutine, Iterator, TypedDict

import pytest
from langgraph.checkpoint.base import empty_checkpoint
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from src import (
    access_matrix, checkpoint, code_health_cache, config_secrets, deploy_drain, health_report_store,
    metrics_report_store, org_settings, repo_auth_settings, repo_design_settings, repo_scan_policy, repo_test_config,
    repo_test_users, run_event_store, runtime_settings, seats, secret_store, session_store, verify_check_store,
)
from src.db import pool
from src.run_events import RunEvent, RunEventType

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(os.environ.get("AIDW_DB_TESTS") != "1", reason="needs a live database (AIDW_DB_TESTS=1)"),
]

CONCURRENT_CALLS = 10
ROW_SECONDS = 1.1  # DATETIME2(0) keeps whole seconds: rows ordered by time are created this far apart
CLOCK_SKEW = timedelta(minutes=5)  # a "naive UTC" value read back is this close to utcnow()
IO_BYTES = 1 << 20
DRAIN_SECONDS = 5
LOCK_RELEASE_SECONDS = 15  # a killed holder's lock goes when the server notices its connection is gone
SHA = "0123456789abcdef" * 2 + "01234567"
BY = "contract-tester"
SEALED_VALUE = "contract-value"  # the plain value the sealed-secret cases store
HOLDER_SECONDS = 600  # a running-lock holder sleeps this long, unless it is killed first
CAS_TRIALS = 10
# Concurrent first uses of provenance_key on an empty table: one-transaction insert+read deadlocked (40001) in about
# 1 trial in 8 on SQL Server, so this many trials miss it less than 1 time in 50.
PROVENANCE_TRIALS = 30
# Worker processes are spawned (a fresh interpreter, which imports this module), never forked: a fork would copy this
# process's open pools and their threads.
SPAWN = multiprocessing.get_context("spawn")
UTCNOW_WARNING = "ignore:datetime.datetime.utcnow:DeprecationWarning"


def _start(target: Callable[..., None], *args: Any) -> tuple[BaseProcess, Connection]:
    """A worker process running target(*args, channel), and this process's end of that channel. Only the worker holds
    its own end, so a worker that dies ends recv() here with EOFError instead of a wait forever."""
    mine, theirs = SPAWN.Pipe()
    worker = SPAWN.Process(target=target, args=(*args, theirs), daemon=True)
    worker.start()
    theirs.close()
    return worker, mine


def _kill(worker: BaseProcess) -> None:
    """Kills a worker process and reaps it."""
    worker.kill()
    worker.join()


def _running_lock_holder(channel: Connection) -> None:
    """A worker process: takes the agents' shared running lock, says "held", and sleeps until it is killed."""
    config_secrets.hold_running_lock()
    channel.send("held")
    time.sleep(HOLDER_SECONDS)


def _cas_worker(repo: str, writer: str, channel: Connection) -> None:
    """A worker process with its own pool: says "ready", then for each [seq, expected] it receives calls
    set_detected_auth on acme/<repo> as <writer> and sends back whether it wrote, until it receives None."""
    async def main() -> None:
        await repo_auth_settings.get_detected_auth("acme", repo)
        channel.send("ready")
        while (job := channel.recv()) is not None:
            seq, expected = job
            channel.send(await repo_auth_settings.set_detected_auth(
                "acme", repo, {"seq": seq, "writer": writer}, expected_seq=expected))
    asyncio.run(main())


def _key(n: int) -> str:
    """A throwaway AES key: urlsafe base64 of 32 bytes all equal to `n`."""
    return base64.urlsafe_b64encode(bytes([n]) * 32).decode()


def _repo() -> str:
    """A repository name no other case or run shares."""
    return f"contract-{uuid.uuid4().hex[:12]}"


def _session(owner: str = "acme", repo: str | None = None) -> dict[str, Any]:
    """create_session's arguments for a fresh session id."""
    sid = str(uuid.uuid4())
    return {"session_id": sid, "owner": owner, "repo": repo or _repo(), "user_login": "octocat",
            "source_branch": "main", "work_branch": f"ai-dev-workflow/{sid}", "title": "Contract case",
            "provider": "claude", "code_gen_mode": "mission_critical"}


def _changed(before: dict[str, Any], after: dict[str, Any]) -> set[str]:
    """The keys whose values differ between two reads of one row."""
    return {k for k in before if before[k] != after[k]}


async def _reset() -> None:
    """Drops the stores' pool (src.db.pool's)."""
    await pool.reset()


@pytest.fixture(scope="module")
def _loop() -> Iterator[asyncio.Runner]:
    """One event loop for the module, as the agent has one per process: the stores' module-level asyncio locks
    bind to the first loop that contends for them, so a second loop would fail on them."""
    with asyncio.Runner() as runner:
        yield runner


@pytest.fixture
def run(_loop: asyncio.Runner) -> Iterator[Callable[[Coroutine[Any, Any, Any]], Any]]:
    """Runs a case's coroutines on the module's loop (asyncio.run's own runner); `_reset()` after the case."""
    yield _loop.run
    _loop.run(_reset())


@pytest.fixture(autouse=True)
def _secret_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every case seals under throwaway key 1 (config_secrets reads the key at each call)."""
    monkeypatch.setenv("AIDW_CONFIG_SECRET_KEY", _key(1))


# ---- session_store -------------------------------------------------------------------------------------------

def test_session_create_round_trips_and_repeats_as_no_op(run):
    """create_session then get_session round-trips every argument; a second create with the same id changes
    nothing."""
    args = _session()
    sid = args["session_id"]

    async def case():
        """Create, read, create again with other values, read."""
        try:
            await session_store.create_session(**args)
            row = await session_store.get_session(sid)
            assert {k: row[k] for k in args} == args, row
            assert row["status"] == "in_progress" and row["run_id"] is None and row["ended_at"] is None, row
            assert row["current_stage"] is None and row["awaiting_gate"] is None, row
            await session_store.create_session(**{**args, "owner": "other", "title": "Changed", "provider": "copilot",
                                                  "code_gen_mode": "yolo"})
            assert await session_store.get_session(sid) == row
        finally:
            await session_store.delete_session(sid)
    run(case())


def test_session_list_honours_limit_newest_first(run):
    """list_sessions returns newest first and at most `limit` rows."""
    repo = _repo()
    sessions = [_session(repo=repo) for _ in range(3)]
    ids = [s["session_id"] for s in sessions]

    async def case():
        """Three sessions a second apart, listed whole and with limit 2."""
        try:
            for i, args in enumerate(sessions):
                if i:
                    await asyncio.sleep(ROW_SECONDS)
                await session_store.create_session(**args)
            assert [r["session_id"] for r in await session_store.list_sessions("acme", repo)] == ids[::-1]
            assert [r["session_id"] for r in await session_store.list_sessions("acme", repo, limit=2)] == ids[:0:-1]
        finally:
            for sid in ids:
                await session_store.delete_session(sid)
    run(case())


def test_session_updates_change_only_their_fields(run):
    """update_current_stage, set_awaiting_gate and close_session each change only their own columns."""
    args = _session()
    sid = args["session_id"]

    async def case():
        """Each update, compared with the read before it."""
        try:
            await session_store.create_session(**args)
            row = await session_store.get_session(sid)
            await session_store.update_current_stage(sid, "plan")
            after = await session_store.get_session(sid)
            assert after["current_stage"] == "plan" and after["awaiting_gate"] is False, after
            assert _changed(row, after) <= {"current_stage", "awaiting_gate", "updated_at"}, _changed(row, after)

            row = after
            await session_store.set_awaiting_gate(sid, True)
            after = await session_store.get_session(sid)
            assert after["awaiting_gate"] is True, after
            assert _changed(row, after) <= {"awaiting_gate", "updated_at"}, _changed(row, after)

            row = after
            await session_store.close_session(
                sid, run_id="r1", status="failed", failure={"stage": "plan", "type": "boom", "feedback": "it broke"},
                merge_ready=False, pr_title="Title", pr_url="https://example.invalid/pull/1", keep_sandbox=True,
            )
            after = await session_store.get_session(sid)
            assert {k: after[k] for k in ("status", "run_id", "failure_stage", "failure_type", "failure_message",
                                          "merge_ready", "pr_title", "pr_url", "awaiting_gate")} == {
                "status": "failed", "run_id": "r1", "failure_stage": "plan", "failure_type": "boom",
                "failure_message": "it broke", "merge_ready": False, "pr_title": "Title",
                "pr_url": "https://example.invalid/pull/1", "awaiting_gate": True}, after
            assert after["ended_at"] is not None, after
            assert _changed(row, after) <= {"status", "ended_at", "run_id", "failure_stage", "failure_type",
                                            "failure_message", "merge_ready", "pr_title", "pr_url",
                                            "updated_at"}, _changed(row, after)
        finally:
            await session_store.delete_session(sid)
    run(case())


def test_session_other_open_ticket_ignores_case(run):
    """other_open_ticket("Acme", "Repo-x...") sees a session created as acme/repo-x... (E1); a thread is never
    blocked by its own row."""
    args = _session(repo=f"repo-x-{uuid.uuid4().hex[:8]}")
    sid, repo = args["session_id"], args["repo"]

    async def case():
        """One open session, asked about in other cases."""
        try:
            await session_store.create_session(**args)
            assert await session_store.other_open_ticket(str(uuid.uuid4()), "Acme", repo.upper()) == sid
            assert await session_store.other_open_ticket(sid.upper(), "ACME", "Repo" + repo[4:]) is None
        finally:
            await session_store.delete_session(sid)
    run(case())


def test_session_by_ids_returns_lowercase_ids(run):
    """sessions_by_ids returns lowercase session ids, whatever case it was asked in."""
    args = _session()
    sid = args["session_id"]

    async def case():
        """Asked with the uppercase id."""
        try:
            await session_store.create_session(**args)
            assert await session_store.sessions_by_ids([sid.upper()]) == [
                {"session_id": sid, "owner": "acme", "repo": args["repo"]}]
        finally:
            await session_store.delete_session(sid)
    run(case())


def test_session_delete_removes_the_row(run):
    """delete_session removes the row."""
    args = _session()

    async def case():
        """Create, delete, read."""
        await session_store.create_session(**args)
        await session_store.delete_session(args["session_id"])
        assert await session_store.get_session(args["session_id"]) is None
    run(case())


@pytest.mark.filterwarnings(UTCNOW_WARNING)
def test_session_datetimes_are_naive_utc(run):
    """Every datetime in a session row is naive, and `datetime.utcnow() - value` is a small timedelta (E8)."""
    args = _session()
    sid = args["session_id"]

    async def case():
        """A closed session, so ended_at is set too."""
        try:
            await session_store.create_session(**args)
            await session_store.close_session(sid, run_id="r1", status="completed", keep_sandbox=True)
            row = await session_store.get_session(sid)
            stamps = {k: v for k, v in row.items() if isinstance(v, datetime)}
            assert set(stamps) == {"started_at", "ended_at", "updated_at"}, row
            for name, value in stamps.items():
                assert value.tzinfo is None, (name, value)
                age = datetime.utcnow() - value
                assert isinstance(age, timedelta) and abs(age) < CLOCK_SKEW, (name, age)
        finally:
            await session_store.delete_session(sid)
    run(case())


# ---- run_event_store -----------------------------------------------------------------------------------------

def _event(sid: str, i: int, **kw: Any) -> RunEvent:
    """A NODE_FINISHED event of session `sid` numbered `i` in its payload."""
    return RunEvent(run_id="run1", session_id=sid, type=RunEventType.NODE_FINISHED, stage="plan", node="draft",
                    summary=f"event {i}", payload={"i": i}, **kw)


def test_run_events_keep_order(run):
    """append_events keeps the given order, and list_events_by_session returns it; delete_events_by_session
    empties the session."""
    args = _session()
    sid = args["session_id"]

    async def case():
        """Five events in one batch, listed, deleted."""
        try:
            await session_store.create_session(**args)
            appended = await run_event_store.append_events([_event(sid, i) for i in range(5)])
            assert all(e.seq is not None and e.ts is not None for e in appended), appended  # fail-soft: None = not stored
            assert [e.payload["i"] for e in appended] == list(range(5)), appended
            listed = await run_event_store.list_events_by_session(sid)
            assert [e.seq for e in listed] == [e.seq for e in appended], listed
            assert [e.payload["i"] for e in listed] == list(range(5)), listed
            assert all(e.ts.tzinfo is None for e in listed), listed
            await run_event_store.delete_events_by_session(sid)
            assert await run_event_store.list_events_by_session(sid) == []
        finally:
            await run_event_store.delete_events_by_session(sid)
            await session_store.delete_session(sid)
    run(case())


def test_run_event_io_round_trips_a_megabyte(run):
    """get_event_io returns a 1 MB input and output exactly as appended."""
    args = _session()
    sid = args["session_id"]
    input_text, output_text = os.urandom(IO_BYTES), b"o" * IO_BYTES

    async def case():
        """One event carrying both texts."""
        try:
            await session_store.create_session(**args)
            event = await run_event_store.append_event(_event(sid, 0, input_text=input_text, output_text=output_text,
                                                              input_size=IO_BYTES, output_size=IO_BYTES))
            assert event.seq is not None, "append_event fails soft: no seq means nothing was stored"
            assert await run_event_store.get_event_io(sid, event.seq) == (input_text, output_text)
        finally:
            await run_event_store.delete_events_by_session(sid)
            await session_store.delete_session(sid)
    run(case())


# ---- verify_check_store --------------------------------------------------------------------------------------

def test_verify_check_history(run):
    """append_results -> list_attempts -> check_stats -> delete_by_session."""
    args = _session()
    sid, repo = args["session_id"], args["repo"]
    lap1 = [{"id": "spec.cites", "status": "failed", "detail": "missing", "source": "gate"},
            {"id": "spec.lint", "status": "passed"}]
    lap2 = [{"id": "spec.cites", "status": "passed"}, {"id": "spec.lint", "status": "passed"}]

    async def case():
        """Two verify attempts, the second passing."""
        try:
            await session_store.create_session(**args)
            for attempt, checks in ((1, lap1), (2, lap2)):
                written = await verify_check_store.append_results(
                    sid, "run1", "specification", attempt, "after_submit", "yolo", "blocking", attempt == 2, checks)
                assert written == 2, written
            attempts = await verify_check_store.list_attempts(sid)
            assert [(a["run_id"], a["attempt"], a["stage_passed"]) for a in attempts] == [
                ("run1", 1, False), ("run1", 2, True)], attempts
            assert attempts[0]["checks"] == [
                {"id": "spec.cites", "status": "failed", "detail": "missing", "source": "gate", "uncatalogued": False},
                {"id": "spec.lint", "status": "passed", "detail": None, "source": None, "uncatalogued": False},
            ], attempts[0]
            assert attempts[0]["created_at"].tzinfo is None, attempts[0]

            stats = await verify_check_store.check_stats("acme", repo)
            by_id = {c["check_id"]: c for c in stats["checks"]}
            cites, lint = by_id["spec.cites"], by_id["spec.lint"]
            assert (cites["runs"], cites["fails"], cites["infra"], cites["fail_rate"]) == (2, 1, 0, 0.5), cites
            assert cites["last_failed"].tzinfo is None, cites
            assert (lint["runs"], lint["fails"], lint["fail_rate"], lint["last_failed"]) == (2, 0, 0.0, None), lint
            assert stats["stages"] == [dict(stage="specification", avg_attempts_to_pass=2.0, sessions=1)], stats

            await verify_check_store.delete_by_session(sid)
            assert await verify_check_store.list_attempts(sid) == []
        finally:
            await verify_check_store.delete_by_session(sid)
            await session_store.delete_session(sid)
    run(case())


# ---- health_report_store -------------------------------------------------------------------------------------

def test_health_report_job_lifecycle(run):
    """create_job -> has_active_job -> mark_running -> mark_completed -> no longer active; a second job ->
    mark_failed. (No delete: the rows stay, under a unique repo.)"""
    repo = _repo()
    done, failed = str(uuid.uuid4()), str(uuid.uuid4())

    async def active_ids() -> set[str]:
        """The ids list_active_jobs returns."""
        return {job["job_id"] for job in await health_report_store.list_active_jobs()}

    async def case():
        """Two jobs, one completed, one failed."""
        await health_report_store.create_job(done, owner="acme", repo=repo, branch="main", user_login="octocat")
        assert await health_report_store.has_active_job("acme", repo)
        assert done in await active_ids()
        await health_report_store.mark_running(done)
        assert (await health_report_store.get_job(done))["status"] == "running"
        await health_report_store.mark_completed(done, {"summary": {"health_score": 87}})
        row = await health_report_store.get_job(done)
        assert row["status"] == "completed" and row["report_json"] == {"summary": {"health_score": 87}}, row
        assert row["completed_at"].tzinfo is None and row["created_at"].tzinfo is None, row
        assert done not in await active_ids()
        assert not await health_report_store.has_active_job("acme", repo)

        await health_report_store.create_job(failed, owner="acme", repo=repo, branch="main", user_login="octocat")
        await health_report_store.mark_failed(failed, "scan crashed")
        row = await health_report_store.get_job(failed)
        assert (row["status"], row["error_message"], row["report_json"]) == ("failed", "scan crashed", None), row
        assert failed not in await active_ids()
        assert not await health_report_store.has_active_job("acme", repo)
    run(case())


# ---- metrics_report_store ------------------------------------------------------------------------------------

def test_metrics_report_second_put_replaces_the_first(run):
    """put_run_report twice for one thread and run keeps one report, the second; delete_by_thread removes it."""
    thread, repo = str(uuid.uuid4()), _repo()

    async def case():
        """Two puts, two reads, a delete."""
        try:
            for n in (1, 2):
                await metrics_report_store.put_run_report(thread_id=thread, run_id="r1", owner="acme", repo=repo,
                                                          sha=SHA, report={"n": n})
            assert await metrics_report_store.get_run_report(thread) == {"n": 2}
            assert await metrics_report_store.get_run_report(thread, "r1") == {"n": 2}
            await metrics_report_store.delete_by_thread(thread)
            assert await metrics_report_store.get_run_report(thread) is None
        finally:
            await metrics_report_store.delete_by_thread(thread)
    run(case())


# ---- org_settings --------------------------------------------------------------------------------------------

async def _restore_org(before: org_settings.OrgSettings | None) -> None:
    """Puts back what can be put back of the org row read before a case: provider, credential name, design
    and last validation result. A row that did not exist stays (there is no delete)."""
    if before is None:
        return
    await org_settings.set_org_settings(before.provider, before.credential_secret_name, before.updated_by or BY)
    await org_settings.set_design_md(before.design_md, before.updated_by or BY, fallback_provider=before.provider)
    if before.last_validation_ok is not None:
        await org_settings.record_validation_result(before.last_validation_ok)


@pytest.mark.filterwarnings(UTCNOW_WARNING)
def test_org_settings_round_trip(run):
    """set_org_settings -> get_org_settings; record_validation_result stores a naive datetime (E8); set_design_md
    round-trips text holding a NUL, compared with NULs removed (Task 6 strips them)."""
    design = "# Design\x00 tokens"

    async def case():
        """Write each field, read it back, restore the row."""
        before = await org_settings.get_org_settings()
        try:
            await org_settings.set_org_settings("claude", "contract-credential", BY)
            got = await org_settings.get_org_settings()
            assert (got.provider, got.credential_secret_name, got.updated_by) == ("claude", "contract-credential", BY)
            assert got.updated_at.tzinfo is None, got

            await org_settings.record_validation_result(True)
            got = await org_settings.get_org_settings()
            assert got.last_validation_ok is True and got.last_validated_at.tzinfo is None, got
            age = datetime.utcnow() - got.last_validated_at
            assert isinstance(age, timedelta) and abs(age) < CLOCK_SKEW, age

            await org_settings.set_design_md(design, BY, fallback_provider="claude")
            got = await org_settings.get_org_settings()
            assert got.design_md.replace("\x00", "") == design.replace("\x00", ""), got.design_md
        finally:
            await _restore_org(before)
    run(case())


# ---- runtime_settings ----------------------------------------------------------------------------------------

async def _overrides_like(key: str) -> dict[str, dict[str, Any]]:
    """The stored overrides (list_overrides reads the table) whose key is `key` in any case."""
    return {k: v for k, v in (await runtime_settings.list_overrides()).items() if k.lower() == key.lower()}


def test_runtime_settings_override(run):
    """set_value twice keeps one override, the second; pin_for_session loads it for get_raw, which looks the key up
    exactly (R4: another spelling reads None); delete_value removes it."""
    key = f"CONTRACT_TEST_{uuid.uuid4().hex[:8].upper()}"

    async def case():
        """Set, set again, pin, delete."""
        try:
            await runtime_settings.set_value(key, "1", "alice")
            await runtime_settings.set_value(key, "2", "bob")
            overrides = await _overrides_like(key)
            assert list(overrides) == [key] and overrides[key]["value"] == "2" and overrides[key]["updated_by"] == "bob"
            assert datetime.fromisoformat(overrides[key]["updated_at"]).tzinfo is None, overrides
            await runtime_settings.pin_for_session()
            assert runtime_settings.get_raw(key) == "2" and runtime_settings.get_raw(key.lower()) is None

            await runtime_settings.delete_value(key, "carol")
            assert await _overrides_like(key) == {}
            await runtime_settings.pin_for_session()
            assert runtime_settings.get_raw(key) is None
        finally:
            await runtime_settings.delete_value(key, BY)
    run(case())


def test_runtime_setting_keys_ignore_case(run):
    """E1 through the table: set_value with one key in two cases, then delete_value in a third, all reach one row,
    which keeps the first spelling (R4) and the latest value."""
    key = f"Contract_Test_{uuid.uuid4().hex[:8]}"

    async def case():
        """Set, set in lower case, delete in upper case."""
        try:
            await runtime_settings.set_value(key, "1", "alice")
            await runtime_settings.set_value(key.lower(), "2", "bob")
            overrides = await _overrides_like(key)
            assert list(overrides) == [key], overrides
            assert (overrides[key]["value"], overrides[key]["updated_by"]) == ("2", "bob"), overrides
            await runtime_settings.delete_value(key.upper(), "carol")
            assert await _overrides_like(key) == {}
        finally:
            await runtime_settings.delete_value(key, BY)
    run(case())


# ---- seats ---------------------------------------------------------------------------------------------------

def test_seats_count_a_user_once_a_month(run):
    """record_use twice for one user in one month counts once in monthly_counts. (No delete: the row stays.)"""
    user = f"contract-{uuid.uuid4().hex[:12]}"

    async def case():
        """Two uses, one seat."""
        used = await seats.used_this_month()
        await seats.record_use(user)
        await seats.record_use(user)
        assert await seats.used_this_month() == used + 1
        assert {"month": seats.current_month(), "seats_used": used + 1} in await seats.monthly_counts()
    run(case())


# ---- secret_store, config_secrets ----------------------------------------------------------------------------

def test_secret_store_put_get_delete(run):
    """put -> get -> delete; saved_at is naive (E8)."""
    scope, name = "contract-test", str(uuid.uuid4())

    async def case():
        """One secret's life."""
        try:
            assert await secret_store.get(scope, name) is None
            await secret_store.put(scope, name, SEALED_VALUE, set_by=BY)
            assert await secret_store.get(scope, name) == SEALED_VALUE
            assert (await secret_store.saved_at(scope, name)).tzinfo is None
            await secret_store.delete(scope, name)
            assert await secret_store.get(scope, name) is None and await secret_store.saved_at(scope, name) is None
        finally:
            await secret_store.delete(scope, name)
    run(case())


def test_provenance_key_is_generated_once(run):
    """provenance_key generates the key on first use and returns the same newest row after; the keyring holds it
    under its kid. (No delete: the key stays, as in a deployment.)"""
    async def case():
        """Two calls, one keyring."""
        kid, key = await secret_store.provenance_key()
        assert await secret_store.provenance_key() == (kid, key)
        assert (await secret_store.provenance_keyring())[kid] == key
    run(case())


def test_provenance_key_concurrent_first_use(run):
    """Concurrent first uses on an empty dbo.provenance_keys all complete (no deadlock) and each returns a key the
    keyring holds (two may each insert one: both stay valid). Acts on the whole table: secret_store has no delete,
    so the case empties dbo.provenance_keys with SQL and puts its rows back after."""

    async def case():
        """PROVENANCE_TRIALS times: an empty table, then CONCURRENT_CALLS first uses at once."""
        for _ in range(PROVENANCE_TRIALS):
            await pool.execute("DELETE FROM dbo.provenance_keys")
            keys = await asyncio.gather(*(secret_store.provenance_key() for _ in range(CONCURRENT_CALLS)))
            keyring = await secret_store.provenance_keyring()
            assert all(keyring.get(kid) == key for kid, key in keys), (keys, keyring)

    async def restore(rows: list[dict[str, Any]]) -> None:
        """The saved rows back, the case's keys gone."""
        async with pool.acquire() as tx:
            await tx.execute("DELETE FROM dbo.provenance_keys")
            for row in rows:
                await tx.execute("INSERT INTO dbo.provenance_keys (kid, mac_key, created_at) VALUES (%s, %s, %s)",
                                 row["kid"], bytes(row["mac_key"]), row["created_at"])

    saved = run(pool.fetch_all("SELECT kid, mac_key, created_at FROM dbo.provenance_keys"))
    try:
        run(case())
    finally:
        run(restore(saved))


def test_config_secret_names_ignore_case(run):
    """set_secret("Acme", "Repo-x...") is listed by secret_names_set("acme", "repo-x...") (E1) and opens under
    any case; secret_set_times' values are naive (R4: as text, str(datetime), not datetimes). A re-set under
    another env-name case reaches the same row and stores that spelling, the one its value is sealed under."""
    repo = f"Repo-x-{uuid.uuid4().hex[:8]}"

    async def case():
        """Set in one case, read in others, re-set in another env-name case, clear."""
        try:
            await config_secrets.set_secret("Acme", repo, "API_TOKEN", SEALED_VALUE, set_by=BY)
            assert await config_secrets.secret_names_set("acme", repo.lower()) == {"API_TOKEN"}
            times = await config_secrets.secret_set_times("acme", repo.lower())
            assert set(times) == {"API_TOKEN"} and isinstance(times["API_TOKEN"], str), times
            assert datetime.fromisoformat(times["API_TOKEN"]).tzinfo is None, times
            loaded = await config_secrets.load_secrets("ACME", repo.upper(), thread_id=str(uuid.uuid4()))
            assert loaded == {"API_TOKEN": SEALED_VALUE}, loaded
            await config_secrets.set_secret("acme", repo, "api_token", SEALED_VALUE + "-2", set_by=BY)
            loaded = await config_secrets.load_secrets("acme", repo, thread_id=str(uuid.uuid4()))
            assert loaded == {"api_token": SEALED_VALUE + "-2"}, loaded
            await config_secrets.clear_secret("acme", repo.lower(), "API_TOKEN", set_by=BY)
            assert await config_secrets.secret_names_set("Acme", repo) == set()
        finally:
            await config_secrets.clear_secret("Acme", repo, "API_TOKEN", set_by=BY)
    run(case())


# ---- repo_auth_settings --------------------------------------------------------------------------------------

def test_repo_auth_settings_and_roles_ignore_case(run):
    """set_settings / get_settings and set_roles / get_roles reach one row whatever the owner/repo case (E1)."""
    repo = _repo()
    settings = {"auth_mode": "anonymous_list", "anonymous_routes": ["/public"]}
    roles = [{"value": "admin", "display_name": "Admin", "description": "runs the shop"}]

    async def case():
        """Write in one case, read and overwrite in others."""
        await repo_auth_settings.set_settings("Acme", repo.upper(), settings, BY)
        assert await repo_auth_settings.get_settings("acme", repo) == repo_auth_settings.normalize(settings)
        await repo_auth_settings.set_settings("acme", repo, {"auth_mode": "required"}, BY)
        assert await repo_auth_settings.get_settings("ACME", repo.upper()) == {"auth_mode": "required",
                                                                              "anonymous_routes": []}
        await repo_auth_settings.set_roles("Acme", repo.upper(), roles)
        assert await repo_auth_settings.get_roles("acme", repo) == repo_auth_settings.normalize_roles(roles)
    run(case())


def test_detected_auth_compare_and_swap_has_one_winner(run):
    """E9: two processes call set_detected_auth with the same expected seq at the same moment, CAS_TRIALS times
    (the first detection with expected None, then each next seq): exactly one writes every time, and the stored
    detection is the winner's. Processes, not threads: the store's pool is per process and bound to one event
    loop. Each worker opens its pool first; one message to each releases them together."""
    repo = _repo()
    workers = {name: _start(_cas_worker, repo, name) for name in "ab"}
    try:
        for name, (worker, channel) in workers.items():
            assert channel.recv() == "ready", (name, worker.exitcode)
        for seq in range(1, CAS_TRIALS + 1):
            for _worker, channel in workers.values():
                channel.send([seq, seq - 1 or None])
            wrote = {name: channel.recv() for name, (_worker, channel) in workers.items()}
            assert sorted(wrote.values()) == [False, True], (seq, wrote)
            winner = next(name for name, ok in wrote.items() if ok)
            assert run(repo_auth_settings.get_detected_auth("acme", repo)) == {"seq": seq, "writer": winner}
    finally:
        for worker, _channel in workers.values():
            _kill(worker)


def test_detected_auth_on_a_row_without_a_detection(run):
    """E2/E9: set_detected_auth's update, then insert-if-absent, in one transaction. A repo row with no detection
    (set_settings made it) takes the first one through the update; a record without a seq compares as none, so
    the next first write replaces it; a later first write changes nothing; the row's settings stay."""
    repo = _repo()

    async def case():
        """Settings first, then three first writes."""
        await repo_auth_settings.set_settings("acme", repo, {"auth_mode": "none"}, BY)
        assert await repo_auth_settings.set_detected_auth("acme", repo, {"status": "unknown"}, expected_seq=None)
        assert await repo_auth_settings.set_detected_auth("acme", repo, {"seq": 1, "writer": "a"}, expected_seq=None)
        assert not await repo_auth_settings.set_detected_auth("acme", repo, {"seq": 1, "writer": "b"}, expected_seq=None)
        assert await repo_auth_settings.get_detected_auth("acme", repo) == {"seq": 1, "writer": "a"}
        assert await repo_auth_settings.get_settings("acme", repo) == {"auth_mode": "none", "anonymous_routes": []}
    run(case())


def test_posture_decision_with_a_stale_seq_writes_nothing(run):
    """set_posture_decision against a detection seq that is no longer stored returns None and writes nothing;
    against the stored one it writes."""
    repo = _repo()
    decision = {"posture": "enforce", "reason": "contract", "decided_by": "contract-admin",
                "detected_fingerprint": "fp"}

    async def case():
        """Detection 1, then 2; a decision for each."""
        assert await repo_auth_settings.set_detected_auth("acme", repo, {"seq": 1}, expected_seq=None)
        assert await repo_auth_settings.set_detected_auth("acme", repo, {"seq": 2}, expected_seq=1)
        assert await repo_auth_settings.set_posture_decision("acme", repo, detection_seq=1, **decision) is None
        assert await repo_auth_settings.get_posture_decision("acme", repo) is None
        written = await repo_auth_settings.set_posture_decision("acme", repo, detection_seq=2, **decision)
        assert written is not None and await repo_auth_settings.get_posture_decision("acme", repo) == written
    run(case())


def test_auth_history_latest(run):
    """append_history twice; latest_history returns the second row. (Append-only: the rows stay.)"""
    repo = _repo()

    async def case():
        """Two rows in the same second: the later id wins."""
        assert await repo_auth_settings.latest_history("acme", repo) is None
        await repo_auth_settings.append_history("acme", repo, changed_by="contract-admin", section="auth_mode",
                                                before={"auth_mode": "required"}, after={"auth_mode": "none"},
                                                loosening=True)
        await repo_auth_settings.append_history("acme", repo, changed_by="platform", section="roles", before=None,
                                                after=[{"value": "admin"}])
        latest = await repo_auth_settings.latest_history("acme", repo)
        assert {k: latest[k] for k in ("section", "changed_by", "before", "after", "loosening")} == {
            "section": "roles", "changed_by": "platform", "before": None, "after": [{"value": "admin"}],
            "loosening": False}, latest
        assert datetime.fromisoformat(latest["changed_at"]).tzinfo is None, latest
    run(case())


# ---- repo_test_users, repo_test_config, repo_design_settings, repo_scan_policy ------------------------------

def _policy(rule_id: str) -> dict[str, Any]:
    """A valid one-scope scan policy."""
    return {"version": 1, "scopes": [{"tool": "bandit", "rule_id": rule_id, "paths": ["agent"], "reason": "contract"}]}


# name -> (setter(owner, repo, value, updated_by), getter(owner, repo), expected(value), first value, second value)
REPO_SETTINGS: dict[str, tuple[Any, ...]] = {
    "repo_test_users": (
        repo_test_users.set_users, repo_test_users.get_users, repo_test_users.normalize_users,
        [{"name": "Ann", "email": "ann@example.com", "roles": ["admin"]}], [{"name": "Bob", "roles": ["viewer"]}]),
    "repo_test_config": (
        repo_test_config.set_config, repo_test_config.get_config, repo_test_config.normalize_entries,
        [{"key": "FEATURE_FLAG", "value": "on"}], [{"key": "FEATURE_FLAG", "value": "off"}, {"key": "API_TOKEN"}]),
    "repo_design_settings": (
        repo_design_settings.set_design_md, repo_design_settings.get_design_md, str.strip,
        "# Design one\n", "# Design two\n"),
    "repo_scan_policy": (
        repo_scan_policy.set_policy, repo_scan_policy.read_policy,
        lambda policy: repo_scan_policy.normalize_policy(policy)["scopes"], _policy("B603"), _policy("B404")),
}


@pytest.mark.parametrize("name", sorted(REPO_SETTINGS))
def test_repo_setting_upserts_ignore_case(run, name):
    """Set then get with owner/repo case variants (E1); a second set replaces the first. (No delete.)"""
    setter, getter, expected, first, second = REPO_SETTINGS[name]
    repo = _repo()

    async def case():
        """Set, get, set again, get, each in a different case."""
        await setter("Acme", repo.upper(), first, BY)
        assert await getter("acme", repo) == expected(first)
        await setter("acme", repo, second, BY)
        assert await getter("ACME", repo.upper()) == expected(second)
    run(case())


# ---- access_matrix -------------------------------------------------------------------------------------------

def test_access_matrix_rows(run):
    """append_row twice returns increasing ids; recent_rows lists them newest first; baseline is known-empty
    with no rows and, with rows but no push token to ask GitHub, BaselineUnavailable. (Append-only.)"""
    repo = _repo()
    rules = [{"id": "AR-1", "level": "approved", "origin": "app", "method": "GET", "route": "/reports"}]
    key = ["app", "GET", "/reports"]

    async def append(work_branch: str, base: list[int]) -> int:
        """One matrix row on `work_branch` naming `base`."""
        return await access_matrix.append_row(
            "acme", repo, verified_sha=SHA, source_branch="main", work_branch=work_branch, run_id="r1", rules=rules,
            base_row_ids=base, changed_keys=[key], retired_keys=[], acked_keys=[])

    async def baseline() -> Any:
        """The baseline for work branch wb-1, on a thread with no push token."""
        return await access_matrix.baseline(str(uuid.uuid4()), owner="acme", repo=repo, source_branch="main",
                                            work_branch="wb-1")

    async def case():
        """Empty baseline, two rows, listed, baseline needs GitHub."""
        assert await baseline() == {"row_ids": [], "newest_row_id": None, "verified_sha": None, "rules": [],
                                    "change_sets": [], "own_change_sets": []}
        first = await append("wb-1", [])
        second = await append("wb-2", [first])
        assert second > first, (first, second)
        rows = await access_matrix.recent_rows("acme", repo, 10)
        assert [r["id"] for r in rows] == [second, first], rows
        assert (rows[1]["rules"], rows[1]["changed_keys"], rows[0]["base_row_ids"]) == (rules, [key], [first]), rows
        assert datetime.fromisoformat(rows[0]["verified_at"]).tzinfo is None, rows
        assert [r["id"] for r in await access_matrix.recent_rows("acme", repo, 10, work_branch="wb-1")] == [first]
        with pytest.raises(access_matrix.BaselineUnavailable):
            await baseline()
    run(case())


# ---- code_health_cache ---------------------------------------------------------------------------------------

def test_code_health_cache_first_writer_wins(run):
    """put_section twice for one key keeps the FIRST (R4: the module's documented first-writer-wins, not the
    second); get_section reads it. (No delete.)"""
    key = ("acme", _repo(), SHA, "t" * 64, "s" * 64)

    async def case():
        """Miss, two puts, hit."""
        assert await code_health_cache.get_section(*key) is None
        await code_health_cache.put_section(*key, {"score": 1})
        await code_health_cache.put_section(*key, {"score": 2})
        assert await code_health_cache.get_section(*key) == {"score": 1}
    run(case())


# ---- concurrency ---------------------------------------------------------------------------------------------

async def _concurrently(call: Callable[[int], Awaitable[Any]]) -> None:
    """CONCURRENT_CALLS calls at once, none raising: every upsert is dialect.upsert/insert_if_absent (ON
    CONFLICT), so concurrent first writes never fail on the primary key."""
    results = await asyncio.gather(*(call(i) for i in range(CONCURRENT_CALLS)), return_exceptions=True)
    unexpected = [r for r in results if isinstance(r, BaseException)]
    if unexpected:
        raise unexpected[0]


async def _ten_sessions() -> None:
    """create_session: one row."""
    args = _session()
    try:
        await _concurrently(lambda _i: session_store.create_session(**args))
        assert [r["session_id"] for r in await session_store.list_sessions("acme", args["repo"])] == [args["session_id"]]
    finally:
        await session_store.delete_session(args["session_id"])


async def _ten_metrics_reports() -> None:
    """put_run_report: one report."""
    thread = str(uuid.uuid4())
    try:
        await _concurrently(lambda _i: metrics_report_store.put_run_report(
            thread_id=thread, run_id="r1", owner="acme", repo="contract", sha=SHA, report={"n": 1}))
        assert await metrics_report_store.get_run_report(thread, "r1") == {"n": 1}
    finally:
        await metrics_report_store.delete_by_thread(thread)


async def _ten_org_settings() -> None:
    """set_org_settings: the one row."""
    before = await org_settings.get_org_settings()
    try:
        await _concurrently(lambda _i: org_settings.set_org_settings("claude", "contract-credential", BY))
        got = await org_settings.get_org_settings()
        assert (got.provider, got.credential_secret_name) == ("claude", "contract-credential"), got
    finally:
        await _restore_org(before)


async def _ten_runtime_settings() -> None:
    """set_value: one override."""
    key = f"CONTRACT_TEST_{uuid.uuid4().hex[:8].upper()}"
    try:
        await _concurrently(lambda i: runtime_settings.set_value(key, "1", f"writer-{i}"))
        overrides = await _overrides_like(key)
        assert list(overrides) == [key], overrides
    finally:
        await runtime_settings.delete_value(key, BY)


async def _ten_seat_uses() -> None:
    """record_use: one seat (it fails soft, so a lost write shows as a missing seat)."""
    user, used = f"contract-{uuid.uuid4().hex[:12]}", await seats.used_this_month()
    await _concurrently(lambda _i: seats.record_use(user))
    assert await seats.used_this_month() == used + 1


async def _ten_platform_secrets() -> None:
    """secret_store.put: one secret."""
    scope, name = "contract-test", str(uuid.uuid4())
    try:
        await _concurrently(lambda _i: secret_store.put(scope, name, SEALED_VALUE, set_by=BY))
        assert await secret_store.get(scope, name) == SEALED_VALUE
    finally:
        await secret_store.delete(scope, name)


async def _ten_config_secrets() -> None:
    """set_secret: one secret."""
    repo = _repo()
    try:
        await _concurrently(lambda _i: config_secrets.set_secret("acme", repo, "API_TOKEN", SEALED_VALUE, set_by=BY))
        assert await config_secrets.secret_names_set("acme", repo) == {"API_TOKEN"}
    finally:
        await config_secrets.clear_secret("acme", repo, "API_TOKEN", set_by=BY)


async def _ten_auth_settings() -> None:
    """repo_auth_settings.set_settings: one row."""
    repo = _repo()
    await _concurrently(lambda _i: repo_auth_settings.set_settings("acme", repo, {"auth_mode": "none"}, BY))
    assert await repo_auth_settings.get_settings("acme", repo) == {"auth_mode": "none", "anonymous_routes": []}


async def _ten_roles() -> None:
    """repo_auth_settings.set_roles: one row."""
    repo, roles = _repo(), [{"value": "admin", "display_name": "Admin", "description": ""}]
    await _concurrently(lambda _i: repo_auth_settings.set_roles("acme", repo, roles))
    assert await repo_auth_settings.get_roles("acme", repo) == repo_auth_settings.normalize_roles(roles)


async def _ten_health_sections() -> None:
    """code_health_cache.put_section: one row."""
    key = ("acme", _repo(), SHA, "t" * 64, "s" * 64)
    await _concurrently(lambda _i: code_health_cache.put_section(*key, {"score": 1}))
    assert await code_health_cache.get_section(*key) == {"score": 1}


def _ten_repo_setting(name: str) -> Callable[[], Awaitable[None]]:
    """The REPO_SETTINGS setter `name` (a dialect.upsert): one row."""
    setter, getter, expected, value, _second = REPO_SETTINGS[name]

    async def case() -> None:
        """Ten sets of one value, one read."""
        repo = _repo()
        await _concurrently(lambda i: setter("acme", repo, value, f"writer-{i}"))
        assert await getter("acme", repo) == expected(value)
    return case


UPSERTS: dict[str, Callable[[], Awaitable[None]]] = {
    "session_store.create_session": _ten_sessions,
    "metrics_report_store.put_run_report": _ten_metrics_reports,
    "org_settings.set_org_settings": _ten_org_settings,
    "runtime_settings.set_value": _ten_runtime_settings,
    "seats.record_use": _ten_seat_uses,
    "secret_store.put": _ten_platform_secrets,
    "config_secrets.set_secret": _ten_config_secrets,
    "repo_auth_settings.set_settings": _ten_auth_settings,
    "repo_auth_settings.set_roles": _ten_roles,
    "code_health_cache.put_section": _ten_health_sections,
    **{f"{name}.set": _ten_repo_setting(name) for name in REPO_SETTINGS},
}


@pytest.mark.parametrize("name", sorted(UPSERTS))
def test_concurrent_upserts_leave_one_row(run, name):
    """CONCURRENT_CALLS concurrent calls of one upsert on one key raise nothing and leave one row."""
    run(UPSERTS[name]())


# ---- rekey's one transaction (E2) and the running lock (E3) --------------------------------------------------

def test_rekey_rolls_back_every_row_when_one_cannot_open(run, capsys, monkeypatch):
    """E2: rekey re-seals every row in one transaction. A platform secret sealed under a third key aborts it after
    every repo config secret (read first) was re-sealed, and the abort rolls them back: the config secret still
    opens under the old key."""
    repo, scope, name = _repo(), "contract-test", str(uuid.uuid4())

    async def seed():
        """A config secret under key 1 and a platform secret under key 3."""
        await config_secrets.set_secret("acme", repo, "API_TOKEN", SEALED_VALUE, set_by=BY)
        monkeypatch.setenv("AIDW_CONFIG_SECRET_KEY", _key(3))
        await secret_store.put(scope, name, "stray-value", set_by=BY)
        monkeypatch.setenv("AIDW_CONFIG_SECRET_KEY", _key(1))

    try:
        run(seed())
        assert config_secrets.rekey(_key(1), _key(2)) == 2
        assert "a row of dbo.platform_secrets is sealed under neither key" in capsys.readouterr().err
        loaded = run(config_secrets.load_secrets("acme", repo, thread_id=str(uuid.uuid4())))
        assert loaded == {"API_TOKEN": SEALED_VALUE}, "the re-seal before the abort was rolled back"
    finally:
        run(secret_store.delete(scope, name))
        run(config_secrets.clear_secret("acme", repo, "API_TOKEN", set_by=BY))


def _hold_running_lock() -> BaseProcess:
    """A worker process holding the agents' running lock (it said so)."""
    holder, channel = _start(_running_lock_holder)
    try:
        held = channel.recv() == "held"
    except EOFError:  # it died first; its traceback is on stderr
        held = False
    if not held:
        _kill(holder)
        pytest.fail(f"the lock holder never took the lock (exit code {holder.exitcode})")
    return holder


def test_running_lock_is_shared_and_blocks_rekey(run, capsys):
    """E3 (spec section 7): two processes hold the agents' running lock at once (Shared). rekey is refused while
    both hold it and while one still does (R4: it returns 2 and says so on stderr; it does not raise), and changes
    nothing; once both are killed, rekey takes the lock and runs. Throwaway keys 1 -> 2, then back, also when a
    step fails, so the database is never left sealed under key 2."""
    old, new = _key(1), _key(2)
    sealed = old  # the key the database's secrets are sealed under now
    scope, name = "contract-test", str(uuid.uuid4())

    def rekey(to: str) -> int:
        """config_secrets.rekey from the current key to `to`."""
        nonlocal sealed
        status = config_secrets.rekey(sealed, to)
        if status == 0:
            sealed = to
        return status

    def rekey_when_free(to: str) -> int:
        """rekey, retried while a killed holder's lock lingers (at most LOCK_RELEASE_SECONDS)."""
        deadline = time.monotonic() + LOCK_RELEASE_SECONDS
        while (status := rekey(to)) == 2 and time.monotonic() < deadline:
            time.sleep(0.5)
        return status

    def refused() -> None:
        """A rekey now is refused and changes nothing."""
        assert rekey(new) == 2
        assert "an agent or run_headless process is running" in capsys.readouterr().err
        assert run(secret_store.get(scope, name)) == SEALED_VALUE, "a refused rekey changes nothing"

    run(secret_store.put(scope, name, SEALED_VALUE, set_by=BY))
    holders: list[BaseProcess] = []
    try:
        holders.append(_hold_running_lock())
        holders.append(_hold_running_lock())  # Shared: it takes the lock beside the first
        refused()
        _kill(holders.pop())
        refused()  # the first still holds it
        _kill(holders.pop())
        assert rekey_when_free(new) == 0, capsys.readouterr().err
        assert rekey(old) == 0, capsys.readouterr().err
        assert run(secret_store.get(scope, name)) == SEALED_VALUE
    finally:
        for holder in holders:
            _kill(holder)
        try:
            if sealed != old:
                assert rekey_when_free(old) == 0, "the database is left sealed under throwaway key 2"
        finally:
            run(secret_store.delete(scope, name))


# ---- deploy_drain --------------------------------------------------------------------------------------------

def test_deploy_drain_returns_promptly(run):
    """drain, with no agent running, returns within DRAIN_SECONDS and fails an orphaned in-progress session with
    the interrupted-by-deploy reason."""
    args = _session()
    sid = args["session_id"]

    async def case():
        """One orphaned session, one drain."""
        try:
            await session_store.create_session(**args)
            marked = await asyncio.wait_for(deploy_drain.drain(), DRAIN_SECONDS)
            assert sid in marked, marked
            row = await session_store.get_session(sid)
            assert (row["status"], row["failure_type"], row["failure_message"]) == (
                "failed", "interrupted_by_deploy", deploy_drain.INTERRUPTED_BY_DEPLOY_MESSAGE), row
        finally:
            await session_store.delete_session(sid)
    run(case())


# ---- checkpoint ----------------------------------------------------------------------------------------------

# The blobs of a thread that no checkpoint of it references (the prune deletes them).
UNREFERENCED_BLOBS = """
SELECT COUNT(*) FROM checkpoint_blobs b WHERE b.thread_id = %s AND NOT EXISTS (
    SELECT 1 FROM checkpoints c WHERE c.thread_id = b.thread_id AND c.checkpoint_ns = b.checkpoint_ns
    AND c.checkpoint -> 'channel_versions' ->> b.channel = b.version)
"""


class _GateState(TypedDict, total=False):
    topic: str
    notes: Annotated[list[str], operator.add]
    answer: str


def _gated_graph() -> Any:
    """START -> draft -> gate, where gate interrupts as a human gate does. One run saves three checkpoints (the
    input, then after each of the two steps) and leaves the interrupt as a pending write on the latest. `notes`, a
    list, is saved as a blob per version."""
    def draft(state: _GateState) -> _GateState:
        return {"notes": [f"draft of {state['topic']}"]}

    def gate(state: _GateState) -> _GateState:
        return {"answer": interrupt("approve?"), "notes": ["gated"]}
    return (StateGraph(_GateState).add_node(draft).add_node(gate)
            .add_edge(START, "draft").add_edge("draft", "gate").add_edge("gate", END).compile())


def _thread(thread_id: str) -> dict[str, Any]:
    """A graph config for `thread_id`."""
    return {"configurable": {"thread_id": thread_id}}


@pytest.mark.parametrize("keep", [1, 2])
def test_checkpoint_prune_keeps_the_latest_with_its_interrupt(run, keep):
    """prune(keep) deletes all but a thread's newest `keep` checkpoints and returns how many it deleted. The latest
    keeps its pending write (the open gate's interrupt) and every channel value (E4), the blobs only deleted
    checkpoints used go, and the gate still resumes."""
    graph, thread = _gated_graph(), str(uuid.uuid4())
    count_blobs = "SELECT COUNT(*) FROM checkpoint_blobs WHERE thread_id = %s"

    async def case():
        """One gated run, one prune, one resume."""
        await checkpoint.attach_checkpointer(graph)
        try:
            await checkpoint.prune(keep)  # what earlier runs left, out of the count below
            await graph.ainvoke({"topic": "x", "notes": ["asked"]}, _thread(thread))
            saver = graph.checkpointer
            history = [t.checkpoint["id"] async for t in saver.alist(_thread(thread))]
            latest, blobs = await saver.aget_tuple(_thread(thread)), await pool.fetch_val(count_blobs, thread)
            assert len(history) == 3 and latest.checkpoint["id"] == history[0], history
            assert [w[1] for w in latest.pending_writes] == ["__interrupt__"], latest.pending_writes
            assert await checkpoint.prune(keep) == 3 - keep
            assert [t.checkpoint["id"] async for t in saver.alist(_thread(thread))] == history[:keep]
            after = await saver.aget_tuple(_thread(thread))
            assert after.checkpoint == latest.checkpoint and after.pending_writes == latest.pending_writes
            assert await pool.fetch_val(UNREFERENCED_BLOBS, thread) == 0
            assert await pool.fetch_val(count_blobs, thread) < blobs
            assert await graph.ainvoke(Command(resume="yes"), _thread(thread)) == {
                "topic": "x", "notes": ["asked", "draft of x", "gated"], "answer": "yes"}
        finally:
            await checkpoint.delete_thread_checkpoints(thread)
            await checkpoint.close_checkpointer()
    run(case())


def test_checkpoint_orphans_are_threads_without_a_session(run):
    """delete_orphans() deletes the checkpoints of a thread with no dbo.sessions row and keeps a session's (E15),
    whatever the case of its thread id (a uuid reads back lowercase; `run_headless --thread` once took it verbatim)."""
    graph, orphan, args, upper_args = _gated_graph(), str(uuid.uuid4()), _session(), _session()
    kept, upper = args["session_id"], upper_args["session_id"].upper()

    async def case():
        """Three gated runs, two of them a session's; one sweep."""
        await checkpoint.attach_checkpointer(graph)
        try:
            await checkpoint.delete_orphans()  # what earlier runs left, out of the count below
            await session_store.create_session(**args)
            await session_store.create_session(**upper_args)
            for thread in (orphan, kept, upper):
                await graph.ainvoke({"topic": thread, "notes": []}, _thread(thread))
            assert await checkpoint.delete_orphans() == 1
            assert await graph.checkpointer.aget_tuple(_thread(orphan)) is None
            assert (await graph.checkpointer.aget_tuple(_thread(kept))).pending_writes
            assert (await graph.checkpointer.aget_tuple(_thread(upper))).pending_writes
        finally:
            for thread in (orphan, kept, upper):
                await checkpoint.delete_thread_checkpoints(thread)
            await session_store.delete_session(kept)
            await session_store.delete_session(upper_args["session_id"])
            await checkpoint.close_checkpointer()
    run(case())


def test_checkpoint_keeps_a_nul_in_a_string_channel(run):
    """A str channel value with a NUL in it (command, test or model output), which jsonb refuses inline, saves and
    reads back exactly, in every later checkpoint too and after a prune, and the gate still resumes. The config's
    metadata strings lose their NULs (upstream strips them)."""
    graph, thread = _gated_graph(), str(uuid.uuid4())

    async def case():
        """One gated run with NULs in its input, one read, one resume."""
        await checkpoint.attach_checkpointer(graph)
        try:
            await graph.ainvoke({"topic": "out\x00put", "notes": ["x\x00y"]}, {**_thread(thread), "metadata": {"note": "a\x00b"}})
            await checkpoint.prune(1)  # the input checkpoint saved `topic`'s blob; the latest still reads it
            latest = await graph.checkpointer.aget_tuple(_thread(thread))
            assert latest.checkpoint["channel_values"]["topic"] == "out\x00put", latest.checkpoint["channel_values"]
            assert latest.checkpoint["channel_values"]["notes"] == ["x\x00y", "draft of out\x00put"]
            assert latest.metadata["note"] == "ab", latest.metadata
            assert (await graph.ainvoke(Command(resume="y\x00es"), _thread(thread))) == {
                "topic": "out\x00put", "notes": ["x\x00y", "draft of out\x00put", "gated"], "answer": "y\x00es"}
        finally:
            await checkpoint.delete_thread_checkpoints(thread)
            await checkpoint.close_checkpointer()
    run(case())


@pytest.mark.parametrize("variable", ["AIDW_DB_PASSWORD", "AIDW_DB_NAME"])
def test_checkpoint_attach_fails_loud(run, monkeypatch, variable):
    """attach_checkpointer raises when the database refuses the agent's login (a wrong password; a database that does
    not exist, which a server that trusts the connection refuses too, as the postgres image trusts its own
    localhost), and leaves the graph's own saver in place: no fallback to the in-memory saver."""
    graph = SimpleNamespace(checkpointer="the graph's boot saver")
    monkeypatch.setenv(variable, f"wrong_{uuid.uuid4().hex}")
    try:
        with pytest.raises(pool.Error):
            run(checkpoint.attach_checkpointer(graph))
    finally:
        run(checkpoint.close_checkpointer())  # a saver attached anyway must not leak into the next case
    assert graph.checkpointer == "the graph's boot saver"


@pytest.mark.parametrize("tables, refusal", [
    ("behind", "db_bootstrap --apply"), ("missing", "db_bootstrap --apply"), ("ahead", "a newer saver")])
def test_checkpoint_attach_refuses_tables_not_at_the_saver(run, monkeypatch, tables, refusal):
    """Tables behind the saver's migrations (an update deployed without `db_bootstrap --apply`) or missing (here:
    the migrations table under another name) are not attached, and the refusal says to run the bootstrap: the agent
    never runs setup() itself. Tables ahead of it (a rolled-back update) are refused as a newer saver's."""
    migrations = checkpoint._Saver.MIGRATIONS
    if tables == "behind":
        monkeypatch.setattr(checkpoint._Saver, "MIGRATIONS", [*migrations, "SELECT 1"])
    elif tables == "ahead":
        monkeypatch.setattr(checkpoint._Saver, "MIGRATIONS", migrations[:-1])
    else:
        monkeypatch.setattr(checkpoint, "_MIGRATED", "SELECT MAX(v) AS v FROM checkpoint_migrations_absent")
    graph = SimpleNamespace(checkpointer="the graph's boot saver")
    try:
        with pytest.raises(RuntimeError, match=refusal):
            run(checkpoint.attach_checkpointer(graph))
    finally:
        run(checkpoint.close_checkpointer())
    assert graph.checkpointer == "the graph's boot saver"


def test_checkpoint_saver_settles_a_cancelled_call(run):
    """A saver call cancelled mid-statement runs to its end in the saver's own thread before the cancellation goes
    on, so its connection goes back idle: every pooled connection is free and none is in a transaction."""
    graph = SimpleNamespace(checkpointer=None)

    async def case() -> tuple[float, dict[str, int], list[str]]:
        """Attach, cancel a one-second statement after a fifth of it, look at the pool, close."""
        await checkpoint.attach_checkpointer(graph)
        saver = graph.checkpointer
        try:
            task = asyncio.ensure_future(saver.sync(lambda: saver.fetch_all("SELECT pg_sleep(1)")))
            await asyncio.sleep(0.2)
            started = time.monotonic()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            waited, stats = time.monotonic() - started, saver.connections.get_stats()
            held = [saver.connections.getconn(timeout=1) for _ in range(stats["pool_size"])]
            statuses = [connection.info.transaction_status.name for connection in held]
            for connection in held:
                saver.connections.putconn(connection)
        finally:
            await checkpoint.close_checkpointer()
        return waited, stats, statuses
    waited, stats, statuses = run(case())
    assert waited > 0.5, "the cancellation waited for the statement's end"
    assert stats["pool_available"] == stats["pool_size"] and not stats.get("requests_waiting"), stats
    assert statuses == ["IDLE"] * stats["pool_size"], statuses


class _NoDefaultExecutor(ThreadPoolExecutor):
    """An event loop's default executor that refuses every call."""

    def submit(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a saver call ran in the event loop's default executor")


def test_checkpoint_saver_never_uses_the_default_executor():
    """Attach, a put, a read, a delete and close on a loop whose default executor refuses every call: the saver runs
    everything in its own threads (db/pool.py saw the default executor deadlock when blocked statements filled it)."""
    thread = str(uuid.uuid4())

    async def case() -> Any:
        """The round trip, its own loop."""
        asyncio.get_running_loop().set_default_executor(_NoDefaultExecutor())
        graph = SimpleNamespace(checkpointer=None)
        await checkpoint.attach_checkpointer(graph)
        saver = graph.checkpointer
        try:
            saved = empty_checkpoint()
            saved["channel_values"], saved["channel_versions"] = {"topic": "x"}, {"topic": saver.get_next_version(None, None)}
            config = await saver.aput({"configurable": {"thread_id": thread, "checkpoint_ns": ""}}, saved,
                                      {"source": "input", "step": -1, "parents": {}}, saved["channel_versions"])
            read = await saver.aget_tuple(config)
            await saver.adelete_thread(thread)
            return read, await saver.aget_tuple(config)
        finally:
            await checkpoint.close_checkpointer()
    read, gone = asyncio.run(case())
    assert read.checkpoint["channel_values"] == {"topic": "x"} and gone is None, read


def test_checkpoint_saver_runs_on_the_default_event_loop(run):
    """A gated run, a list, a read and a delete through the saver on asyncio's default loop. On Windows that is a
    ProactorEventLoop (the agent's asyncio subprocesses need it), which psycopg's async mode refuses; the saver runs
    psycopg's sync driver in its own threads, so it works there too."""
    graph, thread = _gated_graph(), str(uuid.uuid4())

    async def case() -> tuple[str, int, Any, Any]:
        """Attach, run, read, delete, close."""
        await checkpoint.attach_checkpointer(graph)
        try:
            await asyncio.wait_for(graph.ainvoke({"topic": "loop", "notes": []}, _thread(thread)), 20)
            listed = [t async for t in graph.checkpointer.alist(_thread(thread))]
            latest = await graph.checkpointer.aget_tuple(_thread(thread))
            await checkpoint.delete_thread_checkpoints(thread)
            gone = await graph.checkpointer.aget_tuple(_thread(thread))
        finally:
            await checkpoint.close_checkpointer()
        return type(asyncio.get_running_loop()).__name__, len(listed), latest, gone
    loop, listed, latest, gone = run(case())
    if sys.platform == "win32":
        assert loop == "ProactorEventLoop", loop
    assert listed == 3 and latest.checkpoint["channel_values"]["notes"] == ["draft of loop"] and gone is None


PREDATES_UPGRADE = ("This session predates the database upgrade; its run details weren't kept. Its results are in the"
                    " repository and its pull request.")


def test_checkpoint_state_notice_for_a_session_from_before_the_upgrade(run, monkeypatch):
    """GET /sessions/{id}/checkpoint-state (the workflow page's hydration read): a session that ran (its row has a
    run_id) but has no checkpoint, as every session from before the database upgrade (their checkpoints were not
    moved), answers no state and the server's info notice; one with a checkpoint answers its state and no notice, and
    so does one that never ran."""
    import httpx
    from fastapi import FastAPI

    from src import sessions_api

    monkeypatch.setenv("AIDW_AGENT_SHARED_SECRET", "contract-secret")
    app = FastAPI()
    app.include_router(sessions_api.router)
    ran, fresh, saved = _session(), _session(), _session()

    async def case() -> list[Any]:
        """Three sessions (ran, never ran, ran with a checkpoint), one read each."""
        await checkpoint.attach_checkpointer(sessions_api.graph)
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://agent",
                                   headers={"x-aidw-secret": "contract-secret"})
        try:
            for args in (ran, fresh, saved):
                await session_store.create_session(**args)
            for args in (ran, saved):
                await session_store.touch_run(args["session_id"], run_id="r1", title="Contract case")
            saver, saved_checkpoint = sessions_api.graph.checkpointer, empty_checkpoint()
            saved_checkpoint["channel_values"] = {"run_id": "r1"}
            saved_checkpoint["channel_versions"] = {"run_id": saver.get_next_version(None, None)}
            await saver.aput({"configurable": {"thread_id": saved["session_id"], "checkpoint_ns": ""}}, saved_checkpoint,
                             {"source": "input", "step": -1, "parents": {}}, saved_checkpoint["channel_versions"])
            return [(await client.get(f"/sessions/{args['session_id']}/checkpoint-state")).json()
                    for args in (ran, fresh, saved)]
        finally:
            await client.aclose()
            for args in (ran, fresh, saved):
                await checkpoint.delete_thread_checkpoints(args["session_id"])
                await session_store.delete_session(args["session_id"])
            await checkpoint.close_checkpointer()
    ran_body, fresh_body, saved_body = run(case())
    assert ran_body == {"notice": {"tone": "info", "text": PREDATES_UPGRADE}}, ran_body
    assert fresh_body == {"notice": None}, fresh_body
    assert saved_body == {"run_id": "r1", "notice": None}, saved_body
