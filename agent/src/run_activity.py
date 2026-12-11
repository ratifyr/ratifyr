"""Process-local, in-memory, reference-counted "is a run actually executing right now" signal,
plus the cross-process heartbeat files every process working a session beats (ownership: one
owner per sandbox).

Mirrors sandbox/registry.py's module-level-dict pattern (SPECIFICATION.md Decision 4: small
internal tool, don't over-engineer). Refcounted, not boolean: an overlapping reattach/duplicate
run on the same session id must not have one finishing clear the other's active flag.

# ponytail: process-local refcount, single-instance only -- needs a shared store (Redis/DB row)
if this ever runs multi-worker; not needed today (main.py's _serve runs one uvicorn worker), same
caveat registry.py and checkpoint.py's AsyncSqliteSaver already carry.

run_headless.py drives the identical graph.py code in a wholly separate OS process, so the
in-memory _counts dict above is invisible to it -- incr()/decr() from that process would just
update a dict nobody else ever reads. Every process working a session therefore also beats a
heartbeat FILE of its own (_HEARTBEAT_DIR/<session>.<start_ns>.<pid>.beat, heartbeat()), touched
periodically: run_headless.py for its whole run, main.py's _drive_graph for each graph run,
sessions_api's tech-stack recheck, and repo_scan's background tasks that can outlive a run.
Ownership (one owner per sandbox) is seniority: the process whose fresh beat STARTED first (then
the lower pid) owns the session, and driven_elsewhere() -- a senior fresh beat of another process
-- is what refuses a second driver (main.py, run_headless.py), agent work (agent_sweep) and
container kills (sandbox/) everywhere else. Two beats that start in the same instant settle it the
same way: the senior proceeds, the junior refuses. The start lives in the file's NAME (an mtime is
re-touched every beat). A daemon thread does the touching, so ownership tracks the process, not its
event loop: a loop frozen past the staleness window keeps it.

Liveness is the touch, shortened by a pid check (F1): a fresh foreign beat whose pid is no longer
alive (run_lock._pid_alive, cached for a beat interval) counts as gone at once, so a dead server's
or run's threads are free in seconds, not after 25 s. PID reuse can only make a dead owner read
alive, and then the 25 s staleness still ends it: the pid check only ever shortens a beat, never
extends it. That is why it is not a PID-only check -- a killed process never runs its cleanup, and
a later-reused PID would then read as "still active" forever, permanently hiding a real crash. The
periodic touch that goes stale after a few missed beats has no such failure mode.

Also owns the per-thread background graph task registry and its event-subscriber fan-out (the SSE
disconnect fix): main.py's _ReattachStateAgent.run() no longer drives graph.astream_events()
inside the HTTP request coroutine -- it spawns a detached asyncio.Task (_drive_graph) tracked here,
and each attached browser tab's HTTP generator is just a subscriber reading that task's published
events off its own bounded queue. A tab disconnecting only drops its queue; the task keeps running.
Colocated here rather than in main.py so sessions_api.py (terminate_session's Stop button) can
reach cancel_run() without importing main.py (circular), and so this module's existing _demo()
self-check convention covers the new logic too instead of main.py needing its own.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import threading
import time
from unittest.mock import patch
from pathlib import Path
from typing import Any, AsyncIterator, Callable

from ag_ui.core import EventType

from . import config, run_lock

logger = logging.getLogger(__name__)

_counts: dict[str, int] = {}

# Live background graph tasks (main.py's _drive_graph) keyed by thread_id. Also replaces the old
# per-thread asyncio.Lock this module used to expose (get_lock, removed): with only one task ever
# driving a given thread's graph, "is there already a registered task" is itself the serialization
# -- a second concurrent request just becomes a subscriber (see subscribe() below) instead of
# racing a second astream_events call, so a separate lock has nothing left to guard.
_tasks: dict[str, "asyncio.Task[None]"] = {}

# Subscribers (one bounded asyncio.Queue per attached HTTP request) fed by _tasks' published
# events. A dedicated sentinel object (not None -- a real event could plausibly be falsy-ish)
# signals "this thread's background task has ended, stop yielding."
DONE: object = object()

_subscribers: dict[str, list["asyncio.Queue[Any]"]] = {}

# Sessions THIS process beats via heartbeat(): [holders, (stop event, touch thread), the file, its
# seniority (start_ns, pid)]. A nested beat keeps the file -- and its seniority -- until the last
# holder exits; the touch thread may swap the file and seniority for junior ones (_beat).
_beating: dict[str, list[Any]] = {}

_HEARTBEAT_DIR = Path(__file__).resolve().parents[1] / "data" / "run_active"
_BEAT_INTERVAL = 8  # seconds between touches
# A session id names a file in _HEARTBEAT_DIR and a glob there, so only these characters ever reach
# either (CodeQL py/path-injection): no separator, no `..`, no glob syntax, no `.` (the name's own
# field separator). Session and thread ids are UUIDs.
_MARKER_KEY_RE = re.compile(r"[a-z0-9_-]{1,128}")
_STALE_AFTER = 25  # seconds -- ~3 missed beats of margin before a marker reads as dead

# F1: pids a foreign beat names that were last seen alive -> when (monotonic), reused for one beat
# interval, so a non-owner's reads during a live foreign run don't spawn `tasklist` per exec. Only
# "alive" is cached (M1): a dead answer already removed its beat, and a cached "dead" would remove
# the live beat of a process that reused the pid within the interval.
# ponytail: never pruned -- one number per live foreign pid this process ever saw.
_PID_ALIVE: dict[int, float] = {}


class SandboxInUseElsewhere(RuntimeError):
    """Another process owns this session (driven_elsewhere): this process may only read its sandbox
    -- no agent work, no sweep, no container kill (O3/O4). sessions_api answers it with a 409 whose
    detail is the message, so the message is plain user-facing text; the thread id is on
    `session_id`, for logs."""

    def __init__(self, session_id: str) -> None:
        """Builds the user-facing 409 message and keeps the thread id on session_id for logs."""
        super().__init__(
            "This session is being run by another process right now (for example a headless run). "
            "Try again when that run ends."
        )
        self.session_id = session_id


def _seniority(key: str, name: str) -> tuple[int, int]:
    """(start_ns, pid) from a beat file's name. A pre-ownership `<session>.beat` -- only an
    old-code run_headless.py writes one, and old code never yields -- or any name that doesn't
    parse reads (-1, -1): senior to every beat."""
    try:
        start, pid = (int(part) for part in name[len(key) + 1:].removesuffix(".beat").split("."))
    except ValueError:
        return (-1, -1)
    return (start, pid)


def _fresh(marker: Path) -> bool:
    """Whether a heartbeat file was touched within the staleness window; a missing file is not fresh."""
    try:
        return time.time() - marker.stat().st_mtime <= _STALE_AFTER
    except FileNotFoundError:
        return False


def _alive(pid: int) -> bool:
    """run_lock._pid_alive, an "alive" answer cached per pid for _BEAT_INTERVAL seconds (F1, M1).
    A check that can't answer reads alive: the safe direction, which staleness still bounds."""
    now = time.monotonic()
    if now - _PID_ALIVE.get(pid, -_BEAT_INTERVAL) < _BEAT_INTERVAL:
        return True
    try:
        alive = run_lock._pid_alive(pid)  # noqa: SLF001 -- the one pid probe this codebase has
    except Exception:  # noqa: BLE001 -- a tasklist timeout or the like: see docstring
        alive = True
    if alive:
        _PID_ALIVE[pid] = now
    return alive


def incr(session_id: str) -> None:
    """Counts one more of this process's graph runs working the session (case-insensitive id)."""
    key = session_id.lower()
    _counts[key] = _counts.get(key, 0) + 1


def decr(session_id: str) -> None:
    """Counts one fewer of this process's graph runs working the session, forgetting it at zero."""
    key = session_id.lower()
    count = _counts.get(key, 0) - 1
    if count > 0:
        _counts[key] = count
    else:
        _counts.pop(key, None)


def is_active(session_id: str) -> bool:
    """A graph run is working this session: one of this process's own (incr) or another process's
    (driven_elsewhere). This process's own beat alone doesn't count -- a background scan that
    outlived its run beats too, and the session still reads as paused (at a gate, say)."""
    return _counts.get(session_id.lower(), 0) > 0 or driven_elsewhere(session_id)


def driven_elsewhere(session_id: str) -> bool:
    """Another OS process owns this session right now: a fresh heartbeat file of another process
    that is SENIOR to this process's own beat -- it started earlier, or in the same nanosecond
    with a lower pid -- or any fresh foreign beat when this process beats none. So of two processes
    that both beat, exactly one -- the junior -- reads true, and refuses; a pre-ownership
    `<session>.beat` is senior to all. A beat that would count but whose pid is no longer alive
    (F1) -- or that names this process's own pid yet isn't its current beat (a leftover of an ended
    one) -- counts no more. Every guard of ownership reads this: one driver per thread (main.py,
    run_headless.py), no agent work outside agent:verify (agent_sweep), no container kill
    (sandbox/), and the resume-time cleanups (reattach's stop of leftover CLI turns, intake's
    set-aside of uncommitted work)."""
    key = session_id.lower()
    if not _MARKER_KEY_RE.fullmatch(key):
        return False  # no heartbeat file can carry this name (heartbeat() refuses it)
    own = _beating.get(key)
    mine = own[3] if own else None
    for marker in _HEARTBEAT_DIR.glob(f"{key}.*"):
        rank = _seniority(key, marker.name)
        if _fresh(marker):
            if rank == mine or (mine is not None and rank > mine):
                continue  # this process's own beat, or a junior one
            if rank[1] < 0 or (rank[1] != os.getpid() and _alive(rank[1])):
                return True
        # Stale or dead: whatever process was beating this is gone (or wedged). Clean up in passing
        # rather than waiting for that process to do it -- it never will, if it crashed.
        with contextlib.suppress(OSError):
            marker.unlink()
    return False


def register_task(session_id: str, task: "asyncio.Task[None]") -> None:
    """Records the detached background task actually driving this thread's graph execution
    (main.py's _drive_graph). One caller: the HTTP request that finds no existing task for this
    thread_id and spawns one -- every other concurrently-attaching request is a reattach that only
    subscribes (see module docstring)."""
    _tasks[session_id.lower()] = task


def get_task(session_id: str) -> "asyncio.Task[None] | None":
    """The live task for this thread, or None if none is running (never started, or already
    finished/cancelled -- callers that care about 'still running' should also check `.done()`)."""
    return _tasks.get(session_id.lower())


def pop_task(session_id: str) -> "asyncio.Task[None] | None":
    """Removes and returns this thread's task entry -- _drive_graph's own `finally` calls this on
    every exit path (normal finish, crash, cancellation) so a finished task never lingers as if
    still live."""
    return _tasks.pop(session_id.lower(), None)


def cancel_run(session_id: str) -> bool:
    """Cancels the live background graph task for this thread, if any -- wired into
    sessions_api.py's terminate_session/delete_session_full ("Stop container") so Stop actually
    stops an in-flight LLM-only node too, not just the sandbox it may or may not be touching yet.
    Returns whether there was actually a live task to cancel (false is a normal outcome: the
    session may be paused at a gate, already finished, or never started)."""
    task = _tasks.get(session_id.lower())
    if task is None or task.done():
        return False
    task.cancel()
    return True


def is_driving(session_id: str) -> bool:
    """A graph run owns this thread right now: a live in-process task (registered the instant it is
    created, before its own incr() has run) or any process's run_active signal (is_active, which
    also sees run_headless.py's heartbeat)."""
    task = get_task(session_id)
    return (task is not None and not task.done()) or is_active(session_id)


# (thread_id, resume_value) -> the started background task driving that resume. Installed once by
# main.py (_drive_resume) -- this module can't build the AG-UI agent itself without importing
# main.py (circular), the same reason cancel_run lives here.
_resume_driver: "Callable[[str, Any], asyncio.Task[None]] | None" = None


def install_resume_driver(driver: "Callable[[str, Any], asyncio.Task[None]]") -> None:
    """Installs main.py's resume driver, which starts the background task that resumes a thread with a value."""
    global _resume_driver
    _resume_driver = driver


def start_resume(session_id: str, resume_value: Any) -> bool:
    """Resolves this thread's pending interrupt server-side (sessions_api's POST
    /sessions/{id}/review) by starting the same detached graph task an AG-UI run would. False --
    nothing started -- when a run already owns the thread (double click, a second tab, a headless
    process). Check-and-register has no `await` in between, so two concurrent callers can't both
    start one. Browser tabs then attach to the task as plain subscribers (main.py run())."""
    if is_driving(session_id):
        return False
    if _resume_driver is None:
        raise RuntimeError("no resume driver installed -- main.py installs it at import")
    register_task(session_id, _resume_driver(session_id, resume_value))
    return True


def subscribe(session_id: str) -> "asyncio.Queue[Any]":
    """Attaches a new subscriber queue for this thread's published events (one per HTTP request
    generator, main.py's run()). Must be called BEFORE any asyncio.create_task(_drive_graph(...))
    for a brand-new thread_id, in the same synchronous stretch (no `await` between the two) -- the
    task can start publishing (its first event) the moment it's created, and a subscriber added
    afterwards would miss it."""
    queue: "asyncio.Queue[Any]" = asyncio.Queue(maxsize=config.RUN_SUBSCRIBER_QUEUE_MAXSIZE)
    _subscribers.setdefault(session_id.lower(), []).append(queue)
    return queue


# Opening event -> the id field its continuation events carry, and continuation -> its opener.
# Only the pairs the AG-UI client's event verifier enforces and ag_ui_langgraph emits.
_JOIN_OPENERS = {
    EventType.STEP_STARTED: "step_name",
    EventType.TEXT_MESSAGE_START: "message_id",
    EventType.TOOL_CALL_START: "tool_call_id",
}
_JOIN_CONTINUATIONS = {
    EventType.STEP_FINISHED: EventType.STEP_STARTED,
    EventType.TEXT_MESSAGE_CONTENT: EventType.TEXT_MESSAGE_START,
    EventType.TEXT_MESSAGE_END: EventType.TEXT_MESSAGE_START,
    EventType.TOOL_CALL_ARGS: EventType.TOOL_CALL_START,
    EventType.TOOL_CALL_END: EventType.TOOL_CALL_START,
}


def joined_stream_filter() -> Callable[[Any], bool]:
    """Per-subscriber predicate for a tab that attaches to a run already in flight (main.py run()'s
    reattach branch -- every review resolve, since POST /sessions/{id}/review starts the run before
    the tab attaches). Joining mid-stream misses the opening half of whatever step/message/tool
    call is open right then; the AG-UI client's verifier rejects the orphan closing half ("Cannot
    send 'STEP_FINISHED' for step ... that was not started") and CopilotKit's runtime ends the run
    INCOMPLETE_STREAM -- the "Agent connection lost" banner over a run that is fine. Keeps an event
    only if its opener was seen on this stream, and only the first RUN_STARTED (run() synthesizes
    the one this stream leads with; the task's own can still arrive if it hadn't published yet)."""
    seen: set[tuple[Any, Any]] = set()

    def keep(event: Any) -> bool:
        """Whether this stream keeps the event: only the first RUN_STARTED, every opener, and a continuation
        whose opener this stream has seen."""
        kind = getattr(event, "type", None)
        if kind == EventType.RUN_STARTED:
            if (kind, None) in seen:
                return False
            seen.add((kind, None))
            return True
        if kind in _JOIN_OPENERS:
            seen.add((kind, getattr(event, _JOIN_OPENERS[kind], None)))
            return True
        opener = _JOIN_CONTINUATIONS.get(kind)
        return opener is None or (opener, getattr(event, _JOIN_OPENERS[opener], None)) in seen

    return keep


def unsubscribe(session_id: str, queue: "asyncio.Queue[Any]") -> None:
    """Detaches one subscriber -- called from the request generator's `finally`, so an HTTP
    disconnect only ever removes this one queue, never touches the background task or any other
    attached tab."""
    key = session_id.lower()
    subscribers = _subscribers.get(key)
    if subscribers is None:
        return
    with contextlib.suppress(ValueError):
        subscribers.remove(queue)
    if not subscribers:
        _subscribers.pop(key, None)


def publish(session_id: str, item: Any) -> None:
    """Fans one event (or DONE) out to every subscriber currently attached to this thread. A full
    queue means its reader has fallen behind (backgrounded/stalled tab, not necessarily dead) --
    drop the OLDEST queued item to make room rather than blocking the publisher or dropping the
    subscriber outright: dropping the subscriber would leave its generator awaiting a queue nobody
    will ever feed or close again, i.e. the exact kind of hang this whole mechanism exists to
    avoid, just moved to the read side. A genuinely dead subscriber is cleaned up the normal way,
    by its own HTTP disconnect cancelling its `queue.get()` await (see unsubscribe above)."""
    for queue in _subscribers.get(session_id.lower(), []):
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:
            with contextlib.suppress(asyncio.QueueEmpty):
                queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(item)


async def cancel_all_tasks() -> list[str]:
    """Called once, from main.py's _lifespan shutdown, BEFORE closing the checkpointer connection.
    After this fix, background graph tasks are orphaned from any HTTP request, so uvicorn's normal
    graceful-shutdown drain (which only waits for in-flight requests) no longer covers them -- left
    unhandled, a task could still be writing a checkpoint the instant the SQLite connection
    underneath it closes. return_exceptions=True: a task's own CancelledError (or any other
    exception surfacing at cancellation) must not block the other tasks from being awaited too.

    Returns the session ids it cancelled: cancelling ends only the asyncio side, so main.py then
    stops whatever CLI turns those sessions may still have running in their sandboxes."""
    live = {key: task for key, task in _tasks.items() if not task.done()}
    for task in live.values():
        task.cancel()
    await asyncio.gather(*live.values(), return_exceptions=True)
    return list(live)


@contextlib.asynccontextmanager
async def heartbeat(session_id: str) -> AsyncIterator[None]:
    """Beats `session_id` for as long as the `async with` block runs: unless another process's beat
    is senior (driven_elsewhere -- the caller checks it after entering), this process owns the
    session, and every other process reads driven_elsewhere() -- and is_active() -- true.
    Refcounted per session: a nested or concurrent beat of this process keeps the file, and its
    seniority, until the last one exits. A daemon thread touches the file (_beat).
    """
    key = session_id.lower()
    if not _MARKER_KEY_RE.fullmatch(key):
        raise ValueError(f"not a session id: {session_id!r}")
    held = _beating.get(key)
    if held is None:
        _HEARTBEAT_DIR.mkdir(parents=True, exist_ok=True)
        rank = _junior_rank(key)
        marker = _HEARTBEAT_DIR / f"{key}.{rank[0]}.{rank[1]}.beat"
        marker.touch()
        stop = threading.Event()
        held = _beating[key] = [0, None, marker, rank]
        thread = threading.Thread(target=_beat, args=(key, held, stop), name=f"aidw-beat-{key}", daemon=True)
        held[1] = (stop, thread)
        thread.start()
    held[0] += 1
    try:
        yield
    finally:
        held[0] -= 1
        if held[0] == 0:
            # Synchronously, with no await: a beat that starts meanwhile makes a fresh entry and
            # file, which this exit must not remove. The touch thread is stopped (and joined) first,
            # so it never touches -- or re-beats -- again.
            _, (stop, thread), _, _ = _beating.pop(key)
            stop.set()
            thread.join()
            with contextlib.suppress(OSError):
                held[2].unlink()


def _junior_rank(key: str) -> tuple[int, int]:
    """(start_ns, pid) for a new beat of this process on `key` (C11): junior to every fresh beat
    visible here, even if the wall clock stepped back since -- a newcomer must never outrank (and
    so demote) a live owner."""
    senior = max((_seniority(key, m.name)[0] for m in _HEARTBEAT_DIR.glob(f"{key}.*") if _fresh(m)), default=-1)
    return (max(time.time_ns(), senior + 1), os.getpid())


def _beat(key: str, held: list[Any], stop: threading.Event) -> None:
    """One beat's touch loop, on a daemon thread (F3): ownership tracks the process, not its event
    loop, so a loop frozen past _STALE_AFTER (a console selection, a long sync call) keeps it. A file
    that vanished -- this whole process was suspended and it was removed as stale -- comes back
    JUNIOR (_junior_rank), its seniority swapped before the file exists: whoever took over in the
    meantime stays the owner. A touch that fails (F2) is logged once per failure streak and retried
    every beat; it never ends the beat. utime, not touch: it never recreates a removed file with
    the old, senior name."""
    failing = False
    while not stop.wait(_BEAT_INTERVAL):
        try:
            try:
                os.utime(held[2])
            except FileNotFoundError:
                rank = _junior_rank(key)
                held[3], held[2] = rank, _HEARTBEAT_DIR / f"{key}.{rank[0]}.{rank[1]}.beat"
                held[2].touch()
                logger.warning("heartbeat for %s: its file was gone (stale) -- beating again, junior", key)
            failing = False
        except OSError:
            if not failing:
                logger.warning("heartbeat for %s: could not touch %s -- retrying every beat", key, held[2], exc_info=True)
            failing = True


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.run_activity`."""
    import tempfile

    # Case-insensitive keys: the frontend mints lowercase UUIDs (crypto.randomUUID()) but SQL
    # Server round-trips UNIQUEIDENTIFIER uppercase (same reason session_store/run_event_store
    # normalize to lowercase on read) -- normalize here too so neither caller has to remember to.
    incr("ABC-123")
    assert is_active("abc-123") is True

    # Overlapping runs on the same id (reattach racing a still-finishing prior stream): one
    # decr() must not clear the other's active flag.
    incr("abc-123")
    decr("abc-123")
    assert is_active("abc-123") is True, "second incr() must survive the first decr()"

    # Decrement-to-zero cleanup: is_active flips false, and the dict doesn't leak the key.
    decr("abc-123")
    assert is_active("abc-123") is False
    assert "abc-123" not in _counts, "count should be popped at zero, not left at 0"

    # Extra/redundant decr() past zero is a safe no-op, never negative, never raises.
    decr("abc-123")
    assert is_active("abc-123") is False

    # Task registry: register/get/pop/cancel, case-insensitive same as everything else here.
    async def _task_registry() -> None:
        """Case: a registered task is found by its thread id, and cancel_run cancels it."""
        async def _never_ending() -> None:
            """A task that sleeps until it is cancelled."""
            await asyncio.sleep(10)

        task = asyncio.create_task(_never_ending())
        register_task("TASK-1", task)
        assert get_task("task-1") is task
        assert cancel_run("task-1") is True, "must cancel the registered task"
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert task.cancelled()
        # cancel_run alone does not pop -- _drive_graph's own finally does that in real usage
        # (see its docstring); the entry sits cancelled-but-registered until something pops it.
        assert get_task("task-1") is task
        # cancel_run on an already-cancelled/never-registered thread is a normal no-op, not an error.
        assert cancel_run("task-1") is False
        assert cancel_run("never-registered") is False
        assert pop_task("task-1") is task
        assert get_task("task-1") is None
        register_task("task-2", task)
        assert pop_task("TASK-2") is task
        assert get_task("task-2") is None

    asyncio.run(_task_registry())

    # start_resume: starts exactly one driver task per thread; refuses while one is live, and
    # again (no driver call) while another process's run is active.
    async def _resume() -> None:
        """Case: start_resume starts one driver per thread (ids compared case-insensitively) and refuses a
        second while the first runs."""
        global _resume_driver
        calls: list[tuple[str, Any]] = []
        gate = asyncio.Event()

        def _driver(thread_id: str, value: Any) -> "asyncio.Task[None]":
            """Stub resume driver: records the call and returns a task that waits on the gate."""
            calls.append((thread_id, value))
            return asyncio.create_task(gate.wait())

        real = _resume_driver
        install_resume_driver(_driver)
        try:
            assert start_resume("Resume-1", {"decision": "approved"}) is True
            assert start_resume("resume-1", "retry") is False, "a second resolve must not double-drive"
            assert calls == [("Resume-1", {"decision": "approved"})], calls
            gate.set()
            await pop_task("resume-1")
            incr("resume-1")  # e.g. a reattach run still incr'd
            assert start_resume("resume-1", "retry") is False
            decr("resume-1")
            assert start_resume("resume-1", "retry") is True and len(calls) == 2
            await pop_task("resume-1")
        finally:
            _resume_driver = real

    asyncio.run(_resume())

    # Subscriber fan-out: two subscribers on the same thread both see a published event; a
    # subscriber on a DIFFERENT thread sees nothing.
    async def _fan_out() -> None:
        """Case: an event published to a thread reaches every subscriber of that thread and no other thread's."""
        q1 = subscribe("fanout-check")
        q2 = subscribe("fanout-check")
        q_other = subscribe("other-thread")
        publish("fanout-check", "event-1")
        assert q1.get_nowait() == "event-1"
        assert q2.get_nowait() == "event-1"
        assert q_other.empty()
        unsubscribe("fanout-check", q1)
        publish("fanout-check", "event-2")
        assert q1.empty(), "unsubscribed queue must not receive further events"
        assert q2.get_nowait() == "event-2"
        unsubscribe("fanout-check", q2)
        unsubscribe("other-thread", q_other)

    asyncio.run(_fan_out())

    # Backpressure: a full queue drops the OLDEST item to make room for the newest, rather than
    # blocking publish() or leaving the subscriber orphaned (see publish's own docstring).
    async def _backpressure() -> None:
        """Case: a full subscriber queue drops the oldest events for that subscriber, with the queue size
        patched through config."""
        # patch.object, not a direct `config.RUN_SUBSCRIBER_QUEUE_MAXSIZE = value` assignment:
        # config.py resolves this purely via module __getattr__ now (no real __dict__ entry), so a
        # plain assignment would create one and permanently defeat live-override for this key for
        # the rest of this process's life (must-fix #4 in the Org Settings migration plan) --
        # patch.object correctly delattrs on exit instead, restoring dynamic resolution.
        with patch.object(config, "RUN_SUBSCRIBER_QUEUE_MAXSIZE", 2):
            queue = subscribe("backpressure-check")
            publish("backpressure-check", "a")
            publish("backpressure-check", "b")
            publish("backpressure-check", "c")  # queue was full at [a, b] -- must drop "a"
            assert queue.get_nowait() == "b"
            assert queue.get_nowait() == "c"
            assert queue.empty()
            unsubscribe("backpressure-check", queue)

    asyncio.run(_backpressure())

    # joined_stream_filter: a mid-run joiner drops the orphan closing half of a step/message/tool
    # call it never saw open and any RUN_STARTED after the first, keeps everything it saw open.
    from ag_ui.core import (
        RunFinishedEvent, RunStartedEvent, StepFinishedEvent, StepStartedEvent, TextMessageContentEvent,
        TextMessageEndEvent, TextMessageStartEvent, ToolCallArgsEvent, ToolCallEndEvent,
    )

    joined = [
        RunStartedEvent(thread_id="t", run_id="t"),  # main.py's synthesized one
        RunStartedEvent(thread_id="t", run_id="real"),  # the task's own, published after the join
        TextMessageContentEvent(message_id="m0", delta="x"),
        TextMessageEndEvent(message_id="m0"),
        ToolCallArgsEvent(tool_call_id="c0", delta="{}"),
        ToolCallEndEvent(tool_call_id="c0"),
        StepFinishedEvent(step_name="specification_gate"),  # opened before the join
        StepStartedEvent(step_name="plan_draft"),
        TextMessageStartEvent(message_id="m1"),
        TextMessageContentEvent(message_id="m1", delta="y"),
        TextMessageEndEvent(message_id="m1"),
        StepFinishedEvent(step_name="plan_draft"),
        RunFinishedEvent(thread_id="t", run_id="real"),
    ]
    keep = joined_stream_filter()
    kept = [joined.index(e) for e in joined if keep(e)]
    assert kept == [0, 7, 8, 9, 10, 11, 12], kept

    # DONE sentinel reaches every subscriber, same as any other published item.
    async def _done_propagates() -> None:
        """Case: the DONE sentinel reaches subscribers."""
        queue = subscribe("done-check")
        publish("done-check", DONE)
        assert queue.get_nowait() is DONE
        unsubscribe("done-check", queue)

    asyncio.run(_done_propagates())

    # cancel_all_tasks: cancels every live task and waits for them, swallowing their
    # CancelledError, without raising even when one is already finished.
    async def _cancel_all() -> None:
        """Case: cancel_all_tasks cancels the running tasks and returns only the sessions it cancelled."""
        async def _never_ending() -> None:
            """A task that sleeps until it is cancelled."""
            await asyncio.sleep(10)

        finished = asyncio.create_task(_never_ending())
        finished.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await finished
        register_task("cancel-all-1", asyncio.create_task(_never_ending()))
        register_task("cancel-all-2", finished)  # already done -- must be skipped, not re-awaited
        assert await cancel_all_tasks() == ["cancel-all-1"], "returns only the sessions it cancelled"
        assert get_task("cancel-all-1").cancelled()

    asyncio.run(_cancel_all())

    # Cross-process heartbeat: a fresh beat file of another process (a pre-ownership one, no start
    # or pid in its name, counts too) makes is_active true with no local refcount, then false once
    # the beat goes stale -- and the stale file is cleaned up in passing.
    global _HEARTBEAT_DIR, _BEAT_INTERVAL
    real_dir, real_interval = _HEARTBEAT_DIR, _BEAT_INTERVAL
    with tempfile.TemporaryDirectory() as tmp:
        _HEARTBEAT_DIR = Path(tmp)
        try:
            marker = _HEARTBEAT_DIR / "heartbeat-check.beat"
            marker.touch()
            assert is_active("heartbeat-check") is True, "fresh beat file must count as active"

            stale = time.time() - _STALE_AFTER - 5
            os.utime(marker, (stale, stale))
            assert is_active("heartbeat-check") is False, "beat older than _STALE_AFTER must be stale"
            assert not marker.exists(), "is_active must remove a stale marker it encounters"

            # heartbeat(): actually keeps beating for the life of the `async with` block, and
            # cleans its file up on exit -- checked with a fast interval so this stays instant.
            # Refcounted (O1): a nested beat survives the inner exit, keeping its file and its
            # seniority; the last exit removes the file.
            _BEAT_INTERVAL = 0.05

            async def _uses_heartbeat() -> None:
                """Case: the beat file is named after its rank and pid, stays fresh while held, and survives a
                nested beat's exit with its seniority. A path- or glob-shaped id never names a file."""
                with contextlib.suppress(ValueError):
                    async with heartbeat("../escape"):
                        raise AssertionError("heartbeat() must refuse a path-shaped session id")
                assert not driven_elsewhere("../*") and not driven_elsewhere("*")
                async with heartbeat("live-check"):
                    own, rank = _beating["live-check"][2], _beating["live-check"][3]
                    assert own.name == f"live-check.{rank[0]}.{os.getpid()}.beat", own.name
                    old = time.time() - 10
                    os.utime(own, (old, old))
                    await asyncio.sleep(0.2)
                    assert own.stat().st_mtime > old + 5, "heartbeat() must keep the marker fresh"
                    async with heartbeat("LIVE-check"):
                        assert _beating["live-check"][3] == rank, "a nested beat keeps the seniority"
                    assert own.exists() and "live-check" in _beating, "a nested beat must survive the inner exit"
                assert not own.exists() and not _beating, "the last exit removes the marker"

            asyncio.run(_uses_heartbeat())

            # This process's own beat never makes a session "elsewhere" -- nor active: a background
            # scan that outlived its run beats too, and the session still reads as paused.
            async def _own_beat() -> None:
                """Case: this process's own beat neither counts as another driver nor as an active run."""
                async with heartbeat("own-check"):
                    assert driven_elsewhere("own-check") is False, "this process's own beat"
                    assert is_active("own-check") is False, "an own beat alone is no run"

            asyncio.run(_own_beat())
            assert driven_elsewhere("nobody-check") is False

            # C8 seniority, with real child processes beating in heartbeat() on this dir (each
            # answers driven_elsewhere for every line it reads, and exits at EOF). A child's beat
            # makes a process that beats none read true. Of two beats, the junior -- the later start
            # -- reads true and the senior false, whichever process it is; the child's exit ends it.
            import subprocess
            import sys

            child_script = (
                "import asyncio, sys\nfrom pathlib import Path\nfrom src import run_activity\n"
                "run_activity._HEARTBEAT_DIR = Path(sys.argv[1])\n"
                "async def main():\n"
                "    async with run_activity.heartbeat(sys.argv[2]):\n"
                "        while await asyncio.to_thread(sys.stdin.readline):\n"
                "            print(run_activity.driven_elsewhere(sys.argv[2]), flush=True)\n"
                "asyncio.run(main())\n"
            )

            def _child(key: str) -> "subprocess.Popen[str]":
                """Starts a child Python process that holds a heartbeat for `key` and answers driven_elsewhere
                on request."""
                return subprocess.Popen(
                    [sys.executable, "-c", child_script, tmp, key], cwd=Path(__file__).resolve().parents[1],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                )

            def _ask(child: "subprocess.Popen[str]") -> str:
                """Asks the child whether the thread is driven elsewhere and returns its answer."""
                assert child.stdin is not None and child.stdout is not None
                child.stdin.write("?\n")
                child.stdin.flush()
                return child.stdout.readline().strip()

            def _end(child: "subprocess.Popen[str]") -> int:
                """Closes the child's stdin and waits for it to exit; returns its exit code."""
                assert child.stdin is not None
                child.stdin.close()
                return child.wait(timeout=30)

            # The child beats first: senior. This process -- beating none, then a junior beat of its own
            # (a start in the same instant settles the same way) -- reads true; the child reads false.
            child = _child("elsewhere-check")
            try:
                assert _ask(child) == "False", "the only beat is senior"
                assert driven_elsewhere("ELSEWHERE-check") is True and is_active("elsewhere-check") is True

                async def _junior() -> None:
                    """Case: a beat started after another process's beat is the junior and refuses, while the
                    senior proceeds."""
                    await asyncio.sleep(0.05)  # a later clock tick than the child's start (Windows: ~2-16 ms)
                    async with heartbeat("elsewhere-check"):
                        assert driven_elsewhere("elsewhere-check") is True, "the junior refuses"
                        assert _ask(child) == "False", "the senior proceeds"

                asyncio.run(_junior())
            finally:
                assert _end(child) == 0
            assert driven_elsewhere("elsewhere-check") is False, "its exit removed its beat"

            # This process beats first: senior. A newer child beat reads true, this process false.
            async def _senior() -> None:
                """Case: this process's earlier beat is the senior; the later child refuses."""
                async with heartbeat("senior-check"):
                    child = _child("senior-check")
                    try:
                        assert _ask(child) == "True", "the junior child refuses"
                        assert driven_elsewhere("senior-check") is False, "the senior proceeds"
                    finally:
                        assert _end(child) == 0

            asyncio.run(_senior())

            # Ties (the same start) go to the lower pid; a pre-ownership <session>.beat is senior to all.
            # These made-up pids (and C11's below) stand for live processes.
            async def _ties() -> None:
                """Case: beats with the same start time are ordered by pid."""
                async with heartbeat("tie-check"):
                    start, pid = _beating["tie-check"][3]
                    higher = _HEARTBEAT_DIR / f"tie-check.{start}.{pid + 1}.beat"
                    higher.touch()
                    assert driven_elsewhere("tie-check") is False, "a tie with a higher pid is junior"
                    lower = _HEARTBEAT_DIR / f"tie-check.{start}.{pid - 1}.beat"
                    lower.touch()
                    assert driven_elsewhere("tie-check") is True, "a tie with a lower pid is senior"
                    lower.unlink()
                    (_HEARTBEAT_DIR / "tie-check.beat").touch()
                    assert driven_elsewhere("tie-check") is True, "a pre-ownership beat is senior to all"

            # C11: a fresh foreign beat whose start lies in the future (the wall clock stepped back since
            # it began) must not be outranked by a newcomer: the newcomer beats junior, so it reads true.
            async def _clock_stepped_back() -> None:
                """Case: after the clock steps back, a new beat still ranks junior to every visible beat."""
                future = time.time_ns() + 10**15
                (_HEARTBEAT_DIR / f"step-check.{future}.1.beat").touch()
                async with heartbeat("step-check"):
                    assert _beating["step-check"][3][0] == future + 1, "junior to every visible beat"
                    assert driven_elsewhere("step-check") is True, "a newcomer never demotes a live owner"

            with patch.object(run_lock, "_pid_alive", lambda _pid: True):
                asyncio.run(_ties())
                asyncio.run(_clock_stepped_back())
            _PID_ALIVE.clear()

            # F1: a fresh beat whose process is gone -- a real child's pid, after it exited -- counts no
            # more, and is removed in passing (a live child's beat counting is pinned above). This
            # process's own pid on a file that isn't its current beat is a leftover: gone too.
            dead = subprocess.Popen([sys.executable, "-c", "pass"])
            dead.wait()
            gone = _HEARTBEAT_DIR / f"dead-check.{time.time_ns()}.{dead.pid}.beat"
            gone.touch()
            assert driven_elsewhere("dead-check") is False and not gone.exists(), "a dead owner's beat is gone"
            leftover = _HEARTBEAT_DIR / f"dead-check.{time.time_ns()}.{os.getpid()}.beat"
            leftover.touch()
            assert driven_elsewhere("dead-check") is False and not leftover.exists(), "an ended beat of this process"
            # ...and the liveness answer is cached for a beat interval: no second probe within it.
            probes: list[int] = []

            def _probe(pid: int) -> bool:
                """Stub pid probe: records the pid and reports it alive."""
                probes.append(pid)
                return True

            _BEAT_INTERVAL = 60
            (_HEARTBEAT_DIR / f"cache-check.{time.time_ns()}.424242.beat").touch()
            with patch.object(run_lock, "_pid_alive", _probe):
                assert driven_elsewhere("cache-check") is True and driven_elsewhere("cache-check") is True
            assert probes == [424242], probes
            # M1: only "alive" is cached. A pid reported dead, then reused within the interval by a
            # process that beats, is probed again -- and that new, live beat counts.
            answers = [False, True]

            def _reused(pid: int) -> bool:
                """Stub pid probe: records the pid and returns the next canned answer."""
                probes.append(pid)
                return answers.pop(0)

            probes.clear()
            first = _HEARTBEAT_DIR / f"reuse-check.{time.time_ns()}.424244.beat"
            first.touch()
            with patch.object(run_lock, "_pid_alive", _reused):
                assert driven_elsewhere("reuse-check") is False and not first.exists(), "dead: gone"
                (_HEARTBEAT_DIR / f"reuse-check.{time.time_ns()}.424244.beat").touch()
                assert driven_elsewhere("reuse-check") is True, "the reused pid's live beat counts"
            assert probes == [424244, 424244], probes
            _BEAT_INTERVAL = 0.05
            _PID_ALIVE.clear()

            # F2/F3: the touch loop runs on a daemon thread. It keeps the file fresh while the event
            # loop is blocked, survives a touch that fails (logged once), and a file removed meanwhile
            # (stale, the whole process suspended) comes back JUNIOR to the owner that took over.
            async def _thread_beats() -> None:
                """Case: the beat is refreshed from a background thread independent of the event loop, survives
                a failed touch (warned once), and yields when another process takes the thread."""
                async with heartbeat("thread-check"):
                    own = _beating["thread-check"][2]
                    old = time.time() - 10
                    os.utime(own, (old, old))
                    time.sleep(0.3)  # the event loop itself is blocked
                    assert own.stat().st_mtime > old + 5, "the beat must not depend on the event loop"

                    real_utime, failures = os.utime, [OSError("disk hiccup")]

                    def _flaky(path: Any, *a: Any, **k: Any) -> None:
                        """Stub for os.utime: raises the queued failures, then touches the file."""
                        if failures:
                            raise failures.pop()
                        real_utime(path, *a, **k)

                    real_utime(own, (old, old))
                    with patch.object(os, "utime", _flaky), patch.object(logger, "warning") as warned:
                        time.sleep(0.3)
                    assert not failures and own.stat().st_mtime > old + 5, "a failed touch must not end the beat"
                    assert warned.call_count == 1, warned.call_args_list

                    taker = time.time_ns() + 10**12  # an owner that took over meanwhile
                    (_HEARTBEAT_DIR / f"thread-check.{taker}.424243.beat").touch()
                    own.unlink()
                    with patch.object(run_lock, "_pid_alive", lambda _pid: True), patch.object(logger, "warning"):
                        time.sleep(0.3)
                        assert _beating["thread-check"][3] == (taker + 1, os.getpid()), _beating["thread-check"][3]
                        assert _beating["thread-check"][2].exists() and driven_elsewhere("thread-check") is True
                    rebeat = _beating["thread-check"][2]
                assert not rebeat.exists() and not _beating, "the exit removes the re-beat file"

            asyncio.run(_thread_beats())
            _PID_ALIVE.clear()
        finally:
            _HEARTBEAT_DIR, _BEAT_INTERVAL = real_dir, real_interval

    print("run_activity self-check passed")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.run_activity
    _demo()
