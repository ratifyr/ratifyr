"""The after-turn harvest of repo config values (design spec 2026-10-21, Goals 2-5, Brownfield, C3-C5).

After a code-writing turn the platform:
1. reads, merges and then removes the AI's declarations (DECLARATIONS_PATH, written by the sandbox's
   `aidw-config declare`) through repo_test_config.merge_declared, which applies C4 (a secret-like
   name is a secret, its value dropped) and C5 (a person's entry is never changed);
2. scans what the code reads (config_inventory.scan_reads). A name read but not listed is added:
   read in a file changed since the baseline, it is the AI's (source "ai", added_by run:<id>); read
   only in unchanged code, it was there before ("detected", "found in existing code" -- how a
   brownfield app's names appear on their own). A reserved or platform-supplied name (a sign-in
   setting, the test harness's BASE_URL/E2E_*) is never added;
3. flags the ai/detected entries the code no longer reads (repo_test_config.mark_unread, C3) --
   only after a complete scan (past the read cap the scan is partial, and nothing is flagged). A
   .NET section read (GetSection("Search")) is never a name itself and reads every Search__* (I4);
4. rewrites app.env, config.env and the names snapshot (app_config.prepare_app_env), so an
   AI-proposed value is in use from the next app start.

The declarations file is the agent's own: input, never authority -- every rule is re-checked on merge.
A harvest never fails a turn or a stage: a sandbox or DB failure is logged and an empty result
returned.

Offline self-check: `cd agent && uv run python -m src.config_harvest`.
"""

from __future__ import annotations

import json
import logging
import shlex
from dataclasses import dataclass, field
from typing import Any

from . import app_config, config_inventory, config_names, sandbox_env, repo_files, repo_test_config, session_store
from .sandbox.provider import SandboxProvider

logger = logging.getLogger(__name__)

# Written by the image's aidw-config at this exact path: a protocol fact, not a tunable.
DECLARATIONS_PATH = "agent-work/config-declarations.jsonl"


@dataclass
class HarvestResult:
    """What one config harvest saw and changed: the declared names, the names the scan found read, the names it
    added, and the list as it now stands."""
    declared: list[str] = field(default_factory=list)  # names the declarations file held, in order
    read: set[str] = field(default_factory=set)  # names the scan found read (partial past its cap; empty if it failed)
    added: list[str] = field(default_factory=list)  # names this harvest added to the list
    # state["repo_config"] (state_rows) of the list as it now stands; None when it couldn't be read.
    repo_config: list[dict[str, Any]] | None = None


def state_rows(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """state["repo_config"]: {key (the env name), secret, purpose, value (ordinary entries only)} per
    entry -- what the code-writing prompts list. A secret carries no value (it has none here anyway);
    a platform-managed sign-in name is left out (the sign-in policy segments cover sign-in). AI and
    person entries come before names merely detected in existing code (the prompt's row cap keeps
    the front of the list)."""
    rows: list[dict[str, Any]] = []
    for entry in sorted(entries, key=lambda e: e.get("source") == "detected"):  # stable
        name = sandbox_env.config_key_to_env(entry["key"])
        if sandbox_env.is_platform_identity_env(name):
            continue
        row = {"key": name, "secret": bool(entry["secret"]), "purpose": entry["purpose"]}
        rows.append(row if row["secret"] else {**row, "value": entry["value"]})
    return rows


async def load_state_rows(owner: str, repo: str) -> list[dict[str, Any]]:
    """state_rows of the repo's list for a run's seed; [] (logged) when it can't be read -- the first
    harvest refreshes it."""
    try:
        return state_rows(await repo_test_config.get_config(owner, repo))
    except Exception:  # noqa: BLE001 -- a prompt's names list is never worth a failed run
        logger.warning("could not load the config list for %s/%s; the prompts list none", owner, repo, exc_info=True)
        return []


def _declarations(raw: str) -> list[dict[str, Any]]:
    """The declarations file's records -- one JSON object with a string `name` per line; anything else
    is skipped (merge_declared re-checks every field)."""
    out: list[dict[str, Any]] = []
    for line in raw.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict) and isinstance(record.get("name"), str):
            out.append(record)
    return out


async def _merge_scanned_reads(
    scan: Any, declared: list[str], listed: set[str], baseline: str | None, owner: str, repo: str, run_id: str,
    branch: str,
) -> set[str]:
    """harvest: merge the names the read scan found (AI-written vs found in existing code); returns them."""
    read = scan.read
    # A name the platform supplies (a sign-in setting, the test harness's BASE_URL/E2E_*) or a
    # reserved one is never added: not the AI's, not "found in existing code".
    declared_lower = {d.lower() for d in declared}
    new = {n for n in read if n.lower() not in listed and n.lower() not in declared_lower
           if not config_names.is_platform_supplied_env(n) and not sandbox_env.is_reserved_env_name(n)}
    # No baseline: "changed" can't be told, so every reader counts as changed (the AI's) rather
    # than labelling names the AI just wrote "found in existing code".
    changed = scan.read if baseline is None else scan.changed
    ai = sorted(n for n in new & changed if config_names.validate_declared_name(n) is None)
    detected = sorted(new - set(ai))
    if ai:
        await repo_test_config.merge_declared(owner, repo, [{"name": n} for n in ai], run_id=run_id, branch=branch)
    if detected:
        await repo_test_config.merge_detected(owner, repo, detected, source="detected")
    if scan.complete:  # a partial read set would flag entries the code still reads (scan_reads warned)
        await repo_test_config.mark_unread(owner, repo, read, sections=set(scan.sections), branch=branch, run_id=run_id)
    return read


async def harvest(
    provider: SandboxProvider, thread_id: str, *, owner: str, repo: str, run_id: str, branch: str,
    baseline: str | None,
) -> HarvestResult:
    """The after-turn harvest (module docstring). `baseline` is the commit "changed" is measured from
    (None, unknown: every reader counts as changed, so the names are the AI's). Never raises: a failure is logged, the declarations file stays for the
    next harvest unless its merge succeeded, and an empty HarvestResult comes back."""
    env = sandbox_env.config_key_to_env
    try:
        listed = {env(e["key"]).lower() for e in await repo_test_config.get_config(owner, repo)}  # case-insensitive
        raw = await repo_files.read_repo_file(provider, thread_id, DECLARATIONS_PATH)
        declarations = _declarations(raw or "")
        if declarations:
            await repo_test_config.merge_declared(owner, repo, declarations, run_id=run_id, branch=branch)
        if raw is not None:  # merged: removed so the next harvest doesn't see them again
            # As the agent (run mode, not verify's reads-only): the file is the agent's own.
            removed = await provider.exec_in_sandbox(thread_id, f"rm -f -- {shlex.quote(DECLARATIONS_PATH)}", runs_as="agent")
            if not removed.ok:
                logger.warning("could not remove %s for thread_id=%s (exit %d); the next harvest merges it again "
                               "(merging is idempotent)", DECLARATIONS_PATH, thread_id, removed.returncode)
        declared = list(dict.fromkeys(d["name"].strip() for d in declarations))
        read: set[str] = set()
        try:
            scan = await config_inventory.scan_reads(provider, thread_id, baseline=baseline)
        except Exception as exc:  # noqa: BLE001 -- the listing failed: nothing added from reads, nothing marked unread
            logger.warning("config read scan failed for %s/%s (thread_id=%s): %s; harvesting declarations only",
                           owner, repo, thread_id, exc)
        else:
            read = await _merge_scanned_reads(scan, declared, listed, baseline, owner, repo, run_id, branch)
        fresh = await repo_test_config.get_config(owner, repo)
        # platform=None: every app boot rewrites app.env with that boot's platform values itself.
        await app_config.prepare_app_env(provider, thread_id, owner=owner, repo=repo, platform=None)
    except Exception:  # noqa: BLE001 -- a harvest never fails a turn or a stage
        logger.warning("config harvest failed for %s/%s (thread_id=%s); the turn goes on", owner, repo, thread_id, exc_info=True)
        return HarvestResult()
    added = [name for name in (env(e["key"]) for e in fresh) if name.lower() not in listed]
    if declared or added:
        logger.info("config harvest for %s/%s (run %s): declared %s, added %s", owner, repo, run_id, declared, added)
    return HarvestResult(declared=declared, read=read, added=added, repo_config=state_rows(fresh))


async def harvest_session(provider: SandboxProvider, thread_id: str, *, run_id: str, baseline: str | None) -> HarvestResult:
    """harvest() for the thread's session row: its repo and work branch. Never raises; no row, no
    harvest."""
    try:
        row = await session_store.get_session(thread_id)
    except Exception:  # noqa: BLE001 -- see harvest
        logger.warning("config harvest: no session row readable for thread_id=%s", thread_id, exc_info=True)
        return HarvestResult()
    if not row:
        return HarvestResult()
    return await harvest(provider, thread_id, owner=row["owner"], repo=row["repo"], run_id=run_id,
                         branch=row.get("work_branch") or "", baseline=baseline)


def _demo_review_focus_c4_ordinary():
    """Self-check: a harvest adds declared and scanned names in order, never flags anything from an incomplete
    scan, removes the declarations file as the agent, and keeps person-entered rows."""
    import asyncio
    from unittest.mock import patch

    from .sandbox.provider import ExecResult, sandbox_command

    store: dict[str, list[dict[str, Any]]] = {"rows": []}
    ops: list[str] = []  # the order things happened in

    async def fake_get(_o: str, _r: str) -> list[dict[str, Any]]:
        """Stub for repo_test_config.get_config: a copy of the stored rows."""
        return repo_test_config.normalize_entries(json.loads(json.dumps(store["rows"])))

    async def fake_set(_o: str, _r: str, entries: list[dict[str, Any]], updated_by: str | None) -> None:
        """Stub for repo_test_config.set_config: records the call and stores the rows."""
        ops.append("set")
        store["rows"] = repo_test_config.normalize_entries(entries)

    class _Box:
        """The sandbox: the declarations file, read with cat and removed with rm (as the agent)."""

        def __init__(self, declarations: str | None, *, rm_fails: bool = False) -> None:
            """Holds the declarations file's text (None: absent) and whether removing it fails."""
            self.declarations, self.rm_fails = declarations, rm_fails

        async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str, **_kw: Any) -> ExecResult:
            """Answers cat of the declarations file (as a verify read) and its rm (as the agent); any other
            command fails the self-check."""
            sandbox_command(command, runs_as=runs_as)  # classified
            if command == f"cat {DECLARATIONS_PATH}":
                assert runs_as == "agent:verify", runs_as  # a read (R5)
                if self.declarations is None:
                    return ExecResult(1, "", "No such file or directory")
                return ExecResult(0, self.declarations, "")
            assert (command, runs_as) == (f"rm -f -- {DECLARATIONS_PATH}", "agent"), (command, runs_as)  # a write: never verify
            ops.append("rm")
            if self.rm_fails:
                return ExecResult(1, "", "Permission denied")
            self.declarations = None
            return ExecResult(0, "", "")

    def row(env: str) -> dict[str, Any]:
        """The stored row whose key maps to env-var name `env`."""
        return next(e for e in store["rows"] if sandbox_env.config_key_to_env(e["key"]) == env)

    scans: list[str | None] = []

    def scanning(read: set[str], changed: set[str], complete: bool = True, sections: frozenset[str] = frozenset()) -> Any:
        """A stub scan_reads that returns the given read and changed names, completeness and sections, recording
        each call."""
        async def scan(_p: Any, _t: str, *, baseline: str | None) -> config_inventory.ReadScan:
            """Stub for config_inventory.scan_reads: records the baseline and returns the canned scan."""
            ops.append("scan")
            scans.append(baseline)
            return config_inventory.ReadScan(set(read), set(changed), complete, set(sections))
        return scan

    async def fake_prepare(_p: Any, thread_id: str, *, owner: str, repo: str, platform: Any) -> Any:
        """Stub for app_config.prepare_app_env: checks the arguments and records the call."""
        assert (thread_id, owner, repo, platform) == ("t1", "o", "r", None), (thread_id, owner, repo, platform)
        ops.append("env")
        return None

    def run(declarations: str | None, scan: Any, *, rm_fails: bool = False, **overrides: Any) -> tuple[HarvestResult, _Box]:
        """Runs one harvest against a fake sandbox holding `declarations` and the given scan; returns the result
        and the sandbox."""
        box = _Box(declarations, rm_fails=rm_fails)
        with patch.object(repo_test_config, "get_config", overrides.get("get", fake_get)), \
                patch.object(repo_test_config, "set_config", fake_set), \
                patch.object(config_inventory, "scan_reads", scan), \
                patch.object(app_config, "prepare_app_env", overrides.get("prepare", fake_prepare)):
            out = asyncio.run(harvest(box, "t1", owner="o", repo="r", run_id="r1", branch="feat/x", baseline="base0"))
        return out, box

    person = {"key": "FEATURE_X", "value": "on", "source": "user", "added_by": "ada", "updated_by": "ada"}
    old_ai = {"key": "OLD_FLAG", "value": "1", "source": "ai", "added_by": "run:r0", "proposed": True}
    store["rows"] = repo_test_config.normalize_entries([person, old_ai])
    person_before = json.loads(json.dumps(store["rows"][0]))
    declarations = "\n".join([
        json.dumps({"name": "SEARCH_URL", "secret": False, "value": "http://search.test", "purpose": "Search API base",
                    "required_at_startup": False}),
        # Review Focus 3 / C4: an "ordinary" fake credential is forced to a secret, its value dropped.
        json.dumps({"name": "STRIPE_API_KEY", "secret": False, "value": "sk_test_fake", "purpose": "Stripe payments"}),
        json.dumps({"name": "FEATURE_X", "secret": True, "value": "off", "purpose": "AI's words"}),  # C5: a person's
        "not json", json.dumps(["no", "name"]),
    ]) + "\n"
    # Code reads: SEARCH_URL, MAIL_HOST and Auth.js's AUTH_SECRET in this run's changed files,
    # LEGACY_TIMEOUT only in old code, NODE_ENV (reserved) and the test harness's BASE_URL and E2E_*
    # (platform-supplied: never listed by a harvest); OLD_FLAG is no longer read anywhere.
    platform_supplied = {"BASE_URL", "E2E_ADMIN_EMAIL"}
    read = {"SEARCH_URL", "STRIPE_API_KEY", "FEATURE_X", "MAIL_HOST", "LEGACY_TIMEOUT", "NODE_ENV", "AUTH_SECRET",
            *platform_supplied}
    out, box = run(declarations, scanning(read, {"SEARCH_URL", "MAIL_HOST", "NODE_ENV", "AUTH_SECRET", *platform_supplied}))

    assert out.declared == ["SEARCH_URL", "STRIPE_API_KEY", "FEATURE_X"], out.declared
    assert out.read == read and scans == ["base0"], (out.read, scans)
    assert out.added == ["SEARCH_URL", "STRIPE_API_KEY", "AUTH_SECRET", "MAIL_HOST", "LEGACY_TIMEOUT"], out.added
    search, mail, legacy, stripe = row("SEARCH_URL"), row("MAIL_HOST"), row("LEGACY_TIMEOUT"), row("STRIPE_API_KEY")
    # A declaration and an undeclared read in a changed file: both the AI's, from this run.
    assert (search["source"], search["added_by"], search["value"], search["proposed"]) == ("ai", "run:r1", "http://search.test", True), search
    assert (mail["source"], mail["added_by"], mail["value"]) == ("ai", "run:r1", ""), mail
    # I6: both carry the work branch they were added on (the report's "new settings" lists by branch).
    assert search["added_on"] == mail["added_on"] == "feat/x" and row("LEGACY_TIMEOUT")["added_on"] == "", (search, mail)
    # Auth.js's AUTH_SECRET is an ordinary repo setting like any other read -- a secret (C4), no value.
    auth = row("AUTH_SECRET")
    assert (auth["source"], auth["added_by"], auth["secret"], auth["value"]) == ("ai", "run:r1", True, ""), auth
    # A read only in unchanged code: found in existing code.
    assert legacy["source"] == "detected" and legacy["value"] == "", legacy
    # C4: a secret, no value -- the value is nowhere in the list.
    assert (stripe["secret"], stripe["value"], stripe["source"], stripe["purpose"]) == (True, "", "ai", "Stripe payments"), stripe
    assert "sk_test_fake" not in json.dumps(store["rows"]) and "sk_test_fake" not in json.dumps(out.repo_config)
    # C5: the person's entry is untouched.
    assert row("FEATURE_X") == person_before, row("FEATURE_X")
    # C3: an AI entry the code no longer reads is flagged on this branch; the read ones are not.
    assert row("OLD_FLAG")["unread_on"] == {"branch": "feat/x", "run_id": "r1"}, row("OLD_FLAG")
    assert search["unread_on"] is None and legacy["unread_on"] is None
    listed_now = {sandbox_env.config_key_to_env(e["key"]) for e in store["rows"]}
    assert not listed_now & {"NODE_ENV", *platform_supplied}, "reserved and platform-supplied: never added (neither ai nor detected)"
    # The file is removed only after the merge, and the env files are rewritten last.
    assert box.declarations is None and ops.index("rm") > ops.index("set") and ops[-1] == "env", ops
    return _demo_unknown_baseline_rule_5(_Box, asyncio, declarations, fake_get, fake_prepare, fake_set, ops, out, patch, read, row, run, scanning, store)


def _demo_unknown_baseline_rule_5(_Box, asyncio, declarations, fake_get, fake_prepare, fake_set, ops, out, patch, read, row, run, scanning, store):
    """Self-check, continued from _demo_review_focus_c4_ordinary: Rule 5: an unknown baseline treats every reader as changed -- LEGACY_TIMEOUT (read only in "unchanged" code) is the AI's, not "found in existing code"."""
    # Rule 5: an unknown baseline treats every reader as changed -- LEGACY_TIMEOUT (read only in
    # "unchanged" code) is the AI's, not "found in existing code"; with a baseline it stays detected.
    def run_unknown(extra: dict[str, Any]) -> HarvestResult:
        """Runs a harvest whose incomplete scan read one late name, with the extra keyword arguments."""
        with patch.object(repo_test_config, "get_config", fake_get), patch.object(repo_test_config, "set_config", fake_set), \
                patch.object(config_inventory, "scan_reads", scanning({"LATE_NAME"}, set(), complete=False)), \
                patch.object(app_config, "prepare_app_env", fake_prepare):
            return asyncio.run(harvest(_Box(None), "t1", owner="o", repo="r", run_id="r1", branch="feat/x", **extra))

    assert run_unknown({"baseline": None}).added == ["LATE_NAME"] and row("LATE_NAME")["source"] == "ai", store["rows"]
    store["rows"] = [e for e in store["rows"] if e["key"] != "LATE_NAME"]
    assert run_unknown({"baseline": "base0"}).added == ["LATE_NAME"] and row("LATE_NAME")["source"] == "detected"
    store["rows"] = [e for e in store["rows"] if e["key"] != "LATE_NAME"]

    # The names list for state: a secret carries no value; an ordinary one does.
    by_key = {r["key"]: r for r in out.repo_config or []}
    assert by_key["STRIPE_API_KEY"] == {"key": "STRIPE_API_KEY", "secret": True, "purpose": "Stripe payments"}, by_key
    assert by_key["SEARCH_URL"]["value"] == "http://search.test" and set(by_key) == {
        "FEATURE_X", "OLD_FLAG", "SEARCH_URL", "STRIPE_API_KEY", "AUTH_SECRET", "MAIL_HOST", "LEGACY_TIMEOUT"}, by_key

    # A second harvest with nothing new: no write, no file to remove, still the env rewrite.
    ops.clear()
    out, _ = run(None, scanning(read - {"NODE_ENV"} | {"OLD_FLAG"}, set()))
    assert out.added == [] and out.declared == [] and "rm" not in ops and ops[-1] == "env", ops
    assert row("OLD_FLAG")["unread_on"] is None, "read again: the flag clears"

    # Past the scan's read cap (incomplete): what the changed readers read is still added, but nothing
    # is marked unread -- SEARCH_URL and the rest, not in this partial set, stay unflagged.
    out, _ = run(None, scanning({"QUOTA_LIMIT"}, {"QUOTA_LIMIT"}, complete=False))
    return store, ops, declarations, read, _Box, out, run, scanning, row


def _demo_i4_net_s_options(out, row, store, run, scanning, ops, declarations, read, _Box):
    """Self-check continued: .NET options sections count as reads of every key under them, and exit finalize
    runs the run's last harvest with the right arguments."""
    import asyncio
    import sys
    from unittest.mock import AsyncMock, patch
    assert out.added == ["QUOTA_LIMIT"] and row("QUOTA_LIMIT")["source"] == "ai", out
    assert all(e["unread_on"] is None for e in store["rows"]), "an incomplete scan never flags"

    # I4: .NET's options pattern -- GetSection("Search") reads a section, never a setting named Search:
    # nothing named Search is added, and a listed Search__Url under it counts as read (never flagged).
    store["rows"].append(repo_test_config.normalize_entries([{"key": "Search:Url", "source": "ai", "added_by": "run:r0"}])[0])
    every = {sandbox_env.config_key_to_env(e["key"]) for e in store["rows"]} - {"Search__Url"}
    out, _ = run(None, scanning(every, set(), sections=frozenset({"Search"})))
    assert out.added == [] and row("Search__Url")["unread_on"] is None, (out, row("Search__Url"))

    # Failures are logged (recorded here, not printed) and never raised.
    warned: list[str] = []
    quiet = patch.object(logger, "warning", lambda msg, *_a, **_k: warned.append(msg))
    # The scan fails: the declarations still land, nothing is added from reads or marked unread.
    ops.clear()
    with quiet:
        out, box = run(json.dumps({"name": "QUEUE_URL", "purpose": "Jobs"}) + "\n", AsyncMock(side_effect=RuntimeError("listing failed")))
    assert out.added == ["QUEUE_URL"] and out.read == set() and box.declarations is None, out
    assert row("QUEUE_URL")["unread_on"] is None and ops[-1] == "env" and "config read scan failed" in warned[-1], (ops, warned)

    # The list can't be read (the DB): nothing raises, the declarations file stays for the next harvest.
    with quiet:
        out, box = run(declarations, scanning(read, set()), get=AsyncMock(side_effect=RuntimeError("SQL Server unreachable")))
    assert out == HarvestResult() and box.declarations == declarations, out
    # The env rewrite fails: logged, the turn goes on.
    with quiet:
        out, _ = run(None, scanning(set(), set()), prepare=AsyncMock(side_effect=RuntimeError("failed to write app.env")))
    assert out == HarvestResult() and len(warned) == 3, (out, warned)
    # The file can't be removed: a warning, the harvest goes on (the next one merges it again -- idempotent).
    with quiet:
        out, box = run(json.dumps({"name": "QUEUE_URL"}) + "\n", scanning(set(), set()), rm_fails=True)
    assert out.declared == ["QUEUE_URL"] and box.declarations is not None and "could not remove" in warned[-1], warned

    # harvest_session: the session row's repo and work branch; no row, no harvest.
    calls: list[dict[str, Any]] = []

    async def fake_harvest(_p: Any, _t: str, **kw: Any) -> HarvestResult:
        """Stub for harvest: records its keyword arguments."""
        calls.append(kw)
        return HarvestResult(declared=["X"])

    me = sys.modules[__name__]
    with patch.object(me, "harvest", fake_harvest), patch.object(session_store, "get_session", AsyncMock(
            return_value={"owner": "o", "repo": "r", "work_branch": "ai-dev-workflow/t1"})):
        assert asyncio.run(harvest_session(_Box(None), "t1", run_id="r1", baseline=None)).declared == ["X"]
    assert calls == [{"owner": "o", "repo": "r", "run_id": "r1", "branch": "ai-dev-workflow/t1", "baseline": None}], calls
    for get_session in (AsyncMock(return_value=None), AsyncMock(side_effect=RuntimeError("db down"))):
        with quiet, patch.object(me, "harvest", fake_harvest), patch.object(session_store, "get_session", get_session):
            assert asyncio.run(harvest_session(_Box(None), "t1", run_id="r1", baseline=None)) == HarvestResult()
    print("config_harvest self-check: ok")


def _demo() -> None:
    """`cd agent && uv run python -m src.config_harvest`."""
    store, ops, declarations, read, _Box, out, run, scanning, row = _demo_review_focus_c4_ordinary()
    _demo_i4_net_s_options(out, row, store, run, scanning, ops, declarations, read, _Box)


if __name__ == "__main__":  # pragma: no cover
    _demo()
