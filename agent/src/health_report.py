"""On-demand "Generate Code Health Report" job orchestration (health_report_api.py).

A plain async function, deliberately NOT a LangGraph StageSpec/node: this never touches
graph.py's checkpointer, ledger or GraphState -- it only needs a sandbox to provision, a scan to
run, and a container to tear down again. Everything stored is built in-process from returned
values, so nothing is read back from the sandbox after `_teardown` below -- safe to kill the
container immediately.

This is the Metrics Report's Code Health scope (spec 2026-10-08 §4.2, §5.1): the job resolves the
branch's HEAD SHA, computes the Code Health section with the SAME function the run's
metrics_compute uses (code_health.compute_code_health, cache-first per sha/toolchain/settings),
and stores `{"metrics_report": build_report(scope="code"), "sarif": ..., "sbom": ...}` in
`dbo.health_reports.report_json`. Security (spec §5.1): the sandbox is provisioned with NO runtime
model credential (this job never drives an agent turn, and it scans arbitrary branches on behalf of
whoever clicked), and the org's settings snapshot is pinned first, so the weights and thresholds
match a run's.

Self-check (offline, fakes only): `cd agent && uv run python -m src.health_report`.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from ratifyr_report import sarif

from . import agent_sweep, code_health, health_report_store, metrics_report, repo_files, repo_scan, runtime_settings
from .sandbox import get_sandbox_provider

logger = logging.getLogger(__name__)

# The light job provisions with an EMPTY runtime credential: sandbox.provider.runtime_auth_env then
# emits no credential variable at all, so neither the container nor any tool it runs can see one.
_NO_RUNTIME_CREDENTIAL = ""
# A completed row stored before the Metrics Report existed carries the old dashboard dict, with no
# `metrics_report` key (spec §4.2 "Old data"). Server copy, shown verbatim by the report page.
OLD_ROW_NOTICE = "This report was made before the current report format. Generate it again to see it."


async def _teardown(job_id: str) -> None:
    """Full cleanup (container AND its named workspace volume) -- not `provider.terminate`,
    which only stops the container and deliberately leaves the workspace volume for a future
    resume (see LocalDockerProvider.terminate's own docstring). A report job never resumes, so
    leaving that volume behind would be a pure leak.

    Force-remove by name rather than depending on the provider's in-memory registry: this same
    call is also what reap_orphaned_jobs uses post-restart, when that registry is guaranteed
    empty.

    # ponytail: LocalDockerProvider is the only SandboxProvider that overrides
    # discard_workspace -- AzureContainerInstanceProvider falls back to the base no-op. ACI is
    # disabled (SANDBOX_PROVIDER=azure selects a stub whose provisioning fails), so no report job
    # runs there today; re-enabling it needs AzureContainerInstanceProvider.discard_workspace
    # (name/label-based delete, matching its own `terminate`) first.
    """
    try:
        await get_sandbox_provider().discard_workspace(job_id)
    except Exception:  # noqa: BLE001 -- teardown is a cleanup courtesy; never mask the real outcome
        logger.warning("health report job %s: sandbox teardown failed", job_id, exc_info=True)


async def _resolve_sha(provider: Any, job_id: str, sha: str | None) -> str:
    """The commit to scan, checked out so the SBOM describes it too. None = the branch's HEAD at clone
    time. A requested SHA must already be in the clone (an ancestor of the branch tip, e.g. the commit
    a run measured, which finalize then builds on): the clone credential is gone by now, so nothing
    can be fetched. Recorded in the report header; a branch ref can move later, a SHA can't. Both
    SHAs pass code_health's own check (the one SHA rule, full 40/64 lowercase hex)."""
    if sha is not None:
        code_health._check_sha(sha)  # ValueError before the SHA reaches a shell command
        found = await provider.exec_in_sandbox(
            job_id, f"git cat-file -e {sha}^{{commit}} && git checkout -q --detach {sha}", runs_as="platform",  # platform git
        )
        if not found.ok:
            raise RuntimeError(f"commit {sha} is not on the requested branch")
        return sha
    result = await provider.exec_in_sandbox(job_id, "git rev-parse HEAD", runs_as="platform")
    head = (result.stdout or "").strip()
    try:
        if result.ok:
            code_health._check_sha(head)
            return head
    except ValueError:
        pass
    raise RuntimeError(f"could not resolve the scanned commit: {(result.stderr or head).strip()[:200]}")


async def _sbom(provider: Any, job_id: str) -> dict[str, Any] | None:
    """syft alone, on the checkout (HEAD == the scanned SHA), in a scan box; the scan writes the
    SBOM to repo_scan.SBOM_PATH, read back only when syft ran this time (a committed older one never
    stands in). compute_code_health may be served from code_health_cache and run no tool at all, so the
    SBOM can't ride on its scan. Not part of the byte-identical Code Health section, so a separate run
    is harmless."""
    report = await repo_scan.run_repo_scan(provider, job_id, tools=("syft",))
    if not any(t["name"] == "syft" and t["status"] == "ok" for t in report.tools):
        return None
    raw = await repo_files.read_repo_file(provider, job_id, repo_scan.SBOM_PATH)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("health report job %s: %s did not parse", job_id, repo_scan.SBOM_PATH)
        return None


def build_stored_report(
    *, job_id: str, owner: str, repo: str, branch: str, sha: str, generated_at: str,
    section: dict[str, Any], sbom: dict[str, Any] | None,
) -> dict[str, Any]:
    """What the job stores in dbo.health_reports.report_json. Pure."""
    inputs = metrics_report.ReportInputs(
        owner=owner, repo=repo, branch=branch, sha=sha, generated_at=generated_at, scope="code",
        yolo=False, code_health=section, app_health=None, framework=None, criteria=None,
        merge_ready=None, slots=None, change=None, risks=[], extra_blockers=[], run_id=job_id,
        has_sbom=sbom is not None,  # no SBOM produced: no SBOM link to 404 (?format=sbom serves this field)
    )
    return {
        "metrics_report": metrics_report.build_report(inputs, scope="code"),
        "sarif": sarif.findings_to_sarif(section["findings"]),
        "sbom": sbom,
    }


def job_view(job: dict[str, Any]) -> dict[str, Any]:
    """GET /health-reports/{job_id}'s response: a ready-to-render view model (AGENTS.md -- the page
    decides nothing). `html` is standalone_html of the stored model, or None; `notice` is the
    old-row message; `sarif`/`sbom` feed the job route's ?format= downloads. Pure."""
    stored = job.get("report_json")
    model = stored.get("metrics_report") if isinstance(stored, dict) else None
    return {
        "job_id": job["job_id"],
        "owner": job["owner"],
        "repo": job["repo"],
        "branch": job["branch"],
        "status": job["status"],
        "error": job["error_message"],
        "html": metrics_report.standalone_html(model) if model else None,
        "notice": OLD_ROW_NOTICE if job["status"] == "completed" and not model else None,
        "sarif": stored.get("sarif") if model else None,
        "sbom": stored.get("sbom") if model else None,
    }


async def run_health_report(
    job_id: str,
    *,
    owner: str,
    repo: str,
    branch: str,
    git_user_token: str,
    chat_provider: str,
    sha: str | None = None,
) -> None:
    """One health-report job: provisions a sandbox on the branch (no model credential), scans `sha` or the
    branch head with the Code Health tools plus an SBOM, and stores the report. Never raises: a failure is
    recorded on the job, and the sandbox is torn down either way."""
    # `sha`: scan this commit instead of the branch HEAD (it must be on the branch). The API never
    # sends one today; acceptance uses it to scan the exact commit a run measured.
    # This coroutine is its own asyncio task (health_report_api's create_task), so the snapshot
    # pins to this job only -- same ContextVar contract as main.py's _drive_graph.
    await runtime_settings.pin_for_session()
    provider = get_sandbox_provider()
    await health_report_store.mark_running(job_id)
    try:
        # branch/work_branch both the selected branch: this job never pushes, so there is no
        # separate work branch to check out (unlike a real session -- see branch_naming.py).
        # chat_provider only picks the image's CLI for the readiness probe; no credential rides in.
        await provider.provision(
            session_id=job_id,
            repo_clone_url=f"https://github.com/{owner}/{repo}.git",
            branch=branch,
            work_branch=branch,
            git_user_token=git_user_token,
            runtime_auth_token=_NO_RUNTIME_CREDENTIAL,
            provider=chat_provider,
        )
        # Auth Phase 3a, R6: nothing the agent left running -- the toolchain bootstrap ran the repo's
        # own config as the agent -- is live while the platform's git checks out the tree below.
        await agent_sweep.sweep(provider, job_id)
        sha = await _resolve_sha(provider, job_id, sha)
        section = await code_health.compute_code_health(provider, job_id, owner=owner, repo=repo, sha=sha)
        sbom = await _sbom(provider, job_id)
        report = build_stored_report(
            job_id=job_id, owner=owner, repo=repo, branch=branch, sha=sha,
            generated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), section=section, sbom=sbom,
        )
        await health_report_store.mark_completed(job_id, report)
    except Exception as exc:  # noqa: BLE001 -- record the failure; never leave the job stuck
        logger.exception("health report job %s failed", job_id)
        await health_report_store.mark_failed(job_id, str(exc))
    finally:
        await _teardown(job_id)


async def reap_orphaned_jobs() -> None:
    """Called once at process startup (main.py's lifespan), before any request is served.

    A report job's `try/finally` in run_health_report only tears down its container if the
    *process itself* survives to run it -- LocalDockerProvider's in-memory sandbox registry is
    wiped on every restart, and unlike a session, a report job has no resume/reopen UI that would
    ever call `provider.provision()` again for its job_id (the one path that would otherwise
    reattach and eventually let a future close tear it down). A mid-scan restart (an ordinary
    deploy) would otherwise orphan a `--rm` container forever and leave its `dbo.health_reports`
    row stuck `running`.

    Every row `list_active_jobs` returns predates this process (nothing has had a chance to
    create one yet), so each is orphaned by definition -- force-remove its container (and
    workspace volume) by job_id and mark it failed, regardless of whether that container is
    still actually running (idempotent: a no-op if it already exited on its own).
    """
    jobs = await health_report_store.list_active_jobs()
    for job in jobs:
        job_id = job["job_id"]
        logger.warning("health report job %s orphaned by a process restart -- reaping", job_id)
        await _teardown(job_id)
        await health_report_store.mark_failed(job_id, "orphaned: agent process restarted before job completed")


def _demo() -> None:
    """Offline: every collaborator is faked with patch.object, nothing touches Docker or a DB."""
    asyncio: Any
    calls: Any
    fake: Any
    fake_pin: Any
    fake_sweep: Any
    mark_failed: Any
    mark_running: Any
    patch: Any
    patches: Any
    stored: Any
    wanted: Any
    def _s01_the_provider_rule_the_job_re() -> None:
        """Cases: an empty credential emits no credential variable, and a job provisions, sweeps, resolves the
        commit, scans, stores the report and tears down in that order."""
        nonlocal asyncio, calls, fake, fake_pin, fake_sweep, mark_failed, mark_running, patch, patches, stored, wanted
        import asyncio
        from types import SimpleNamespace
        from unittest.mock import patch

        from .sandbox.provider import ExecResult, runtime_auth_env

        # 1. The provider rule the job relies on: an empty credential emits no credential variable.
        assert runtime_auth_env("claude", "") == []
        assert runtime_auth_env("copilot", "") == []
        assert runtime_auth_env("claude", "k") == [("COPILOT_GITHUB_TOKEN", ""), ("ANTHROPIC_API_KEY", "k")]
        assert runtime_auth_env("copilot", "p") == [("COPILOT_GITHUB_TOKEN", "p")]

        sha = "a" * 40
        section = {
            "sha": sha, "scanned_at": "2026-10-08T00:00:00Z", "digests": {"toolchain": "t", "settings": "s"},
            "category": {"key": "code_health", "label": "Code Health", "score": 90, "status": "measured",
                         "basis": "b", "rows": [], "issues": {"items": [], "more": 0}, "context": []},
            "findings": [{"rule_id": "r1", "severity": "high", "title": "t", "path": "src/x.ts", "line": 3,
                          "finding_key": "k1", "tool": "semgrep", "category": "sast", "fixable": True}],
            "gating_findings": [], "tools": [{"name": "semgrep", "status": "ok"}], "degraded": [],
        }
        calls = []

        class FakeProvider:
            """Stand-in sandbox provider recording provision, exec and teardown; exec answers the resolved
            commit."""
            async def provision(self, **kwargs: Any) -> None:
                """Records the provision call."""
                calls.append(("provision", kwargs))

            async def exec_in_sandbox(self, session_id: str, command: str, *, runs_as: str, **_: Any) -> ExecResult:
                """Records a platform git command and answers the commit sha."""
                assert runs_as == "platform", (runs_as, command)  # platform git (Auth Phase 3a, R2)
                calls.append(("exec", command))
                return ExecResult(0, sha + "\n", "")

            async def discard_workspace(self, session_id: str) -> None:
                """Records the teardown."""
                calls.append(("teardown", session_id))

        fake = FakeProvider()

        async def fake_pin() -> None:
            """Stub for runtime_settings.pin_for_session: records the call."""
            calls.append(("pin", None))

        async def fake_sweep(_p: Any, job_id: str) -> bool:
            """Stub for agent_sweep.sweep: records the call."""
            calls.append(("sweep", job_id))  # stood in for: its kill -1 never runs anywhere but a sandbox
            return True

        async def fake_compute(provider: Any, thread_id: str, *, owner: str, repo: str, sha: str) -> dict:
            """Stub for code_health.compute_code_health: records the call and returns the canned section."""
            calls.append(("compute", (thread_id, owner, repo, sha)))
            return section

        async def fake_scan(provider: Any, thread_id: str, **kwargs: Any) -> Any:
            """Stub for the SBOM scan: records which tools ran; syft ran fine."""
            calls.append(("scan", kwargs.get("tools")))
            return SimpleNamespace(tools=({"name": "syft", "status": "ok"},))

        async def fake_read(provider: Any, thread_id: str, path: str) -> str:
            """Stub for the SBOM read: an empty CycloneDX document, where the scan persists it."""
            assert path == repo_scan.SBOM_PATH, path
            return json.dumps({"bomFormat": "CycloneDX", "components": []})

        def fake_build(inputs: Any, *, scope: str) -> dict:
            """Stub for building the report: records the inputs and returns a minimal report."""
            calls.append(("build", inputs))
            return {"scope": scope, "header": {"sha": inputs.sha}}

        stored = {}

        async def mark_running(job_id: str) -> None:
            """Stub for health_report_store.mark_running."""
            stored["running"] = job_id

        async def mark_completed(job_id: str, report: dict) -> None:
            """Stub for health_report_store.mark_completed."""
            stored["report"] = report

        async def mark_failed(job_id: str, message: str) -> None:
            """Stub for health_report_store.mark_failed."""
            stored["failed"] = message

        with patch.object(runtime_settings, "pin_for_session", fake_pin), \
             patch.object(agent_sweep, "sweep", fake_sweep), \
             patch.object(code_health, "compute_code_health", fake_compute), \
             patch.object(repo_scan, "run_repo_scan", fake_scan), \
             patch.object(repo_files, "read_repo_file", fake_read), \
             patch.object(metrics_report, "build_report", fake_build), \
             patch.object(health_report_store, "mark_running", mark_running), \
             patch.object(health_report_store, "mark_completed", mark_completed), \
             patch.object(health_report_store, "mark_failed", mark_failed), \
             patch(f"{__name__}.get_sandbox_provider", lambda: fake):
            asyncio.run(run_health_report(
                "job-1", owner="o", repo="r", branch="main", git_user_token="gh", chat_provider="claude",
            ))

        assert "failed" not in stored, stored
        names = [name for name, _ in calls]
        # 2. Settings pinned before anything is measured.
        assert names[0] == "pin" and names.index("pin") < names.index("compute"), names
        # Auth Phase 3a, R6: the blocking sweep after provisioning, before the platform's git reads or
        # checks out the tree.
        assert names.index("provision") < names.index("sweep") < names.index("exec"), names
        # 3. No model credential reaches the container.
        provision = dict(calls[names.index("provision")][1])
        assert provision["runtime_auth_token"] == "" and "runtime_auth_kind" not in provision, provision
        assert runtime_auth_env(provision["provider"], provision["runtime_auth_token"]) == []
        # 4. The scanned SHA is the resolved HEAD, recorded in the model and passed to compute.
        assert calls[names.index("compute")][1] == ("job-1", "o", "r", sha)
        built = calls[names.index("build")][1]
        assert built.scope == "code" and built.sha == sha and built.code_health is section and built.run_id == "job-1"
        assert built.app_health is None and built.framework is None and built.criteria is None and built.slots is None
        # 5. Stored shape: the code-scope model, server-built SARIF from the same findings, the SBOM.
        report = stored["report"]
        assert set(report) == {"metrics_report", "sarif", "sbom"}, report
        assert report["metrics_report"] == {"scope": "code", "header": {"sha": sha}}
        assert report["sarif"] == sarif.findings_to_sarif(section["findings"])
        assert report["sbom"] == {"bomFormat": "CycloneDX", "components": []}
        assert ("scan", ("syft",)) in calls and names[-1] == "teardown", names
        # 5a. The SBOM Details link only when syft produced one (the ?format=sbom route 404s on None).
        with patch.object(metrics_report, "build_report", fake_build):
            for sbom, listed in ((None, False), ({"bomFormat": "CycloneDX"}, True)):
                build_stored_report(job_id="j", owner="o", repo="r", branch="main", sha=sha, generated_at="t",
                                    section=section, sbom=sbom)
                assert calls[-1][0] == "build" and calls[-1][1].has_sbom is listed, (sbom, calls[-1])

        # 5b. A requested SHA is checked out and scanned instead of HEAD; a malformed one never reaches a shell.
        patches = (
            patch.object(runtime_settings, "pin_for_session", fake_pin),
            patch.object(agent_sweep, "sweep", fake_sweep),
            patch.object(code_health, "compute_code_health", fake_compute),
            patch.object(repo_scan, "run_repo_scan", fake_scan),
            patch.object(repo_files, "read_repo_file", fake_read),
            patch.object(metrics_report, "build_report", fake_build),
            patch.object(health_report_store, "mark_running", mark_running),
            patch.object(health_report_store, "mark_completed", mark_completed),
            patch.object(health_report_store, "mark_failed", mark_failed),
            patch.object(logger, "exception", lambda *a, **_k: None),
            patch(f"{__name__}.get_sandbox_provider", lambda: fake),
        )
        wanted = "b" * 40
    _s01_the_provider_rule_the_job_re()
    def _s02_a_failure_is_recorded_and_th() -> None:
        """Cases: a requested sha is checked out exactly, a sha that is not a full commit id is refused with
        nothing run, and a failed scan is recorded on the job with the sandbox still torn down."""
        for bad_or_good in (wanted, "HEAD; rm -rf /"):
            calls.clear()
            stored.clear()
            for p in patches:
                p.start()
            try:
                asyncio.run(run_health_report(
                    "job-3", owner="o", repo="r", branch="main", git_user_token="gh", chat_provider="claude",
                    sha=bad_or_good,
                ))
            finally:
                for p in patches:
                    p.stop()
            commands = [arg for name, arg in calls if name == "exec"]
            if bad_or_good == wanted:
                assert commands[0] == f"git cat-file -e {wanted}^{{commit}} && git checkout -q --detach {wanted}", commands
                assert ("compute", ("job-3", "o", "r", wanted)) in calls and "failed" not in stored, (calls, stored)
            else:
                assert commands == [] and stored["failed"].startswith("code health: not a full commit SHA"), (commands, stored)

        def _s02_a_failure_is_recorded_and_th_rest() -> None:
            """6. A failure is recorded and the sandbox still torn down."""
            # 6. A failure is recorded and the sandbox still torn down.
            calls.clear()
            stored.clear()

            async def boom(*_a: Any, **_k: Any) -> dict:
                """A scan that raises."""
                raise RuntimeError("scan exploded")

            with patch.object(logger, "exception", lambda *a, **_k: calls.append(("logged", a[0]))), \
                 patch.object(runtime_settings, "pin_for_session", fake_pin), \
                 patch.object(agent_sweep, "sweep", fake_sweep), \
                 patch.object(code_health, "compute_code_health", boom), \
                 patch.object(health_report_store, "mark_running", mark_running), \
                 patch.object(health_report_store, "mark_failed", mark_failed), \
                 patch(f"{__name__}.get_sandbox_provider", lambda: fake):
                asyncio.run(run_health_report(
                    "job-2", owner="o", repo="r", branch="main", git_user_token="gh", chat_provider="claude",
                ))
            assert stored["failed"] == "scan exploded" and calls[-1] == ("teardown", "job-2"), (stored, calls)
            assert ("logged", "health report job %s failed") in calls, calls

            # 7. job_view: new row -> html + downloads; old row -> notice; in-flight -> neither.
            base = {"job_id": "j", "owner": "o", "repo": "r", "branch": "main", "error_message": None}
            model = {"scope": "code"}
            with patch.object(metrics_report, "standalone_html", lambda m: "<!doctype html>" + m["scope"]):
                new = job_view({**base, "status": "completed",
                                "report_json": {"metrics_report": model, "sarif": {"version": "2.1.0"}, "sbom": {"x": 1}}})
                old = job_view({**base, "status": "completed", "report_json": {"summary": {"health_score": 87}}})
                running = job_view({**base, "status": "running", "report_json": None})
                failed = job_view({**base, "status": "failed", "report_json": None, "error_message": "boom"})
            assert new["html"] == "<!doctype html>code" and new["notice"] is None
            assert new["sarif"] == {"version": "2.1.0"} and new["sbom"] == {"x": 1}
            assert old["html"] is None and old["notice"] == OLD_ROW_NOTICE and old["sarif"] is None and old["sbom"] is None
            assert running["html"] is None and running["notice"] is None
            assert failed["error"] == "boom" and failed["notice"] is None
            assert "report" not in new, "the raw stored blob is never sent to the page"
            print("health_report self-check OK")
        _s02_a_failure_is_recorded_and_th_rest()
    _s02_a_failure_is_recorded_and_th()


if __name__ == "__main__":
    _demo()
