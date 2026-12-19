"""Every agent `_demo()` self-check as one pytest test, run the way CI's composite action runs it
(.github/actions/agent-demo-checks/action.yml): tracked modules under src/ that define `_demo`,
minus demo-skip.txt and demo-db.txt, each in a FRESH interpreter (`python -m <module>`) -- in-process
would share singletons, providers, graph state and cwd-relative writes between modules. Subprocess
coverage is collected through coverage's `patch = ["subprocess"]` (pyproject.toml), so `pytest --cov`
sees it. The demo-db.txt modules need a database: test_db_demo runs them in ci.yml's `db` job
(AIDW_DB_TESTS=1).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[1]
DEMO_TIMEOUT_SECONDS = 120  # the composite action's per-module `timeout 120`
# Demos that plant stdlib-shadowing modules and assert a child `python -c` imports them: coverage's
# subprocess hook (COVERAGE_PROCESS_CONFIG, read by its .pth at interpreter start) imports the real
# module first and voids the control. They run without the hook, so they are not measured.
NO_SUBPROCESS_COVERAGE = {"src.code_health"}


def _listed(name: str) -> set[str]:
    """Module names listed in agent/<name> (blank lines and comments ignored)."""
    lines = (AGENT / name).read_text(encoding="utf-8").splitlines()
    return {line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")}


def _modules_with_demo(*, db: bool = False) -> list[str]:
    """Every tracked agent module under src/ (src/db, src/gates, src/sandbox) that defines a `_demo`, as dotted
    module names: those on demo-db.txt when `db`, else those on neither demo-skip.txt nor demo-db.txt."""
    git = shutil.which("git")
    assert git, "git is not on PATH"
    tracked = subprocess.run(
        [git, "ls-files", "src/*.py", "src/db/*.py", "src/gates/*.py", "src/sandbox/*.py"],
        cwd=AGENT, capture_output=True, text=True, check=True,
    ).stdout.split()
    on_db = _listed("demo-db.txt")
    skip, mods = _listed("demo-skip.txt") | on_db, []
    for rel in dict.fromkeys(tracked):  # the pathspecs overlap; keep first-seen order
        stem = Path(rel).stem
        wanted = stem in on_db if db else stem not in skip
        if wanted and "def _demo" in (AGENT / rel).read_text(encoding="utf-8", errors="replace"):
            mods.append(rel[: -len(".py")].replace("/", "."))
    return mods


def _demo_modules() -> list[str]:
    """The demos CI runs offline: every module with a `_demo` on neither list."""
    return _modules_with_demo()


def _run(args: list[str], *, coverage: bool = True) -> None:
    """Runs the interpreter with `args` from agent/ and fails the test with the tails of stdout and stderr on
    a non-zero exit."""
    env = None if coverage else {k: v for k, v in os.environ.items() if k != "COVERAGE_PROCESS_CONFIG"}
    proc = subprocess.run([sys.executable, *args], cwd=AGENT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=DEMO_TIMEOUT_SECONDS, env=env)
    assert proc.returncode == 0, f"exit {proc.returncode}\n--- stdout\n{proc.stdout[-4000:]}\n--- stderr\n{proc.stderr[-4000:]}"


@pytest.mark.parametrize("module", _demo_modules())
def test_demo(module: str) -> None:
    """One module's `_demo` self-check passes (python -m <module>)."""
    _run(["-m", module], coverage=module not in NO_SUBPROCESS_COVERAGE)


@pytest.mark.db
@pytest.mark.skipif(os.environ.get("AIDW_DB_TESTS") != "1", reason="needs a live database (AIDW_DB_TESTS=1)")
@pytest.mark.parametrize("module", _modules_with_demo(db=True))
def test_db_demo(module: str) -> None:
    """One demo-db.txt module's self-check passes against the live database (python -m <module>)."""
    _run(["-m", module])


# Outside the loop in CI too: main.py sits outside src/, and db_migrate's __main__ migrates a live
# DB (test_db_demo runs that), so its offline _demo runs here by import.
def test_main_demo() -> None:
    """main.py's self-check passes."""
    _run(["-c", "import main; main._demo()"])


def test_run_headless_demo() -> None:
    """run_headless.py's self-check passes (it sits outside src/ too; its `python -m` starts a run)."""
    _run(["-c", "import run_headless; run_headless._demo()"])


def test_db_migrate_demo() -> None:
    """db_migrate's offline self-check passes; its `python -m` (demo-db.txt) migrates, so it runs here by import."""
    _run(["-c", "from src import db_migrate; db_migrate._demo()"])


def test_move_from_sqlserver_demo() -> None:
    """The move tool's offline self-check (its SQL Server connection settings) passes; its `python -m` moves live
    data (demo-skip.txt), so it runs here by import."""
    _run(["-c", "from src import move_from_sqlserver; move_from_sqlserver._demo()"])
