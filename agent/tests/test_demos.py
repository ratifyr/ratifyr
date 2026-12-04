"""Every agent `_demo()` self-check as one pytest test, run the way CI's composite action runs it
(.github/actions/agent-demo-checks/action.yml): tracked modules under src/ that define `_demo`,
minus demo-skip.txt, each in a FRESH interpreter (`python -m <module>`) -- in-process would share
singletons, providers, graph state and cwd-relative writes between modules. Subprocess coverage is
collected through coverage's `patch = ["subprocess"]` (pyproject.toml), so `pytest --cov` sees it.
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


def _skip() -> set[str]:
    """Module names listed in agent/demo-skip.txt (blank lines and comments ignored): demos CI does not run."""
    lines = (AGENT / "demo-skip.txt").read_text(encoding="utf-8").splitlines()
    return {line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")}


def _demo_modules() -> list[str]:
    """Every tracked agent module under src/ (src/gates, src/sandbox) that defines a `_demo`, minus the skip
    list, as dotted module names."""
    git = shutil.which("git")
    assert git, "git is not on PATH"
    tracked = subprocess.run(
        [git, "ls-files", "src/*.py", "src/gates/*.py", "src/sandbox/*.py"],
        cwd=AGENT, capture_output=True, text=True, check=True,
    ).stdout.split()
    skip, mods = _skip(), []
    for rel in dict.fromkeys(tracked):  # the pathspecs overlap; keep first-seen order
        path = AGENT / rel
        if Path(rel).stem in skip or "def _demo" not in path.read_text(encoding="utf-8", errors="replace"):
            continue
        mods.append(rel[: -len(".py")].replace("/", "."))
    return mods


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


# Outside the loop in CI too: main.py sits outside src/, and db_migrate's __main__ migrates a live
# DB, so only its offline _demo runs.
def test_main_demo() -> None:
    """main.py's self-check passes."""
    _run(["-c", "import main; main._demo()"])


def test_db_migrate_demo() -> None:
    """db_migrate's self-check passes; it is on the skip list for `python -m` and runs here by import."""
    _run(["-c", "from src import db_migrate; db_migrate._demo()"])
