"""The agent's scratch folder: files that matter only while it runs on this host, which nothing needs after a
restart (run locks, run markers, the tech-stack extraction cache, the shutdown token).

`scratch_dir()` is `<tempdir>/ratifyr-agent`, where tempdir is tempfile.gettempdir(): TMPDIR, TEMP or TMP, else the
platform's default. It is created on first use. The agent and run_headless share one host, so they share the
folder (in the agent container: its tmpfs /tmp). dev.ps1 finds the shutdown token there the same way.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def scratch_dir() -> Path:
    """`<tempdir>/ratifyr-agent`, created if missing, readable by this user only. RuntimeError when it exists but
    another user owns it: anyone can create it first in a shared /tmp, and the shutdown token lives there."""
    path = Path(tempfile.gettempdir()) / "ratifyr-agent"
    path.mkdir(mode=0o700, exist_ok=True)
    if hasattr(os, "getuid") and path.stat().st_uid != os.getuid():
        raise RuntimeError(f"{path} belongs to another user: remove it, or point TMPDIR at a folder of your own")
    return path


def _demo() -> None:
    """Self-check (offline): scratch_dir() lies under tempfile.gettempdir() and exists after the call; a folder another
    user owns is refused."""
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as tmp, patch.object(tempfile, "tempdir", tmp):
        assert not (Path(tmp) / "ratifyr-agent").exists()
        path = scratch_dir()
        assert path == Path(tempfile.gettempdir()) / "ratifyr-agent" and path.is_dir(), path
        assert scratch_dir() == path, "a second call finds the folder"
        with patch.object(os, "getuid", lambda: path.stat().st_uid + 1, create=True):
            try:
                scratch_dir()
                raise AssertionError("another user's folder must be refused")
            except RuntimeError as exc:
                assert "another user" in str(exc)
    print("scratch self-check: ok")


if __name__ == "__main__":
    _demo()
