"""Self-check helper: an in-memory stand-in for the sandbox repo's files, for demos that exercise code
reading and writing through `repo_files.read_repo_file`/`write_repo_file` without a sandbox."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from unittest import mock

from . import repo_files


@contextmanager
def in_memory_repo_files(store: dict[str, str]) -> Iterator[dict[str, str]]:
    """Until the block exits, `repo_files.read_repo_file`/`write_repo_file` read and write `store`
    (repo-relative path -> content) instead of a sandbox; the real functions come back on exit, even on
    an exception. Yields `store`."""

    async def _read(_provider: Any, _thread_id: str, path: str) -> str | None:
        """Stub for repo_files.read_repo_file: reads the in-memory store."""
        return store.get(path)

    async def _write(_provider: Any, _thread_id: str, path: str, content: str) -> None:
        """Stub for repo_files.write_repo_file: writes the in-memory store."""
        store[path] = content

    with mock.patch.object(repo_files, "read_repo_file", _read), mock.patch.object(repo_files, "write_repo_file", _write):
        yield store


def _demo() -> None:
    """`cd agent && uv run python -m src.fake_repo_files`."""
    import asyncio

    real = (repo_files.read_repo_file, repo_files.write_repo_file)
    with in_memory_repo_files({"a.txt": "x"}) as store:
        asyncio.run(repo_files.write_repo_file(None, "t", "b.txt", "y"))  # type: ignore[arg-type]
        assert store == {"a.txt": "x", "b.txt": "y"}, store
        assert asyncio.run(repo_files.read_repo_file(None, "t", "a.txt")) == "x"  # type: ignore[arg-type]
        assert asyncio.run(repo_files.read_repo_file(None, "t", "missing")) is None  # type: ignore[arg-type]
    assert (repo_files.read_repo_file, repo_files.write_repo_file) == real, "the real functions are back on exit"
    print("fake_repo_files self-check: ok")


if __name__ == "__main__":
    _demo()
