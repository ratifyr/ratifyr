"""The scan box: the full check runs in a short-lived container of its own, never in the workspace.

The scanners (repo_scan.BOX_TOOLS: codescan's ratifyr profile, the static tools that neither run
repository code nor need an install) come from ratifyr/images' codescan image, pinned by digest
(DEFAULT_SCAN_IMAGE, or AIDW_SCAN_IMAGE); repo_scan runs them as one `codescan scan` in the box. Moving
that digest updates every scanner, its rule packs and its baked data; the session sandbox is not
rebuilt. The workspace keeps only what runs while code is being written (the Stop hooks' quick checks)
and the tools that need its toolchain or a build (repo_scan.TOOLS).

One box per scan (open_box):

1. Snapshot, inside the sandbox, as one tar file, by the side allowed to read the content: a commit
   extraction (code_health.extract_commit) and its unfiltered twin by the platform, or the live tree's
   files the next commit would hold (`git ls-files -co --exclude-standard`) by the agent, so a link the
   agent plants can never make the platform read its own secrets.
2. Copy-out: `docker cp <sandbox>:<tar> -` (which never follows a link) piped into a filler container
   that unpacks it into a fresh volume, aidw-scansrc-<tag>, keeping only its tree/ and tree.full/ (the
   live tar is agent-writable until copied: whatever else it holds is dropped, _FILL). The bytes
   stream; the agent never holds the tree in memory. A marker file names the snapshot, and the box
   checks it before it scans.
3. The box: no network, read-only root filesystem, no capabilities, no-new-privileges, the sandbox's
   seccomp profile, codescan's own uid 10001, no credentials and no Docker socket. The volume is
   mounted read-only at MOUNT (/scan): the tree at TREE, its unfiltered twin at TREE_FULL; scanners
   write only to a tmpfs at TREE/agent-work. The session's scan-data volume (sandbox/scan_data.py) is
   mounted read-only at /opt/aidw/scandata. Nothing covers the image's own rule packs: the general
   semgrep pass reads them at the path repo_scan.box_env names (/opt/ratifyr/codescan/semgrep-rules,
   ids `opt.ratifyr.codescan.semgrep-rules.*`), the platform pass at its fixed one (ids
   `opt.aidw.semgrep-rules.aidw-platform.*`).
4. ScanBox.exec_in_sandbox has the provider's signature plus `env` (`runs_as` means nothing here: the
   box has one user).
5. Teardown: the snapshot tar goes once copied, the box and the volume in `finally`. A box outlives a
   crashed agent by at most `lifetime_seconds` (it is `sleep`, run with --rm); a crash's volume is
   removed by a later open once it is a day old (its name carries its creation time; one still mounted
   refuses removal).

A probe box (open_box with source=None) has no tree: it answers version probes for the Code Health
cache key (repo_scan.toolchain_lines, code_health._platform_data_line) before any extraction.

The quick checks (the Stop hooks' bandit and eslint-security, gates/quick_scan.py) run in the workspace,
which has no route to Docker, so their tools come from the same scan image another way: quick_tools_args
copies codescan's bandit venv and lint tree, once per image, into a root-owned volume
(aidw-quicktools-<12 hex of the image id>) that every sandbox mounts read-only at QUICK_TOOLS_DIR, the
path the venv's scripts name. The workspace image ships no scanner; moving the scan image's digest moves
the quick checks too. The venv runs on the workspace's own Python, so both images must stay on one
Ubuntu release (ratifyr/images builds them on one).
"""

from __future__ import annotations

import asyncio
import logging
import posixpath
import secrets
import shlex
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import config as workflow_config
from . import local_docker, scan_data, tools_installer
from .provider import ExecResult

logger = logging.getLogger(__name__)

# ghcr.io/ratifyr/codescan, pinned by digest: equal to .github/codescan.digest (release.yml checks it;
# Renovate moves both in its ratifyr/images digest group).
DEFAULT_SCAN_IMAGE = "ghcr.io/ratifyr/codescan@sha256:ed08f1b98cbcecd2bc37c1bccfd3f548ee6634866092c8caa3acc1aeb8c01423"
# ghcr.io/ratifyr/appscan, the running-app checks' image (provider.run_app_scan), pinned by digest: equal to
# .github/appscan.digest, built from the same images commit as the codescan image (ci.yml's codescan-pin check).
DEFAULT_APP_SCAN_IMAGE = "ghcr.io/ratifyr/appscan@sha256:e33f19086a9397b4b191caa6ba848693599c469653bc927b280b4f8d951377fc"
APP_SCAN_LABEL = "org.ratifyr.app-scan"
# A scanner container's own fresh /tmp, private to it (its root is read-only): the box's and an app scan's.
PRIVATE_TMP = ("--tmpfs", "/tmp")
LABEL = "org.ratifyr.scan-box"
VOLUME_PREFIX = "aidw-scansrc-"
MOUNT = "/scan"
TREE = f"{MOUNT}/tree"
TREE_FULL = f"{MOUNT}/tree.full"
_MARKER = ".aidw-snapshot"
_SCAN_UID = "10001"  # codescan's own USER
_LEFTOVER_AGE_SECONDS = 86400  # a scan volume this old is a crashed agent's: no scan runs a day
_ISOLATION = (
    "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--security-opt", f"seccomp={local_docker.SECCOMP_PROFILE}",
)
# Unpacks the snapshot ($1, the one member of docker cp's archive) into a staging dir and keeps only its
# tree/ and tree.full/, each a real directory: a live snapshot sits in the agent-writable agent-work/
# until it is copied, so nothing in it may reach the volume's other paths (the marker), and
# tree/agent-work -- the box's tmpfs mountpoint -- is always a fresh real directory, never a link the
# repo committed (a mount follows one: it could cover any path of the box). GNU
# tar keeps every member inside the staging dir (no `..`, no absolute names, unsafe links made last).
# Then the volume is readable by the box's user and writable by nobody but root.
_FILL = (
    'set -eu; mkdir /v/.in; tar -xOf - "$1" | tar -x -C /v/.in --no-same-owner --no-same-permissions; '
    'for t in tree tree.full; do if [ -d "/v/.in/$t" ] && [ ! -L "/v/.in/$t" ]; then mv "/v/.in/$t" "/v/$t"; fi; done; '
    "rm -rf /v/.in; mkdir -p /v/tree; rm -rf /v/tree/agent-work; mkdir /v/tree/agent-work; "
    'printf %s "$2" > /v/' + _MARKER + "; chmod -R a+rX,go-w /v"
)
# The quick checks' tools, at the path codescan keeps them (the venv's scripts name it).
QUICK_TOOLS_DIR = "/opt/ratifyr/codescan"
QUICK_TOOLS_PREFIX = "aidw-quicktools-"
# Copies them into the volume once: under a lock, behind a marker written last, so concurrent session
# starts copy once and a half-done copy is redone.
_QUICK_FILL = (
    "set -eu; exec 9>/v/.lock; flock 9; [ -e /v/.complete ] && exit 0; rm -rf /v/bandit /v/lint; "
    f"cp -a {QUICK_TOOLS_DIR}/bandit {QUICK_TOOLS_DIR}/lint /v/; chmod -R a+rX,go-w /v; touch /v/.complete"
)


def scan_image() -> str:
    """The image every scan box runs: AIDW_SCAN_IMAGE if set, else DEFAULT_SCAN_IMAGE. Read at each open."""
    return (workflow_config.SCAN_IMAGE or "").strip() or DEFAULT_SCAN_IMAGE


def app_scan_image() -> str:
    """The image every app scan runs: AIDW_APP_SCAN_IMAGE if set, else DEFAULT_APP_SCAN_IMAGE. Read at each call."""
    return (workflow_config.APP_SCAN_IMAGE or "").strip() or DEFAULT_APP_SCAN_IMAGE


async def quick_tools_args(image: str) -> list[str]:
    """`docker create` args mounting the quick checks' tools from `image` read-only at QUICK_TOOLS_DIR (see
    the module docstring): the image's volume, filled by an isolated root container from it when new;
    other images' volumes are removed once no container mounts them. Raises RuntimeError when the image
    is not here (and cannot be pulled) or the copy fails."""
    pull = local_docker.image_pull_policy(image)
    image_id = await scan_data._image_id(image, pull)
    if not image_id:
        raise RuntimeError(f"scan box: no scan image {image} here, so no quick-check tools for the workspace")
    volume = f"{QUICK_TOOLS_PREFIX}{image_id.removeprefix('sha256:')[:12]}"
    await _docker(
        "run", "--rm", "--pull", pull, *_ISOLATION, "--read-only", "--user", "0", "-v", f"{volume}:/v",
        "--entrypoint", "/bin/sh", image, "-c", _QUICK_FILL, what="copying the quick-check tools out", long=True,
    )
    await _quietly("removing older quick-check tool volumes", lambda: tools_installer.prune(QUICK_TOOLS_PREFIX, volume))
    return ["-v", f"{volume}:{QUICK_TOOLS_DIR}:ro"]


@dataclass(frozen=True)
class ScanBox:
    """A running scan box: execs run in `workdir` (TREE, or / for a probe box)."""
    container_id: str
    workdir: str

    async def exec_in_sandbox(
        self, session_id: str, command: str, *, runs_as: str = "", timeout_seconds: float | None = None,
        stdin: bytes | None = None, env: Mapping[str, str] | None = None,
    ) -> ExecResult:
        """Runs `command` with /bin/sh in the box (the provider's exec signature; `runs_as` and
        `session_id` mean nothing here), with `env` set for it. None as the timeout is the docker admin
        default, as for a sandbox exec."""
        env_args = [arg for key, value in (env or {}).items() for arg in ("-e", f"{key}={value}")]
        returncode, stdout, stderr = await local_docker._run_docker(
            "exec", *(("-i",) if stdin is not None else ()), "-w", self.workdir, *env_args, self.container_id,
            "/bin/sh", "-c", command, input_bytes=stdin, timeout_seconds=timeout_seconds,
        )
        return ExecResult(returncode=returncode, stdout=stdout, stderr=stderr)


async def _snapshot(provider: Any, thread_id: str, commit_root: str | None, tag: str) -> str:
    """Writes the snapshot tar inside the sandbox and returns its path: the extraction at `commit_root`
    and its unfiltered twin (as tree/ and tree.full/) by the platform, else the live tree's
    committable files (as tree/) by the agent. Raises RuntimeError when the tar cannot be written."""
    q = shlex.quote
    if commit_root is not None:
        parent, name = posixpath.split(commit_root.rstrip("/"))
        out = f"{parent}/{name}.scan-{tag}.tar"
        # `S`: a symlink's target is the repo's own text, never renamed.
        command = f"tar -C {q(parent)} --transform {q(f's,^{name},tree,S')} -cf {q(out)} {q(name)} {q(name + '.full')}"
        runs_as = "platform"
    else:
        out = f"{local_docker.WORKSPACE_DIR_IN_CONTAINER}/agent-work/scan-{tag}.tar"
        command = (
            "mkdir -p agent-work && git ls-files -co --exclude-standard -z | "
            f"tar --null --no-recursion --ignore-failed-read --transform 's,^,tree/,S' -T - -cf {q(out)}"
        )
        runs_as = "agent:verify"
    result = await provider.exec_in_sandbox(
        thread_id, command, runs_as=runs_as, timeout_seconds=workflow_config.REPO_SCAN_TOOL_TIMEOUT_SECONDS,
    )
    if not result.ok:
        raise RuntimeError(f"scan box: cannot write the snapshot (exit {result.returncode}): {result.stderr or result.stdout}")
    return out


async def _pipe(src: tuple[str, ...], dst: tuple[str, ...], timeout: float) -> str | None:
    """Runs `docker <src>` with its stdout streamed into `docker <dst>`'s stdin. None when both exit 0,
    else what went wrong. Both stderrs are read while the bytes flow (a full stderr pipe would stall
    the copy); both processes are killed on a timeout or a cancellation."""
    source = await asyncio.create_subprocess_exec(
        "docker", *src, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    sink = await asyncio.create_subprocess_exec(
        "docker", *dst, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
    )

    async def pump() -> None:
        """Copies the source's stdout into the sink's stdin, then closes it."""
        assert source.stdout is not None and sink.stdin is not None
        try:
            while chunk := await source.stdout.read(1 << 16):
                sink.stdin.write(chunk)
                await sink.stdin.drain()
        finally:
            sink.stdin.close()

    assert source.stderr is not None and sink.stderr is not None
    try:
        _, src_err, dst_err, _, _ = await asyncio.wait_for(
            asyncio.gather(pump(), source.stderr.read(), sink.stderr.read(), source.wait(), sink.wait()), timeout,
        )
    except BaseException:
        for proc in (source, sink):
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        raise
    if source.returncode == 0 and sink.returncode == 0:
        return None
    return (f"docker {src[0]} exit {source.returncode}: {src_err.decode('utf-8', 'replace').strip()} | "
            f"docker {dst[0]} exit {sink.returncode}: {dst_err.decode('utf-8', 'replace').strip()}")


async def _docker(*args: str, what: str, input_bytes: bytes | None = None, long: bool = False) -> str:
    """`docker <args>`'s stdout; RuntimeError naming `what` with Docker's own error on a non-zero exit."""
    timeout = workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS if long else None
    returncode, out, err = await local_docker._run_docker(*args, input_bytes=input_bytes, timeout_seconds=timeout)
    if returncode != 0:
        raise RuntimeError(f"scan box: {what} failed (exit {returncode}): {err or out}")
    return out


async def _fill(thread_id: str, snapshot: str, volume: str, image: str, pull: str, tag: str) -> None:
    """Fills `volume` with the snapshot streamed out of the sandbox."""
    filler = ("run", "-i", "--rm", "--pull", pull, *_ISOLATION, "--read-only", "--user", "0", "-v", f"{volume}:/v")
    container = f"{local_docker._CONTAINER_NAME_PREFIX}{thread_id}"
    error = await _pipe(
        ("cp", f"{container}:{snapshot}", "-"),
        (*filler, "--entrypoint", "/bin/sh", image, "-c", _FILL, "fill", posixpath.basename(snapshot), tag),
        workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
    )
    if error is not None:
        raise RuntimeError(f"scan box: copying the snapshot out failed: {error}")


async def _start(image: str, pull: str, tag: str, volume: str | None, lifetime_seconds: int) -> ScanBox:
    """Starts the box (see the module docstring) and, with a tree, checks it holds this scan's snapshot
    (RuntimeError when it does not; open_box removes the box)."""
    mounts: list[str] = []
    if volume is not None:
        mounts = ["-v", f"{volume}:{MOUNT}:ro", "--tmpfs", f"{TREE}/agent-work:uid={_SCAN_UID},gid={_SCAN_UID},mode=0700"]
    out = await _docker(
        "run", "-d", "--rm", "--name", _box_name(tag), "--label", LABEL, "--pull", pull, *_ISOLATION,
        "--read-only", "--user", _SCAN_UID, "-e", "HOME=/tmp", *PRIVATE_TMP, *mounts,
        *await scan_data.mount_args(image), "--entrypoint", "/bin/sleep", image, str(lifetime_seconds),
        what="starting the scan box", long=True,
    )
    box = ScanBox(container_id=out.strip(), workdir=TREE if volume is not None else "/")
    if volume is not None:
        check = await box.exec_in_sandbox("", f"cat {MOUNT}/{_MARKER}", runs_as="box")
        if not check.ok or check.stdout.strip().splitlines()[:1] != [tag]:
            raise RuntimeError(f"scan box: the volume does not hold this scan's snapshot: {check.stdout or check.stderr}")
    return box


def _box_name(tag: str) -> str:
    """The scan box's container name: open_box removes the box by it, so a start cancelled after `docker run`
    made the container (before its id came back) still removes it."""
    return f"aidw-scanbox-{tag}"


async def _quietly(what: str, step: Callable[[], Awaitable[Any]]) -> None:
    """Runs a teardown step; a failure is logged, never raised over the scan's own outcome."""
    try:
        await step()
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("scan box: %s failed", what, exc_info=True)


@asynccontextmanager
async def open_box(
    provider: Any, thread_id: str, *, source: str | None, lifetime_seconds: int,
) -> AsyncIterator[ScanBox]:
    """A running scan box for one scan. `source`: "live" (the live tree's committable files), the
    sandbox path of a commit extraction (code_health.extract_commit), or None (a probe box with no
    tree). Raises RuntimeError when the snapshot, the copy or the box fails; everything it made is
    removed on the way out, whatever happened."""
    image = scan_image()
    pull = local_docker.image_pull_policy(image)
    tag = secrets.token_hex(6)
    volume = f"{VOLUME_PREFIX}{int(time.time())}-{tag}" if source is not None else None
    snapshot: str | None = None
    started = False

    async def drop_snapshot() -> None:
        """Removes the snapshot tar from the sandbox, as the side that wrote it."""
        assert snapshot is not None
        await provider.exec_in_sandbox(
            thread_id, f"rm -f -- {shlex.quote(snapshot)}", runs_as="agent" if source == "live" else "platform")

    try:
        if volume is not None:
            await _quietly("removing leftover volumes", _prune_leftovers)
            await _docker("volume", "create", "--label", LABEL, volume, what="creating the snapshot volume")
            snapshot = await _snapshot(provider, thread_id, None if source == "live" else source, tag)
            await _fill(thread_id, snapshot, volume, image, pull, tag)
            await _quietly("removing the snapshot", drop_snapshot)
            snapshot = None
        started = True
        yield await _start(image, pull, tag, volume, lifetime_seconds)
    finally:
        if started:  # by name, not id: a cancelled or failed start may have made the box without returning it
            await _quietly("removing the box", lambda: _docker("rm", "-f", _box_name(tag), what="removing the box"))
        if volume is not None:
            await _quietly("removing the volume", lambda: _docker("volume", "rm", "-f", volume, what="removing the volume"))
        if snapshot is not None:
            await _quietly("removing the snapshot", drop_snapshot)


async def _prune_leftovers() -> None:
    """Removes scan volumes a crashed agent left: labelled, named with a creation time over a day ago.
    Never one in use (Docker refuses), never a fresh one another scan is still filling."""
    listed = await _docker("volume", "ls", "-q", "--filter", f"label={LABEL}", what="listing scan volumes")
    for name in listed.split():
        created = name.removeprefix(VOLUME_PREFIX).split("-", 1)[0]
        if created.isdigit() and time.time() - int(created) > _LEFTOVER_AGE_SECONDS:
            await local_docker._run_docker("volume", "rm", name)


def _demo_harness(marker: str | None = None, *, cancel_marker: bool = False,
                  ) -> tuple[Any, list[tuple[str, ...]], list[tuple[str, str]], Any]:
    """(fake provider, docker calls, provider execs (runs_as, command), run(source)): a scripted Docker in
    which the box's marker reads `marker` (None: the scan's own tag), or the marker read is cancelled
    (`cancel_marker`: the box exists, its start has not returned), and run(source) opens a box, runs one
    exec in it and returns (box, the exec's docker args)."""
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import patch

    sent: list[tuple[str, ...]] = []
    execs: list[tuple[str, str]] = []
    state: dict[str, str] = {}

    class _Sandbox:
        """Stand-in session provider: records each exec with its user."""

        async def exec_in_sandbox(self, _thread_id: str, command: str, *, runs_as: str, **_kw: Any) -> Any:
            """Records the exec; every one succeeds."""
            execs.append((runs_as, command))
            return SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")

    async def _run_docker(*args: str, **_kw: Any) -> tuple[int, str, str]:
        """Stub for local_docker._run_docker: answers the volume listing, the box start and the marker read."""
        sent.append(args)
        if args[:2] == ("volume", "ls"):
            return 0, f"{VOLUME_PREFIX}1000-aaaa\n{VOLUME_PREFIX}{int(time.time())}-bbbb\n", ""
        if args[:2] == ("run", "-d"):
            return 0, "cid\n", ""
        if args[0] == "exec" and _MARKER in args[-1] and cancel_marker:
            raise asyncio.CancelledError
        if args[0] == "exec" and _MARKER in args[-1]:
            return 0, f"{marker if marker is not None else state['tag']}\n", ""
        return 0, "", ""

    async def _fake_pipe(src: tuple[str, ...], dst: tuple[str, ...], _timeout: float) -> str | None:
        """Stub for _pipe: records both sides and the scan's tag (the filler's last argument)."""
        sent.extend((("pipe-src", *src), ("pipe-dst", *dst)))
        state["tag"] = dst[-1]
        return None

    async def _mounts(_image: str) -> list[str]:
        """Stub for scan_data.mount_args: one read-only scan-data volume."""
        return ["-v", f"{scan_data.VOLUME_PREFIX}x:{scan_data.MOUNT}:ro"]

    def run(source: str | None) -> tuple[ScanBox, tuple[str, ...]]:
        """Opens a box on `source` against the fakes, execs `true` in it, and returns the box and that exec."""
        sent.clear()
        execs.clear()

        async def _go() -> tuple[ScanBox, tuple[str, ...]]:
            """The open, one exec, and the close."""
            async with open_box(_Sandbox(), "t1", source=source, lifetime_seconds=60) as box:
                await box.exec_in_sandbox("t1", "true", runs_as="agent:verify")
                return box, sent[-1]

        with patch.object(local_docker, "_run_docker", _run_docker), patch.object(scan_data, "mount_args", _mounts), \
                patch.object(sys.modules[__name__], "_pipe", _fake_pipe):
            return asyncio.run(_go())

    return _Sandbox(), sent, execs, run


def _demo_quick_tools() -> None:
    """The quick checks' tools: copied out of the scan image by an isolated root container into that image's
    own volume, mounted read-only where the venv's scripts point, other images' volumes pruned; no scan
    image means no mount at all, never an empty one."""
    from unittest.mock import patch

    sent: list[tuple[str, ...]] = []
    volume = f"{QUICK_TOOLS_PREFIX}abababababab"

    async def _run_docker(*args: str, **_kw: Any) -> tuple[int, str, str]:
        """Stub for local_docker._run_docker: the image id, two tool volumes, success otherwise."""
        sent.append(args)
        if args[:2] == ("image", "inspect"):
            return 0, "sha256:" + "ab" * 32 + "\n", ""
        if args[:2] == ("volume", "ls"):
            return 0, f"{QUICK_TOOLS_PREFIX}000000000000\n{volume}\n", ""
        return 0, "", ""

    with patch.object(local_docker, "_run_docker", _run_docker):
        mount = asyncio.run(quick_tools_args("ratifyr-codescan:dev"))
    assert mount == ["-v", f"{volume}:{QUICK_TOOLS_DIR}:ro"], mount
    fill = next(a for a in sent if a[0] == "run")
    assert all(flag in fill for flag in _ISOLATION) and "--read-only" in fill and f"{volume}:/v" in fill, fill
    assert fill[fill.index("--user") + 1] == "0" and fill[-1] == _QUICK_FILL, fill
    assert "flock 9" in _QUICK_FILL and _QUICK_FILL.endswith("touch /v/.complete"), _QUICK_FILL
    assert [a for a in sent if a[:2] == ("volume", "rm")] == [("volume", "rm", f"{QUICK_TOOLS_PREFIX}000000000000")], sent

    async def _no_image(*_args: str, **_kw: Any) -> tuple[int, str, str]:
        """Stub for local_docker._run_docker on a host without the scan image."""
        return 1, "", "No such image"

    with patch.object(local_docker, "_run_docker", _no_image):
        try:
            asyncio.run(quick_tools_args("ratifyr-codescan:dev"))
            raise AssertionError("no scan image: refused")
        except RuntimeError as exc:
            assert "no scan image" in str(exc), exc


def _isolated(args: tuple[str, ...]) -> bool:
    """Whether a recorded `docker run` carries every isolation flag and a read-only root filesystem."""
    return set(_ISOLATION) <= set(args) and "--read-only" in args


def _demo_live() -> None:
    """A live-tree box: the agent's snapshot, the isolated filler and box, teardown and the leftover prune."""
    _, sent, execs, run = _demo_harness()
    box, exec_args = run("live")
    # The live snapshot: the committable files, written by the agent inside the repo's ignored agent-work/.
    (who, snap), (rm_who, rm) = execs
    assert who == "agent:verify", who
    assert "git ls-files -co --exclude-standard -z" in snap and "s,^,tree/,S" in snap, snap
    assert rm_who == "agent" and rm.startswith("rm -f -- /workspace/repo/agent-work/scan-"), rm
    # Copy-out: docker cp of that file from this session's sandbox into an isolated root filler.
    calls = {a[0]: a for a in sent if a[0] in ("pipe-src", "pipe-dst")}
    src, dst = calls["pipe-src"], calls["pipe-dst"]
    assert src[1:] == ("cp", f"{local_docker._CONTAINER_NAME_PREFIX}t1:{snap.rsplit(' ', 1)[1]}", "-"), src
    assert _isolated(dst) and dst[dst.index("--user") + 1] == "0", dst
    # One filler only: the snapshot. The rule packs are the image's own; nothing is copied in beside it.
    assert [a for a in sent if a[:2] == ("run", "-i")] == [], sent
    _demo_live_box(sent, box, exec_args)


def _demo_live_box(sent: list[tuple[str, ...]], box: ScanBox, exec_args: tuple[str, ...]) -> None:
    """The live run's box: isolated, read-only, its own uid, the volume read-only at /scan, a tmpfs for
    output, scan data, nothing over the image's rule packs; then teardown, and only a day-old leftover
    volume pruned."""
    start = next(a for a in sent if a[:2] == ("run", "-d"))
    volume = next(a for a in sent if a[:2] == ("volume", "create"))[-1]
    assert _isolated(start) and LABEL in start, start
    assert start[start.index("--user") + 1] == _SCAN_UID and f"{volume}:/scan:ro" in start, start
    assert "/scan/tree/agent-work:uid=10001,gid=10001,mode=0700" in start, start
    assert not [a for a in start if "/opt/aidw/semgrep-rules" in a], start
    assert f"{scan_data.VOLUME_PREFIX}x:{scan_data.MOUNT}:ro" in start, start
    assert start[start.index("--entrypoint") + 1:] == ("/bin/sleep", DEFAULT_SCAN_IMAGE, "60"), start
    assert box == ScanBox("cid", TREE), box
    assert exec_args == ("exec", "-w", TREE, "cid", "/bin/sh", "-c", "true"), exec_args
    assert sent[-2:] == [("rm", "-f", start[start.index("--name") + 1]), ("volume", "rm", "-f", volume)], sent[-2:]
    removed = [a[-1] for a in sent if a[:2] == ("volume", "rm")]
    assert f"{VOLUME_PREFIX}1000-aaaa" in removed, removed
    assert not [name for name in removed if "bbbb" in name], removed


def _demo_fill() -> None:
    """The snapshot reaches only tree/ and tree.full/ (each a real directory), agent-work is always fresh,
    and the volume holds nothing else but the marker; a box exec carries its env."""
    staged = _FILL.split("; ")
    assert "tar -x -C /v/.in" in _FILL, _FILL
    assert staged.index("rm -rf /v/.in") < staged.index(f"printf %s \"$2\" > /v/{_MARKER}"), _FILL
    assert '[ ! -L "/v/.in/$t" ]' in _FILL, _FILL
    assert "rm -rf /v/tree/agent-work" in _FILL and "mkdir /v/tree/agent-work" in staged, _FILL
    assert "tar -x -C /v " not in _FILL and "scandata" not in _FILL and "semgrep" not in _FILL, _FILL
    assert (TREE, TREE_FULL) == ("/scan/tree", "/scan/tree.full"), (TREE, TREE_FULL)
    from unittest.mock import patch

    sent: list[tuple[str, ...]] = []

    async def _run_docker(*args: str, **_kw: Any) -> tuple[int, str, str]:
        """Stub for local_docker._run_docker: records the exec."""
        sent.append(args)
        return 0, "", ""

    with patch.object(local_docker, "_run_docker", _run_docker):
        asyncio.run(ScanBox("cid", TREE).exec_in_sandbox("", "true", runs_as="box", env={"A": "1", "B": "x y"}))
    assert sent == [("exec", "-w", TREE, "-e", "A=1", "-e", "B=x y", "cid", "/bin/sh", "-c", "true")], sent


def _demo_other_sources() -> None:
    """A commit extraction, a probe box, and a volume that holds another scan's snapshot."""
    _, sent, execs, run = _demo_harness()
    # A commit extraction: the platform tars it and its unfiltered twin as tree/ and tree.full/.
    run("/workspace/scratch/code-health/abc")
    (who, snap), (rm_who, _) = execs
    assert who == rm_who == "platform" and "--transform 's,^abc,tree,S'" in snap and snap.endswith(" abc abc.full"), snap

    # A probe box: no tree, no volume, execs from /.
    box, exec_args = run(None)
    assert not execs and not any(a[0] in ("volume", "pipe-src") for a in sent) and box.workdir == "/", sent
    assert exec_args[:3] == ("exec", "-w", "/"), exec_args

    # A volume that does not hold this scan's snapshot (pruned, or another scan's): refused, and torn down.
    _, sent, execs, run = _demo_harness(marker="someone-else")
    try:
        run("live")
        raise AssertionError("a foreign snapshot must be refused")
    except RuntimeError as exc:
        assert "does not hold this scan's snapshot" in str(exc), exc
    assert sent[-2][:2] == ("rm", "-f") and sent[-1][:3] == ("volume", "rm", "-f"), sent[-2:]
    assert [a for a in sent if a[:2] == ("rm", "-f")] == [sent[-2]], "removed once, by open_box"
    # Cancelled after `docker run` made the box but before its start returned (run 4I: the sweep cancelled a
    # display refresh there, and the box and its volume outlived the scan): still removed, by name.
    _, sent, execs, run = _demo_harness(cancel_marker=True)
    try:
        run("live")
        raise AssertionError("the cancellation must propagate")
    except asyncio.CancelledError:
        pass
    start = next(a for a in sent if a[:2] == ("run", "-d"))
    assert sent[-2:] == [("rm", "-f", start[start.index("--name") + 1]), ("volume", "rm", "-f", next(
        a for a in sent if a[:2] == ("volume", "create"))[-1])], sent[-2:]


def _demo() -> None:
    """Offline self-check (`cd agent && uv run python -m src.sandbox.scan_box`): the live and commit
    snapshots, the isolated filler and box, the marker check, the probe box, teardown on every path, the
    leftover prune, the quick checks' tools and the image setting."""
    from unittest.mock import patch

    _demo_live()
    _demo_fill()
    _demo_other_sources()
    _demo_quick_tools()

    # The image: the setting when set, else the pinned default -- the very digest CI's own codescan runs
    # (Renovate moves both in one PR; this holds them together on every PR).
    pinned = (Path(__file__).resolve().parents[3] / ".github" / "codescan.digest").read_text(encoding="utf-8").strip()
    assert scan_image() == DEFAULT_SCAN_IMAGE == f"ghcr.io/ratifyr/codescan@{pinned}", (DEFAULT_SCAN_IMAGE, pinned)
    with patch.object(workflow_config, "SCAN_IMAGE", " ratifyr-codescan:dev "):
        assert scan_image() == "ratifyr-codescan:dev"
    # The app scan image the same way, held to .github/appscan.digest.
    pinned = (Path(__file__).resolve().parents[3] / ".github" / "appscan.digest").read_text(encoding="utf-8").strip()
    assert app_scan_image() == DEFAULT_APP_SCAN_IMAGE == f"ghcr.io/ratifyr/appscan@{pinned}", (DEFAULT_APP_SCAN_IMAGE, pinned)
    with patch.object(workflow_config, "APP_SCAN_IMAGE", " ratifyr-appscan:dev "):
        assert app_scan_image() == "ratifyr-appscan:dev"
    print("scan_box self-check passed")


if __name__ == "__main__":
    _demo()
