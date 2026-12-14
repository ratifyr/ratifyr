"""On-demand sandbox tools: the Claude Code CLI and Azure Functions Core Tools.

Neither is baked into the sandbox image. The Claude CLI has no redistribution grant (license segment
section 3.1); Core Tools is ~0.8 GB that only Azure Functions repos need (images segment section 4.3
row 5). Before a session needs one, ensure() installs the version pinned in tools.lock.json into a
root-owned Docker volume, aidw-tools-<tool>-<version>, through a short-lived helper container run
from the sandbox image itself as root with no capabilities: network allowed, the private ranges
rejected by the same rule a session gets (local_docker._apply_network_rule), every download checked
against the lock. For the CLI that is the npm wrapper (`npm pack`, its sha512, `npm install
--ignore-scripts`: its postinstall would fetch the native binary unchecked) plus the native binary
from Anthropic's per-version download location, checked against the sha256 Anthropic's manifest
publishes for that architecture, put where the postinstall would have put it. For Core Tools it is
the release archive, checked against its sha256.

Sessions mount each volume read-only at MOUNT_ROOT/<tool> (mount_args), where the image's dangling
symlinks /usr/local/bin/claude and /usr/local/bin/func point -- so every hard-coded PATH
(bin/run-as-agent, entrypoint.sh, provider.PLATFORM_PATH) keeps resolving them, and nothing a session
can write is on them (the agent-owned /opt/aidw/cache volume is never used for this).

Concurrency: the helper flocks a file in the volume itself, so every agent process on one Docker host
installs a version once; the tree is built in .staging and renamed to dist only after every check
passed, so a session sees either nothing or the whole install.
"""

from __future__ import annotations

import json
import logging
import secrets
from pathlib import Path

from .. import config as workflow_config
from . import local_docker

logger = logging.getLogger(__name__)

LOCK_PATH = Path(__file__).with_name("tools.lock.json")
VOLUME_PREFIX = "aidw-tools-"
# An image fact: the sandbox Dockerfile bakes /usr/local/bin/claude -> MOUNT_ROOT/claude/dist/node_modules/.bin/claude
# and /usr/local/bin/func -> MOUNT_ROOT/func/dist/func, and makes these mountpoints root-owned.
MOUNT_ROOT = "/opt/aidw/tools-ro"
TOOLS = ("claude", "func")
# `docker image inspect --format {{.Architecture}}` -> the lock's per-architecture keys.
_ARCH = {"amd64": "x64", "arm64": "arm64"}

# Runs as root in the helper. $1 tool, $2 version, $3 download url, $4 its sha256, $5 the CLI's npm
# package and $6 its tarball sha512 (both empty for Core Tools). The wait: the network rule is
# applied from outside once the container runs, then the marker written (ensure() bounds the wait).
_INSTALL = r"""
set -eu
tool=$1 version=$2 url=$3 sha256=$4 package=$5 sha512=$6
dest=/opt/aidw/tools-ro/$tool
until [ -e /run/aidw/net.ok ]; do sleep 0.2; done
exec 9>"$dest/.lock"
flock 9
if [ -d "$dest/dist" ]; then echo "$tool $version already installed"; exit 0; fi
rm -rf "$dest/.staging"
mkdir "$dest/.staging" /tmp/aidw-dl
cd /tmp/aidw-dl
curl -fsSL --proto =https "$url" -o download
echo "$sha256  download" | sha256sum -c -
case $tool in
claude)
    tgz=$(npm pack --loglevel=error "$package@$version")
    echo "$sha512  $tgz" | sha512sum -c -
    # Not --global: npm ignores --omit=optional there and fetches the native package unchecked too.
    npm install --ignore-scripts --omit=optional --no-save --no-audit --no-fund --loglevel=error \
        --prefix "$dest/.staging" "./$tgz"
    install -m 0755 download "$dest/.staging/node_modules/$package/bin/claude.exe"
    "$dest/.staging/node_modules/.bin/claude" --version | grep -F "$version"
    ;;
func)
    python3 -I -c 'import os, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for i in z.infolist():
        p = z.extract(i, sys.argv[2])
        if not i.is_dir():
            os.chmod(p, (i.external_attr >> 16) & 0o755 or 0o644)' download "$dest/.staging"
    cd "$dest/.staging"
    for f in func in-proc6/func in-proc8/func; do [ ! -e "$f" ] || chmod 0755 "$f"; done
    rm -rf workers/powershell in-proc6/workers/powershell in-proc8/workers/powershell
    ./func --version | grep -F "$version"
    cd /
    ;;
esac
chmod -R go-w "$dest/.staging"
mv "$dest/.staging" "$dest/dist"
echo "$tool $version installed"
"""


def _lock() -> dict:
    """The parsed tools.lock.json (versions, URLs and hashes of the on-demand tools)."""
    return json.loads(LOCK_PATH.read_text(encoding="utf-8"))


def volume_name(tool: str, lock: dict | None = None) -> str:
    """The Docker volume name holding tool at its locked version: VOLUME_PREFIX, the tool name and the
    version."""
    return f"{VOLUME_PREFIX}{tool}-{(lock or _lock())[tool]['version']}"


def mount_args() -> list[str]:
    """`docker create` args mounting every on-demand tool's volume read-only, installed or not: Docker
    creates an absent volume empty and root-owned (from the image's root-owned mountpoint), and an
    install that lands later -- Core Tools, once the clone shows an Azure Functions project -- is
    visible to the running session at once."""
    lock = _lock()
    return [arg for tool in TOOLS for arg in ("-v", f"{volume_name(tool, lock)}:{MOUNT_ROOT}/{tool}:ro")]


async def ensure(tool: str, image: str) -> None:
    """Installs `tool` at its locked version into its volume unless it is already there, then removes
    the volumes of versions the lock no longer names. Raises RuntimeError with the helper's own output
    on any failure: a session that needs the tool must not start without it."""
    lock = _lock()
    volume = volume_name(tool, lock)
    pull = local_docker.image_pull_policy(image)
    installed, _, _ = await local_docker._run_docker(
        "run", "--rm", "--pull", pull, "--network", "none", "--user", "0", "--cap-drop", "ALL",
        "-v", f"{volume}:/t:ro", "--entrypoint", "/usr/bin/test", image, "-d", "/t/dist",
        timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
    )
    if installed != 0:
        await _install(tool, lock[tool], volume, image, pull)
    await _prune(tool, volume)


async def _install(tool: str, entry: dict, volume: str, image: str, pull: str) -> None:
    """Installs one tool's locked version into volume through the helper container: picks the artifact and
    hashes for the image's architecture and runs the install script, which verifies every download.
    Raises RuntimeError when the architecture is unknown or the helper fails."""
    returncode, arch, stderr = await local_docker._run_docker("image", "inspect", "--format", "{{.Architecture}}", image)
    if returncode != 0 or arch not in _ARCH:
        raise RuntimeError(f"installing {tool}: cannot tell the sandbox image's architecture ({arch or stderr})")
    arch, version = _ARCH[arch], entry["version"]
    if tool == "claude":
        url, sha256, package, sha512 = entry["native_url"], entry["native_sha256"][arch], entry["package"], entry["tarball_sha512"]
    else:
        url, sha256, package, sha512 = entry["archive_url"], entry["archive_sha256"][arch], "", ""
    logger.info("installing %s %s into volume %s", tool, version, volume)
    await run_helper(
        f"installing {tool} {version} into volume {volume}", f"aidw-tools-install-{tool}", image, pull,
        f"{volume}:{MOUNT_ROOT}/{tool}", ("-e", "npm_config_cache=/tmp/aidw-npm"),
        _INSTALL, "aidw-tools", tool, version, url.format(version=version, arch=arch), sha256, package, sha512,
    )


async def run_helper(
    what: str, name: str, image: str, pull: str, volume_mount: str, extra: tuple[str, ...], script: str, *argv: str,
    rule_image: str | None = None,
) -> None:
    """Runs `script` (`sh -c script argv...`, argv[0] its $0) in a short-lived helper container from
    `image` (the sandbox image unless the caller names another): root with no capabilities and no-new-privileges, the sandbox seccomp profile,
    `volume_mount` (a -v spec) the one volume it writes, network allowed with the private ranges
    rejected by a session's own rule -- applied from outside once the container runs, then the
    marker the script waits for written (local_docker._apply_network_rule), from `rule_image` (one with
    iptables; default `image`). `extra`: more `docker run` args. Raises RuntimeError naming `what` with the helper's own output on any failure; the
    helper container is removed either way. Shared by the tool installs and scan_data's refresh."""
    long_timeout = workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS
    returncode, container_id, stderr = await local_docker._run_docker(
        "run", "-d", "--name", f"{name}-{secrets.token_hex(4)}", "--pull", pull,
        "--user", "0", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--security-opt", f"seccomp={local_docker.SECCOMP_PROFILE}", "--tmpfs", "/run/aidw:mode=0755",
        # Root without capabilities cannot write the image's HOME (owned by the session user), so
        # tools that keep state there (mise) get a writable one.
        "-e", "HOME=/tmp",
        *extra, "-v", volume_mount, "--entrypoint", "/bin/sh", image, "-c", script, *argv,
        timeout_seconds=long_timeout,
    )
    if returncode != 0:
        raise RuntimeError(f"{what}: the helper container did not start: {stderr}")
    try:
        await local_docker._apply_network_rule(container_id, rule_image or image)
        returncode, exit_code, stderr = await local_docker._run_docker("wait", container_id, timeout_seconds=long_timeout)
        if returncode != 0 or exit_code != "0":
            _, out, err = await local_docker._run_docker("logs", container_id)
            raise RuntimeError(f"{what} failed (exit {exit_code or stderr}): {err or out}")
    finally:
        await local_docker._run_docker("rm", "-f", container_id)


async def _prune(tool: str, keep: str) -> None:
    """Removes this tool's volumes for versions the lock no longer names (prune)."""
    await prune(f"{VOLUME_PREFIX}{tool}-", keep)


async def prune(prefix: str, keep: str) -> None:
    """Removes every volume named `prefix`... except `keep`. One a session still mounts (a stopped
    container counts) refuses removal and is tried again next time."""
    returncode, out, _ = await local_docker._run_docker("volume", "ls", "-q", "--filter", f"name={prefix}")
    for name in out.split() if returncode == 0 else []:
        if name.startswith(prefix) and name != keep:
            returncode, _, stderr = await local_docker._run_docker("volume", "rm", name)
            logger.info("pruned %s%s", name, "" if returncode == 0 else f" -- not yet, still in use: {stderr}")


def _demo_lock() -> dict:
    """The lock's shape (every hash a full hex digest, per architecture) and the read-only mounts."""
    import re

    lock = _lock()
    assert set(TOOLS) | {"copilot"} <= set(lock), lock.keys()
    hexes = [lock["claude"]["tarball_sha512"], lock["copilot"]["license_sha256"]] + [
        h for key in (("claude", "native_sha256"), ("func", "archive_sha256"), ("copilot", "sha256"))
        for h in (lock[key[0]][key[1]][a] for a in _ARCH.values())
    ]
    assert re.fullmatch(r"[0-9a-f]{128}", hexes[0]) and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in hexes[1:]), hexes
    claude_version, func_version = lock["claude"]["version"], lock["func"]["version"]
    assert mount_args() == ["-v", f"aidw-tools-claude-{claude_version}:/opt/aidw/tools-ro/claude:ro",
                            "-v", f"aidw-tools-func-{func_version}:/opt/aidw/tools-ro/func:ro"], mount_args()
    return lock


def _demo_fake_docker(sent: list, claude_version: str, installed: bool, exit_code: str = "0"):
    """A _run_docker stand-in scripted for one install scenario: whether the volume already holds the
    tool, and the helper's exit code; every call is appended to `sent`."""
    async def _run(*args: str, **_kw: object) -> tuple[int, str, str]:
        """Records the docker call and answers it: the installed check, the helper start, the image
        architecture, the helper's exit code, and success for anything else."""
        sent.append(args)
        if args[0] == "run" and "/usr/bin/test" in args:
            return (0 if installed else 1), "", ""
        if args[:2] == ("run", "-d"):
            return 0, "hid", ""
        if args[:2] == ("image", "inspect"):
            return 0, "amd64", ""
        if args[0] == "wait":
            return 0, exit_code, ""
        if args[0] == "logs":
            return 0, "", "download: FAILED\nsha256sum: WARNING: 1 computed checksum did NOT match"
        if args[:2] == ("volume", "ls"):
            return 0, f"aidw-tools-claude-0.0.1\naidw-tools-claude-{claude_version}\naidw-tools-claudette-9\n", ""
        return 0, "", ""
    return _run


def _demo_already_installed(sent: list, image: str, claude_version: str) -> None:
    """Installed: one read-only check with no network, no helper, and only the stale version pruned."""
    import asyncio
    from unittest.mock import patch

    with patch.object(local_docker, "_run_docker", _demo_fake_docker(sent, claude_version, installed=True)):
        asyncio.run(ensure("claude", image))
    check = sent[0]
    assert check[:2] == ("run", "--rm") and "none" in check and f"aidw-tools-claude-{claude_version}:/t:ro" in check, check
    assert not any(a[:2] == ("run", "-d") for a in sent), sent
    assert [a for a in sent if a[:2] == ("volume", "rm")] == [("volume", "rm", "aidw-tools-claude-0.0.1")], sent


def _demo_install_now(sent: list, image: str, lock: dict) -> None:
    """Not installed: the helper runs as root with no capabilities, under the sandbox seccomp profile,
    the volume writable; the rule lands before the wait; the image's amd64 picks the x64 hashes."""
    import asyncio
    from unittest.mock import patch

    claude_version, func_version = lock["claude"]["version"], lock["func"]["version"]
    sent.clear()
    with patch.object(local_docker, "_run_docker", _demo_fake_docker(sent, claude_version, installed=False)):
        asyncio.run(ensure("claude", image))
    helper = next(a for a in sent if a[:2] == ("run", "-d"))
    assert helper[helper.index("--cap-drop") + 1] == "ALL" and "--cap-add" not in helper, helper
    assert helper[helper.index("--user") + 1] == "0" and "no-new-privileges" in helper, helper
    assert f"seccomp={local_docker.SECCOMP_PROFILE}" in helper, helper
    assert f"aidw-tools-claude-{claude_version}:/opt/aidw/tools-ro/claude" in helper, helper
    assert helper[-7:] == (
        "aidw-tools", "claude", claude_version,
        f"https://downloads.claude.ai/claude-code-releases/{claude_version}/linux-x64/claude",
        lock["claude"]["native_sha256"]["x64"], "@anthropic-ai/claude-code", lock["claude"]["tarball_sha512"],
    ), helper[-7:]
    order = [a[0] for a in sent if a[0] in ("rule", "wait", "rm")]
    assert order == ["rule", "wait", "rm"], order
    sent.clear()
    with patch.object(local_docker, "_run_docker", _demo_fake_docker(sent, claude_version, installed=False)):
        asyncio.run(ensure("func", image))
    helper = next(a for a in sent if a[:2] == ("run", "-d"))
    assert helper[-6:-2] == ("func", func_version, lock["func"]["archive_url"].format(version=func_version, arch="x64"),
                             lock["func"]["archive_sha256"]["x64"]) and helper[-2:] == ("", ""), helper[-6:]


def _demo_failed_install(sent: list, image: str, claude_version: str) -> None:
    """A failed install raises with the helper's own words, and the helper is removed anyway."""
    import asyncio
    from unittest.mock import patch

    sent.clear()
    with patch.object(local_docker, "_run_docker", _demo_fake_docker(sent, claude_version, installed=False, exit_code="1")):
        try:
            asyncio.run(ensure("claude", image))
            raise AssertionError("a failed install must raise")
        except RuntimeError as exc:
            assert "(exit 1)" in str(exc) and "did NOT match" in str(exc), str(exc)
    assert sent[-1] == ("rm", "-f", "hid") and not any(a[:2] == ("volume", "ls") for a in sent), sent


def _demo() -> None:
    """Offline self-check (`cd agent && uv run python -m src.sandbox.tools_installer`): the lock's
    shape, the read-only mounts, and ensure()'s three paths -- already installed (no helper, old
    versions pruned), installed now (the helper's hardening, the network rule before the wait, the
    image's architecture picking the hashes), and a failed install raising with the helper's output."""
    from unittest.mock import patch

    lock = _demo_lock()
    claude_version = lock["claude"]["version"]
    image = "ratifyr-sandbox:latest"
    sent: list[tuple[str, ...]] = []

    async def _rule(container_id: str, image_ref: str) -> None:
        """Records that the network rule would have been applied to the helper container."""
        sent.append(("rule", container_id, image_ref))

    with patch.object(local_docker, "_apply_network_rule", _rule):
        _demo_already_installed(sent, image, claude_version)
        _demo_install_now(sent, image, lock)
        _demo_failed_install(sent, image, claude_version)
    print("tools_installer self-check passed")

if __name__ == "__main__":
    _demo()
