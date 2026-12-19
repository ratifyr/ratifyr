"""Fresh vulnerability data for a scan image pinned for weeks (versions segment section 2.1).

The scan box (sandbox/scan_box.py) runs ratifyr/images' codescan image, which bakes the trivy and OSV
databases of its build day, and every scan runs offline (no fetch from a container that reads untrusted
code; reproducibility). Before a session's container is created, prepare() refreshes those databases
into a root-owned volume, aidw-scandata-<key>, through the helper container the on-demand tools use
(tools_installer.run_helper: root with no capabilities, the sandbox seccomp profile, the network rule a
session gets, applied from the sandbox image, which carries iptables), run from the scan image itself
(its trivy and osv-scanner) with a read-only root filesystem and its HOME on tmpfs, so the volume is the
one thing it writes. Every scan box mounts the volume read-only at MOUNT (mount_args). repo_scan's
scanners read CURRENT when present and the scan image's baked databases otherwise, decided where they
run (repo_scan._scan_data_dir). Nothing a session runs can write the data the platform scans with. A
failed, skipped (SCAN_DATA_REFRESH_MAX_AGE_HOURS 0) or not-yet-run refresh never fails anything: the box
scans with the image's own data, and the Quality tab and the Metrics Report state that data's date
(repo_scan.scan_data_status).

<key>: the database format must match the scanner binaries, so the key is the scan image's id; every
box from the same image shares one volume.

Volume layout: `current` -> `data-<epoch>` (a relative symlink, replaced by rename), each data dir
holding trivy-cache/, osv-db/ and refreshed_at (epoch seconds). The two newest data dirs are kept: a
scan in another session may still be reading the previous one. Volumes for other keys are removed after
a successful refresh, once no container mounts them.
"""

from __future__ import annotations

import logging
import time

from .. import config as workflow_config
from . import local_docker, tools_installer

logger = logging.getLogger(__name__)

VOLUME_PREFIX = "aidw-scandata-"
MOUNT = "/opt/aidw/scandata"
# An image-side fact repo_scan's commands mirror (repo_scan._SCAN_DATA_CURRENT).
CURRENT = f"{MOUNT}/current"

# Runs as root in the helper; $1 = the max age in seconds, re-checked under the lock so concurrent
# session starts download once. The seed lockfiles are the sandbox Dockerfile's own (osv-scanner
# fetches a database only for an ecosystem it finds a lockfile for); the checks are its build checks.
_REFRESH = r"""
set -eu
max_age=$1 dest=/opt/aidw/scandata
until [ -e /run/aidw/net.ok ]; do sleep 0.2; done
exec 9>"$dest/.lock"
flock 9
now=$(date +%s)
if [ -r "$dest/current/refreshed_at" ] && [ $((now - $(cat "$dest/current/refreshed_at"))) -lt "$max_age" ]; then
    echo "scan data already fresh"; exit 0
fi
stage=$dest/.staging new=data-$now
trivy=/opt/ratifyr/tools/trivy/bin/trivy osv=/opt/ratifyr/tools/osv-scanner/bin/osv-scanner
[ -x "$trivy" ] || trivy=trivy  # an image from before the scanners moved to /opt/ratifyr
[ -x "$osv" ] || osv=osv-scanner
rm -rf "$stage" /tmp/osv-seed
mkdir -p "$stage/trivy-cache" "$stage/osv-db" /tmp/osv-seed
# The scan image sets TRIVY_SKIP_DB_UPDATE / TRIVY_SKIP_JAVA_DB_UPDATE for its offline scans; trivy
# refuses --download-db-only beside them, so this one download runs without them.
( unset TRIVY_SKIP_DB_UPDATE TRIVY_SKIP_JAVA_DB_UPDATE; "$trivy" image --download-db-only --cache-dir "$stage/trivy-cache" )
printf '%s' '{"name":"seed","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"seed","version":"1.0.0","dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}' \
    > /tmp/osv-seed/package-lock.json
printf '%s' '{"version":1,"dependencies":{".NETCoreApp,Version=v8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[13.0.1, )","resolved":"13.0.1","contentHash":"seed"}}}}' \
    > /tmp/osv-seed/packages.lock.json
echo 'requests==2.31.0' > /tmp/osv-seed/requirements.txt
( cd /tmp/osv-seed && "$osv" scan source --recursive --download-offline-databases \
    --local-db-path "$stage/osv-db" --offline-vulnerabilities . || true )
test -n "$(ls -A "$stage/trivy-cache")"
for ecosystem in npm NuGet PyPI; do test -s "$stage/osv-db/osv-scalibr/$ecosystem/all.zip"; done
echo "$now" > "$stage/refreshed_at"
chmod -R a+rX,go-w "$stage"
mv "$stage" "$dest/$new"
ln -sfn "$new" "$dest/.current"
mv -T "$dest/.current" "$dest/current"
ls -1d "$dest"/data-* | sort | head -n -2 | xargs -r rm -rf
echo "scan data refreshed ($new)"
"""

async def prepare(image: str, rule_image: str) -> None:
    """Refreshes the scan image's scan-data volume when its data is older than
    SCAN_DATA_REFRESH_MAX_AGE_HOURS or absent (0: never), the network rule applied from `rule_image`
    (the sandbox image). A registry image not pulled yet is pulled first. Never raises: any failure
    leaves the scans on the volume's older data or the image's own, with a logged warning."""
    try:
        await _prepare(image, rule_image)
    except Exception as exc:  # noqa: BLE001 -- see docstring
        logger.warning("scan data: refresh skipped, scans use older or baked data: %s", exc)


async def mount_args(image: str) -> list[str]:
    """`docker run` args mounting `image`'s scan-data volume read-only at MOUNT ([] when the image has no
    id here). Docker makes the volume, empty, when no refresh has made it yet."""
    image_id = await _image_id(image, local_docker.image_pull_policy(image))
    return ["-v", f"{volume_name(image_id)}:{MOUNT}:ro"] if image_id else []


def volume_name(image_id: str) -> str:
    """The scan-data volume of the image with this id: VOLUME_PREFIX and 12 hex characters of the id. Pure."""
    return f"{VOLUME_PREFIX}{image_id.removeprefix('sha256:')[:12]}"


_HELPER_ARGS = ("--read-only", "--tmpfs", "/tmp", "-e", "HOME=/tmp")


async def _image_id(image: str, pull: str) -> str:
    """The image's id -- pulled first when a registry image is not here yet; "" when there is none."""
    inspect = ("image", "inspect", "--format", "{{.Id}}", image)
    returncode, out, _ = await local_docker._run_docker(*inspect)
    if returncode != 0 and pull != "never":
        await local_docker._run_docker("pull", image, timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS)
        returncode, out, _ = await local_docker._run_docker(*inspect)
    image_id = out.strip()
    return image_id if returncode == 0 and image_id.startswith("sha256:") else ""


async def _prepare(image: str, rule_image: str) -> None:
    """Refreshes the image's scan-data volume as its age and the refresh setting require; a failed refresh
    is logged and leaves the data as it was."""
    pull = local_docker.image_pull_policy(image)
    image_id = await _image_id(image, pull)
    if not image_id:
        logger.warning("scan data: no image %s here, nothing to refresh", image)
        return
    volume = volume_name(image_id)
    refreshed_at = await _refreshed_at(volume, image, pull)
    max_age = int(workflow_config.SCAN_DATA_REFRESH_MAX_AGE_HOURS) * 3600
    if max_age <= 0 or (refreshed_at is not None and time.time() - refreshed_at < max_age):
        return
    logger.info("scan data: refreshing the vulnerability databases into volume %s", volume)
    try:
        await tools_installer.run_helper(
            f"refreshing scan data into volume {volume}", "aidw-scandata-refresh", image, pull, f"{volume}:{MOUNT}",
            _HELPER_ARGS, _REFRESH, "aidw-scandata", str(max_age), rule_image=rule_image,
        )
        await tools_installer.prune(VOLUME_PREFIX, volume)
    except Exception as exc:  # noqa: BLE001 -- never fails a session (see prepare)
        fallback = "the volume's older data" if refreshed_at is not None else "the scan image's own databases"
        logger.warning("scan data: refresh failed, scans use %s: %s", fallback, exc)


async def _refreshed_at(volume: str, image: str, pull: str) -> float | None:
    """When the volume's current data was fetched (epoch seconds), read with no network and the volume
    read-only; None when it holds none (new, or every refresh so far failed)."""
    returncode, out, _ = await local_docker._run_docker(
        "run", "--rm", "--pull", pull, "--network", "none", "--user", "0", "--cap-drop", "ALL",
        "-v", f"{volume}:/s:ro", "--entrypoint", "/bin/cat", image, "/s/current/refreshed_at",
        timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
    )
    try:
        return float(out.strip()) if returncode == 0 else None
    except ValueError:
        return None


def _fake_docker(sent: list[tuple[str, ...]], *, refreshed_at: str | None, helper_exit: str = "0", present: bool = True):
    """A scripted `_run_docker`: image id `sha256:abc...` (`present` False: no such image, and a pull does
    not help), the volume's refreshed_at (None: no data); the refresh helper exits `helper_exit`."""
    async def _run(*args: str, **_kw: object) -> tuple[int, str, str]:
        """Stub for local_docker._run_docker: records each call and answers image inspect, the refreshed-at
        read and the helper run from the scenario's settings."""
        sent.append(args)
        if args[:2] == ("image", "inspect"):
            return (0, "sha256:" + "ab" * 32 + "\n", "") if present else (1, "", "No such image")
        if args[0] == "run" and "/bin/cat" in args:
            return (0, refreshed_at, "") if refreshed_at is not None else (1, "", "No such file or directory")
        if args[:2] == ("run", "-d"):
            return 0, args[args.index("--name") + 1], ""
        if args[0] == "wait":
            return 0, helper_exit, ""
        if args[0] == "logs":
            return 0, "", "dial tcp: lookup ghcr.io: no such host"
        if args[:2] == ("volume", "ls"):
            return 0, f"{VOLUME_PREFIX}000000000000\n{VOLUME_PREFIX}abababababab\n", ""
        return 0, "", ""
    return _run


_IMAGE, _RULE_IMAGE = "ratifyr-codescan:dev", "ratifyr-sandbox:latest"


def _demo_harness():
    """(run, sent, volume): `run(refreshed_at, ...)` drives prepare() against _fake_docker."""
    import asyncio
    from unittest.mock import patch

    volume = f"{VOLUME_PREFIX}abababababab"
    sent: list[tuple[str, ...]] = []

    async def _rule(container_id: str, image_ref: str) -> None:
        """Stub for local_docker._apply_network_rule: records the call instead of touching iptables."""
        sent.append(("rule", container_id, image_ref))

    def run(refreshed_at: str | None, *, hours: int = 24, helper_exit: str = "0") -> None:
        """Runs prepare once against the faked Docker for one scenario; the docker calls land in `sent`."""
        sent.clear()
        fake = _fake_docker(sent, refreshed_at=refreshed_at, helper_exit=helper_exit)
        with patch.object(local_docker, "_run_docker", fake), \
                patch.object(local_docker, "_apply_network_rule", _rule), \
                patch.object(workflow_config, "SCAN_DATA_REFRESH_MAX_AGE_HOURS", hours):
            asyncio.run(prepare(_IMAGE, _RULE_IMAGE))

    return run, sent, volume


def _helpers(sent: list[tuple[str, ...]]) -> list[tuple[str, ...]]:
    """The helper-container runs among the recorded docker calls."""
    return [a for a in sent if a[:2] == ("run", "-d")]


def _demo_refresh_helper(sent: list[tuple[str, ...]], volume: str) -> None:
    """One stale refresh's docker calls: one hardened, read-only helper from the scan image writing the
    volume, the network rule from the sandbox image before it runs, then the other key's volume pruned."""
    [helper] = _helpers(sent)
    assert helper[helper.index("--user") + 1] == "0" and helper[helper.index("--cap-drop") + 1] == "ALL", helper
    assert "no-new-privileges" in helper and f"seccomp={local_docker.SECCOMP_PROFILE}" in helper, helper
    assert "--read-only" in helper and f"{volume}:{MOUNT}" in helper and _IMAGE in helper, helper
    assert helper[-2:] == ("aidw-scandata", str(24 * 3600)), helper
    rules = [a for a in sent if a[0] == "rule"]
    assert rules[0][2] == _RULE_IMAGE, "the rule comes from the sandbox image"
    order = [a[0] for a in sent if a[0] in ("rule", "wait", "rm")]
    assert order[:3] == ["rule", "wait", "rm"], sent
    assert [a for a in sent if a[:2] == ("volume", "rm")] == [("volume", "rm", f"{VOLUME_PREFIX}000000000000")], sent


def _demo_refresh() -> None:
    """Fresh data or a max age of 0: no helper; stale or absent data: the hardened, read-only refresh
    helper from the scan image, the network rule from the sandbox image, then the other key's volume
    pruned; a failed refresh never raises and prunes nothing."""
    run, sent, volume = _demo_harness()
    run(str(time.time() - 3600))
    assert not _helpers(sent), sent
    check = next(a for a in sent if "/bin/cat" in a)
    assert "none" in check and f"{volume}:/s:ro" in check and check[check.index("--cap-drop") + 1] == "ALL", check
    for stale in (None, "0"):
        run(None, hours=0)
        assert not _helpers(sent), "max age 0 never refreshes"
        run(stale)
        _demo_refresh_helper(sent, volume)
    run(str(time.time() - 3 * 86400), helper_exit="1")
    assert not [a for a in sent if a[:2] == ("volume", "rm")], "a failed refresh prunes nothing"
    assert '"$trivy" image --download-db-only' in _REFRESH and "trivy=/opt/ratifyr/tools/trivy/bin/trivy" in _REFRESH
    assert "unset TRIVY_SKIP_DB_UPDATE TRIVY_SKIP_JAVA_DB_UPDATE;" in _REFRESH, "the scan image's skip vars block the download"


def _demo_image() -> None:
    """No image (or no docker): nothing refreshed, [] mounted, no raise; a registry image not here is
    pulled first, a local name never; the volume follows the image id, read-only."""
    import asyncio
    from unittest.mock import patch

    async def _no_docker(*_a: str, **_k: object) -> tuple[int, str, str]:
        """Stub for local_docker._run_docker on a host with no Docker: the CLI is missing."""
        raise FileNotFoundError("docker")

    with patch.object(local_docker, "_run_docker", _no_docker):
        asyncio.run(prepare(_IMAGE, _RULE_IMAGE))
    sent: list[tuple[str, ...]] = []
    registry = "ghcr.io/ratifyr/codescan@sha256:" + "9" * 64
    for ref, pulled in ((registry, True), (_IMAGE, False)):
        sent.clear()
        with patch.object(local_docker, "_run_docker", _fake_docker(sent, refreshed_at=None, present=False)):
            assert asyncio.run(mount_args(ref)) == [] and (("pull", ref) in sent) is pulled, sent
    with patch.object(local_docker, "_run_docker", _fake_docker(sent, refreshed_at=None)):
        assert asyncio.run(mount_args(_IMAGE)) == ["-v", f"{VOLUME_PREFIX}abababababab:{MOUNT}:ro"]
    assert volume_name("sha256:" + "cd" * 32) == f"{VOLUME_PREFIX}cdcdcdcdcdcd"


def _demo() -> None:
    """Offline self-check (`cd agent && uv run python -m src.sandbox.scan_data`): the refresh, image lookup
    and the volume name; the mount is always read-only and nothing here ever raises into a session start."""
    _demo_refresh()
    _demo_image()
    print("scan_data self-check passed")


if __name__ == "__main__":
    _demo()
