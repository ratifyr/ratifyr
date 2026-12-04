"""Fresh vulnerability data for a sandbox pinned for weeks (versions segment section 2.1).

The sandbox image carries the trivy and OSV databases of its build day -- OSV's as a tree, trivy's
only as a gzip archive with its sha256 (owner decision 2026-11-22: 1.7 GB unpacked) -- and scans run
offline (the sandbox Dockerfile's scanner-data comment: reproducibility, and no fetch from inside a
container that runs untrusted code). Before a session's container is created, prepare() refreshes
those databases into a root-owned volume, aidw-scandata-<key>, through the helper container the on-demand tools use
(tools_installer.run_helper: root with no capabilities, the sandbox seccomp profile, a session's own
network rule), with a read-only root filesystem and its HOME on tmpfs, so the volume is the one thing
it writes. When the volume holds no data and the refresh is off (SCAN_DATA_REFRESH_MAX_AGE_HOURS 0)
or failed -- an offline host -- the same helper, with no download, checks the image's trivy archive
against its recorded sha256 and unpacks it into the volume instead (refreshed_at 0, so the next start
with the refresh on tries the network again). Every session mounts the volume read-only at MOUNT.
repo_scan's trivy reads only CURRENT (a scan with no database there fails with that reason); its OSV
scans read CURRENT when present and the image's baked OSV tree otherwise, decided where they run
(repo_scan._scan_data_dir) -- not by container env, which never reaches a platform exec (its clean
`env -i` environment, R3), so the platform's trivy version probe (the recorded db_version) and the
agent's scans always read the same database. Nothing a session runs can write the data the platform
scans with. A failed or skipped refresh never fails the session: it scans with what it has, and the
Quality tab and the Metrics Report state that data's date (repo_scan.scan_data_status).

<key>: the database format must match the scanner binaries, which the sandbox copies from ratifyr/images'
scanbase (trivy) and codescan (osv-scanner) -- so the key is a hash of the two image references the
sandbox records in its labels (org.ratifyr.scanbase-image, org.ratifyr.codescan-image), shared by every
sandbox build that copies the same scanners. An image without those labels keys on its own id.

Volume layout: `current` -> `data-<epoch>` (a relative symlink, replaced by rename), each data dir
holding trivy-cache/, osv-db/ (a seeded one: trivy-cache/ only) and refreshed_at (epoch seconds; 0 when
seeded from the image's archive). The two newest data dirs are kept: a
scan in another session may still be reading the previous one. Volumes for other keys are removed after
a successful refresh, once no container mounts them.
"""

from __future__ import annotations

import hashlib
import json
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
"$trivy" image --download-db-only --cache-dir "$stage/trivy-cache"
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

# Runs as root in the helper, no download: unpacks the image's trivy archive (sha256 checked against the
# file the image build recorded beside it) when the volume holds no trivy database yet. refreshed_at 0:
# the next session start with the refresh on fetches fresh data.
_SEED = r"""
set -eu
dest=/opt/aidw/scandata data=/opt/ratifyr/data
until [ -e /run/aidw/net.ok ]; do sleep 0.2; done
exec 9>"$dest/.lock"
flock 9
if [ -s "$dest/current/trivy-cache/db/metadata.json" ]; then echo "scan data already present"; exit 0; fi
( cd "$data" && sha256sum -c --quiet trivy-db.tar.gz.sha256 )
now=$(date +%s)
stage=$dest/.staging new=data-$now
rm -rf "$stage"
mkdir -p "$stage/trivy-cache"
tar -xzf "$data/trivy-db.tar.gz" -C "$stage/trivy-cache" --no-same-owner --no-same-permissions
test -s "$stage/trivy-cache/db/metadata.json"
echo 0 > "$stage/refreshed_at"
chmod -R a+rX,go-w "$stage"
mv "$stage" "$dest/$new"
ln -sfn "$new" "$dest/.current"
mv -T "$dest/.current" "$dest/current"
echo "scan data seeded from the image's archive ($new)"
"""


async def prepare(image: str) -> list[str]:
    """`docker create` args for a new session: the scan-data volume, read-only -- refreshed first when
    its data is older than SCAN_DATA_REFRESH_MAX_AGE_HOURS or absent (0: never), and seeded from the
    image's trivy archive when it holds none and no refresh filled it. Never raises: any failure
    leaves the session on whatever data there is with a logged warning (no trivy database at all:
    the scan reports trivy degraded, repo_scan.TRIVY_NO_DB). A registry image not pulled yet is
    pulled first; [] only when it still has no id (or there is no docker)."""
    try:
        return await _prepare(image)
    except Exception as exc:  # noqa: BLE001 -- see docstring
        logger.warning("scan data: skipped, sessions scan without a refreshed or seeded database: %s", exc)
        return []


SCANNER_LABELS = ("org.ratifyr.scanbase-image", "org.ratifyr.codescan-image")


def volume_key(image_id: str, labels: dict[str, str] | None) -> str:
    """The scan-data volume's key: a hash of the two scanner image references the sandbox copied
    (SCANNER_LABELS), else -- an image without them -- its own id. 12 hex characters. Pure."""
    refs = [(labels or {}).get(name, "") for name in SCANNER_LABELS]
    if all(refs):
        return hashlib.sha256("\n".join(refs).encode("utf-8")).hexdigest()[:12]
    return image_id.removeprefix("sha256:")[:12]


_HELPER_ARGS = ("--read-only", "--tmpfs", "/tmp", "-e", "HOME=/tmp")


async def _image_id(image: str, pull: str) -> tuple[str, str]:
    """(id, labels JSON) of the sandbox image -- pulled first when a registry image is not here yet,
    so its first session gets the seeded database too; ("", "") when there is none."""
    inspect = ("image", "inspect", "--format", "{{.Id}} {{json .Config.Labels}}", image)
    returncode, out, _ = await local_docker._run_docker(*inspect)
    if returncode != 0 and pull != "never":
        await local_docker._run_docker("pull", image, timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS)
        returncode, out, _ = await local_docker._run_docker(*inspect)
    image_id, _, labels_json = out.strip().partition(" ")
    return (image_id, labels_json) if returncode == 0 and image_id.startswith("sha256:") else ("", "")


async def _prepare(image: str) -> list[str]:
    """Refreshes or seeds the image's scan-data volume as its age and the refresh setting require, and returns
    the read-only mount arguments for the session ([] when the image is absent). A failed refresh falls
    back to older or archived data; never raises for it."""
    pull = local_docker.image_pull_policy(image)
    image_id, labels_json = await _image_id(image, pull)
    if not image_id:
        logger.warning("scan data: no image %s here, its first session scans without a trivy database", image)
        return []
    volume = f"{VOLUME_PREFIX}{volume_key(image_id, json.loads(labels_json or 'null'))}"
    refreshed_at = await _refreshed_at(volume, image, pull)
    max_age = int(workflow_config.SCAN_DATA_REFRESH_MAX_AGE_HOURS) * 3600
    refreshed = False
    if max_age > 0 and (refreshed_at is None or time.time() - refreshed_at >= max_age):
        logger.info("scan data: refreshing the vulnerability databases into volume %s", volume)
        try:
            await tools_installer.run_helper(
                f"refreshing scan data into volume {volume}", "aidw-scandata-refresh", image, pull, f"{volume}:{MOUNT}",
                _HELPER_ARGS, _REFRESH, "aidw-scandata", str(max_age),
            )
            await tools_installer.prune(VOLUME_PREFIX, volume)
            refreshed = True
        except Exception as exc:  # noqa: BLE001 -- never fails the session (see docstring)
            fallback = "the volume's older data" if refreshed_at is not None else "the image's archived trivy database"
            logger.warning("scan data: refresh failed, sessions scan with %s: %s", fallback, exc)
    if refreshed_at is None and not refreshed:
        await _seed(volume, image, pull)
    return ["-v", f"{volume}:{MOUNT}:ro"]


async def _seed(volume: str, image: str, pull: str) -> None:
    """Unpacks the image's trivy archive into the empty volume (_SEED). Never raises."""
    logger.info("scan data: seeding volume %s from the image's trivy archive (no fresh data)", volume)
    try:
        await tools_installer.run_helper(
            f"seeding scan data into volume {volume}", "aidw-scandata-seed", image, pull, f"{volume}:{MOUNT}",
            _HELPER_ARGS, _SEED, "aidw-scandata",
        )
    except Exception as exc:  # noqa: BLE001 -- never fails the session (see prepare)
        logger.warning("scan data: seeding failed, sessions scan without a trivy database (reported degraded): %s", exc)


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


def _fake_docker(sent: list[tuple[str, ...]], *, refreshed_at: str | None, helper_exit: str = "0", labels: str = "null",
                 seed_exit: str = "0", present: bool = True):
    """A scripted `_run_docker`: image id `sha256:abc...` with `labels` (JSON) (`present` False: no such
    image, and a pull does not help), the volume's refreshed_at (None: no data); the refresh helper
    exits `helper_exit`, the seed helper `seed_exit`."""
    async def _run(*args: str, **_kw: object) -> tuple[int, str, str]:
        """Stub for local_docker._run_docker: records each call and answers image inspect, the refreshed-at
        read and the helper runs from the scenario's settings."""
        sent.append(args)
        if args[:2] == ("image", "inspect"):
            return (0, "sha256:" + "ab" * 32 + " " + labels + "\n", "") if present else (1, "", "No such image")
        if args[0] == "run" and "/bin/cat" in args:
            return (0, refreshed_at, "") if refreshed_at is not None else (1, "", "No such file or directory")
        if args[:2] == ("run", "-d"):
            return 0, args[args.index("--name") + 1], ""
        if args[0] == "wait":
            return 0, seed_exit if args[1].startswith("aidw-scandata-seed") else helper_exit, ""
        if args[0] == "logs":
            return 0, "", "dial tcp: lookup ghcr.io: no such host"
        if args[:2] == ("volume", "ls"):
            return 0, f"{VOLUME_PREFIX}000000000000\n{VOLUME_PREFIX}abababababab\n", ""
        return 0, "", ""
    return _run


def _demo_harness():
    """(run, sent, volume, mount): `run(refreshed_at, ...)` drives prepare() against _fake_docker."""
    import asyncio
    from unittest.mock import patch

    volume = f"{VOLUME_PREFIX}abababababab"
    sent: list[tuple[str, ...]] = []

    async def _rule(container_id: str, image_ref: str) -> None:
        """Stub for local_docker._apply_network_rule: records the call instead of touching iptables."""
        sent.append(("rule", container_id, image_ref))

    def run(refreshed_at: str | None, *, hours: int = 24, helper_exit: str = "0", seed_exit: str = "0") -> list[str]:
        """Runs _prepare once against the faked Docker for one scenario and returns the docker calls it made."""
        sent.clear()
        fake = _fake_docker(sent, refreshed_at=refreshed_at, helper_exit=helper_exit, seed_exit=seed_exit)
        with patch.object(local_docker, "_run_docker", fake), \
                patch.object(local_docker, "_apply_network_rule", _rule), \
                patch.object(workflow_config, "SCAN_DATA_REFRESH_MAX_AGE_HOURS", hours):
            return asyncio.run(prepare("ratifyr-sandbox:latest"))

    return run, sent, volume, ["-v", f"{volume}:{MOUNT}:ro"]


def _helpers(sent: list[tuple[str, ...]], script: str | None = None) -> list[tuple[str, ...]]:
    """The helper-container runs among the recorded docker calls, optionally only those running `script`."""
    return [a for a in sent if a[:2] == ("run", "-d") and (script is None or script in a)]


def _demo_refresh() -> None:
    """Fresh data: no helper; stale: the hardened, read-only refresh helper, then the other key's
    volume pruned; empty: refreshed, and no seed after a refresh that worked."""
    run, sent, volume, mount = _demo_harness()
    assert run(str(time.time() - 3600)) == mount and not _helpers(sent), sent
    check = next(a for a in sent if "/bin/cat" in a)
    assert "none" in check and f"{volume}:/s:ro" in check and check[check.index("--cap-drop") + 1] == "ALL", check
    _demo_refresh_stale()
    assert run(None) == mount and len(_helpers(sent, _REFRESH)) == 1 and not _helpers(sent, _SEED)
    assert '"$trivy" image --download-db-only' in _REFRESH and "trivy=/opt/ratifyr/tools/trivy/bin/trivy" in _REFRESH


def _demo_refresh_stale() -> None:
    """Stale data: one hardened, read-only refresh helper (root, no capabilities, seccomp, the network
    rule before the wait), then only the other key's volume pruned."""
    run, sent, volume, mount = _demo_harness()
    assert run(str(time.time() - 2 * 86400)) == mount
    [helper] = _helpers(sent)
    assert helper[helper.index("--user") + 1] == "0" and helper[helper.index("--cap-drop") + 1] == "ALL", helper
    assert "no-new-privileges" in helper and f"seccomp={local_docker.SECCOMP_PROFILE}" in helper, helper
    assert "--read-only" in helper and f"{volume}:{MOUNT}" in helper and helper[-2:] == ("aidw-scandata", str(24 * 3600)), helper
    assert [a[0] for a in sent if a[0] in ("rule", "wait", "rm")][:3] == ["rule", "wait", "rm"], sent
    assert [a for a in sent if a[:2] == ("volume", "rm")] == [("volume", "rm", f"{VOLUME_PREFIX}000000000000")], sent


def _demo_seed() -> None:
    """Max age 0 seeds an empty volume from the image's archive and leaves data alone; an offline
    refresh seeds only an empty volume; seeded data (refreshed_at 0) is stale for the next refresh;
    a failed seed never raises."""
    run, sent, volume, mount = _demo_harness()
    assert run(None, hours=0) == mount and len(_helpers(sent, _SEED)) == 1 and not _helpers(sent, _REFRESH), sent
    assert run(str(time.time() - 90 * 86400), hours=0) == mount and not _helpers(sent)
    assert run("0", hours=0) == mount and not _helpers(sent)
    _demo_seed_offline()
    assert run(None, hours=0, seed_exit="1") == mount
    [seed] = _helpers(sent, _SEED)
    assert "--read-only" in seed and seed[seed.index("--cap-drop") + 1] == "ALL" and f"{volume}:{MOUNT}" in seed, seed
    assert "sha256sum -c" in _SEED and "trivy-db.tar.gz" in _SEED and "download" not in _SEED


def _demo_seed_offline() -> None:
    """A failed refresh seeds only an empty volume and prunes nothing; seeded data (refreshed_at 0) is
    refreshed, not re-seeded, once the network is back."""
    run, sent, _volume, mount = _demo_harness()
    assert run(str(time.time() - 3 * 86400), helper_exit="1") == mount and not _helpers(sent, _SEED), sent
    assert not [a for a in sent if a[:2] == ("volume", "rm")], "a failed refresh prunes nothing"
    assert run(None, helper_exit="1") == mount and [_SEED in a for a in _helpers(sent)] == [False, True], sent
    assert run("0") == mount and len(_helpers(sent, _REFRESH)) == 1 and not _helpers(sent, _SEED)


def _demo_image() -> None:
    """No image (or no docker): [] and no raise; a registry image not here is pulled first, a local
    name never; the key follows the two scanner images, not the sandbox build."""
    import asyncio
    from unittest.mock import patch

    image = "ratifyr-sandbox:latest"

    async def _no_docker(*_a: str, **_k: object) -> tuple[int, str, str]:
        """Stub for local_docker._run_docker on a host with no Docker: the CLI is missing."""
        raise FileNotFoundError("docker")

    with patch.object(local_docker, "_run_docker", _no_docker):
        assert asyncio.run(prepare(image)) == []
    sent: list[tuple[str, ...]] = []
    registry = "ghcr.io/ratifyr/ratifyr-sandbox@sha256:" + "9" * 64
    for ref, pulled in ((registry, True), (image, False)):
        sent.clear()
        with patch.object(local_docker, "_run_docker", _fake_docker(sent, refreshed_at=None, present=False)):
            assert asyncio.run(prepare(ref)) == [] and (("pull", ref) in sent) is pulled, sent
    pins = {SCANNER_LABELS[0]: "ghcr.io/ratifyr/scanbase@sha256:" + "1" * 64,
            SCANNER_LABELS[1]: "ghcr.io/ratifyr/codescan@sha256:" + "2" * 64}
    key = volume_key("sha256:" + "ab" * 32, pins)
    assert key == volume_key("sha256:" + "cd" * 32, {**pins, "other": "x"}) and len(key) == 12, key
    assert key != volume_key("sha256:" + "ab" * 32, {**pins, SCANNER_LABELS[1]: "ghcr.io/ratifyr/codescan@sha256:" + "3" * 64})
    assert volume_key("sha256:" + "ab" * 32, None) == "abababababab" == volume_key("sha256:" + "ab" * 32, {SCANNER_LABELS[0]: "x"})
    sent.clear()
    with patch.object(local_docker, "_run_docker", _fake_docker(sent, refreshed_at=str(time.time()), labels=json.dumps(pins))), \
            patch.object(workflow_config, "SCAN_DATA_REFRESH_MAX_AGE_HOURS", 24):
        assert asyncio.run(prepare(image)) == ["-v", f"{VOLUME_PREFIX}{key}:{MOUNT}:ro"], sent


def _demo() -> None:
    """Offline self-check (`cd agent && uv run python -m src.sandbox.scan_data`): refresh, seed from
    the image's trivy archive, image lookup and the volume key; the mount is always read-only and
    nothing here ever raises into a session start."""
    _demo_refresh()
    _demo_seed()
    _demo_image()
    print("scan_data self-check passed")


if __name__ == "__main__":
    _demo()
