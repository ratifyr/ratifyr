"""Azure Container Instances (ACI)-backed SandboxProvider for production (architecture plan
Section C/D).

Disabled since 2026-10-17: sandbox/factory.py selects a stub for SANDBOX_PROVIDER=azure. Re-enabling
must also port local_docker.py's ownership guards (O4, run_activity.driven_elsewhere) to this
provider: the idle reaper's skip, and the refusal of the PR-target stop and of a declined
reattach's remove. It must also port the reaper's skip of a sandbox with an exec in flight
(_RunningSandbox.execs_in_flight): e2e's suite run no longer re-touches the clock while it runs.
And design D12's hardening, which `az container create` has no flags for: the container group must
be created from a `--file` YAML whose securityContext drops ALL capabilities and adds back only
local_docker.SANDBOX_CAPABILITIES, carries local_docker.SECCOMP_PROFILE as its seccompProfile
(base64), and names an image pinned by @sha256 digest (local_docker.image_pull_policy's rule; ACI
can only pull from a registry, so a local name is meaningless here). And the on-demand tools: the
image holds no Claude CLI and no Core Tools, only dangling /usr/local/bin links into
tools_installer.MOUNT_ROOT, so a claude session (and its `claude --version` readiness probe) needs a
read-only share there that the tools installer populated, root-owned (an Azure Files volume).
And the `az` CLI itself: the agent image no longer carries it, nor the `az login --identity` its old
entrypoint ran from AZURE_USE_MANAGED_IDENTITY; both come back with the provider.

Uses the `az` CLI via subprocess, matching LocalDockerProvider's shape -- `az` already works for
both local testing (interactive `az login`) and production (a Container App's managed identity
via `az login --identity`, or DefaultAzureCredential-equivalent ambient auth), so this avoids a
separate SDK dependency and its own auth wiring.

Grounded in a live validation session against a real Azure subscription (plan Section C.3's Open
Risk #1): plain Container Apps ingress -- even "TCP transport" -- could not carry
RuntimeConnection.for_uri's raw TCP protocol (a connect() timeout, reproduced 4x). A plain ACI
container group could, cleanly, with both a public IP and (separately) a VNET-injected private
IP. This provider targets ACI specifically because of that result, not any Container Apps
primitive.

Known gap, not resolved here: `exec_in_sandbox` uses the same `sh -c <command>` pattern as
LocalDockerProvider, but `az container exec`'s underlying command-line handling has not been
verified to preserve shell operators (`&&`, `|`, `>`) the way `docker exec` does -- ACI's
container-*create*-time `--command-line` was empirically found to naively whitespace-split
rather than invoke a shell (this cost real debugging time during the Open Risk #1 investigation;
see the architecture plan). If `exec_in_sandbox` breaks the same way when actually exercised by
workflow_persistence.py/git_ops.py, that is the next thing to fix here, not a surprise to treat
as a new investigation.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import itertools
import json
import logging
import os
import shlex
import shutil
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .. import agent_sweep
from .. import config as workflow_config
from ratifyr_report.redaction import mask_known, register_secrets, secrets_for
from .provider import (
    PLATFORM_PATH,
    PLATFORM_TMP,
    ExecResult,
    SandboxSession,
    TrackedSandboxProvider,
    check_agent_uid,
    readiness_exec_timeout_seconds,
    runtime_auth_env,
    wait_for_cli_ready,
)

logger = logging.getLogger(__name__)


def _exec_command(script: str) -> str:
    """The `--exec-command` value for EVERY exec (provision's and exec_in_sandbox's): the container's
    /bin/sh runs `script` in the work tree under the root-only PATH -- az exec has no env flag, and
    the image ENV PATH's first dirs (mise shims) are the agent's, so a bare name in a vscode shell
    would run an agent-planted binary (final review, Critical 1; ruling P26). shlex.join, not a
    hand-rolled "...": a platform/agent wrapper always carries quotes (and `"` whenever the command
    has a `'`), which broke the old double-quoted template. Pure."""
    return shlex.join(["/bin/sh", "-c", f"{_EXEC_PREFIX}{script}"])


def _stdin_chunk_scripts(data: bytes, path: str) -> list[str]:
    """Ruling P15: `az container exec` has no stdin channel, so an exec's stdin reaches the
    container as base64 in argv -- one exec per chunk, each appending its chunk, decoded, to `path`
    (a fresh file in vscode's 0700 scratch; the first chunk creates it, umask 077). Every chunk is a
    multiple of 4 base64 characters, so each decodes on its own, and is sized so the whole
    --exec-command stays within config.EXEC_CMD_BUDGET_CHARS: a Windows host's CreateProcess caps a
    command line near 32K, a Linux host one argv word at 128 KiB. At least one script, so empty
    stdin still makes the (empty) file. `printf` is a /bin/sh builtin; base64 is absolute. Pure."""
    encoded = base64.b64encode(data).decode("ascii")
    budget = workflow_config.EXEC_CMD_BUDGET_CHARS
    room = budget - len(_exec_command(f"umask 077; printf %s  | /usr/bin/base64 -d >>{path}"))
    size = room // 4 * 4
    if size <= 0:
        raise ValueError(f"EXEC_CMD_BUDGET_CHARS={budget} leaves no room for a stdin chunk")
    chunks = [encoded[i:i + size] for i in range(0, len(encoded), size)] or [""]
    return [
        f"umask 077; printf %s {chunk} | /usr/bin/base64 -d {'>' if i == 0 else '>>'}{path}"
        for i, chunk in enumerate(chunks)
    ]

_CONTAINER_NAME_PREFIX = "aidevworkflow-sandbox-"
_IP_WAIT_TIMEOUT_SECONDS = 60.0
_REAP_POLL_SECONDS = 60.0
WORKSPACE_DIR_IN_CONTAINER = "/workspace/repo"
# What every exec's shell runs first (_exec_command).
_EXEC_PREFIX = f"export PATH={PLATFORM_PATH}; cd {WORKSPACE_DIR_IN_CONTAINER} && "
# Matches the image's own AIDW_CACHE_DIR and LocalDockerProvider's mount point.
_CACHE_DIR_IN_CONTAINER = "/opt/aidw/cache"


def _container_group_name(session_id: str) -> str:
    # ACI container group names must be <= 63 chars, lowercase alphanumeric + hyphens -- a
    # raw thread_id (a sha256 hex digest already, per src/lib/workflow-thread.ts) is already
    # hex/lowercase, but hash again here so this doesn't silently assume that about every caller.
    """The container group name for a session: the fixed prefix plus 24 hex characters of the session id's
    sha256, which fits ACI's 63-character lowercase rule."""
    digest = hashlib.sha256(session_id.encode()).hexdigest()[:24]
    return f"{_CONTAINER_NAME_PREFIX}{digest}"


def _resolve_az_executable() -> str:
    # asyncio.create_subprocess_exec bypasses the shell entirely, so on Windows -- where `az` is
    # actually `az.cmd`, a batch wrapper -- it must be given the exact resolved filename; only a
    # real shell (which this deliberately isn't, to avoid a whole other class of quoting issues)
    # auto-tries PATHEXT extensions the way typing `az` at a prompt does.
    #
    # Resolved lazily (on first real use), not at import time: the factory no longer imports
    # this module (ACI is disabled, 2026-10-17), but if it is re-enabled an eager resolution would
    # break `SANDBOX_PROVIDER=local` on any host/image without the az CLI installed.
    """The full path of the az CLI, resolved on first use so a host without it can still run the local
    provider. Raises RuntimeError when az is not on PATH."""
    resolved = shutil.which("az")
    if resolved is None:
        raise RuntimeError("az CLI not found on PATH")
    return resolved


async def _run_az(*args: str, timeout_seconds: float | None = None) -> tuple[int, str, str]:
    """Mirrors local_docker.py's _run_docker exactly (same timeout/cancellation/decode shape) --
    this function used to have none of that: no timeout at all (a real, previously-flagged bug --
    see exec_in_sandbox's own former "ponytail: timeout_seconds accepted-but-unused" comment,
    removed now that this fixes it), no asyncio.CancelledError handling (an outer wait_for hitting
    its own deadline first would leave this `az` client process running rather than reaped), and a
    strict stdout/stderr decode (the identical latent crash local_docker.py's own module docstring
    already documents fixing for arbitrary sandboxed output -- a screenshot's raw PNG bytes, say --
    fixed here the same way: errors="replace")."""
    resolved_timeout = (
        timeout_seconds if timeout_seconds is not None else workflow_config.SANDBOX_DOCKER_TIMEOUT_SECONDS
    )
    proc = await asyncio.create_subprocess_exec(
        _resolve_az_executable(), *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=resolved_timeout)
    except TimeoutError:
        # OUR OWN deadline fired -- az itself is wedged. Every call here is a plain
        # `az <argv...>` (no shell=True, no pipeline), so proc.kill() alone reaps the right thing.
        # Return a failure tuple in the SAME shape every existing caller already inspects via
        # `if returncode != 0` -- never raise: a timeout is just one more kind of az-command
        # failure to every caller in this file.
        if proc.returncode is None:
            proc.kill()
        await proc.wait()
        # The subcommand only (`az container exec`), never the argv (R12): an exec's argv carries
        # the command and a base64 stdin chunk, a create's the credentials.
        name = " ".join(["az", *itertools.takewhile(lambda a: not a.startswith("-"), args[:2])])
        return (-1, "", f"{name} timed out after {resolved_timeout}s")
    except asyncio.CancelledError:
        # An OUTER asyncio.wait_for (wait_for_cli_ready, or run_turn's poll loop) hit its own
        # deadline first and is cancelling us. Kill + reap so the az client process doesn't leak,
        # then re-raise -- swallowing CancelledError here would break asyncio's cancellation
        # contract. The returncode-is-None guard covers the narrow race where the process already
        # exited in the instant before this handler ran.
        if proc.returncode is None:
            proc.kill()
        await proc.wait()
        raise
    return (
        proc.returncode or 0,
        stdout.decode(errors="replace").strip(),
        stderr.decode(errors="replace").strip(),
    )


@dataclass
class _RunningSandbox:
    """One running ACI sandbox: its container group name, private IP, connection token, branch and when it
    was last active."""
    container_name: str
    ip: str
    connection_token: str
    branch: str
    last_active: float = field(default_factory=time.monotonic)


class AzureContainerInstanceProvider(TrackedSandboxProvider[_RunningSandbox]):
    """Environment variables (the agent's own env, not the sandbox's):

    Required:
      AZURE_RESOURCE_GROUP     -- resource group to create/delete ACI container groups in.
      AZURE_ACI_SANDBOX_IMAGE  -- e.g. myacr.azurecr.io/ratifyr-sandbox:latest.
    Optional (production should set both; omitting them falls back to a public IP, only
    appropriate for throwaway testing -- see the plan's Section C.3 note on why private+VNET is
    the production requirement):
      AZURE_ACI_VNET_NAME, AZURE_ACI_SUBNET_NAME
    Optional, for a private (non-public) registry -- prefer AZURE_ACI_IDENTITY (a pre-created
    user-assigned managed identity's resource ID, already granted AcrPull by the deployment)
    over registry username/password, which exists mainly for this implementation's own ad hoc
    validation against a registry with the admin account enabled:
      AZURE_ACI_IDENTITY  -- resource ID of a user-assigned identity with AcrPull; used for both
                             the container group's own identity and its ACR pull credential.
      AZURE_ACI_REGISTRY_SERVER, AZURE_ACI_REGISTRY_USERNAME, AZURE_ACI_REGISTRY_PASSWORD
                          -- used only if AZURE_ACI_IDENTITY is unset.
    Optional:
      AZURE_ACI_LOCATION -- defaults to the resource group's own location if unset.
    Optional, and off by default -- the package-cache share mounted at /opt/aidw/cache (all three
    must be set together, or none):
      AIDW_CACHE_SHARE, AIDW_CACHE_STORAGE_ACCOUNT, AIDW_CACHE_STORAGE_KEY
    """

    def __init__(self) -> None:
        """Reads the resource group, sandbox image, network, identity and registry settings from the
        environment and starts with no sandboxes; raises KeyError when a required one is unset."""
        self._resource_group = os.environ["AZURE_RESOURCE_GROUP"]
        self._sandbox_image = os.environ["AZURE_ACI_SANDBOX_IMAGE"]
        self._vnet_name = os.environ.get("AZURE_ACI_VNET_NAME")
        self._subnet_name = os.environ.get("AZURE_ACI_SUBNET_NAME")
        self._identity = os.environ.get("AZURE_ACI_IDENTITY")
        self._registry_server = os.environ.get("AZURE_ACI_REGISTRY_SERVER")
        self._registry_username = os.environ.get("AZURE_ACI_REGISTRY_USERNAME")
        self._registry_password = os.environ.get("AZURE_ACI_REGISTRY_PASSWORD")
        self._location = os.environ.get("AZURE_ACI_LOCATION")
        self._cache_share = os.environ.get("AIDW_CACHE_SHARE")
        self._cache_storage_account = os.environ.get("AIDW_CACHE_STORAGE_ACCOUNT")
        self._cache_storage_key = os.environ.get("AIDW_CACHE_STORAGE_KEY")
        # Idle window: config.SANDBOX_IDLE_TIMEOUT_SECONDS, read by the reaper each tick -- parity
        # with LocalDockerProvider (see its __init__).
        super().__init__()

    async def provision(
        self,
        *,
        session_id: str,
        repo_clone_url: str,
        branch: str,
        work_branch: str,
        git_user_token: str,
        runtime_auth_token: str,
        provider: str,
        image: str | None = None,
    ) -> SandboxSession:
        # `provider` is used as told, never resolved live here: a container group deleted and recreated
        # after an admin flips the org setting must keep the run's pinned provider (Phase E audit I-3;
        # SandboxProvider.provision's docstring in provider.py has the full reasoning).
        # Both credentials are masked in every sink (R12), as local_docker.py registers them.
        """Creates the session's container group from the sandbox image, waits for it to answer, clones
        the repository onto the work branch and records the sandbox; reprovisioning a session already
        on that branch reuses its container, and one on another branch is deleted and recreated. Raises
        RuntimeError on any failed step."""
        register_secrets(session_id, git_user_token, runtime_auth_token)
        async with self._lock:
            existing = self._sandboxes.get(session_id)
            if existing is not None:
                if existing.branch == branch:
                    existing.last_active = time.monotonic()
                    return SandboxSession(session_id, existing.ip, 0, existing.connection_token)
                # PR-target change mid-session (BLOCKER fix, mirrors LocalDockerProvider): unlike
                # the local provider, ACI has no cross-restart reattach to keep in sync with
                # reality, so the in-memory branch this session was provisioned with is already
                # the single source of truth -- no docker-inspect-style lookup needed.
                logger.info(
                    "PR target changed for session_id=%s (%s -> %s) -- deleting old container "
                    "group and reprovisioning",
                    session_id, existing.branch, branch,
                )
                await _run_az(
                    "container", "delete", "--resource-group", self._resource_group,
                    "--name", existing.container_name, "--yes",
                )
                del self._sandboxes[session_id]
                # Mirrors LocalDockerProvider: a destruction path that bypasses registry.pop
                # because the reprovision below overwrites the registry entry anyway. The
                # replacement group also gets a fresh $HOME, so every cached Claude/Copilot
                # session id for this thread is unresumable against it -- forget them here or the
                # next stage's --resume/--session-id points at a session that never existed in
                # the new container.
                #
                # forget_thread_sessions_everywhere(), not forget_thread_sessions(session_id,
                # provider=provider): `provider` above is now the caller's already-resolved choice
                # (Phase E audit I-3 -- normally this session's own stored provider, which is
                # exactly the run's pinned state["provider"]), but it can still theoretically differ
                # from whatever the OLD container's sessions actually dispatched to (e.g. a
                # pre-migration row with no stored provider, whose caller fell back to a live read
                # that has since drifted) -- evicting only `provider`'s dict here could still miss
                # the OLD container's real provider in that edge case. Mirrors local_docker.py's
                # identical fix; see chat_model.forget_thread_sessions_everywhere's own docstring
                # for why evicting both is always safe here.
                from ..chat_model import forget_thread_sessions_everywhere

                forget_thread_sessions_everywhere(session_id)

            name = _container_group_name(session_id)
            # Inert now -- nothing listens on a port for either provider (Copilot's TCP/JSON-RPC
            # session mechanism was retired by Task 3's CLI-exec rewrite), so there's no real
            # value to generate. Kept only because SandboxSession/_RunningSandbox's shape still
            # has this field; see provider.py.
            connection_token = ""

            # Best-effort cleanup of a stale container group from a previous, uncleanly-terminated
            # run under the same session_id -- `az container create --name` fails outright if a
            # group with that name still exists.
            await _run_az(
                "container", "delete", "--resource-group", self._resource_group, "--name", name, "--yes",
                timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
            )

            args = self._create_args(
                name, branch=branch, work_branch=work_branch, provider=provider, image=image,
                repo_clone_url=repo_clone_url, git_user_token=git_user_token, runtime_auth_token=runtime_auth_token,
            ) + self._placement_args(session_id)
            ip = await self._create_with_retries(name, args, session_id, provider)

            self._sandboxes[session_id] = _RunningSandbox(name, ip, connection_token, branch)
            self._ensure_reaper_running()
            logger.info("Provisioned ACI sandbox session_id=%s container_group=%s ip=%s", session_id, name, ip)
            return SandboxSession(session_id, ip, 0, connection_token)

    def _create_args(
        self, name: str, *, branch: str, work_branch: str, provider: str, image: str | None,
        repo_clone_url: str, git_user_token: str, runtime_auth_token: str,
    ) -> list[str]:
        """The `az container create` argv for the session's container group: image and sizing, the boot
        environment (with the operator passthrough of the sandbox-mirrored leaf modules' settings) and the
        secure credential variables."""
        args = [
            "container", "create",
            "--resource-group", self._resource_group,
            "--name", name,
            "--image", image or self._sandbox_image,
            "--os-type", "Linux",
            "--cpu", "1",
            "--memory", "2",
            "--restart-policy", "Never",
            "--environment-variables",
            f"REPO_BRANCH={branch}",
            f"WORK_BRANCH={work_branch}",
            f"AGENT_PROVIDER={provider}",
            f"AIDW_IMAGE_REF={image or self._sandbox_image}",
            # Final-review Fix Round 2, Item 5 -- mirrors local_docker.py's identical addition;
            # see that file's own comment for the full reasoning. Static, deploy-time operator
            # config (coverage threshold, diagram-error-summary sizes),
            # never per-turn/per-stage, so container-boot passthrough is the right layer. Each
            # default is a literal copy of config.py's own default for the same env var name.
            f"MIN_COVERAGE_PERCENT={os.environ.get('MIN_COVERAGE_PERCENT', '95.0')}",
            f"AIDW_COVERAGE_COMMANDS_PATH={os.environ.get('AIDW_COVERAGE_COMMANDS_PATH', '.ai-dev-workflow/coverage-commands.json')}",
            f"AIDW_DIAGRAM_ERROR_SUMMARY_HEAD_CHARS={os.environ.get('AIDW_DIAGRAM_ERROR_SUMMARY_HEAD_CHARS', '2000')}",
            f"AIDW_DIAGRAM_ERROR_SUMMARY_TAIL_CHARS={os.environ.get('AIDW_DIAGRAM_ERROR_SUMMARY_TAIL_CHARS', '2000')}",
            f"AIDW_DIAGRAM_ERROR_SUMMARY_LINES_MAX={os.environ.get('AIDW_DIAGRAM_ERROR_SUMMARY_LINES_MAX', '10')}",
            f"AIDW_DIAGRAM_ERROR_SUMMARY_JOINED_CHARS={os.environ.get('AIDW_DIAGRAM_ERROR_SUMMARY_JOINED_CHARS', '700')}",
            f"AIDW_DIAGRAM_MAX_WIREFRAME_BYTES={os.environ.get('AIDW_DIAGRAM_MAX_WIREFRAME_BYTES', str(30 * 1024))}",
            # Org Settings migration Task 3 -- mirrors local_docker.py's identical addition; see
            # that file's own comment for the full reasoning (gates/test_quality_checks.py is
            # sandbox-mirrored, these 4 were missing from container-boot passthrough).
            f"MAX_TEST_BODY_SIMILARITY={os.environ.get('MAX_TEST_BODY_SIMILARITY', '0.92')}",
            f"MIN_NON_E2E_TESTS_PER_AC={os.environ.get('MIN_NON_E2E_TESTS_PER_AC', '2')}",
            f"MIN_DISTINCT_ASSERTIONS_PER_AC={os.environ.get('MIN_DISTINCT_ASSERTIONS_PER_AC', '2')}",
            f"MIN_TESTS_BEFORE_ASSERTION_CHECK={os.environ.get('MIN_TESTS_BEFORE_ASSERTION_CHECK', '3')}",
            # Auth Phase 3a -- mirrors local_docker.py's identical addition (entrypoint.sh's wait
            # for the network-rule marker; the script's own default).
            f"AIDW_NET_READY_TIMEOUT={os.environ.get('AIDW_NET_READY_TIMEOUT', '300')}",
        ]
        args += [
            "--secure-environment-variables",
            f"REPO_CLONE_URL={repo_clone_url}",
            f"GIT_USER_TOKEN={git_user_token}",
            # Provider-credential env pairs (runtime_auth_env, sandbox/provider.py):
            # COPILOT_GITHUB_TOKEN always real-or-empty; ANTHROPIC_API_KEY
            # when provider == "claude" -- see that
            # helper's docstring for the full name-choice history (task-12 BUG B, task-12b
            # fix-round-1). Mirrors local_docker.py's identical splice.
            *(
                f"{name}={value}"
                for name, value in runtime_auth_env(provider, runtime_auth_token)
            ),
        ]
        return args

    def _placement_args(self, session_id: str) -> list[str]:
        """The create argv's placement options: location, the optional package-cache share, the VNet (or a
        public IP, warned) and how the image is pulled (managed identity, else registry credentials)."""
        args: list[str] = []
        if self._location:
            args += ["--location", self._location]
        # Package-cache share, the ACI counterpart to LocalDockerProvider's named volume.
        # OFF unless AIDW_CACHE_SHARE names a share, and deliberately so: Azure Files is SMB,
        # whose many-small-file throughput is poor enough that a package cache on it can be
        # slower than re-downloading. Turn it on after measuring, not on assumption.
        # /opt/aidw/tools is never placed here -- exec bits and symlinks do not survive
        # faithfully, and mise-installed toolchains need both.
        if self._cache_share and self._cache_storage_account and self._cache_storage_key:
            args += [
                "--azure-file-volume-share-name", self._cache_share,
                "--azure-file-volume-account-name", self._cache_storage_account,
                "--azure-file-volume-account-key", self._cache_storage_key,
                "--azure-file-volume-mount-path", _CACHE_DIR_IN_CONTAINER,
            ]
        if self._vnet_name and self._subnet_name:
            args += ["--vnet", self._vnet_name, "--subnet", self._subnet_name, "--ip-address", "Private"]
        else:
            logger.warning(
                "AZURE_ACI_VNET_NAME/AZURE_ACI_SUBNET_NAME not set -- provisioning session_id=%s "
                "with a PUBLIC IP. Fine for testing, wrong for production (plan Section C.3).",
                session_id,
            )
            args += ["--ip-address", "Public"]
        if self._identity:
            # Preferred, production path: the container group pulls the image using its own
            # user-assigned identity (already granted AcrPull by the deployment), no
            # credential of any kind passed at create time.
            args += ["--assign-identity", self._identity, "--acr-identity", self._identity]
        elif self._registry_server:
            args += [
                "--registry-login-server", self._registry_server,
                "--registry-username", self._registry_username or "",
                "--registry-password", self._registry_password or "",
            ]
        return args

    async def _create_with_retries(self, name: str, args: list[str], session_id: str, provider: str) -> str:
        """Creates the container group and waits for it to answer (network marker, CLI readiness, agent
        uid), retrying with a fresh group up to SANDBOX_PROVISION_RETRY_ATTEMPTS times; returns its IP.
        Raises RuntimeError when the create fails, else the last attempt's error."""
        # Retried as a whole (fresh container group) up to SANDBOX_PROVISION_RETRY_ATTEMPTS
        # times -- mirrors LocalDockerProvider.provision's own retry. wait_for_cli_ready
        # already polls its own exec continuously for its own 60s deadline, so re-polling the
        # SAME unresponsive group after it raises would just wait out an identical timeout
        # again; only a fresh `az container create` can distinguish "this group is just slow"
        # from "this group never came up at all."
        attempts = max(1, workflow_config.SANDBOX_PROVISION_RETRY_ATTEMPTS)
        last_exc: Exception | None = None
        ip = ""
        for attempt in range(attempts):
            if attempt > 0:
                # This loop's own previous attempt's group, named identically -- `az container
                # create --name` fails outright if it's still around.
                await _run_az(
                    "container", "delete", "--resource-group", self._resource_group,
                    "--name", name, "--yes",
                    timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
                )
            returncode, stdout, stderr = await _run_az(
                *args, timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS
            )
            if returncode != 0:
                # The CLI credentials rode its argv: never echoed back through its own error (R12).
                raise RuntimeError(f"az container create failed for session {session_id!r}: {mask_known(stderr, secrets_for(session_id))}")
            try:
                ip = await self._resolve_ip(name, create_output=stdout)

                async def _exec(cmd: str) -> tuple[int, str, str]:
                    """Runs a readiness command in the new container group through az container exec."""
                    return await _run_az(
                        "container", "exec",
                        "--resource-group", self._resource_group,
                        "--name", name,
                        "--exec-command", _exec_command(cmd),
                        timeout_seconds=readiness_exec_timeout_seconds(),
                    )

                # Known limitation (Auth Phase 3a, R11): ACI gets no network rule in 3a, so the
                # marker the entrypoint waits for is written right after start, vouching for
                # nothing. Absolute path: the image PATH's first dirs are agent-owned.
                returncode, _, stderr = await _exec("/usr/bin/touch /run/aidw/net.ok")
                if returncode != 0:
                    raise RuntimeError(f"writing the network marker failed for session {session_id!r}: {stderr}")
                await wait_for_cli_ready(_exec, version_command=f"{provider} --version")
                await check_agent_uid(_exec)
                last_exc = None
                break
            except Exception as exc:
                await _run_az(
                    "container", "delete", "--resource-group", self._resource_group,
                    "--name", name, "--yes",
                    timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
                )
                last_exc = exc
                if attempt < attempts - 1:
                    logger.warning(
                        "ACI sandbox provision attempt %d/%d failed for session_id=%s, retrying with a fresh container group: %s",
                        attempt + 1, attempts, session_id, exc,
                    )
        if last_exc is not None:
            raise last_exc
        return ip

    async def _resolve_ip(self, container_group_name: str, *, create_output: str) -> str:
        """`az container create`'s own JSON output usually already has the IP; fall back to
        polling `container show` for cases where allocation completes a moment after create
        returns (observed during the Open Risk #1 validation session for private/VNET IPs)."""
        try:
            parsed = json.loads(create_output)
            ip = parsed.get("ipAddress", {}).get("ip")
            if ip:
                return ip
        except (json.JSONDecodeError, AttributeError):
            pass

        deadline = time.monotonic() + _IP_WAIT_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            returncode, stdout, _stderr = await _run_az(
                "container", "show",
                "--resource-group", self._resource_group,
                "--name", container_group_name,
                "--query", "ipAddress.ip",
                "--output", "tsv",
            )
            if returncode == 0 and stdout:
                return stdout
            await asyncio.sleep(1.0)
        raise RuntimeError(f"container group {container_group_name!r} never got an IP assigned")

    async def terminate(self, session_id: str) -> None:
        """Forgets the session (in this provider and the shared registry) and deletes its container group;
        a no-op past the registry for an unknown session."""
        sandbox = await self._forget(session_id)
        if sandbox is None:
            return
        logger.info("Terminating ACI sandbox session_id=%s container_group=%s", session_id, sandbox.container_name)
        await _run_az(
            "container", "delete",
            "--resource-group", self._resource_group,
            "--name", sandbox.container_name,
            "--yes",
            timeout_seconds=workflow_config.SANDBOX_DOCKER_LONG_TIMEOUT_SECONDS,
        )

    async def _exec_wrapped(
        self, session_id: str, wrapped: str, *, runs_as: str, timeout_seconds: float | None, stdin: bytes | None,
    ) -> ExecResult:
        """Runs the wrapped command in the session's container through az container exec, staging stdin as
        base64 chunks first (az exec has no stdin channel), and marks the sandbox active. Raises
        RuntimeError for an unknown session or a failed staging step."""
        stdin_path = f"{PLATFORM_TMP}/stdin-{uuid.uuid4().hex}"
        if stdin is not None:
            # Known limitation (Auth Phase 3a, R10): `az container exec` has no stdin channel, so the
            # bytes ride IN exec argv as base64 (_stdin_chunk_scripts, P15) -- readable via
            # /proc/<pid>/cmdline inside the container for each exec's life, which local Docker's
            # `docker exec -i` avoids; a secret among them kills the agent first when it can (below). The
            # command then reads the file on stdin (vscode's shell opens it, so an agent command
            # only gets the descriptor) and the same exec removes it.
            wrapped = f"( {wrapped} ) <{stdin_path}; rc=$?; /bin/rm -f {stdin_path}; exit $rc"
        async with self._lock:
            sandbox = self._sandboxes.get(session_id)
            if sandbox is not None:
                # Every exec is activity: keep the idle reaper from killing a live run.
                sandbox.last_active = time.monotonic()
        if sandbox is None:
            raise RuntimeError(f"no active sandbox for session_id={session_id!r}")

        async def _az_exec(script: str) -> tuple[int, str, str]:
            # End-to-end ACI exec stays unverified -- see this module's docstring ("Known gap").
            """Runs one script in the session's container through az container exec, bounded by the exec
            timeout."""
            return await _run_az(
                "container", "exec",
                "--resource-group", self._resource_group,
                "--name", sandbox.container_name,
                "--exec-command", _exec_command(script),
                timeout_seconds=timeout_seconds,
            )

        # R10/R6: a stdin carrying a registered secret (the app env file, the IdP config, the push
        # token's helper) rides argv here, readable through /proc for each staging exec's life. So
        # when the thread is quiet the agent is killed first and kept from starting anything until
        # this exec is over (agent_sweep.quiet_kill): no agent process can read it. When agent work
        # is in flight nothing waits or is killed -- the exposure stays the stated ACI limitation.
        # Never a waiting sweep: push_head runs this under git_ops' index lock (fix round 1).
        secret = stdin is not None and any(value.encode() in stdin for value in secrets_for(session_id))
        async with agent_sweep.quiet_kill(self, session_id) if secret else contextlib.nullcontext(False) as swept:
            if secret and not swept:
                logger.warning("ACI exec for session_id=%s stages a secret while agent work is in flight -- no sweep first", session_id)
            if stdin is not None:
                for script in _stdin_chunk_scripts(stdin, stdin_path):
                    returncode, _, stderr = await _az_exec(script)
                    if returncode != 0:
                        await _az_exec(f"/bin/rm -f {stdin_path}")
                        raise RuntimeError(f"could not stage an exec's stdin in the sandbox (exit {returncode}): {stderr.strip()}")
            # An agent exec holds a slot: no agent sweep kills it, and it waits while one runs (P12).
            async with agent_sweep.agent_slot(session_id, runs_as):
                returncode, stdout, stderr = await _az_exec(wrapped)
        return ExecResult(returncode=returncode, stdout=stdout, stderr=stderr)

    def _ensure_reaper_running(self) -> None:
        """Starts the idle reaper task unless one is already running."""
        if self._reaper_task is None or self._reaper_task.done():
            self._reaper_task = asyncio.create_task(self._reap_idle_sandboxes())

    async def _reap_idle_sandboxes(self) -> None:
        """Every poll interval, terminates each sandbox idle longer than the live idle timeout. Runs until
        cancelled."""
        while True:
            await asyncio.sleep(_REAP_POLL_SECONDS)
            for session_id in await self._idle_session_ids():
                logger.info("Reaping idle ACI sandbox session_id=%s", session_id)
                await self.terminate(session_id)


async def _run_az_timeout_check() -> None:
    """The one thing worth self-checking without a real, authenticated `az`/subscription (this
    module otherwise has none -- provision/exec_in_sandbox all need a live Azure environment): the
    `_run_az` timeout fix itself. Monkeypatches `_resolve_az_executable` to point at the current
    Python interpreter (always available, no `az` CLI or credentials needed) running a deliberately
    slow script, and wraps `asyncio.create_subprocess_exec` to capture the spawned Process object so
    this can assert it was actually reaped (`.wait()`ed on), not merely killed-and-abandoned.
    """
    import sys

    global _resolve_az_executable
    real_resolve = _resolve_az_executable
    real_create_subprocess_exec = asyncio.create_subprocess_exec
    captured_procs: list[asyncio.subprocess.Process] = []

    async def _capturing_create_subprocess_exec(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        """Wraps asyncio.create_subprocess_exec to keep every spawned process, so the check can assert
        each was reaped."""
        proc = await real_create_subprocess_exec(*args, **kwargs)
        captured_procs.append(proc)
        return proc

    _resolve_az_executable = lambda: sys.executable  # noqa: E731 -- self-check monkeypatch only
    asyncio.create_subprocess_exec = _capturing_create_subprocess_exec
    try:
        returncode, stdout, stderr = await _run_az(
            "-c", "import time; time.sleep(5)", timeout_seconds=0.3
        )
        assert returncode == -1, f"expected -1 on timeout, got {returncode}"
        assert stdout == "", f"expected empty stdout on timeout, got {stdout!r}"
        # R12: the subcommand only -- here none (the first argument is a flag), never the argv.
        assert stderr == "az timed out after 0.3s", f"expected the subcommand-only message, got {stderr!r}"
        assert len(captured_procs) == 1, captured_procs
        assert captured_procs[0].returncode is not None, (
            "the slow subprocess must be killed AND reaped (awaited), not merely fired-and-forgotten"
        )

        # A real exec's argv (a base64 stdin chunk, the command) never reaches the message.
        async def _wedged(*_args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
            """Spawns a process that sleeps past the timeout, standing in for a wedged az call."""
            return await real_create_subprocess_exec(sys.executable, "-c", "import time; time.sleep(5)", **kwargs)

        asyncio.create_subprocess_exec = _wedged
        returncode, _, stderr = await _run_az(
            "container", "exec", "--name", "cg", "--exec-command", "/bin/sh -c 'printf %s U0VDUkVU | base64 -d'",
            timeout_seconds=0.3,
        )
        assert returncode == -1 and stderr == "az container exec timed out after 0.3s", stderr
        asyncio.create_subprocess_exec = _capturing_create_subprocess_exec

        # A call that finishes well within its timeout must behave normally -- the fix must not
        # regress the ordinary, non-timing-out case.
        returncode, stdout, stderr = await _run_az("-c", "print('hello')", timeout_seconds=10.0)
        assert returncode == 0 and stdout == "hello" and stderr == "", (returncode, stdout, stderr)
    finally:
        _resolve_az_executable = real_resolve
        asyncio.create_subprocess_exec = real_create_subprocess_exec


def _demo_wrappers_and_commands() -> Any:
    """Self-check of the exec wrappers: _run_az's timeout and reaping, the root-only PATH prefix, the
    provision commands, stdin staging, the secret claim and the push that must not wait on a background
    scan; returns the subprocess module for the POSIX check."""
    asyncio.run(_run_az_timeout_check())

    # Who runs it: each wrapper reaches the container's /bin/sh -c byte for byte through
    # --exec-command's quoting (offline: _run_az is a recorder, no Azure involved).
    import subprocess
    import sys
    from unittest.mock import AsyncMock, patch

    from .provider import agent_command, platform_command

    with patch.dict(os.environ, {"AZURE_RESOURCE_GROUP": "rg", "AZURE_ACI_SANDBOX_IMAGE": "img"}):
        aci = AzureContainerInstanceProvider()
    aci._sandboxes["t"] = _RunningSandbox(container_name="cg", ip="", connection_token="", branch="b")
    probe = "curl -q -s -o /dev/null -w '%{http_code} %{url_effective}' http://127.0.0.1:3000/x || true"

    def _sent(run_az: AsyncMock) -> list[str]:
        """The command line the recorded _run_az call sent to the container's shell."""
        args = run_az.call_args.args
        return shlex.split(args[args.index("--exec-command") + 1])

    # Critical 1 (ruling P26): the root-only PATH before anything else in every exec's shell.
    root_prefix = "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; cd /workspace/repo && "
    assert _EXEC_PREFIX == root_prefix, _EXEC_PREFIX
    with patch.object(sys.modules[__name__], "_run_az", AsyncMock(return_value=(0, "200 x", ""))) as run_az:
        assert asyncio.run(aci.exec_in_sandbox("t", probe, runs_as="platform")).stdout == "200 x"
        assert _sent(run_az) == ["/bin/sh", "-c", root_prefix + platform_command(probe)]
        for runs_as, wrapped in (("platform", platform_command(probe)), ("agent:cli", agent_command("cli", probe))):
            asyncio.run(aci.exec_in_sandbox("t", probe, runs_as=runs_as))
            assert _sent(run_az)[-1] == root_prefix + wrapped, runs_as
    # ...and provision's own raw execs -- the marker touch, the readiness probe (bare cat, date,
    # sleep and `<cli> --version`), the uid self-test -- go through the same builder.
    provision_execs: list[str] = []

    async def _provision_az(*args: str, timeout_seconds: float | None = None) -> tuple[int, str, str]:
        """_run_az stand-in for provisioning: answers container create with an IP and records every exec,
        answering the uid probe with the agent uid."""
        if args[:2] == ("container", "create"):
            return 0, '{"ipAddress": {"ip": "10.0.0.4"}}', ""
        if args[:2] == ("container", "exec"):
            provision_execs.append(args[list(args).index("--exec-command") + 1])
            return 0, "2001\n" if "id -u" in provision_execs[-1] else "", ""
        return 0, "", ""

    with patch.object(sys.modules[__name__], "_run_az", _provision_az), \
            patch.object(workflow_config, "SANDBOX_PROVISION_RETRY_ATTEMPTS", 1), \
            patch.object(AzureContainerInstanceProvider, "_ensure_reaper_running", lambda self: None):
        asyncio.run(aci.provision(session_id="p", repo_clone_url="https://github.com/a/r.git", branch="main",
                                  work_branch="w", git_user_token="", runtime_auth_token="", provider="claude"))
    scripts = [shlex.split(e) for e in provision_execs]
    assert len(scripts) == 3 and all(s[:2] == ["/bin/sh", "-c"] and s[2].startswith(root_prefix) and len(s) == 3 for s in scripts), provision_execs
    assert "/proc/1/comm" in scripts[1][2] and "claude --version" in scripts[1][2], scripts[1]
    aci._sandboxes.pop("p")
    _demo_stdin_staging(aci)
    _demo_secret_claim_and_push(aci)
    return subprocess


def _demo_stdin_staging(aci: Any) -> None:
    """Self-check of stdin staging (no ACI stdin channel): budget-sized chunks round-trip byte for byte
    through a fake container, and a failed staging exec removes the partial file and never runs the command."""
    import sys
    from unittest.mock import AsyncMock, patch

    from .provider import agent_command

    # stdin (no ACI stdin channel, ruling P15): staged in budget-sized chunks into a fresh file in
    # vscode's scratch, then fed to the command, which the same exec removes. A fake container plays
    # every exec -- the staging appends, the final redirect -- so the bytes round-trip end to end.
    import re

    class _FakeContainer:
        """Container stand-in that applies stdin staging scripts to an in-memory file store and records
        what each final command was fed."""
        def __init__(self) -> None:
            """Starts with no staged files and empty script, size and fed logs."""
            self.files: dict[str, bytes] = {}
            self.scripts: list[str] = []
            self.sizes: list[int] = []
            self.fed: list[bytes] = []

        async def run_az(self, *args: str, timeout_seconds: float | None = None) -> tuple[int, str, str]:
            """Answers one az exec: a staging script appends or writes its decoded bytes to the named
            file; the final command pops its stdin file into the fed log."""
            sent = args[list(args).index("--exec-command") + 1]
            assert shlex.split(sent)[2].startswith(_EXEC_PREFIX), sent
            script = shlex.split(sent)[2].removeprefix(_EXEC_PREFIX)
            self.scripts.append(script)
            self.sizes.append(len(sent))
            stage = re.fullmatch(r"umask 077; printf %s (\S*) \| /usr/bin/base64 -d (>>?)(\S+)", script)
            if stage:
                data, mode, path = base64.b64decode(stage.group(1)), stage.group(2), stage.group(3)
                self.files[path] = (self.files.get(path, b"") if mode == ">>" else b"") + data
                return 0, "", ""
            final = re.fullmatch(r"\( (.*) \) <(\S+); rc=\$\?; /bin/rm -f (\S+); exit \$rc", script, re.S)
            assert final and final.group(2) == final.group(3), script
            self.fed.append(self.files.pop(final.group(2)))
            return 0, "ok", ""

    for payload in (b"K=v;'$(x)\n\x00\xff end", bytes(range(256)) * 1200, b""):  # 307,200 bytes in the middle
        box = _FakeContainer()
        with patch.object(sys.modules[__name__], "_run_az", box.run_az):
            assert asyncio.run(aci.exec_in_sandbox("t", "od -An -tx1", runs_as="agent", stdin=payload)).stdout == "ok"
        assert box.fed == [payload] and not box.files, "the exact bytes, and no staged file left"
        staged = box.scripts[:-1]
        assert staged and max(box.sizes) <= workflow_config.EXEC_CMD_BUDGET_CHARS, max(box.sizes)  # every exec, the final too
        assert all(f"{PLATFORM_TMP}/stdin-" in s for s in box.scripts) and agent_command("run", "od -An -tx1") in box.scripts[-1]
    assert len(staged) == 1, "empty stdin: one exec makes the empty file"
    assert len(_stdin_chunk_scripts(bytes(range(256)) * 1200, f"{PLATFORM_TMP}/stdin-x")) == 26  # 409,600 b64 chars

    # A failed staging exec: the partial file is removed and the command never runs.
    failing = AsyncMock(side_effect=[(0, "", ""), (1, "", "disk full"), (0, "", "")])
    with patch.object(sys.modules[__name__], "_run_az", failing):
        try:
            asyncio.run(aci.exec_in_sandbox("t", "cat", runs_as="agent", stdin=bytes(30000)))
            raise AssertionError("a failed staging exec must raise")
        except RuntimeError as exc:
            assert "disk full" in str(exc), exc
    last = shlex.split(failing.call_args.args[failing.call_args.args.index("--exec-command") + 1])[2]
    assert last.endswith(f"&& /bin/rm -f {last.rsplit(' ', 1)[1]}") and "/stdin-" in last, last


def _demo_secret_claim_and_push(aci: Any) -> None:
    """Self-check of the secret claim (a stdin carrying a registered secret kills a quiet agent first and
    holds the claim; agent work in flight is never killed or waited on) and of push_head not waiting on a
    background scan blocked on the git index lock."""
    import sys
    from unittest.mock import patch

    # R10/R6 (fix round 1): a stdin carrying a secret registered for the session (it rides argv
    # here). Quiet thread: the agent is killed first and the claim is held through the staging and
    # the command, so an agent exec that arrives meanwhile runs only after. Agent work in flight:
    # nothing is killed and nothing waits. No secret: nothing extra. A scripted container plays
    # every exec (no host shell anywhere near the kill).
    import contextvars
    import time as _time

    from .. import git_ops, repo_scan
    from ratifyr_report.redaction import forget_secrets, register_secrets

    gate = agent_sweep._gate("t")  # noqa: SLF001
    order: list[str] = []
    late: list[asyncio.Task[Any]] = []
    kill_rc = [0]

    async def _az(*args: str, timeout_seconds: float | None = None) -> tuple[int, str, str]:
        """_run_az stand-in for the secret-claim check: records each kill, staging and command exec, and
        starts another agent exec mid-staging to prove it waits for the claim."""
        script = args[list(args).index("--exec-command") + 1]
        if "kill -KILL -1" in script:
            order.append("kill")
            return kill_rc[0], "aidw-swept=0" if kill_rc[0] == 0 else "", "boom" if kill_rc[0] else ""
        if "echo late" in script:
            order.append("late agent exec")
            return 0, "", ""
        label = "stage" if "base64 -d" in script else "command"
        order.append(f"{label}{' (claimed)' if gate.sweeping else ''}")
        if label == "stage" and not late:  # another task's agent exec arrives mid-staging: it waits for the claim
            late.append(asyncio.get_running_loop().create_task(
                aci.exec_in_sandbox("t", "echo late", runs_as="agent"), context=contextvars.Context(),
            ))
            await asyncio.sleep(0.05)
        return 0, "", ""

    async def _secret_exec(stdin: bytes) -> None:
        """Runs one platform exec with stdin and waits for the agent exec started during it."""
        late.clear()
        await aci.exec_in_sandbox("t", "cat > f", runs_as="platform", stdin=stdin)
        await asyncio.gather(*late)

    async def _busy() -> None:  # another agent exec is in flight (a scan's): its slot is held
        """Runs a secret exec while another agent exec holds its slot: no kill, no claim and no wait."""
        hold, release = asyncio.Event(), asyncio.Event()

        async def _in_flight() -> None:
            """Holds an agent exec slot until released."""
            async with agent_sweep.agent_slot("t", "agent:verify"):
                hold.set()
                await release.wait()

        other = asyncio.create_task(_in_flight())
        await hold.wait()
        await asyncio.wait_for(_secret_exec(b"K=planted-secret-value\0"), 2)
        release.set()
        await other

    register_secrets("t", "planted-secret-value")
    try:
        with patch.object(sys.modules[__name__], "_run_az", _az):
            asyncio.run(_secret_exec(b"K=planted-secret-value\0"))
            assert order == ["kill", "stage (claimed)", "command (claimed)", "late agent exec"], order
            assert not gate.sweeping and gate.inflight == 0, "the claim is released"
            order.clear()
            asyncio.run(_secret_exec(b"no secret in here"))  # no claim: the arriving agent exec just runs
            assert sorted(order) == ["command", "late agent exec", "stage"], order
            order.clear()
            asyncio.run(_busy())  # agent work in flight: no kill, no claim, no wait
            assert sorted(order) == ["command", "late agent exec", "stage"], order
            order.clear()
            kill_rc[0] = 1  # a failed kill: fail closed, nothing staged, the claim released
            try:
                asyncio.run(_secret_exec(b"K=planted-secret-value\0"))
                raise AssertionError("a failed kill must not let the secret travel")
            except RuntimeError as exc:
                assert "kill failed" in str(exc), exc
            assert order == ["kill"] and not gate.sweeping, order
            kill_rc[0] = 0
    finally:
        forget_secrets("t")

    # The review's deadlock, end to end: push_head under the real, module-global git index lock (as
    # commit_paths/commit_all hold it), while the thread's background scan is running and blocked on
    # that same lock -- once idle, once with one of its agent execs in flight. The old waiting sweep
    # awaited that scan here; now the push completes at once and the scan commits after.
    async def _push_under_lock(scan_in_flight: bool) -> float:
        """Pushes the head under the real git index lock while the thread's background scan waits on that
        same lock (with an agent exec in flight, or idle); returns how long the push took."""
        in_flight, release = asyncio.Event(), asyncio.Event()

        async def _scan() -> None:
            """The background scan: optionally holds an agent exec slot until released, then commits under
            the git index lock."""
            if scan_in_flight:
                async with agent_sweep.agent_slot("t", "agent:verify"):
                    in_flight.set()
                    await release.wait()
            async with git_ops._GIT_INDEX_LOCK:  # noqa: SLF001 -- the scan's own commit
                order.append("scan commit")

        scan = asyncio.create_task(_scan())
        repo_scan._BACKGROUND_SCANS["t"] = scan  # noqa: SLF001
        try:
            started = _time.monotonic()
            async with git_ops._GIT_INDEX_LOCK:  # noqa: SLF001
                if scan_in_flight:
                    await in_flight.wait()
                await asyncio.sleep(0)  # the scan is now running (and, idle, blocked on the lock)
                await asyncio.wait_for(git_ops.push_head(aci, "t", work_branch="w"), 5)
            elapsed = _time.monotonic() - started
            await asyncio.gather(*late)
            release.set()
            await asyncio.wait_for(scan, 5)
            return elapsed
        finally:
            repo_scan._BACKGROUND_SCANS.pop("t", None)  # noqa: SLF001

    git_ops.set_push_token("t", "ghs_planted-push-token")
    try:
        with patch.object(sys.modules[__name__], "_run_az", _az), \
                patch.object(git_ops, "_session_row", lambda _t: asyncio.sleep(0, {"owner": "o", "repo": "r", "work_branch": "w"})):
            # Idle scan: killed first, claim held through the push -- the agent exec arriving
            # mid-staging runs only after it. Scan exec in flight: no kill, no claim, no wait.
            for scan_in_flight, want in (
                (False, ["kill", "stage (claimed)", "command (claimed)", "late agent exec", "scan commit"]),
                (True, ["stage", "late agent exec", "command", "scan commit"]),
            ):
                order.clear()
                late.clear()
                elapsed = asyncio.run(_push_under_lock(scan_in_flight))
                assert elapsed < 2 and order == want, (scan_in_flight, elapsed, order)
                assert git_ops.get_last_push("t")["ok"], git_ops.get_last_push("t")
    finally:
        git_ops._PUSH_TOKENS.pop("t", None)  # noqa: SLF001
        forget_secrets("t")


def _demo_posix_staging_scripts(subprocess: Any) -> None:
    # POSIX CI only: the staging and final scripts, run for real in a shell, hand the command the bytes.
    """Self-check, on a POSIX host only: the staging and final scripts run in a real shell and hand the
    command exactly the staged bytes."""
    sh = shutil.which("sh")
    if sh and os.path.exists("/usr/bin/base64"):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            payload = b"K=v;'$(x)\n\x00\xff end" * 3000
            path = f"{tmp}/stdin-x"
            scripts = [*_stdin_chunk_scripts(payload, path), f"( cat ) <{path}; rc=$?; /bin/rm -f {path}; exit $rc"]
            out = b"".join(subprocess.run([sh, "-c", s], capture_output=True).stdout for s in scripts)
            assert out == payload and not os.path.exists(path), len(out)
    print("azure_aci self-check: all assertions passed")


def _demo() -> None:
    """Self-check for the `_run_az` timeout/cancellation/decode fix -- see
    _run_az_timeout_check's own docstring for why this is the one thing checkable without a real
    Azure environment. Everything else in this module (provision, exec_in_sandbox against a real
    container group, the idle reaper) needs a live, authenticated `az` CLI and a provisioned
    resource group/sandbox image -- neither exists in this environment (confirmed: `az account
    show` succeeds, but AZURE_RESOURCE_GROUP/AZURE_ACI_SANDBOX_IMAGE are unset) -- so those stay
    unverified here, same as before this fix, and are tracked as a follow-up once ACI is actually
    provisioned.
    """
    subprocess = _demo_wrappers_and_commands()
    _demo_posix_staging_scripts(subprocess)


if __name__ == "__main__":  # pragma: no cover -- cd agent && .venv/Scripts/python.exe -m src.sandbox.azure_aci
    # Unlike cli_agent_exec.py/copilot_chat_model.py/claude_chat_model.py, no module-level mutable
    # state here (no session-id cache) -- a double-import via the package name buys nothing, so no
    # re-dispatch needed.
    _demo()
