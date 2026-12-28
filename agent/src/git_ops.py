"""Git operations against a sandbox's own clone (architecture plan Section B.2/B.3).

There is no local working tree on the agent's own host -- every operation here runs inside the
per-session sandbox via SandboxProvider.exec_in_sandbox.
"""

from __future__ import annotations

import asyncio
import base64
import fnmatch
import logging
import re
import shlex
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

import httpx

from . import branch_naming, config, github_tokens, secret_store
from ratifyr_report.redaction import mask_known, register_secrets, secrets_for
from .sandbox.provider import PLATFORM_TMP, TREE_WRITE, SandboxProvider

from .repo_files import validate_repo_relative_path, write_repo_file
from .workflow_persistence import WORKFLOW_DIR

logger = logging.getLogger(__name__)

_COMMIT_AUTHOR_NAME = "ai-dev-workflow"
# Public: start_file.person_authored tells the platform's commits from a person's by it.
COMMIT_AUTHOR_EMAIL = "ai-dev-workflow@users.noreply.github.com"

# Per-thread push credentials + outcome, agent-memory only (never a container env var -- the
# clone token is deliberately destroyed after clone, see entrypoint.sh). The token re-arrives on
# every provision call; an agent restart forces reprovision, so absence just skips pushing.
_PUSH_TOKENS: dict[str, str] = {}
# thread -> GitHub user id, when the push token is an expiring user token whose pair github_tokens
# keeps (R2): get_push_token swaps in a refreshed one before it expires.
_PUSH_USERS: dict[str, str] = {}
_PUSH_TOKEN_ERRORS: dict[str, str] = {}
_LAST_PUSH: dict[str, dict[str, Any]] = {}

# Serializes git index writes: the background repo scan (repo_scan_baseline overlap) commits
# concurrently with the tech-stack/brownfield chain's commits into the SAME working tree, and two
# concurrent `git commit`s fail on .git/index.lock. Guards commit_paths/commit_all BODIES only --
# never wrap commit_ai_dev_workflow (it calls commit_paths; asyncio locks are non-reentrant).
_GIT_INDEX_LOCK = asyncio.Lock()


def set_push_token(thread_id: str, token: str, *, github_id: str = "") -> None:
    """`github_id`: set when github_tokens stored this user's refreshable pair (sessions_api's
    provision) -- the token is then refreshed before expiry instead of used until it dies."""
    if token:
        _PUSH_TOKENS[thread_id] = token
        register_secrets(thread_id, token)  # masked in every sink, last_push's error included (R12)
        if github_id:
            _PUSH_USERS[thread_id] = github_id
        else:
            _PUSH_USERS.pop(thread_id, None)


def get_last_push(thread_id: str) -> dict[str, Any] | None:
    """The outcome of the thread's last push attempt (ok, the error when it failed, and when it ran), or
    None before any."""
    return _LAST_PUSH.get(thread_id)


async def get_push_token(thread_id: str) -> str | None:
    """The same clone/push credential push_head uses -- open_pull_request reuses it rather than
    threading a second copy of the user's GitHub token through exit_finalize_node. An expiring user
    token is refreshed first when it is close to expiry (github_tokens, R2), so a run longer than the
    token's life still pushes. A refused refresh is None, with the reason kept for last_push; a store
    that cannot be read falls back to the token in hand."""
    token = _PUSH_TOKENS.get(thread_id)
    github_id = _PUSH_USERS.get(thread_id)
    if not (token and github_id):
        return token
    try:
        fresh = await github_tokens.access_token(github_id)
    except github_tokens.GithubTokenError as exc:
        _PUSH_TOKEN_ERRORS[thread_id] = str(exc)
        logger.warning("push token for thread_id=%s is unusable: %s", thread_id, exc)
        return None
    except secret_store.SecretStoreError as exc:
        logger.warning("could not read the stored GitHub tokens for thread_id=%s, using the one in hand: %s", thread_id, exc)
        return token
    _PUSH_TOKEN_ERRORS.pop(thread_id, None)
    if fresh != token:
        _PUSH_TOKENS[thread_id] = fresh
        register_secrets(thread_id, fresh)
    return fresh


async def open_pull_request(
    *, owner: str, repo: str, source_branch: str, work_branch: str, title: str, body: str, token: str,
    draft: bool = False,
) -> str | None:
    """Opens a GitHub PR (work_branch -> source_branch) via a plain REST call -- no SDK dependency
    needed for one POST. Idempotent against GitHub's 422 "already exists" response: finds the open
    PR, refreshes its body, title and draft state (update_pull_request) and returns its URL instead
    of treating it as an error (exit_finalize_node's hook fires again for every re-run of a
    session -- resume, reset-e2e, targeted fix -- and touch_run has cleared the row's pr_url). A draft rejected with 422 and no existing PR (a repo without draft-PR
    support) is retried once as a ready PR. Any other failure: log-and-continue, return None -- a hiccup here must
    never flip an otherwise gate-passing session to failed."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as client:
        try:
            resp = await client.post(
                f"https://api.github.com/repos/{owner}/{repo}/pulls",
                headers=headers,
                # draft: YOLO's not-merge-ready verdict opens as a GitHub draft PR (spec D3).
                json={"title": title, "body": body, "head": work_branch, "base": source_branch, "draft": draft},
            )
        except httpx.HTTPError:
            logger.warning("open_pull_request request failed for %s/%s", owner, repo, exc_info=True)
            return None

        if resp.status_code == 201:
            return resp.json().get("html_url")

        if resp.status_code == 422:
            try:
                existing_url = await find_open_pull_request(
                    owner=owner, repo=repo, source_branch=source_branch, work_branch=work_branch, token=token,
                )
            except httpx.HTTPError:
                logger.warning("open_pull_request existing-PR lookup failed for %s/%s", owner, repo, exc_info=True)
                return None
            except (ValueError, KeyError, TypeError, AttributeError):  # an unusable answer: no PR found
                existing_url = None
            if existing_url:
                # An earlier run of this session opened it (touch_run clears the session row's
                # pr_url at every run start, so a re-run's finalize lands here, not in
                # update_pull_request). Refresh it -- body, title, draft state -- so it never stays
                # frozen on the first run's report and verdict.
                try:
                    await update_pull_request(
                        owner=owner, repo=repo, pr_url=existing_url, body=body, token=token, title=title, draft=draft,
                    )
                except Exception:  # noqa: BLE001 -- e.g. an unparseable reply: the PR still exists, keep its URL
                    logger.warning("open_pull_request: refreshing the existing PR failed for %s/%s", owner, repo, exc_info=True)
                return existing_url
            if draft:
                # No existing PR, so the 422 rejected the draft itself (a repo without draft-PR
                # support). Retry once as a ready PR: its body already states the No verdict.
                logger.warning("open_pull_request: draft PR rejected for %s/%s (422) -- retrying as a ready PR", owner, repo)
                return await open_pull_request(
                    owner=owner, repo=repo, source_branch=source_branch, work_branch=work_branch,
                    title=title, body=body, token=token, draft=False,
                )

        logger.warning(
            "open_pull_request failed for %s/%s %s->%s: %s %s",
            owner, repo, work_branch, source_branch, resp.status_code, resp.text,
        )
        return None


async def find_open_pull_request(*, owner: str, repo: str, source_branch: str, work_branch: str, token: str) -> str | None:
    """The html_url of the OPEN PR from `work_branch` into `source_branch`, or None when there is none.
    exit_finalize_node asks at every finalize whose session row names no PR (touch_run clears the
    row's pr_url at every run start, so a re-run's row never names the PR an earlier run opened), and
    open_pull_request asks on GitHub's 422 duplicate. "open" only: a closed PR never blocks a new one
    and must never be returned for one. Raises httpx.HTTPError (no answer), ValueError (a non-200 or
    non-JSON answer) or KeyError/TypeError/AttributeError (a malformed one): a caller must never read
    "could not ask" as "there is none"."""
    async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as client:
        resp = await client.get(
            f"https://api.github.com/repos/{owner}/{repo}/pulls",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            params={"head": f"{owner}:{work_branch}", "base": source_branch, "state": "open"},
        )
    if resp.status_code != 200:
        raise ValueError(f"GitHub answered {resp.status_code} to the open-PR lookup")
    pulls = resp.json()
    return str(pulls[0]["html_url"]) if pulls else None


async def update_pull_request(
    *, owner: str, repo: str, pr_url: str, body: str, token: str, title: str | None = None,
    draft: bool | None = None,
) -> bool:
    """PATCHes an existing PR's body (and title, when given) -- every exit_finalize_node on a thread
    that already has a PR refreshes both, so they never stay frozen on the PR's first open.
    `draft=None` leaves its draft state alone; True/False changes it through GraphQL when it differs.
    `pr_url` is the html_url already stored on the session row; a GitHub PR's number is always its
    trailing path segment. Same log-and-continue contract as open_pull_request: a failure here must
    never flip an otherwise gate-passing session to failed."""
    try:
        number = int(pr_url.rstrip("/").rsplit("/", 1)[-1])
    except (ValueError, AttributeError):
        logger.warning("update_pull_request: could not parse a PR number from %r", pr_url)
        return False
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as client:
        try:
            resp = await client.patch(
                f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}",
                headers=headers,
                json={"body": body, **({"title": title} if title else {})},
            )
        except httpx.HTTPError:
            logger.warning("update_pull_request request failed for %s/%s#%d", owner, repo, number, exc_info=True)
            return False
        if resp.status_code != 200:
            logger.warning(
                "update_pull_request failed for %s/%s#%d: %s %s",
                owner, repo, number, resp.status_code, resp.text,
            )
            return False
        pr = resp.json()
        if draft is None or bool(pr.get("draft")) == draft:
            return True
        # REST cannot change a PR's draft state; GraphQL can (spec D3): a YOLO PR whose verdict
        # turned No goes back to draft, and one whose verdict turned merge-ready is marked ready.
        mutation = "convertPullRequestToDraft" if draft else "markPullRequestReadyForReview"
        try:
            gql = await client.post(
                "https://api.github.com/graphql",
                headers=headers,
                json={
                    "query": f"mutation($id: ID!) {{ {mutation}(input: {{pullRequestId: $id}}) {{ clientMutationId }} }}",
                    "variables": {"id": pr.get("node_id")},
                },
            )
        except httpx.HTTPError:
            logger.warning("update_pull_request %s failed for %s/%s#%d", mutation, owner, repo, number, exc_info=True)
            return False
        if gql.status_code == 200 and not gql.json().get("errors"):
            return True
        logger.warning(
            "update_pull_request %s failed for %s/%s#%d: %s %s",
            mutation, owner, repo, number, gql.status_code, gql.text,
        )
        return False


async def delete_remote_branch(*, owner: str, repo: str, branch: str, token: str) -> bool:
    """Deletes a branch ref via a plain REST call -- no sandbox/clone needed, so this works even
    for a long-idle session whose container was already reaped. Uses the CURRENT caller's live
    GitHub token (forwarded fresh per delete request), never the in-memory _PUSH_TOKENS cache:
    that cache is agent-restart-fragile by design (see its own module comment) and would silently
    no-op on exactly the old sessions a user is most likely to be cleaning up.

    404 (branch already gone, e.g. deleted via a merged PR) counts as success -- the caller's goal
    ("this branch should not exist") is already satisfied. Any other failure is log-and-continue,
    returned as False: a session's DB row should still be deletable even if GitHub is unreachable
    or the token lacks permission, since the row is this app's own bookkeeping, not GitHub's."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as client:
        try:
            resp = await client.delete(
                f"https://api.github.com/repos/{owner}/{repo}/git/refs/heads/{branch}", headers=headers
            )
        except httpx.HTTPError:
            logger.warning("delete_remote_branch request failed for %s/%s@%s", owner, repo, branch, exc_info=True)
            return False
    if resp.status_code in (204, 404):
        return True
    logger.warning(
        "delete_remote_branch failed for %s/%s@%s: %s %s",
        owner, repo, branch, resp.status_code, resp.text
    )
    return False


async def commit_files_to_branch(
    *, owner: str, repo: str, branch: str, files: Mapping[str, str], token: str, message: str,
) -> bool:
    """Commits `files` (repo path -> text) onto `branch` through the Git Data API, from the agent host: no
    clone, the branch's other files kept, the branch created (as an orphan) when missing, and no commit when
    nothing changed. A 422 on the ref update means the branch moved (or appeared) between the read and the
    write: the whole read-write runs once more. Log-and-continue, like the PR calls: False on any failure."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    api = f"https://api.github.com/repos/{owner}/{repo}/git"
    status: int | None = None
    async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS, headers=headers) as client:
        for _attempt in range(2):
            try:
                ref = await client.get(f"{api}/ref/heads/{branch}")
                status = ref.status_code
                if status not in (200, 404):
                    break
                parent = ref.json()["object"]["sha"] if status == 200 else None
                body: dict[str, Any] = {
                    "tree": [{"path": path, "mode": "100644", "type": "blob", "content": text} for path, text in files.items()],
                }
                if parent:
                    body["base_tree"] = (await _github_json(client.get(f"{api}/commits/{parent}")))["tree"]["sha"]
                tree = (await _github_json(client.post(f"{api}/trees", json=body)))["sha"]
                if tree == body.get("base_tree"):
                    return True  # the same files: no commit
                commit = (await _github_json(client.post(
                    f"{api}/commits", json={"message": message, "tree": tree, "parents": [parent] if parent else []},
                )))["sha"]
                done = await (
                    client.patch(f"{api}/refs/heads/{branch}", json={"sha": commit}) if parent
                    else client.post(f"{api}/refs", json={"ref": f"refs/heads/{branch}", "sha": commit})
                )
                status = done.status_code
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                logger.warning("commit_files_to_branch failed for %s/%s@%s", owner, repo, branch, exc_info=True)
                return False
            if status in (200, 201):
                return True
            if status != 422:
                break
    logger.warning("commit_files_to_branch failed for %s/%s@%s: HTTP %s", owner, repo, branch, status)
    return False


async def _github_json(request: Any) -> Any:
    """The JSON of an awaited GitHub reply; raises httpx.HTTPStatusError on a non-2xx status."""
    resp = await request
    resp.raise_for_status()
    return resp.json()


# The origin state of this session's branch that the sandbox last pushed or integrated: push_head's
# --force-with-lease expects origin to still be exactly this. Its own ref because the clone is
# single-branch -- no fetch refspec maps the work branch, so git never updates a remote-tracking ref
# for it on push (which is what left a plain --force-with-lease with "stale info").
_ORIGIN_SEEN_REF = "refs/aidw/origin-last-seen"
# What sync_from_origin fetches origin's branch into before deciding whether to integrate it.
_ORIGIN_FETCH_REF = "refs/aidw/origin-fetched"
# A run's backlog carries its screenshots: the exec default cut a real one off at 30 s, every try.
_PUSH_TIMEOUT_SECONDS = 600
# The first thing every platform git write runs: commit_paths, commit_all, push_head and
# sync_from_origin (R150(b)). Git runs what its git dir names: a hook (hooks/*, or a core.hooksPath),
# a core.fsmonitor command, a signing program (commit/tag/push.gpgSign with a gpg.*program), a
# clean/smudge filter or merge driver -- inside the platform's own commit, after every measurement,
# where it could stage a change into it -- and a replace ref makes git read one object as another.
# Since Phase 3a the boundary is ownership, not these switches: platform git is pinned to
# /workspace/repo.git (GIT_DIR, provider._PLATFORM_ENV_SCRIPT), never the tree's agent-writable
# `.git` file, and vscode owns that git dir -- its config, hooks and refs -- which the agent can
# read but not write (run-as-agent.test.sh). The agent's only input is the work tree, where a
# .gitattributes can name a filter or merge driver but never define its command. These overrides
# stay as defence in depth on every `git` the script runs (git hands -c on to its own children);
# _remote_prelude adds the credential and remote ones. A security boundary, not a tunable.
_NO_AGENT_GIT = (
    "export GIT_NO_REPLACE_OBJECTS=1 GIT_TERMINAL_PROMPT=0; "
    "git() { command git -c core.hooksPath=/dev/null -c core.fsmonitor=false "
    "-c commit.gpgSign=false -c tag.gpgSign=false -c push.gpgSign=false "
    '-c gpg.program=/bin/false -c gpg.ssh.program=/bin/false -c gpg.x509.program=/bin/false "$@"; }; '
)
# The host every platform fetch and push talks to, and the only one the platform's credential
# helper answers for (R150(b)): a request that ends up anywhere else never carries the token.
_GITHUB_HOST = "github.com"
# Where a fetch or push's one-shot credential helper lives: vscode's 0700 scratch dir, never /tmp,
# where the agent could pre-create or watch the file (R3). Its own name so the demo can point it at
# a scratch dir on the host.
_CRED_DIR = PLATFORM_TMP
# The only transport a platform fetch or push may use, as GIT_ALLOW_PROTOCOL: a protocol.<name>.allow
# in the agent-writable .git/config beats `-c protocol.allow=never`, never GIT_ALLOW_PROTOCOL
# (checked on the image's git 2.43). The demo widens it to its local repositories.
_GIT_ALLOW_PROTOCOL = "https"


def _github_remote_url(owner: str, repo: str) -> str:
    """The session's repository on GitHub, from the session row: never the sandbox's origin, which
    the agent can point anywhere (R150(b))."""
    return f"https://{_GITHUB_HOST}/{owner}/{repo}.git"


def _cred_helper(token: str) -> bytes:
    """The platform's one-shot credential helper script, carrying the push token: the stdin of the
    exec whose command starts with _remote_prelude (R10: never in a command, whose argv any process
    in the sandbox can read). It answers only `get`, and only for _GITHUB_HOST."""
    return (
        "#!/bin/sh\n"
        '[ "$1" = get ] || exit 0\n'
        f'h=; while IFS= read -r l; do [ "$l" = {shlex.quote("host=" + _GITHUB_HOST)} ] && h=1; done\n'
        '[ -n "$h" ] || exit 0\n'
        f"echo username=x-access-token\necho password={token}\n"
    ).encode()


def _remote_prelude(url: str) -> str:
    """Shell every platform fetch, ls-remote and push starts with, after _NO_AGENT_GIT (R150(b)). It
    defines `aidw_git`: git aimed at "$rem", a remote named per call -- so no [remote] section the
    agent wrote applies, even one keyed by `url` itself -- whose only URL is `url`. Nothing in the
    agent-writable .git/config redirects it or sees the token: a url.*.insteadOf (or pushInsteadOf)
    rewrite stops the script; the transport is _GIT_ALLOW_PROTOCOL only; the empty credential.helper
    drops every helper it configured before the platform's own; askpass is off; TLS to `url` is
    verified against the image's CA bundle with no proxy, whatever http.<url>.* it set. The
    platform's helper (_cred_helper, the exec's stdin, read first) is a one-shot 0700 file in
    vscode's scratch that the EXIT trap removes."""
    path = f"{_CRED_DIR}/cred-{uuid.uuid4().hex}.sh"
    return (
        f"trap 'rm -f {path}' EXIT; (umask 077; cat > {path}) && chmod 700 {path} || exit 1; "
        f"export GIT_ALLOW_PROTOCOL={shlex.quote(_GIT_ALLOW_PROTOCOL)}; u={shlex.quote(url)}; rem=aidw-{uuid.uuid4().hex[:12]}; "
        "if git config --get-regexp '^url\\..*insteadof$' >/dev/null; then "
        "echo 'refusing to fetch or push: a url.*.insteadOf rewrite is configured' >&2; exit 1; fi; "
        f'aidw_git() {{ git -c "remote.$rem.url=$u" -c credential.helper= -c credential.helper={path} -c core.askPass= '
        '-c "http.$u.sslVerify=true" -c "http.$u.sslCAInfo=/etc/ssl/certs/ca-certificates.crt" '
        '-c "http.$u.sslCAPath=/etc/ssl/certs" -c "http.$u.proxy=" "$@"; }; '
    )


def _sync_function() -> str:
    """Shell defining `aidw_sync` -- sync_from_origin's whole decision, shared with push_head (which
    runs it when this sandbox has never seen origin). Needs $b (the branch) and _remote_prelude's
    aidw_git; echoes ONE outcome and returns 0. Only an outcome that integrated origin records it as
    seen (_ORIGIN_SEEN_REF)."""
    me = f"-c user.name={shlex.quote(_COMMIT_AUTHOR_NAME)} -c user.email={shlex.quote(COMMIT_AUTHOR_EMAIL)}"
    seen, o = _ORIGIN_SEEN_REF, _ORIGIN_FETCH_REF
    return (
        "aidw_sync() { "
        # ls-remote --exit-code: 2 = no such branch on origin (never pushed) -- nothing to integrate
        + 'aidw_git ls-remote --exit-code "$rem" "refs/heads/$b" >/dev/null 2>&1; r=$?; '
        + f"if [ $r -eq 2 ]; then git update-ref -d {seen} 2>/dev/null; echo not-on-origin; return 0; fi; "
        + "if [ $r -ne 0 ]; then echo fetch-failed; return 0; fi; "
        + f'aidw_git fetch --quiet "$rem" "+refs/heads/$b:{o}" 2>&1 || {{ echo fetch-failed; return 0; }}; '
        + f"s=$(git rev-parse {o}); "
        + f"if git merge-base --is-ancestor {o} HEAD; then git update-ref {seen} $s; echo up-to-date; return 0; fi; "
        + f'if [ -z "$(git log --format=%ce HEAD..{o} | grep -vxF {shlex.quote(COMMIT_AUTHOR_EMAIL)})" ]; then '
        + f"git update-ref {seen} $s; echo own-commits-only; return 0; fi; "
        + f"if git merge-base --is-ancestor HEAD {o}; then "
        + f"if git merge --ff-only --quiet {o}; then git update-ref {seen} $s; echo fast-forwarded; else echo ff-failed; fi; return 0; fi; "
        + f"if git {me} merge --no-edit --quiet {o}; then git update-ref {seen} $s; echo merged; "
        + "else git merge --abort 2>/dev/null; echo merge-failed; fi; return 0; }; "
    )


async def sync_from_origin(provider: SandboxProvider, thread_id: str) -> str:
    """Origin is the source of truth at the start of every run (the entrypoint's own rule for a
    fresh container -- this applies it to a REATTACHED one, whose entrypoint never runs again):
    commits someone else pushed to this session's branch since the last run -- a reviewer's fix on
    the PR -- are brought into the sandbox before the run commits anything (T15: the platform's
    force push erased a reviewer's commit on a re-run).

    Fetches origin's branch and: fast-forwards when local is behind; merges when local also has
    unpushed commits; leaves local as it is when origin is ahead only by the platform's OWN commits
    (by COMMITTER -- an amend or rebase by someone else is theirs; a rewind whose push then failed
    must not be undone). Only an outcome that integrated origin records it as seen
    (_ORIGIN_SEEN_REF); on a failed fetch, ff or merge nothing is recorded, so push_head's lease
    keeps refusing to overwrite origin until a later sync succeeds -- the same guard covers a push
    made DURING a run. Returns the outcome; never raises for git (log-and-continue, like
    push_head). Called by scaffold_node before it records the run's starting HEAD.

    Origin here is the session row's repository and work branch, never the sandbox's configured
    origin or checked-out branch, and the script runs like push_head's (R150(b)): platform exec,
    _NO_AGENT_GIT, _remote_prelude."""
    token = await get_push_token(thread_id)
    if not token:
        return "skipped: no push token"
    url = await _session_remote_url(thread_id)
    if not url:
        logger.warning("sync_from_origin skipped for thread_id=%s: no repository in the session row", thread_id)
        return "skipped: no repository"
    branch = await _session_work_branch(thread_id)
    command = _NO_AGENT_GIT + _remote_prelude(url) + _sync_function() + f"b={shlex.quote(branch)}; aidw_sync"
    async with _GIT_INDEX_LOCK:
        result = await provider.exec_in_sandbox(thread_id, command, runs_as="platform", stdin=_cred_helper(token))
    outcome = ((result.stdout or "").strip().splitlines() or ["failed"])[-1] if result.ok else "failed"
    if outcome in ("fast-forwarded", "merged"):
        logger.info("sync_from_origin %s: brought origin's commits into the sandbox for thread_id=%s", outcome, thread_id)
    elif outcome not in ("up-to-date", "own-commits-only", "not-on-origin"):
        logger.warning(
            "sync_from_origin %s for thread_id=%s -- pushes will refuse to overwrite origin until a sync succeeds: %s",
            outcome, thread_id, mask_known(result.stderr or result.stdout or "", secrets_for(thread_id))[-500:],
        )
    return outcome


async def _session_row(thread_id: str) -> dict[str, Any]:
    """The session row: server-held, unlike the sandbox's origin URL and checked-out branch, which
    the agent can rewrite (R150(b)). {} without a push token (no push or sync follows, so no DB
    touch) or when it can't be read."""
    if thread_id not in _PUSH_TOKENS:
        return {}
    from . import session_store  # local: keeps git_ops's import surface flat

    try:
        return await session_store.get_session(thread_id) or {}
    except Exception as exc:  # noqa: BLE001 -- a lost push is surfaced (last_push), never a failed commit
        logger.warning("could not read the session row for thread_id=%s: %r", thread_id, exc)
        return {}


async def _session_work_branch(thread_id: str) -> str:
    """The branch the PR merges, for every platform push and sync (R150(b)): the session row's, else
    branch_naming's name for the session -- the same name, deterministic and never agent-writable."""
    return str((await _session_row(thread_id)).get("work_branch") or branch_naming.work_branch_for(thread_id))


async def _session_remote_url(thread_id: str) -> str:
    """The session's GitHub repository URL from its row; "" when the row can't be read."""
    row = await _session_row(thread_id)
    return _github_remote_url(row["owner"], row["repo"]) if row.get("owner") and row.get("repo") else ""


async def push_head(provider: SandboxProvider, thread_id: str, *, work_branch: str) -> None:
    """Pushes HEAD to `work_branch` in the session's GitHub repository, log-and-continue. The caller
    passes the session row's work branch (R150(b)): never the branch the sandbox has checked out,
    which the agent can switch to a decoy. The repository comes from the session row too, never the
    sandbox's origin. The script runs through platform exec, under _NO_AGENT_GIT and _remote_prelude.

    --force-with-lease against _ORIGIN_SEEN_REF -- the origin state this sandbox last pushed or
    integrated (sync_from_origin), "absent" before the first push. Force, because pipeline paths
    legitimately `git reset --hard` this session's own branch (finding-cluster's upgrade revert,
    app-discovery's reject cleanup, rewinds); a lease, because the branch has other writers -- a
    reviewer's commits on the PR -- and a commit this sandbox never saw must never be erased. A
    rejected push is surfaced like any other (last_push) and the work stays local until the next
    run's sync_from_origin brings origin in. On success the pushed HEAD becomes the seen state; a
    sandbox that has never seen origin runs the same sync first (aidw_sync).

    The token transits the container on the exec's stdin (R10), into a one-shot credential-helper
    file in vscode's 0700 scratch dir (_CRED_DIR), removed by an EXIT trap. The error kept in
    last_push has every registered secret masked out (R12).
    # ponytail: token readable inside the container, by vscode only, for ~seconds per push; upgrade
    # path = git bundle relayed through the agent host if the sandbox trust model ever tightens.
    """
    token = await get_push_token(thread_id)
    if not token:
        reason = _PUSH_TOKEN_ERRORS.get(thread_id) or "no push token for this session (reprovision to enable pushing)"
        _LAST_PUSH[thread_id] = {"ok": False, "error": reason, "at": datetime.now(timezone.utc).isoformat()}
        logger.info("push skipped for thread_id=%s: no token retained", thread_id)
        return
    if not work_branch:
        _LAST_PUSH[thread_id] = {"ok": False, "error": "no work branch for this session", "at": datetime.now(timezone.utc).isoformat()}
        logger.warning("push skipped for thread_id=%s: no work branch", thread_id)
        return
    url = await _session_remote_url(thread_id)
    if not url:
        _LAST_PUSH[thread_id] = {"ok": False, "error": "no repository in the session row", "at": datetime.now(timezone.utc).isoformat()}
        logger.warning("push skipped for thread_id=%s: no repository in the session row", thread_id)
        return
    command = (
        _NO_AGENT_GIT
        + _remote_prelude(url)
        + _sync_function()
        + f"b={shlex.quote(work_branch)}; "
        # Never seen origin (a fresh container -- idle-reaped and reconnected -- that resumed past a
        # gate without a run start, or one created before the lease): sync first, so a push that
        # would be safe is not refused, and one that would not be still is.
        + f"git rev-parse -q --verify {_ORIGIN_SEEN_REF} >/dev/null || aidw_sync >&2; "
        + f"exp=$(git rev-parse -q --verify {_ORIGIN_SEEN_REF}) || exp=; "
        # Retried in place: the sandbox's DNS drops out for seconds under load, and a failed FINAL
        # push leaves origin without the run's last commits (the PR's Details links 404). Read live.
        # No -u: nothing reads the upstream, and "$rem" exists only for this call.
        + f'n=0; until aidw_git push --quiet --force-with-lease="refs/heads/$b:$exp" "$rem" "HEAD:refs/heads/$b"; do '
        + "rc=$?; "
        # A push can land and still report failure (observed live: GitHub answered 500). The lease
        # then stayed on the old state and refused every later push, so the run's final commits and
        # PR never arrived. Origin's head being an ancestor of HEAD proves it is this sandbox's own
        # work; a reviewer's commit never is, so the lease still protects those.
        + f'aidw_git fetch --quiet "$rem" "+refs/heads/$b:{_ORIGIN_FETCH_REF}" 2>/dev/null && '
        + f"git merge-base --is-ancestor {_ORIGIN_FETCH_REF} HEAD && "
        + f"git update-ref {_ORIGIN_SEEN_REF} {_ORIGIN_FETCH_REF} && exp=$(git rev-parse {_ORIGIN_SEEN_REF}); "
        + f"n=$((n+1)); [ $n -ge {max(1, int(config.AIDW_GIT_PUSH_ATTEMPTS))} ] && exit $rc; "
        + f"sleep {max(0, int(config.AIDW_GIT_PUSH_RETRY_DELAY_SECONDS))}; done; "
        + f"git update-ref {_ORIGIN_SEEN_REF} HEAD"
    )
    result = await provider.exec_in_sandbox(
        thread_id, command, runs_as="platform", stdin=_cred_helper(token), timeout_seconds=_PUSH_TIMEOUT_SECONDS,
    )
    error = mask_known(result.stderr or result.stdout or "push failed", secrets_for(thread_id))
    _LAST_PUSH[thread_id] = {
        "ok": result.ok,
        "error": None if result.ok else error[-config.GIT_OPS_PUSH_ERROR_TAIL_CHARS:],
        "at": datetime.now(timezone.utc).isoformat(),
    }
    if not result.ok:
        # Log-and-continue, same policy as workflow persistence: a dead remote, missing push
        # permission or a lease refusal must never nullify local progress. The failure IS surfaced
        # -- get_last_push feeds the streamed state's last_push and the frontend warning chip.
        logger.warning("git push failed for thread_id=%s: %s", thread_id, _LAST_PUSH[thread_id]["error"])


async def record_run_failure(
    thread_id: str, payload: dict[str, Any], run_id: str | None = None, *, status: str = "failed", keep_sandbox: bool = False
) -> dict[str, Any]:
    """Durably records a terminal run outcome ({stage, type, ...detail}) and returns the payload.

    The SQL session close runs FIRST and unconditionally -- it needs no sandbox, and skipping it
    when the sandbox was gone (as this function used to) left every `cannot_verify` failure's
    session row open until the next deploy-drain sweep, with no persisted trace at all. The ledger
    row and the commit still require a live sandbox and are skipped without one. Best-effort by
    design: a failed write must never mask the failure itself.

    The container teardown comes LAST (R2): the close always passes keep_sandbox=True, and this
    function schedules the teardown itself in its `finally`, unless the caller keeps the sandbox.
    A teardown started by the close popped the registry before the check below, so the ledger
    entry and commit were skipped (run f59ccb32).

    status="failed" for every real failure (the default every existing call site relies on).
    graph.py's make_no_new_work_node is the one exception, passing status="rejected" for a
    Specification stage with zero net ledger delta -- not a failure, just nothing to do, but still
    routed through this one function rather than session_store.close_session directly: this is the
    single choke point for the SQL close / ledger append / commit / container-teardown-timing
    sequence below, and bypassing it for a new call site already caused a real bug once (see
    session_store.close_session's own docstring on keep_sandbox).

    keep_sandbox=True (see session_store.close_session) is for an escalation that continues in the
    same sandbox (into metrics-exit_draft). False is for a path that ends the run -- `cannot_verify`
    (sandbox already gone), no_new_work, a provisioning failure: with a sandbox, it now also writes
    the ledger entry, commits and pushes before the teardown.
    """
    from . import session_store  # local: keeps git_ops's import surface flat
    from .sandbox import factory, registry as sandbox_registry  # local: keep git_ops's import surface flat

    try:
        try:
            await session_store.close_session(
                thread_id, run_id=run_id, status=status, failure=payload, keep_sandbox=True
            )
        except Exception:  # noqa: BLE001 -- best-effort trace; the failure payload is what matters
            logger.warning("failed to close session for run_failure thread_id=%s", thread_id, exc_info=True)

        if sandbox_registry.get(thread_id) is None:
            return payload
        from . import repo_files  # local import mirrors the module-level one-way dependency

        provider = _get_provider()
        try:
            await repo_files.append_ledger_entry(
                provider, thread_id, {"stage": payload.get("stage"), "node": "run_failure", **payload}
            )
            verb = "ended (no new work)" if status == "rejected" else "failed"
            await commit_ai_dev_workflow(provider, thread_id, f"ai-dev-workflow: run {verb} at {payload.get('stage')}")
        except Exception:  # noqa: BLE001 -- best-effort trace; the failure payload is what matters
            logger.warning("failed to durably record run_failure for thread_id=%s", thread_id, exc_info=True)
        return payload
    finally:
        if not keep_sandbox:  # C1: registered or not -- terminate on an empty registry is a no-op
            factory.schedule_teardown(thread_id)


def _get_provider() -> SandboxProvider:
    """The process's sandbox provider, imported at call time to avoid an import cycle."""
    from .sandbox import get_sandbox_provider  # local: sandbox/factory imports nothing from here

    return get_sandbox_provider()


# Every way git says "you asked me to commit, and there was nothing to commit". All of them are
# no-ops, not failures. The third one -- "nothing added to commit but untracked files present" --
# cost real work before it was handled: git emits it when the requested paths are clean but some
# unrelated file is untracked, and treating it as an error aborted the whole persist step, leaving
# state.json un-updated while the stage's artifact sat on the branch with nothing referencing it.
# The next resume then silently re-ran that stage.
_EMPTY_COMMIT_PHRASES = (
    "nothing to commit",
    "no changes added to commit",
    "nothing added to commit",
)


def is_empty_commit_output(combined_output: str) -> bool:
    """True when git's output means "nothing to commit". Case-insensitive; pure."""
    lowered = combined_output.lower()
    return any(phrase in lowered for phrase in _EMPTY_COMMIT_PHRASES)


def _refuse_undeclared_gitlinks(pathspec: str) -> str:
    """Shell run after the `git add`, before the commit (R8; spec "verify the tree that ships"): a
    nested repository is staged as a gitlink (mode 160000) -- a pointer, not its files -- so the
    branch would ship without code every check ran against. A gitlink the staged .gitmodules
    declares is a real submodule. .gitmodules is read from the index (`:.gitmodules`), never the
    work tree, so a symlink planted there points git at nothing. Only a gitlink this commit adds or
    repoints counts (staged vs HEAD's tree, or the empty tree before a first commit): one already in
    a brownfield repo's history never blocks every commit after it. Fails naming each undeclared
    path under `pathspec` (already shell-quoted; "" for the whole index), and first unstages each
    one back to HEAD: a refused gitlink left in the index would make every later platform status
    or diff open the agent-owned nested repo (safe.directory refuses it), and would hide it from
    R9's check of the tree (git_ops.moved_since), which sees it only as untracked. Pure."""
    return (
        "base=$(git rev-parse -q --verify 'HEAD^{tree}' || git mktree </dev/null) && "
        f"bad=$(git diff --cached --raw --no-renames \"$base\" -- {pathspec} "
        "| sed -n 's/^:[0-7]* 160000 [0-9a-f]* [0-9a-f]* [AMT]\\t//p' | while IFS= read -r p; do "
        "git config --blob :.gitmodules --get-regexp '^submodule[.].*[.]path$' 2>/dev/null | cut -d' ' -f2- "
        "| grep -qxF -- \"$p\" || printf '%s\\n' \"$p\"; done) && "
        "{ [ -z \"$bad\" ] || { printf '%s\\n' \"$bad\" | while IFS= read -r p; do git reset -q -- \":(literal)$p\"; done; "
        "echo \"refusing to commit a nested repository no .gitmodules entry declares: $bad\" >&2; false; }; }"
    )


async def commit_paths(provider: SandboxProvider, thread_id: str, paths: list[str], message: str) -> None:
    """Stage and commit exactly the given repo-relative paths.

    Commits automatically on every stage transition (plan Section B.3), then pushes the work
    branch (push_head) after every successful commit. A failed or skipped push is logged and
    recorded for get_last_push; the local commit stands on its own.

    Generalizes the original .ai-dev-workflow/-only commit helper (kept below as a thin wrapper,
    `commit_ai_dev_workflow`) so pipeline stages that touch source/config paths outside
    .ai-dev-workflow/ (AGENTS.md, Directory.Build.props, .ai-dev-workflow/spec/ledger.json, source files a
    codegen stage wrote, CHANGELOG.md, etc.) have one shared commit primitive instead of each
    stage reinventing the git-add-and-commit shell command.
    """
    if not paths:
        return
    # shlex.quote (not manual backslash-escaping, the prior approach) closes a real
    # command-injection gap found by automated security review: a path or commit message
    # containing "$", "`", or a stray quote could otherwise break out of the double-quoted shell
    # string below. Paths are additionally validated against the same repo-relative allowlist
    # write_repo_file uses -- a path is data (from a stage's own write, some of it model-reported),
    # never something that should reach `git add` as anything but a literal path argument.
    for path in paths:
        validate_repo_relative_path(path)
    from . import provenance  # local: provenance's self-check drives this module

    async with _GIT_INDEX_LOCK:
        # The provenance record joins every commit, AGENTS.md's anchor re-emitted first (design T).
        token, record_paths = await provenance.refresh_anchor(provider, thread_id)
        quoted_paths = " ".join(shlex.quote(p) for p in [*paths, *(p for p in record_paths if p not in paths)])
        # `commit ... -- <paths>` (R150(b)): only these paths, never whatever else is already staged.
        # Such a partial commit can't conclude a merge, cherry-pick or rebase the agent left in
        # progress: git refuses it naming that state ("cannot do a partial commit during a merge."),
        # which the RuntimeError below carries (platform exec runs git in the C locale).
        command = _NO_AGENT_GIT + (
            f"git add -- {quoted_paths} && {_refuse_undeclared_gitlinks(quoted_paths)} && "
            f"git -c user.name={shlex.quote(_COMMIT_AUTHOR_NAME)} -c user.email={shlex.quote(COMMIT_AUTHOR_EMAIL)} "
            f"commit -m {shlex.quote(provenance.with_trailer(message, token))} --quiet -- {quoted_paths}"
        )
        result = await provider.exec_in_sandbox(thread_id, command, runs_as="platform")
        if result.ok:
            await push_head(provider, thread_id, work_branch=await _session_work_branch(thread_id))
            return
    combined_output = f"{result.stdout}\n{result.stderr}".lower()
    # Two idempotent shapes: a fully clean tree ("nothing to commit"), and -- since the background
    # repo scan overlaps the tech-stack/brownfield chain -- the requested paths already committed
    # by a broader .ai-dev-workflow commit while some OTHER file is dirty ("no changes added to
    # commit", with the dirty file listed as not staged).
    if is_empty_commit_output(combined_output):
        return  # idempotent: caller ran but produced no actual file changes
    raise RuntimeError(f"git commit failed: {result.stderr or result.stdout}")


async def commit_ai_dev_workflow(provider: SandboxProvider, thread_id: str, message: str) -> None:
    """Stage and commit .ai-dev-workflow/ only -- thin wrapper over commit_paths() kept so every
    existing call site (graph.py's audit/gate/auto_approve nodes) is untouched."""
    await commit_paths(provider, thread_id, [".ai-dev-workflow"], message)


# Build output and build caches only: what a toolchain regenerates from source on its next build or
# dev-server start. e2e deletes these under the app it boots (e2e_nodes._clear_build_output), so a
# dependency tree or data folder must never join this set -- those are inputs a boot needs.
BUILD_OUTPUT_DIRS = (
    ".next/",
    # Angular's and Nuxt's own local dev-server/build caches -- same category as `.next/` above,
    # just missing until a lizard/jscpd scan on an angular-dotnet/vue-dotnet repo reported "high"
    # complexity findings inside vendored `.angular/cache/.../vite/deps/*.js` framework bundles.
    # Angular's own generated `apps/web/.gitignore` already ignores `/.angular/cache`, but that's a
    # NESTED gitignore a root-invoked scan doesn't see -- this root .gitignore needs its own entry.
    ".angular/",
    ".nuxt/",
    "out/",
    "dist/",
    "build/",
    "bin/",
    "obj/",
    ".output/",
    ".vercel/",
    "storybook-static/",
)
# Build output, dependency trees and test scratch, none of which belong in a reviewable branch.
# `.ai-dev-workflow/` is deliberately absent: that folder IS the deliverable.
_GITIGNORE_ENTRIES = (
    "node_modules/",
    *BUILD_OUTPUT_DIRS,
    "coverage/",
    ".nyc_output/",
    "TestResults/",
    # Both the directory and the loose files: Playwright writes `test-results/`, while the pipeline's
    # own test-run agents write `test-results-0.json` beside it. A directory-only pattern let
    # `apps/web/test-results-0.json` be committed as if it were source.
    "test-results*",
    "*.trx",
    "playwright-report/",
    "blob-report/",
    "playwright/.cache/",
    # ASP.NET's conventional runtime-data directory. The generated app persists its counter to
    # `App_Data/counter.json` and its store creates the file on demand, so tracking it puts live
    # application state into every diff.
    "App_Data/",
    "agent-work/",
    # What the final measurement itself writes beside the code (Auth Phase 3a, R9): the Eval layer's
    # result files (ac_eval.result_command) and pytest-cov's default XML report. Untracked and not
    # ignored, they would void every first measurement (metrics_nodes.unbound_reason).
    "ac-eval-*",
    "coverage.xml",
    # Next.js rewrites it on every boot and build (dev and build reference different .next/ type
    # paths), and its own docs say: add it to .gitignore, and untrack it if the repo tracks it
    # (ensure_gitignore does). Tracked, every e2e boot and rebuild committed a flip, so the report
    # gate re-ran e2e on code that never changed (run 2d34e9c7).
    "next-env.d.ts",
    ".env.local",
    ".DS_Store",
    "*.user",
    # Python: the union list is ecosystem-neutral (a `.venv/` entry in a dotnet repo costs nothing).
    # `.venv/`/`venv/` are the load-bearing ones: `.venv/lib/.../flask/app.py` ends in `.py`, which IS
    # in _AUTHORED_SUFFIXES, so generated_ignore_entries would read a vendored venv as authored files
    # and commit it. (`__pycache__/` was derivable -- .pyc isn't an authored suffix -- but an
    # explicit entry beats deriving it fresh per repo.) Both spellings are real: `python -m venv venv`
    # (the stdlib docs' own example) and `.venv` (Poetry/pipenv's default) are both common -- observed
    # live 2026-09-26, income-investor thread f0fef8ba: `apps/api/venv/lib/.../site-packages/...` had
    # no tracked ancestor and no matching generated-dir name (only `.venv` was listed), so it fell
    # through to one .gitignore entry PER FILE, 1928 of them, instead of collapsing to `apps/api/venv/`.
    ".venv/",
    "venv/",
    "__pycache__/",
    "*.pyc",
    ".pytest_cache/",
    "htmlcov/",
    ".coverage",
)
_GITIGNORE_HEADER = "# Managed by ai-dev-workflow: build output and scratch must not reach the review branch."
# Suffixes a stage plausibly AUTHORED: source, and the manifests/configs that declare a project.
# Deliberately generous -- a false "authored" costs one over-specific ignore entry, a false
# "generated" silently deletes a whole app tree from the branch.
_AUTHORED_SUFFIXES = (
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
    ".py", ".cs", ".fs", ".vb", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".swift",
    ".razor", ".cshtml", ".html", ".css", ".scss", ".sass", ".sql", ".sh", ".md",
    ".yml", ".yaml", ".toml", ".ini", ".cfg",
    ".csproj", ".fsproj", ".vbproj", ".sln", ".slnx", ".props", ".targets",
)
# `.json` is NOT a suffix above on purpose: half the JSON in a built tree is toolchain output
# (`test-results-0.json`, `coverage-summary.json`, `*.nuget.g.props` siblings). These names are the
# authored ones -- a project manifest, a lockfile that belongs in review, a settings file.
_AUTHORED_NAMES = (
    "package.json", "package-lock.json", "tsconfig*.json", "jsconfig*.json", "appsettings*.json",
    "angular.json", "nx.json", "turbo.json", "global.json", "nuget.config", "composer.json",
    "deno.json", "requirements*.txt", "*.lock", "Dockerfile*", "Makefile",
    # Dot-files and per-stack odds and ends a stage legitimately writes. Observed live on the run
    # right after the collapse fix: `apps/web/.gitignore`, `apps/api/api.http` and
    # `apps/api/Properties/` (launchSettings.json) were still "detected as generated" and kept out
    # of the branch -- the app the reviewer sees must contain everything the stage actually wrote.
    ".gitignore", ".gitattributes", ".gitmodules", ".dockerignore", ".editorconfig", ".npmrc", ".nvmrc",
    "*.env.example", "*.http", "launchSettings.json", "*.csx", "*.ps1", "*.bat",
    # appscan's start file (start_file.PATH), which a code stage writes from the stack's sample: ignored, it never
    # reached the branch, and start_file_finish's `git add` of it failed.
    "appscan.json",
)
_GENERATED_DIR_NAMES = frozenset(entry.strip("/") for entry in _GITIGNORE_ENTRIES if entry.endswith("/"))
_GENERATED_FILE_PATTERNS = tuple(entry for entry in _GITIGNORE_ENTRIES if not entry.endswith("/"))


_STATIC_ASSET_SUFFIXES = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".svg", ".woff2", ".woff", ".ttf", ".otf")
_STATIC_ASSET_DIRS = frozenset({"public", "wwwroot", "assets", "static"})


def _looks_authored(path: str) -> bool:
    """Whether this path is source/manifest a stage could have written (never toolchain output).

    Extension alone is not enough in either direction: a build directory is full of `.js` and
    `.json` (`.next/server/app/page.js`, `obj/project.assets.json`). So anything living UNDER a
    known output directory is generated whatever it is named -- the static ignore list already
    enumerates those directories, so this reuses it rather than growing a second list.
    """
    segments = path.split("/")
    if any(segment in _GENERATED_DIR_NAMES for segment in segments[:-1]):
        return False
    name = segments[-1]
    if any(fnmatch.fnmatch(name, pattern) for pattern in _GENERATED_FILE_PATTERNS):
        return False
    if path.lower().endswith(_AUTHORED_SUFFIXES):
        return True
    # A static web asset in a folder the app serves or bundles from is part of the app: no build
    # writes an image or a font there. Observed live: a brand logo, favicon and font copied into
    # public/ and src/design/assets/ read as toolchain output, got ignored, and every gate passed in
    # the sandbox while a fresh checkout had no logo and could not build the tokens' @font-face.
    if path.lower().endswith(_STATIC_ASSET_SUFFIXES) and _STATIC_ASSET_DIRS.intersection(segments[:-1]):
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in _AUTHORED_NAMES)
_GITIGNORE_ENSURED: set[str] = set()


def generated_ignore_entries(untracked: list[str], tracked: list[str]) -> list[str]:
    """.gitignore entries covering files that appeared from building/booting, given the tracked set.

    `_GITIGNORE_ENTRIES` is an enumerated list, and an enumerated list is always one stack behind:
    it needed widening twice in a single session (`test-results/` missed the loose
    `test-results-0.json`; `App_Data/` was missing entirely), and a Python or Rust target would bring
    `__pycache__/`, `.pytest_cache/`, `target/` next. This derives the answer instead.

    The rule needs no per-stack knowledge: by the time the app has been built and booted, every
    source file a stage authored is already committed, so anything still untracked was produced by
    the toolchain.

    The entry is the generated directory sitting immediately INSIDE the deepest ancestor that does
    contain tracked files -- so `apps/web/.next/cache/turbopack/x.meta` collapses to `apps/web/.next/`
    while `apps/web/` itself is never ignored. When no ancestor contains tracked files at all, the
    file is ignored alone, never a whole directory: a subtree with nothing committed in it might be
    source that simply has not been committed yet, and ignoring it would hide real work. That is
    deliberately conservative -- a first draft of this walked to the highest untracked ancestor and
    would have ignored an entire `services/` tree.

    The one exception to that conservatism: if a KNOWN toolchain directory name (`_GENERATED_DIR_NAMES`
    -- the same list `_looks_authored` already used to rule this path out as authored) appears
    anywhere in it, that segment collapses on its own, tracked ancestor or not. Root-caused live
    (income-investor thread f0fef8ba, 2026-09-26): a stage's whole app tree was still uncommitted
    (no tracked ancestor anywhere under it) when e2e booted it and `node_modules/` came in fresh --
    with no collapsing, every one of tens of thousands of vendored files became its OWN entry, and
    the resulting multi-megabyte `.gitignore` append blew Windows' ~32K `CreateProcess` argv limit
    (`FileNotFoundError: [WinError 206]`) in `_append_missing_gitignore_entries`. A directory named
    `node_modules` is toolchain output independent of whether anything above it is tracked yet, so
    collapsing it here is correct, not just a size workaround -- it was always safe to do, nothing
    upstream noticed until the entry count made it visible.

    `.ai-dev-workflow/` is excluded unconditionally: it is the deliverable, and parts of it are
    legitimately untracked mid-run.
    """
    tracked_dirs = _ancestor_dirs(tracked)

    # Directories that still hold an AUTHORED untracked file. The docstring's premise -- "by the
    # time the app has been built, every authored file is already committed" -- is false for the one
    # stage that matters: minimal-code-to-green writes a whole app tree and nothing commits it until
    # the rebuild node runs, so the collapse below would ignore that tree wholesale. Observed live
    # (nextjs-dotnet, thread 70bbfc95): `apps/` held one tracked file (Directory.Build.props from
    # scaffold), so the brand-new `apps/web/` and `apps/api.Tests/` collapsed to exactly those two
    # ignore entries -- the frontend was never committed, the coverage gate reported
    # "declared_frontend_missing", and the stage burned all 12 laps rebuilding a tree the gate could
    # not see. So authored files are never ignored, and the collapse walks DOWN past any directory
    # that holds one (`apps/web/` -> `apps/web/.next/`).
    authored_dirs = _ancestor_dirs(c for c in (p.strip().strip("/") for p in untracked) if _looks_authored(c))

    entries: set[str] = set()
    for path in untracked:
        clean = path.strip().strip("/")
        # `.gitignore` is this function's own output file. It is untracked on the first pass, sits at
        # the repo root next to tracked files, and so used to be "detected as generated" and added to
        # itself -- observed live, line 23 of the branch's own .gitignore was `.gitignore`.
        if not clean or clean.startswith(".ai-dev-workflow") or clean == ".gitignore":
            continue
        if _looks_authored(clean):
            continue
        entries.add(_ignore_entry(clean, tracked_dirs, authored_dirs))
    return sorted(entries)


def _ancestor_dirs(paths: Iterable[str]) -> set[str]:
    """Every proper ancestor directory of the given slash-separated paths (`a/b/c.ts` -> `a`, `a/b`)."""
    dirs: set[str] = set()
    for path in paths:
        parts = path.split("/")
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
    return dirs


def _ignore_entry(clean: str, tracked_dirs: set[str], authored_dirs: set[str]) -> str:
    """The .gitignore entry for one generated untracked path, per generated_ignore_entries' rule: the
    directory just inside the deepest ancestor holding tracked files, walking down past any directory
    that holds authored work; with no tracked ancestor, the first known toolchain directory in the path,
    else the file alone."""
    parts = clean.split("/")
    # Deepest ancestor that holds tracked files; the entry is the one segment below it.
    deepest = -1
    for i in range(1, len(parts)):
        if "/".join(parts[:i]) in tracked_dirs:
            deepest = i
    if deepest == -1:
        for i in range(1, len(parts)):
            if parts[i - 1] in _GENERATED_DIR_NAMES:
                return "/".join(parts[:i]) + "/"
        return clean  # no known generated dir name in the path -- ignore the file only
    for i in range(deepest + 1, len(parts)):
        candidate = "/".join(parts[:i])
        if candidate not in authored_dirs:
            return candidate if candidate == clean else f"{candidate}/"
    return clean  # every directory above it holds authored work -- ignore this file only


async def _append_missing_gitignore_entries(
    provider: SandboxProvider, thread_id: str, candidates: list[str], header: str
) -> list[str]:
    """Append whichever of `candidates` .gitignore doesn't already have, under a `header` comment
    line, and return them (empty when nothing was missing). Appended, never overwritten: a repo
    (or a stage) may have its own entries that matter. Shared by ignore_generated_files and
    ensure_gitignore below.

    Goes through `write_repo_file` (a full-content overwrite, built from the existing text plus the
    new block) rather than a raw `printf ... >> .gitignore` exec: that used to embed the whole
    block in one shell argv, and a large `candidates` list -- observed live, income-investor thread
    f0fef8ba, 2026-09-26 -- blew Windows' ~32K CreateProcess argv limit. write_repo_file sends
    arbitrarily large content on stdin, never argv, through the platform's tree-write (R5), so
    reusing it here closes this call site's copy of the same bug class instead of adding a second
    cap to maintain. The existing text is read as agent:verify, like every platform read of an
    agent-writable file (R5).
    """
    existing = await provider.exec_in_sandbox(thread_id, "cat .gitignore 2>/dev/null || true", runs_as="agent:verify")
    current_text = str(existing.stdout or "")
    current = {line.strip() for line in current_text.splitlines()}
    missing = [entry for entry in candidates if entry not in current]
    if missing:
        block = "\n".join([header, *missing])
        prefix = f"{current_text.rstrip()}\n" if current_text.strip() else ""
        await write_repo_file(provider, thread_id, ".gitignore", f"{prefix}{block}\n")
    return missing


async def ignore_generated_files(provider: SandboxProvider, thread_id: str) -> list[str]:
    """Append ignore entries for anything the toolchain produced but nothing tracks. Returns them.

    Runs on every `commit_all` -- deliberately without the once-per-thread guard `ensure_gitignore`
    uses, because generated files appear progressively (a build here, a test run there, a booted app
    later), not all at once at the first commit.
    """
    listing = await provider.exec_in_sandbox(
        thread_id, "git ls-files --others --exclude-standard && echo --- && git ls-files", runs_as="platform",
    )
    raw = str(listing.stdout or "")
    if "---" not in raw:
        return []
    untracked_block, tracked_block = raw.split("---", 1)
    untracked = [line.strip() for line in untracked_block.splitlines() if line.strip()]
    tracked = [line.strip() for line in tracked_block.splitlines() if line.strip()]
    if not untracked:
        return []

    candidates = generated_ignore_entries(untracked, tracked)
    missing = await _append_missing_gitignore_entries(
        provider, thread_id, candidates,
        "# Detected as generated: untracked after build/boot, nothing authored it.",
    )
    if not missing:
        return []
    logger.info(
        "gitignore: %d generated path(s) detected and ignored: %s",
        len(missing),
        ", ".join(missing),
    )
    return missing


async def ensure_gitignore(provider: SandboxProvider, thread_id: str) -> list[str]:
    """Guarantee a .gitignore covering build output, and untrack anything it already caught.

    Runs from `commit_all`, which is the `git add -A` that caused the problem: with no .gitignore in
    a generated repo, one run put **893 of 997 tracked paths** on the review branch as `.next/`,
    `bin/` and `obj/` artifacts. A pull request that is 90% build output is not reviewable, so this
    is a merge-readiness fix, not tidiness.

    Returns the paths it untracked (empty when there was nothing to do). Once per thread per
    process: the git plumbing is cheap but not free, and nothing re-dirties it mid-run.
    """
    if thread_id in _GITIGNORE_ENSURED:
        return []
    _GITIGNORE_ENSURED.add(thread_id)

    missing = await _append_missing_gitignore_entries(provider, thread_id, _GITIGNORE_ENTRIES, _GITIGNORE_HEADER)

    # `git ls-files -i -c --exclude-standard` = tracked files that the ignore rules now match.
    # Listed BEFORE removing them -- listing afterwards returns the empty set by construction, which
    # would make the log claim nothing was ever wrong.
    listed = await provider.exec_in_sandbox(thread_id, "git ls-files -i -c --exclude-standard", runs_as="platform")
    untracked = [line.strip() for line in str(listed.stdout or "").splitlines() if line.strip()]
    if untracked:
        # xargs, not one argv: this list was 893 entries on the branch that motivated the fix.
        await provider.exec_in_sandbox(
            thread_id,
            "git ls-files -z -i -c --exclude-standard | xargs -0 -r git rm -r --cached --quiet --",
            runs_as="platform",
        )
    if missing or untracked:
        logger.info(
            "gitignore: added %d entr(ies), untracked %d already-committed path(s)",
            len(missing),
            len(untracked),
        )
    return untracked


async def commit_all(provider: SandboxProvider, thread_id: str, message: str) -> None:
    """Stage and commit EVERYTHING the pipeline's code-writing sessions changed (`git add -A`,
    .gitignore respected) and push. The artifact-only commit sites above deliberately never touch
    source files -- without this, the work branch the human reviews on GitHub would carry specs
    and scan reports but none of the generated code. Raises RuntimeError on a nested repository
    staged as a gitlink no .gitmodules entry declares (R8, _refuse_undeclared_gitlinks)."""
    await ensure_gitignore(provider, thread_id)
    # After the static list, the derived sweep: generated files appear progressively across a run
    # (build, then test output, then a booted app's runtime state), so this runs on every commit.
    await ignore_generated_files(provider, thread_id)
    from . import provenance  # local: provenance's self-check drives this module

    async with _GIT_INDEX_LOCK:
        # `git add -A` takes the record and the re-emitted anchor with everything else (design T).
        token, _ = await provenance.refresh_anchor(provider, thread_id)
        command = _NO_AGENT_GIT + (
            f"git add -A && {_UNSTAGE_WORKFLOWS} && {_refuse_undeclared_gitlinks('')} && "
            f"git -c user.name={shlex.quote(_COMMIT_AUTHOR_NAME)} -c user.email={shlex.quote(COMMIT_AUTHOR_EMAIL)} "
            f"commit -m {shlex.quote(provenance.with_trailer(message, token))} --quiet"
        )
        result = await provider.exec_in_sandbox(thread_id, command, runs_as="platform")
        if result.ok:
            await push_head(provider, thread_id, work_branch=await _session_work_branch(thread_id))
            # Every code-writing stage funnels through here -- kick a display-only background
            # scan so the metrics bar reflects the new code at the next node boundary
            # (metrics_nodes.collect_live_refresh) instead of going stale until the next gate.
            from . import repo_scan  # local import mirrors the module-level one-way dependency

            repo_scan.start_background_refresh(thread_id, provider)
            return
    combined_output = f"{result.stdout}\n{result.stderr}"
    # Same shared phrase set as commit_paths: this site used to check only "nothing to commit", so
    # the two disagreed about what counts as an empty commit.
    if is_empty_commit_output(combined_output):
        return
    raise RuntimeError(f"git commit -A failed: {result.stderr or result.stdout}")


# Run after commit_all's `git add -A`: its commit never takes a change under .github/workflows. No agent turn may
# change CI (fixer_guard), the platform's own workflow (start_file.WORKFLOW_PATH) is committed by name (commit_paths),
# and a change a failed restore left behind stays in the tree, never in a commit or a push.
_UNSTAGE_WORKFLOWS = (
    "{ if git rev-parse -q --verify HEAD >/dev/null; then git reset -q -- .github/workflows; "
    "else git rm -r -q --cached --ignore-unmatch -- .github/workflows; fi; }"
)

# Everything except the pipeline's own bookkeeping (state.json, ledger, manifest): that folder is
# written by the pipeline and committed by its next persist -- never a model's work in progress.
_WORK_PATHSPEC = f". {shlex.quote(f':(exclude){WORKFLOW_DIR}')}"


async def last_commit_subject(provider: SandboxProvider, thread_id: str, grep: str) -> str | None:
    """Subject of the newest commit on HEAD whose message matches `grep` (a `git log --grep`
    basic regex), or None."""
    result = await provider.exec_in_sandbox(thread_id, f"git log -1 --format=%s --grep={shlex.quote(grep)}", runs_as="platform")
    return (result.stdout.strip() or None) if result.ok else None


async def head_commit(provider: SandboxProvider, thread_id: str) -> str | None:
    """HEAD's commit id, or None. Platform exec, replace objects off: the ids it returns decide
    verdicts (the regression snapshot whose bypass_counts exempt findings, the run's baseline commit)."""
    result = await provider.exec_in_sandbox(
        thread_id, "GIT_NO_REPLACE_OBJECTS=1 git -c core.fsmonitor=false rev-parse HEAD", runs_as="platform",
    )
    return (result.stdout.strip() or None) if result.ok else None


async def drop_head_commit(provider: SandboxProvider, thread_id: str, parent: str, path: str) -> bool:
    """Undoes HEAD's commit when its parent is `parent` (never pushed: the caller knows its push failed), keeping
    every other change it made staged and in the tree, and returns `path` to the parent's version (removed when the
    parent has none). Whether the commit went; hooks off, like every platform git call. The removal runs as the
    agent: the platform never unlinks in the tree, where a parent directory swapped for a link would aim it at a
    platform file (fixer_guard._remove)."""
    if not re.fullmatch(r"[0-9a-f]{40}", parent):
        return False
    p = shlex.quote(path)
    result = await provider.exec_in_sandbox(thread_id, _NO_AGENT_GIT + (
        f'[ "$(git rev-parse -q --verify HEAD^)" = {parent} ] && git reset -q --soft {parent} && git reset -q -- {p} && '
        f"{{ if git cat-file -e HEAD:{p} 2>/dev/null; then git checkout -q -- {p}; else echo absent; fi; }}"), runs_as="platform")
    if not result.ok:
        return False
    if result.stdout.strip() == "absent" and not (await provider.exec_in_sandbox(thread_id, f"rm -f -- {p}", runs_as="agent")).ok:
        logger.warning("drop_head_commit: %s stays in the tree, uncommitted, for thread_id=%s", path, thread_id)
    return True


async def changed_since(provider: SandboxProvider, thread_id: str, commit: str) -> list[str]:
    """Work paths (outside the pipeline's bookkeeping folder) that differ between `commit` and the
    working tree now: committed since, modified, deleted, or new and not ignored. Empty when the
    commit is unknown -- nothing can be attributed then."""
    result = await provider.exec_in_sandbox(
        thread_id,
        f"git diff --name-only {shlex.quote(commit)} -- {_WORK_PATHSPEC} && "
        f"git ls-files --others --exclude-standard -- {_WORK_PATHSPEC}",
        runs_as="platform",
    )
    return sorted({line.strip() for line in result.stdout.splitlines() if line.strip()}) if result.ok else []


async def moved_since(provider: SandboxProvider, thread_id: str, sha: str) -> list[str]:
    """R9 (spec T5, "verification is bound to the commit"): the work paths that are not `sha`'s any
    more -- committed since, changed in the tree, or new and not ignored -- the bookkeeping folder
    excluded, as in every measured-commit check (the platform's own writes land there during every
    measurement, and no verdict reads it back: spec §6.1's trust rule). Empty: the tree holds exactly
    the measured commit's work. Platform git with replace
    objects off (R154); --ignore-submodules=all, so platform git never opens a nested repo the agent
    owns (safe.directory refuses it; R8 judges gitlinks when they are committed); --no-renames, so a move
    names both paths and a caller that allows some names never sees only the new one. Raises
    RuntimeError when git fails: a tree that can't be compared is never "unchanged"."""
    work = _WORK_PATHSPEC
    result = await provider.exec_in_sandbox(
        thread_id,
        f"GIT_NO_REPLACE_OBJECTS=1 git diff --name-only --no-renames --ignore-submodules=all {shlex.quote(sha)} -- {work} && "
        f"git ls-files --others --exclude-standard -- {work}",
        runs_as="platform",
    )
    if not result.ok:
        raise RuntimeError(f"could not compare the tree with {sha} (exit {result.returncode}): {(result.stderr or result.stdout).strip()}")
    return sorted({line.strip() for line in result.stdout.splitlines() if line.strip()})


def _set_aside_script(ref: str, message: str) -> str:
    """Pure: the shell that set_aside_uncommitted runs. Snapshots the dirty work tree through a
    throwaway index (the real one is untouched until the snapshot is safely on `ref`), commits it
    with HEAD as parent, points `ref` at it, then resets index + tree to HEAD -- tracked edits
    reverted, staged and untracked files removed, ignored files (node_modules/, bin/) kept, the
    bookkeeping folder untouched. `set -e`: any failure exits non-zero before the reset."""
    ident = f"-c user.name={shlex.quote(_COMMIT_AUTHOR_NAME)} -c user.email={shlex.quote(COMMIT_AUTHOR_EMAIL)}"
    return (
        # `st=$(...)` assignments, not `[ -z "$(...)" ]`: set -e catches a failing git status only
        # in an assignment -- inside a test it would silently read as "clean".
        f"set -e; st=$(git status --porcelain -- {_WORK_PATHSPEC}); "
        'if [ -z "$st" ]; then echo aidw-set-aside=clean; exit 0; fi; '
        'idx="$(git rev-parse --git-path aidw-set-aside.index)"; rm -f "$idx"; '
        'cp "$(git rev-parse --git-path index)" "$idx"; '
        f'GIT_INDEX_FILE="$idx" git add -A -- {_WORK_PATHSPEC}; '
        'tree=$(GIT_INDEX_FILE="$idx" git write-tree); rm -f "$idx"; '
        f'commit=$(git {ident} commit-tree "$tree" -p HEAD -m {shlex.quote(message)}); '
        f'git update-ref {shlex.quote(ref)} "$commit"; '
        f"git reset -q -- {_WORK_PATHSPEC}; "
        f"git checkout -q HEAD -- {_WORK_PATHSPEC}; "
        f"git clean -fdq -- {_WORK_PATHSPEC}; "
        f'st=$(git status --porcelain -- {_WORK_PATHSPEC}); [ -z "$st" ]; '
        'echo "aidw-set-aside=$commit"'
    )


async def set_aside_uncommitted(provider: SandboxProvider, thread_id: str, ref: str, message: str) -> str | None:
    """Moves every uncommitted change outside the bookkeeping folder onto `ref` (one commit whose
    parent is HEAD -- `git diff HEAD <ref>` shows exactly what was set aside, `git checkout <ref>
    -- .` brings it back) and leaves the working tree and index at HEAD. Never touches the work
    branch and is never pushed (push_head pushes HEAD only). Returns the commit, or None when there
    was nothing to set aside. Raises RuntimeError on any failure: the caller must not go on to
    build or draft on a tree it could not clean."""
    from . import provenance  # local: provenance's self-check drives this module

    async with _GIT_INDEX_LOCK:
        # The trailer rides in the commit-tree message (no --trailer flag there); the anchor is not
        # rewritten -- the tree is reset to HEAD right after.
        message = provenance.with_trailer(message, await provenance.head_token(provider, thread_id))
        result = await provider.exec_in_sandbox(thread_id, _set_aside_script(ref, message), runs_as="platform")
    marker = next((line for line in result.stdout.splitlines() if line.startswith("aidw-set-aside=")), None)
    if not result.ok or marker is None:
        raise RuntimeError(f"could not set aside uncommitted work (exit {result.returncode}): {result.stderr or result.stdout}")
    value = marker.split("=", 1)[1].strip()
    return None if value == "clean" else value


async def set_aside_since(provider: SandboxProvider, thread_id: str, base_sha: str, ref: str, message: str) -> str | None:
    """A fixer turn's whole effect, set aside: un-commits anything committed since `base_sha` (a soft
    reset, so the changes stay in the tree), then set_aside_uncommitted onto `ref`. Returns the
    set-aside commit, or None when there was nothing. Raises RuntimeError when either step fails --
    the turn's own commits would otherwise stay in HEAD and be measured as this run's."""
    if base_sha and (await head_commit(provider, thread_id) or "") != base_sha:
        reset = await provider.exec_in_sandbox(thread_id, f"git reset -q --soft {shlex.quote(base_sha)}", runs_as="platform")
        if not reset.ok:
            raise RuntimeError(f"could not un-commit to {base_sha} (exit {reset.returncode}): {reset.stderr or reset.stdout}")
    return await set_aside_uncommitted(provider, thread_id, ref, message)


def _demo_empty_commit_output() -> None:
    """is_empty_commit_output: every live "nothing to commit" wording is a no-op; a real failure is not."""
    # The exact wording git produced on a live run, which the old narrower check missed.
    real_output = (
        "On branch ai-dev-workflow/50d64d0b\n"
        "Untracked files:\n  (use \"git add <file>...\" to include in what will be committed)\n"
        "\tapps/web/.next/lock\n\n"
        "nothing added to commit but untracked files present (use \"git add\" to track)\n"
    )
    assert is_empty_commit_output(real_output), "the live 'nothing added to commit' wording must be a no-op"
    assert is_empty_commit_output("nothing to commit, working tree clean")
    assert is_empty_commit_output("no changes added to commit (use \"git add\")")
    assert is_empty_commit_output("NOTHING TO COMMIT"), "must be case-insensitive"
    # A real failure must still raise -- this is the half that must not become permissive.
    assert not is_empty_commit_output("error: pathspec 'x' did not match any file(s) known to git")
    assert not is_empty_commit_output("fatal: could not read Username for 'https://github.com'")


def _demo_static_ignore_entries() -> None:
    """_GITIGNORE_ENTRIES covers the build output and Eval-layer result files, never the deliverable;
    BUILD_OUTPUT_DIRS is its directory-only, dependency-free subset."""
    # .gitignore entries must cover the build output that actually polluted a branch (893 of 997
    # tracked paths), and must NOT cover the deliverable.
    for expected in (".next/", "bin/", "obj/", "node_modules/", "test-results*", "App_Data/"):
        assert expected in _GITIGNORE_ENTRIES, expected
    # The loose-file case that slipped through a directory-only pattern, and the runtime state file.
    import fnmatch

    # R9: what the final measurement writes beside the code -- every Eval-layer result file
    # (ac_eval.result_command, each runner it knows) and pytest-cov's XML -- is ignored, or the
    # tree is never clean afterwards and every first measurement is voided.
    from .ac_eval import result_command

    eval_artifacts = [result_command("apps/web", c)[1] for c in ("npx vitest run", "npx playwright test", "pytest", "dotnet test")]  # type: ignore[index]
    for artifact in ("apps/web/test-results-0.json", "apps/api.Tests/x.trx", "apps/web/next-env.d.ts", "apps/api/coverage.xml",
                     *[a for a in eval_artifacts if "/TestResults/" not in a]):
        name = artifact.rsplit("/", 1)[-1]
        assert any(fnmatch.fnmatch(name, pat) for pat in _GITIGNORE_ENTRIES if not pat.endswith("/")), artifact
    assert any(a.endswith("/TestResults/ac-eval.trx") for a in eval_artifacts) and "TestResults/" in _GITIGNORE_ENTRIES
    assert not any(".ai-dev-workflow" in entry for entry in _GITIGNORE_ENTRIES), (
        ".ai-dev-workflow/ is the deliverable and must never be ignored"
    )
    # The build-output subset e2e deletes before every app boot: inside the managed list, single
    # directory names (so app_path/<name> is a direct child), and never a dependency or data folder --
    # those are what a boot needs, not output it rebuilds.
    assert set(BUILD_OUTPUT_DIRS) <= set(_GITIGNORE_ENTRIES), set(BUILD_OUTPUT_DIRS) - set(_GITIGNORE_ENTRIES)
    assert {".next/", "dist/", "build/", "bin/", "obj/"} <= set(BUILD_OUTPUT_DIRS), BUILD_OUTPUT_DIRS
    assert all(e.endswith("/") and "/" not in e[:-1] for e in BUILD_OUTPUT_DIRS), BUILD_OUTPUT_DIRS
    for keep in ("node_modules/", ".venv/", "venv/", "App_Data/", "agent-work/", "coverage/", "TestResults/"):
        assert keep not in BUILD_OUTPUT_DIRS, keep


def _demo_generated_entries() -> None:
    """generated_ignore_entries: collapsing, loose files, unknown stacks, orphans, the deliverable,
    served assets and authored files over a fresh app tree."""
    # --- derived generated-file detection ---------------------------------------------------------
    # A whole generated directory collapses to one entry, however many files it holds.
    tracked = [
        "apps/web/package.json",
        "apps/web/src/app/page.tsx",
        "apps/api/Program.cs",
        ".gitignore",
    ]
    next_build = [
        "apps/web/.next/BUILD_ID",
        "apps/web/.next/cache/turbopack/00000058.meta",
        "apps/web/.next/server/app/page.js",
    ]
    assert generated_ignore_entries(next_build, tracked) == ["apps/web/.next/"], generated_ignore_entries(
        next_build, tracked
    )

    # A loose file in a directory that DOES hold source is ignored by exact path -- ignoring
    # `apps/web/` because a test-result landed there would bury the whole app.
    loose = ["apps/web/test-results-0.json", "apps/web/test-results-1.json"]
    assert generated_ignore_entries(loose, tracked) == [
        "apps/web/test-results-0.json",
        "apps/web/test-results-1.json",
    ], generated_ignore_entries(loose, tracked)

    # The two real cases this session had to patch by hand, now derived rather than enumerated.
    assert generated_ignore_entries(["apps/api/App_Data/counter.json"], tracked) == ["apps/api/App_Data/"]

    # Stacks the static list has never seen. Each needs a tracked sibling, because the collapse is
    # anchored on "a directory that already holds committed source".
    polyglot = [*tracked, "services/api/main.py", "crates/engine/Cargo.toml", "apps/api.Tests/Api.Tests.csproj"]
    for path, expected in (
        ("services/api/__pycache__/app.cpython-312.pyc", "services/api/__pycache__/"),
        ("crates/engine/target/debug/engine", "crates/engine/target/"),
        ("apps/api.Tests/obj/Debug/net10.0/Api.Tests.dll", "apps/api.Tests/obj/"),
    ):
        got = generated_ignore_entries([path], polyglot)
        assert got == [expected], (path, got)

    # With NOTHING committed above it, a KNOWN generated dir name in the path still collapses -- it's
    # toolchain output regardless of tracked state. Root-caused 2026-09-26 (income-investor thread
    # f0fef8ba): before this, an entirely uncommitted app tree's freshly-installed node_modules added
    # one entry PER FILE (tens of thousands), and the resulting .gitignore append blew Windows'
    # CreateProcess argv limit (WinError 206).
    orphan = generated_ignore_entries(["services/api/__pycache__/app.pyc"], tracked)
    assert orphan == ["services/api/__pycache__/"], orphan

    # Genuinely ambiguous -- no tracked ancestor AND no known generated dir name anywhere in the path
    # -- stays conservative: ignore the file alone, since this could be uncommitted authored work.
    unknown_orphan = generated_ignore_entries(["services/api/scratch/notes.txt"], tracked)
    assert unknown_orphan == ["services/api/scratch/notes.txt"], unknown_orphan

    # The actual live crash: a whole node_modules tree with no tracked ancestor anywhere above it
    # must still collapse to one entry, not one per vendored file.
    massive_node_modules = [
        "services/web/node_modules/next/dist/a.js",
        "services/web/node_modules/next/dist/b.js",
        "services/web/node_modules/react/index.js",
    ]
    got_massive = generated_ignore_entries(massive_node_modules, tracked)
    assert got_massive == ["services/web/node_modules/"], got_massive

    # Live-observed on the very next run after the fix above (2026-09-26, same thread): the bare
    # `venv/` spelling (`python -m venv venv`) was missing from _GITIGNORE_ENTRIES -- only `.venv/`
    # was listed -- so this exact scenario still fell through to 1928 individual file entries.
    massive_venv = [
        "apps/api/venv/lib/python3.12/site-packages/pytest/py.typed",
        "apps/api/venv/lib/python3.12/site-packages/alembic-1.20.0.dist-info/METADATA",
    ]
    got_venv = generated_ignore_entries(massive_venv, tracked)
    assert got_venv == ["apps/api/venv/"], got_venv

    # The deliverable is never ignored, however untracked it looks mid-run.
    assert generated_ignore_entries([".ai-dev-workflow/history/r1-screens/001-home.png"], tracked) == []
    assert generated_ignore_entries(["appscan.json"], tracked) == [], "the start file a stage wrote is the app's"
    assert generated_ignore_entries([], tracked) == []
    # A static web asset the app serves is the app's, wherever it was copied; a screenshot a test
    # dropped elsewhere, or anything under an output directory, stays generated.
    served = ["apps/web/package.json", "apps/web/src/app/page.tsx"]
    for path in ("apps/web/public/design/assets/favicon.ico", "apps/web/src/design/assets/logo.png",
                 "apps/web/src/design/assets/font-a.woff2", "apps/web/wwwroot/design/assets/logo.svg"):
        assert generated_ignore_entries([path], served) == [], path
    assert generated_ignore_entries(["apps/web/shot-1.png"], served) == ["apps/web/shot-1.png"]
    assert generated_ignore_entries(["apps/web/.next/static/media/a.woff2"], served) == ["apps/web/.next/"]
    for built, entry in (("apps/web/storybook-static/assets/l.png", "apps/web/storybook-static/"),
                         ("apps/web/.output/public/_nuxt/f.woff2", "apps/web/.output/"),
                         ("apps/web/.vercel/output/static/x.png", "apps/web/.vercel/")):
        assert generated_ignore_entries([built], served) == [entry], built
    assert generated_ignore_entries(["apps/web/tests/design/home.png"], served) == ["apps/web/tests/"], "a snapshot is not an asset"
    # A stray file at the repo root has no ancestor directory -- exact path, never "/".
    assert generated_ignore_entries(["stray.log"], tracked) == ["stray.log"]

    # The live kill (thread 70bbfc95): minimal-code-to-green had just written the whole app and
    # NOTHING under apps/ was committed except scaffold's Directory.Build.props. The collapse used to
    # produce ["apps/api.Tests/", "apps/web/"] -- the frontend never reached the branch, the coverage
    # gate reported declared_frontend_missing, and the stage burned all 12 laps. Authored files must
    # survive; only the toolchain output below them may be ignored.
    scaffold_only = ["apps/Directory.Build.props", ".gitignore"]
    fresh_app = [
        "apps/web/package.json",
        "apps/web/src/app/page.tsx",
        "apps/web/.next/BUILD_ID",
        "apps/web/node_modules/next/index.js",
        "apps/api.Tests/Api.Tests.csproj",
        "apps/api.Tests/CounterApiTests.cs",
        "apps/api.Tests/obj/project.assets.json",
        ".gitignore",
    ]
    got = generated_ignore_entries(fresh_app, scaffold_only)
    assert got == ["apps/api.Tests/obj/", "apps/web/.next/", "apps/web/node_modules/"], got
    assert ".gitignore" not in got, "this function's own output file must never ignore itself"


def _demo() -> None:
    """`cd agent && uv run python -m src.git_ops`."""
    _demo_empty_commit_output()
    _demo_static_ignore_entries()
    _demo_generated_entries()
    # R8: only the platform commits, and every code-writing turn's system prompt says so once (the
    # global segment load_prompt puts in front of every prompt).
    from .prompt_loader import load_prompt_pair

    for code_stage in ("e2e_fix", "rebuild_build_fix", "report_fix"):
        system_prompt, _human = load_prompt_pair(code_stage)
        assert system_prompt.count("the platform commits your work; never run git add/commit/stash/init") == 1, code_stage

    print("git_ops self-check: all assertions passed")


async def _demo_async() -> None:
    """Covers `_append_missing_gitignore_entries`'s write_repo_file reuse: candidates already present
    survive untouched, only genuinely-missing ones get appended, the existing text is read as
    agent:verify and the write goes through tree-write as the platform (R5), never a raw printf."""

    class _FakeProvider:
        """Sandbox stand-in holding an in-memory .gitignore: a `cat` (as agent:verify) reads it and a tree
        write (as platform) replaces it."""
        def __init__(self) -> None:
            """Starts with an empty .gitignore."""
            self.content = ""

        async def exec_in_sandbox(self, _thread_id: str, cmd: str, *, runs_as: str | None = None,
                                  stdin: bytes | None = None, **_kw: object):
            """Answers the .gitignore read or write; any other command fails the self-check."""
            class _R:
                """A bare result object the fake fills in."""
                pass
            r = _R()
            r.stderr = ""
            if cmd.startswith("cat "):
                assert runs_as == "agent:verify", runs_as
                r.ok = True
                r.stdout = self.content
                return r
            if cmd == f"{TREE_WRITE} .gitignore" and stdin is not None:
                assert runs_as == "platform", runs_as
                self.content = stdin.decode("utf-8")
                r.ok = True
                r.stdout = ""
                return r
            raise AssertionError(f"unexpected command in fake provider: {cmd}")

    provider = _FakeProvider()
    missing = await _append_missing_gitignore_entries(provider, "t1", ["node_modules/", ".next/"], "# header")
    assert missing == ["node_modules/", ".next/"], missing
    assert provider.content == "# header\nnode_modules/\n.next/\n", repr(provider.content)

    # Second call: the already-present entry is skipped, only the new one is appended -- existing
    # content (including the prior header) survives untouched, never overwritten.
    missing2 = await _append_missing_gitignore_entries(provider, "t1", ["node_modules/", "dist/"], "# header")
    assert missing2 == ["dist/"], missing2
    assert provider.content == "# header\nnode_modules/\n.next/\n# header\ndist/\n", repr(provider.content)

    # I2: HEAD is read trusted with replace objects off -- its commit ids decide the bypass inheritance.
    from .sandbox.provider import ExecResult

    seen: list[tuple[str, object]] = []

    class _HeadProvider:
        """Sandbox stand-in whose every exec answers with a fixed HEAD commit, recording the command and
        runs_as."""
        async def exec_in_sandbox(self, _thread_id: str, cmd: str, **kw: object) -> ExecResult:
            """Records the command and runs_as and answers abc123."""
            seen.append((cmd, kw.get("runs_as")))
            return ExecResult(0, "abc123\n", "")

    assert await head_commit(_HeadProvider(), "t") == "abc123"  # type: ignore[arg-type]
    assert seen == [("GIT_NO_REPLACE_OBJECTS=1 git -c core.fsmonitor=false rev-parse HEAD", "platform")], seen

    # PR payloads: `draft` on open (YOLO's not-merge-ready verdict, spec D3), `title` on update
    # (refreshed on every finalize, audit B25), no title key when none is given, and an existing
    # PR's draft state changed through GraphQL only when it differs from the one asked for.
    import json
    from unittest.mock import patch

    sent: list[tuple[str, str, dict[str, Any]]] = []
    pr_state = {"draft": False}

    def _handler(request: httpx.Request) -> httpx.Response:
        """GitHub API stand-in for opening a pull request: records each request and answers the create,
        update or GraphQL call."""
        sent.append((request.method, request.url.path, json.loads(request.content)))
        if request.url.path == "/graphql":
            return httpx.Response(200, json={"data": {}})
        return httpx.Response(
            201 if request.method == "POST" else 200,
            json={"html_url": "https://github.com/o/r/pull/7", "draft": pr_state["draft"], "node_id": "PR_7"},
        )

    real_client = httpx.AsyncClient
    with patch.object(httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(_handler), **kw)):
        url = await open_pull_request(owner="o", repo="r", source_branch="main", work_branch="w", title="T", body="B", token="t", draft=True)
        assert url == "https://github.com/o/r/pull/7"
        assert await update_pull_request(owner="o", repo="r", pr_url=url, body="B2", token="t", title="T2")
        assert await update_pull_request(owner="o", repo="r", pr_url=url, body="B3", token="t", draft=False)
        assert await update_pull_request(owner="o", repo="r", pr_url=url, body="B4", token="t", draft=True)
    gql = sent.pop()
    assert gql[:2] == ("POST", "/graphql") and "convertPullRequestToDraft" in gql[2]["query"], gql
    assert gql[2]["variables"] == {"id": "PR_7"}, gql
    assert sent == [
        ("POST", "/repos/o/r/pulls", {"title": "T", "body": "B", "head": "w", "base": "main", "draft": True}),
        ("PATCH", "/repos/o/r/pulls/7", {"body": "B2", "title": "T2"}),
        ("PATCH", "/repos/o/r/pulls/7", {"body": "B3"}),  # already not a draft: no GraphQL call
        ("PATCH", "/repos/o/r/pulls/7", {"body": "B4"}),
    ], sent

    # A draft PR whose verdict turned merge-ready is marked ready; asking for the state it already
    # has sends no GraphQL call.
    sent.clear()
    pr_state["draft"] = True
    with patch.object(httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(_handler), **kw)):
        assert await update_pull_request(owner="o", repo="r", pr_url=url, body="B5", token="t", draft=False)
        assert await update_pull_request(owner="o", repo="r", pr_url=url, body="B6", token="t", draft=True)
    assert [s[:2] for s in sent] == [("PATCH", "/repos/o/r/pulls/7"), ("POST", "/graphql"), ("PATCH", "/repos/o/r/pulls/7")], sent
    assert "markPullRequestReadyForReview" in sent[1][2]["query"] and sent[1][2]["variables"] == {"id": "PR_7"}, sent

    # A 422 on a draft create: a genuine duplicate is returned as before, without a second POST;
    # with no existing PR the repo rejected the draft itself (no draft-PR support), so it is retried
    # once as a ready PR -- the body already states the No verdict.
    def _create_handler(existing: list[dict[str, Any]], log: list[tuple[str, Any]]) -> Any:
        """A GitHub API handler for find-or-create: lists the existing pull requests, accepts an update,
        and refuses a draft create with 422 so the ready fallback is exercised; every call is logged."""
        def handler(request: httpx.Request) -> httpx.Response:
            """Answers one GitHub request from the scripted open pull requests, logging it."""
            if request.method == "GET":
                log.append(("GET", request.url.params.get("state")))
                return httpx.Response(200, json=existing)
            if request.method == "PATCH":
                log.append(("PATCH", json.loads(request.content)))
                return httpx.Response(200, json={"draft": False, "node_id": "PR_3"})
            if request.url.path == "/graphql":
                log.append(("GRAPHQL", json.loads(request.content)["query"].split("(")[1].split()[-1]))
                return httpx.Response(200, json={"data": {}})
            draft = json.loads(request.content)["draft"]
            log.append(("POST", draft))
            if draft:
                return httpx.Response(422, json={"message": "Validation Failed"})
            return httpx.Response(201, json={"html_url": "https://github.com/o/r/pull/8"})

        return handler

    # The duplicate is an OPEN PR from an earlier run of this session (touch_run clears the row's
    # pr_url on every run start, so finalize reaches here, not update_pull_request): it is refreshed
    # -- body, title and draft state -- never left frozen on the first run's report (T15 Step 6).
    for existing, want_url, want_log in (
        ([], "https://github.com/o/r/pull/8", [("POST", True), ("GET", "open"), ("POST", False)]),
        ([{"html_url": "https://github.com/o/r/pull/3"}], "https://github.com/o/r/pull/3",
         [("POST", True), ("GET", "open"), ("PATCH", {"body": "B", "title": "T"}), ("GRAPHQL", "convertPullRequestToDraft")]),
    ):
        log: list[tuple[str, Any]] = []
        transport = httpx.MockTransport(_create_handler(existing, log))
        with patch.object(httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw)):
            got = await open_pull_request(owner="o", repo="r", source_branch="main", work_branch="w", title="T", body="B", token="t", draft=True)
        assert (got, log) == (want_url, want_log), (got, log)

    # find_open_pull_request (exit finalize asks it whenever the session row names no PR): the OPEN PR
    # from the work branch into the source branch, None for none -- and an error, never "none", when
    # GitHub gives no usable answer.
    asked: list[dict[str, str]] = []
    for status, pulls, want in ((200, [{"html_url": "https://github.com/o/r/pull/3"}], "https://github.com/o/r/pull/3"),
                                (200, [], None), (503, None, ValueError)):
        def _lookup(request: httpx.Request, status: int = status, pulls: Any = pulls) -> httpx.Response:
            """Answers the open-pull-request lookup with the scripted status and list, recording the
            query."""
            asked.append(dict(request.url.params))
            return httpx.Response(status, json=pulls)

        transport = httpx.MockTransport(_lookup)
        with patch.object(httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw)):
            try:
                found = await find_open_pull_request(owner="o", repo="r", source_branch="main", work_branch="ai-dev-workflow/s1", token="t")
            except ValueError:
                found = ValueError
        assert found == want, (status, found)
    assert asked[-1] == {"head": "o:ai-dev-workflow/s1", "base": "main", "state": "open"}, asked

    print("git_ops async self-check: all assertions passed")


def _demo_shell_exec(sh: str, cwd: str, command: str, stdin: bytes | None) -> Any:
    """The demos' sandbox: `sh -c` in a local directory, stdin passed through, and the image's
    root-owned tree-write stood in for by a plain write of stdin to its relpath."""
    import subprocess

    from .repo_files import host_shell_stand_in
    from .sandbox.provider import ExecResult

    proc = subprocess.run([sh, "-c", host_shell_stand_in(command)], cwd=cwd, input=stdin, capture_output=True)
    return ExecResult(proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"))


def _demo_shell_provider(sh: str) -> type[Any]:
    """The demos' sandbox stand-in class for the shell sh: each instance runs its commands through
    _demo_shell_exec in its own host directory."""
    from .sandbox.provider import ExecResult

    class _ShellProvider:
        """Sandbox stand-in that runs each command in a real shell in a host directory."""
        def __init__(self, cwd: str) -> None:
            """Keeps the directory commands run in."""
            self.cwd = cwd

        async def exec_in_sandbox(self, _thread_id: str, command: str, **kwargs: Any) -> ExecResult:
            """Runs command (with its stdin) in a real shell in the directory."""
            return _demo_shell_exec(sh, self.cwd, command, kwargs.get("stdin"))

    return _ShellProvider


async def _demo_set_aside() -> None:
    """set_aside_uncommitted / changed_since / last_commit_subject against a REAL throwaway git
    repo (the same shell the sandbox runs, through a provider that execs `sh -c` locally): dirty ->
    side ref + clean tree, clean -> no-op, failure -> raises with nothing lost."""
    import os
    import shutil
    import subprocess
    import tempfile

    from .sandbox.provider import ExecResult

    sh = shutil.which("sh")
    if sh is None or shutil.which("git") is None:
        print("git_ops set-aside self-check: skipped (no sh/git on PATH)")
        return

    _ShellProvider = _demo_shell_provider(sh)

    with tempfile.TemporaryDirectory() as not_a_repo:
        try:
            await set_aside_uncommitted(_ShellProvider(not_a_repo), "t", "refs/aidw/x", "x")
        except RuntimeError:
            pass
        else:
            raise AssertionError("a failing `git status` must raise, never read as a clean tree")

    with tempfile.TemporaryDirectory() as repo:
        provider = _ShellProvider(repo)

        async def sh_(command: str) -> str:
            """Runs command as platform in the test repository and returns its trimmed stdout; asserts it
            succeeded."""
            result = await provider.exec_in_sandbox("t", command, runs_as="platform")
            assert result.ok, (command, result.stderr)
            return result.stdout.strip()

        def write(path: str, text: str) -> None:
            """Appends text to path in the test repository, creating its directories."""
            full = f"{repo}/{path}"
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "a", encoding="utf-8") as handle:
                handle.write(text)

        commit = "git -c user.name=t -c user.email=t@t commit -q"
        await sh_("git init -q")
        write(".gitignore", "node_modules/\n")
        write("apps/web/a.ts", "one\n")
        write(f"{WORKFLOW_DIR}/state.json", "{}\n")
        await sh_(f"git add -A && {commit} -m 'ai-dev-workflow: r_ac_to_tests source changes (build green)'")
        passed_at = await head_commit(provider, "t")
        write(f"{WORKFLOW_DIR}/state.json", "drafting\n")
        await sh_(f"git add -A && {commit} -m 'ai-dev-workflow: minimal-code-to-green drafting'")
        write(f"{WORKFLOW_DIR}/state.json", "scaffold\n")
        await sh_(f"{commit} -am 'ai-dev-workflow: scaffold'")
        head = await head_commit(provider, "t")
        assert await last_commit_subject(provider, "t", "^ai-dev-workflow: .* drafting$") == "ai-dev-workflow: minimal-code-to-green drafting"
        assert await last_commit_subject(provider, "t", "^no such subject$") is None

        # What an interrupted draft leaves: a tracked edit, a new file, a staged file, dependencies
        # (ignored), plus a pipeline bookkeeping write.
        write("apps/web/a.ts", "two\n")
        write("apps/web/main.ts", "new\n")
        write("apps/web/staged.ts", "staged\n")
        await sh_("git add apps/web/staged.ts")
        write("apps/web/node_modules/pkg/index.js", "dep\n")
        write(f"{WORKFLOW_DIR}/state.json", "bookkeeping\n")
        assert await changed_since(provider, "t", passed_at) == ["apps/web/a.ts", "apps/web/main.ts", "apps/web/staged.ts"]
        assert await changed_since(provider, "t", "0" * 40) == [], "an unknown commit attributes nothing"

        # Failure (git refuses the ref name): raises, and nothing was reset or lost.
        try:
            await set_aside_uncommitted(provider, "t", "refs/aidw/bad..name", "x")
        except RuntimeError:
            pass
        else:
            raise AssertionError("a failed set-aside must raise")
        assert "apps/web/main.ts" in await sh_("git status --porcelain"), "a failed set-aside must leave the work in place"

        ref = "refs/aidw/interrupted/minimal-code-to-green-20261001T230654Z"
        side = await set_aside_uncommitted(provider, "t", ref, "interrupted minimal-code-to-green set aside")
        assert side and await sh_(f"git rev-parse {ref}") == side
        assert await sh_(f"git diff --name-only HEAD {ref}") == "apps/web/a.ts\napps/web/main.ts\napps/web/staged.ts"
        assert await head_commit(provider, "t") == head, "HEAD and the work branch never move"
        assert await sh_("git status --porcelain") == f"M {WORKFLOW_DIR}/state.json", "only bookkeeping may stay dirty"
        assert await sh_("cat apps/web/node_modules/pkg/index.js") == "dep", "ignored dependencies survive"
        assert await set_aside_uncommitted(provider, "t", ref + "-2", "x") is None, "a clean tree is a no-op"

        # R9: moved_since -- the tree holds the measured commit's work and nothing else. Bookkeeping
        # dirt is not a change; an edit, a new file, or a commit since all are; git failing raises.
        assert await moved_since(provider, "t", head) == [], "the bookkeeping folder's dirt is the platform's own"
        write("apps/web/a.ts", "edited\n")
        write("apps/web/late.ts", "late\n")
        write("apps/web/node_modules/pkg/late.js", "dep\n")  # ignored: never a change
        assert await moved_since(provider, "t", head) == ["apps/web/a.ts", "apps/web/late.ts"]
        await sh_(f"git add -A apps && {commit} -m late")
        assert await moved_since(provider, "t", head) == ["apps/web/a.ts", "apps/web/late.ts"], "committed since counts too"
        assert await moved_since(provider, "t", await head_commit(provider, "t") or "") == []
        moved_from = await head_commit(provider, "t") or ""
        await sh_(f"git mv apps/web/late.ts apps/web/requirements-x.txt && {commit} -m move")
        assert await moved_since(provider, "t", moved_from) == ["apps/web/late.ts", "apps/web/requirements-x.txt"], "a move names both paths"
        try:
            await moved_since(provider, "t", "0" * 40)
        except RuntimeError:
            pass
        else:
            raise AssertionError("an unknown commit must raise, never read as an unchanged tree")

        # R8: a nested repository the agent made (here under the bookkeeping folder, which the
        # generated-files sweep never ignores) would ship as a bare gitlink -- both commit paths
        # refuse it and name it; declared in .gitmodules it is a real submodule and commits.
        from unittest.mock import patch

        from . import repo_scan

        await sh_(f"mkdir -p {WORKFLOW_DIR}/nested && cd {WORKFLOW_DIR}/nested && git init -q && echo v > v && "
                  f"git add v && {commit} -m v")
        for attempt in (commit_all(provider, "t-gitlink", "x"), commit_ai_dev_workflow(provider, "t-gitlink", "x")):
            try:
                await attempt
            except RuntimeError as exc:
                assert f"no .gitmodules entry declares: {WORKFLOW_DIR}/nested" in str(exc), exc
            else:
                raise AssertionError("an undeclared gitlink was committed")
            # Refused, it is unstaged back to HEAD (3a hand-off): left staged, every later platform
            # status or diff would open the agent's nested repo, and R9's check could not see it.
            assert f"{WORKFLOW_DIR}/nested" not in (await sh_("git diff --cached --name-only")).split(), "unstaged"
            assert f"?? {WORKFLOW_DIR}/nested/" in (await sh_("git status --porcelain")).splitlines()
        write(".gitmodules", f'[submodule "nested"]\n\tpath = {WORKFLOW_DIR}/nested\n\turl = https://example.test/n.git\n')
        with patch.object(repo_scan, "start_background_refresh", lambda *_a, **_k: None):
            await commit_all(provider, "t-gitlink", "declared submodule")
            assert (await sh_(f"git ls-files -s {WORKFLOW_DIR}/nested")).startswith("160000 "), "a declared submodule commits"
            # A gitlink already in HEAD (a brownfield repo's own history) never blocks later commits,
            # even once nothing declares it.
            await sh_("git rm -q .gitmodules")
            write("apps/web/later.ts", "later\n")
            await commit_all(provider, "t-gitlink", "unrelated change beside an existing gitlink")
            assert await last_commit_subject(provider, "t-gitlink", "^unrelated change") == "unrelated change beside an existing gitlink"
            # CI is never in commit_all's commit: a person's workflow edited and a new one stay in the tree.
            write(".github/workflows/ci.yml", "on: push\n")
            await sh_(f"git add .github && {commit} -m 'a person adds CI'")
            write(".github/workflows/ci.yml", "# edited\n")
            write(".github/workflows/new.yml", "on: push\n")
            write("apps/web/next.ts", "next\n")
            await commit_all(provider, "t-gitlink", "work beside a CI change")
            assert await sh_("git show --name-only --format= HEAD") == "apps/web/next.ts", "only the work"
            assert {" M .github/workflows/ci.yml", "?? .github/workflows/new.yml"} <= set(
                (await provider.exec_in_sandbox("t", "git status --porcelain", runs_as="platform")).stdout.splitlines())

    print("git_ops set-aside self-check: all assertions passed")


async def _demo_sync_rewind_and_lease(
    _ShellProvider: Any, _row: Any, me: Any, patch: Any, rev_id: Any, root: Any, session_store: Any, sh: Any,
    stack: Any, subprocess: Any, sys: Any,
) -> tuple[Any, ...]:
    # Every platform fetch and push goes to the session row's repository: here the local bare
    # `origin.git`, so the demo widens the transport to `file` (production allows https only).
    """Self-check of sync_from_origin and push_head's lease against real throwaway repositories: a
    reviewer's commit is merged in, the platform's own rewind force-pushes, and a failed push is never
    undone by the next sync; returns the fixtures the next check reuses."""
    root = root.replace("\\", "/")
    mod = sys.modules[__name__]
    stack.enter_context(patch.object(session_store, "get_session", _row))
    stack.enter_context(patch.object(mod, "_github_remote_url", lambda _o, _r: f"{root}/origin.git"))
    stack.enter_context(patch.object(mod, "_GIT_ALLOW_PROTOCOL", "file"))
    stack.enter_context(patch.object(mod, "_CRED_DIR", root))  # the sandbox's is vscode's 0700 scratch

    def run(cwd: str, command: str) -> str:
        """Runs command in a real shell in cwd and returns its trimmed stdout; asserts it succeeded."""
        proc = subprocess.run([sh, "-c", command], cwd=cwd, capture_output=True, text=True)
        assert proc.returncode == 0, (command, proc.stderr)
        return proc.stdout.strip()

    run(root, "git init -q --bare -b main origin.git && git clone -q origin.git work 2>/dev/null && git clone -q origin.git rev 2>/dev/null")
    work, rev = f"{root}/work", f"{root}/rev"
    provider = _ShellProvider(work)

    def origin_tip() -> str:
        """The work branch's tip as origin has it now."""
        return run(rev, "git fetch -q origin w && git rev-parse origin/w")

    async def pushed() -> bool:
        """Pushes the work branch and reports whether the push succeeded."""
        await push_head(provider, "t-sync", work_branch="w")
        return bool(get_last_push("t-sync")["ok"])

    set_push_token("t-sync", "tok")
    try:
        run(work, f"git checkout -q -b w && echo a > a && git add a && git {me} commit -qm P0")
        assert await sync_from_origin(provider, "t-sync") == "not-on-origin"
        assert await pushed() and origin_tip() == run(work, "git rev-parse HEAD"), "first push creates the branch"
        assert await sync_from_origin(provider, "t-sync") == "up-to-date"
        # A reviewer pushes to the session's PR branch between runs: fast-forwarded in.
        run(rev, f"git fetch -q origin w && git checkout -q -b w origin/w && echo r > r && git add r && git {rev_id} commit -qm R && git push -q origin w")
        assert await sync_from_origin(provider, "t-sync") == "fast-forwarded"
        assert run(work, "cat r") == "r"
        # ...and while the sandbox holds an unpushed commit of its own: merged, both kept, pushable.
        run(rev, f"echo r2 > r2 && git add r2 && git {rev_id} commit -qm R2 && git push -q origin w")
        run(work, f"echo b > b && git add b && git {me} commit -qm P1")
        assert await sync_from_origin(provider, "t-sync") == "merged"
        assert run(work, "cat r2 b").split() == ["r2", "b"]
        assert await pushed() and origin_tip() == run(work, "git rev-parse HEAD")
        # A push made DURING a run (no sync since): the lease refuses -- the reviewer's commit stays.
        run(rev, f"git pull -q --no-rebase origin w && echo r3 > r3 && git add r3 && git {rev_id} commit -qm R3 && git push -q origin w")
        r3 = origin_tip()
        run(work, f"echo c > c && git add c && git {me} commit -qm P2")
        assert not await pushed() and origin_tip() == r3, "never overwritten"
        assert await sync_from_origin(provider, "t-sync") == "merged" and await pushed(), "the next sync brings it in"
        # The platform's own rewind (reset --hard) still force-pushes over its own commits...
        run(work, f"echo d > d && git add d && git {me} commit -qm P3")
        assert await pushed()
        run(work, "git reset -q --hard HEAD~1")
        assert await pushed() and origin_tip() == run(work, "git rev-parse HEAD")
        # ...and a rewind whose push failed is not undone by the next run's sync.
        run(work, f"echo e > e && git add e && git {me} commit -qm P4")
        assert await pushed()
        run(work, "git reset -q --hard HEAD~1")
        kept = run(work, "git rev-parse HEAD")
        assert await sync_from_origin(provider, "t-sync") == "own-commits-only"
        assert run(work, "git rev-parse HEAD") == kept and await pushed()
        # Someone else's AMEND of a platform commit (author stays the platform's) is theirs.
        run(work, f"echo f > f && git add f && git {me} commit -qm P5")
        assert await pushed()
        run(rev, f"git fetch -q origin w && git reset -q --hard origin/w && echo g > g && git add g && "
                 f"git {rev_id} commit -q --amend --no-edit && git push -q -f origin w")
        assert await sync_from_origin(provider, "t-sync") == "merged" and run(work, "cat g") == "g"
        assert await pushed()
        # A conflicting commit: merge refused, tree untouched, push refused -- origin intact.
        run(rev, f"git fetch -q origin w && git reset -q --hard origin/w && echo theirs > a && git add a && git {rev_id} commit -qm R4 && git push -q origin w")
        r4 = origin_tip()
        run(work, f"echo mine > a && git add a && git {me} commit -qm P6")
        mine = run(work, "git rev-parse HEAD")
        assert await sync_from_origin(provider, "t-sync") == "merge-failed"
        assert run(work, "git rev-parse HEAD") == mine and run(work, "git status --porcelain") == ""
        assert not await pushed() and origin_tip() == r4
        assert run(root, "ls | grep -c '^cred-' || true") == "0", "every credential helper removed"
    finally:
        _PUSH_TOKENS.pop("t-sync", None)
    assert await sync_from_origin(provider, "t-sync") == "skipped: no push token"

    # A fresh container (reconnected after an idle reap) resumes past a gate: no run-start sync,
    # no seen ref. Its first push syncs first -- origin's commits come in, nothing is refused.
    run(root, "git clone -q -b w origin.git fresh 2>/dev/null")
    return mod, origin_tip, rev, root, run


async def _demo_push_retries(
    fresh: str, rev: str, me: str, root: str, run: Any, sh: str, subprocess: Any, patch: Any, _ShellProvider: Any,
) -> None:
    """Self-check of push_head's retries: a network blip is retried and lands, one attempt reports it
    failed, a landed-but-failed push recovers, and a reviewer's commit is never erased by the lease."""
    # A push hit by a network blip (origin unreachable, back a second later) is retried and
    # lands; with one attempt it is reported failed.
    set_push_token("t-blip", "tok")
    try:
        for attempts, want in ((1, False), (3, True)):
            run(fresh, f"echo {attempts} > blip && git add blip && git {me} commit -qm blip{attempts}")
            run(root, "mv origin.git origin.away")
            back = subprocess.Popen([sh, "-c", "sleep 1 && mv origin.away origin.git"], cwd=root)
            with patch.object(config, "AIDW_GIT_PUSH_ATTEMPTS", attempts), patch.object(config, "AIDW_GIT_PUSH_RETRY_DELAY_SECONDS", 2):
                await push_head(_ShellProvider(fresh), "t-blip", work_branch="w")
            back.wait()
            assert bool(get_last_push("t-blip")["ok"]) is want, (attempts, get_last_push("t-blip"))
        # A push that landed but reported failure (GitHub's 500) leaves the lease behind origin:
        # the next push recovers, since origin's head is this sandbox's own commit.
        run(fresh, f"echo landed > landed && git add landed && git {me} commit -qm landed")
        run(fresh, "git push -q origin HEAD:refs/heads/w")
        run(fresh, f"echo after > after && git add after && git {me} commit -qm after")
        with patch.object(config, "AIDW_GIT_PUSH_ATTEMPTS", 2), patch.object(config, "AIDW_GIT_PUSH_RETRY_DELAY_SECONDS", 0):
            await push_head(_ShellProvider(fresh), "t-blip", work_branch="w")
        assert get_last_push("t-blip")["ok"], get_last_push("t-blip")
        assert run(rev, "git fetch -q origin w && git show origin/w:after") == "after", "the run's later work reached origin"
        # A commit this sandbox never saw is not its own: the lease still refuses, nothing erased.
        run(rev, f"git checkout -q -B w origin/w && echo r > reviewer && git add reviewer && git {me} commit -qm reviewer && git push -q origin w")
        run(fresh, f"echo mine > mine && git add mine && git {me} commit -qm mine")
        with patch.object(config, "AIDW_GIT_PUSH_ATTEMPTS", 2), patch.object(config, "AIDW_GIT_PUSH_RETRY_DELAY_SECONDS", 0):
            await push_head(_ShellProvider(fresh), "t-blip", work_branch="w")
        assert not get_last_push("t-blip")["ok"], "a reviewer's commit must not be erased"
        assert run(rev, "git fetch -q origin w && git show origin/w:reviewer") == "r", "and it survived"
        # Later self-checks start from a sandbox that has integrated origin again.
        run(fresh, "git fetch -q origin w && git reset -q --hard FETCH_HEAD && git update-ref refs/aidw/origin-last-seen HEAD")
    finally:
        _PUSH_TOKENS.pop("t-blip", None)


async def _demo_sync_agent_git_tampering(
    ExecResult: Any, _ShellProvider: Any, me: Any, mod: Any, origin_tip: Any, patch: Any, rev: Any, rev_id: Any,
    root: Any, run: Any, sh: Any, subprocess: Any,
) -> tuple[Any, ...]:
    """Self-check that agent-planted git configuration (hooks, a signing program, a credential helper, an
    in-progress merge) never runs or is concluded by the platform's git, and that a push is retried
    after a network blip; returns what the next check reuses."""
    fresh = f"{root}/fresh"
    run(rev, f"git fetch -q origin w && git reset -q --hard origin/w && echo h > h && git add h && git {rev_id} commit -qm R5 && git push -q origin w")
    run(fresh, f"echo i > i && git add i && git {me} commit -qm P7")
    set_push_token("t-fresh", "tok")
    try:
        await push_head(_ShellProvider(fresh), "t-fresh", work_branch="w")
        assert get_last_push("t-fresh")["ok"], get_last_push("t-fresh")
        assert run(rev, "git fetch -q origin w && git show origin/w:h") == "h", "the reviewer's commit survived"
        assert run(rev, "git show origin/w:i") == "i", "and the sandbox's own work reached origin"
    finally:
        _PUSH_TOKENS.pop("t-fresh", None)

    await _demo_push_retries(fresh, rev, me, root, run, sh, subprocess, patch, _ShellProvider)

    # R150(b): the platform's own commits, fetches and pushes run no hook, signing program or
    # credential helper the agent planted, commit only their own paths, and talk only to the
    # session row's repository and work branch (`w`), whatever origin, a url.insteadOf or the
    # checked-out branch say. `fresh` stands in for the sandbox's clone.
    import os
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from . import branch_naming, repo_scan

    class _Recording(_ShellProvider):
        """Shell provider that also records every command and its runs_as."""
        def __init__(self, cwd: str) -> None:
            """Runs in cwd and starts with an empty call log."""
            super().__init__(cwd)
            self.calls: list[tuple[str, Any]] = []

        async def exec_in_sandbox(self, thread_id: str, command: str, **kwargs: Any) -> ExecResult:
            """Records the command and runs_as, then runs it in the shell."""
            self.calls.append((command, kwargs.get("runs_as")))
            return await super().exec_in_sandbox(thread_id, command, **kwargs)

    def git_config(*args: str) -> None:  # argv straight to git: the values need no shell quoting
        """Runs `git config` with the given arguments in the agent-tampered clone."""
        subprocess.run(["git", "config", *args], cwd=fresh, check=True)

    hooked, signed, stolen = f"{root}/hook-ran", f"{root}/gpg-ran", f"{root}/helper-ran"
    for hook in ("pre-commit", "pre-push"):
        with open(f"{fresh}/.git/hooks/{hook}", "w", encoding="utf-8", newline="\n") as handle:
            handle.write(f'#!/bin/sh\ntouch "{hooked}"\n')
    with open(f"{root}/gpg", "w", encoding="utf-8", newline="\n") as handle:
        handle.write(f'#!/bin/sh\ntouch "{signed}"\nexit 1\n')
    run(fresh, f"chmod +x .git/hooks/pre-commit .git/hooks/pre-push {root}/gpg && git init -q --bare {root}/decoy.git")
    run(fresh, f"echo j > j && git add j && git {me} commit -qm control")
    assert os.path.exists(hooked), "control: a plain `git commit` runs the planted hook"
    # The agent's .git/config: a signing program, a credential helper that keeps whatever git
    # hands it, and origin pointed at a decoy.
    git_config("commit.gpgSign", "true")
    git_config("gpg.program", f"{root}/gpg")
    git_config("credential.helper", f'!f() {{ cat >> "{stolen}"; }}; f')
    git_config("remote.origin.url", f"{root}/decoy.git")
    # With an identity, or git stops at "Please tell me who you are" before signing (CI has none).
    assert subprocess.run([sh, "-c", f"git {me} commit -q --allow-empty -m signed"], cwd=fresh, capture_output=True).returncode
    assert os.path.exists(signed), "control: a plain `git commit` runs the planted signing program"
    os.remove(hooked)
    os.remove(signed)
    mine = f"{me} -c core.hooksPath=/dev/null -c commit.gpgSign=false"  # the demo's own setup commits in `fresh`
    run(fresh, f"echo s > staged.txt && git add staged.txt && mkdir -p {WORKFLOW_DIR} && echo 1 > {WORKFLOW_DIR}/s.json")
    rec = _Recording(fresh)
    set_push_token("t-hooks", "tok")
    try:
        with patch.object(repo_scan, "start_background_refresh", lambda *_a, **_k: None):
            await commit_paths(rec, "t-hooks", [WORKFLOW_DIR], "ai-dev-workflow: bookkeeping")
            assert run(fresh, "git show --name-only --format= HEAD") == f"{WORKFLOW_DIR}/s.json"
            assert run(fresh, "git diff --cached --name-only") == "staged.txt", "what the agent staged stays uncommitted"
            assert get_last_push("t-hooks")["ok"] and origin_tip() == run(fresh, "git rev-parse HEAD"), get_last_push("t-hooks")
            run(fresh, "git checkout -q -b decoy")  # the agent switches branches; commit_all still pushes to `w`
            await commit_all(rec, "t-hooks", "ai-dev-workflow: work")
            assert get_last_push("t-hooks")["ok"] and origin_tip() == run(fresh, "git rev-parse HEAD")
            assert run(root, "git --git-dir=origin.git branch --list decoy") == "", "nothing reached a decoy branch"
            assert run(root, "git --git-dir=decoy.git for-each-ref") == "", "nothing reached the decoy origin"
            # The run-start sync fetches from the session's repository too, never the decoy origin.
            run(rev, f"git fetch -q origin w && git reset -q --hard origin/w && echo t > t && git add t && git {rev_id} commit -qm R6 && git push -q origin w")
            assert await sync_from_origin(rec, "t-hooks") == "fast-forwarded" and run(fresh, "cat t") == "t"
        assert not any(os.path.exists(m) for m in (hooked, signed, stolen)), "no planted hook, signing program or helper ran"

        # A url.insteadOf rewrite stops the push; so does any transport but production's https; a
        # caller with no work branch pushes nothing.
        run(fresh, f"echo u > u && git add u && git {mine} commit -qm P8")
        with patch.object(config, "AIDW_GIT_PUSH_ATTEMPTS", 1):
            git_config(f"url.{root}/decoy.git.insteadOf", f"{root}/origin.git")
            await push_head(rec, "t-hooks", work_branch="w")
            assert not get_last_push("t-hooks")["ok"] and "insteadOf" in get_last_push("t-hooks")["error"], get_last_push("t-hooks")
            git_config("--remove-section", f"url.{root}/decoy.git")
            with patch.object(mod, "_GIT_ALLOW_PROTOCOL", "https"):
                await push_head(rec, "t-hooks", work_branch="w")
            assert not get_last_push("t-hooks")["ok"] and "not allowed" in get_last_push("t-hooks")["error"], get_last_push("t-hooks")
            await push_head(rec, "t-hooks", work_branch="")
            assert get_last_push("t-hooks")["error"] == "no work branch for this session", get_last_push("t-hooks")

            # Over HTTP, against a server that challenges every request. On the session's host the
            # platform's helper answers, and the planted helper never runs, so it never sees the
            # token git hands every helper on `erase`. On any other host it answers nothing.
            seen: list[str] = []

            class _Challenge(BaseHTTPRequestHandler):
                """Local HTTP server answering every request with a Basic-auth challenge, recording any
                Authorization header it is sent."""
                def do_GET(self) -> None:  # noqa: N802
                    """Records the request's Authorization header and answers 401 with a Basic challenge."""
                    seen.append(self.headers.get("Authorization") or "")
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="x"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, *_args: Any) -> None:
                    """Silences the server's request log."""
                    return None

            server = ThreadingHTTPServer(("127.0.0.1", 0), _Challenge)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            host = f"127.0.0.1:{server.server_address[1]}"
            open(f"{root}/empty.gitconfig", "w", encoding="utf-8").close()
            try:
                # This machine's own system/global git config (a credential manager) stays out.
                with patch.dict(os.environ, {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": f"{root}/empty.gitconfig"}), \
                        patch.object(mod, "_github_remote_url", lambda _o, _r: f"http://{host}/o/r.git"), \
                        patch.object(mod, "_GIT_ALLOW_PROTOCOL", "http"):
                    with patch.object(mod, "_GITHUB_HOST", host):
                        await push_head(rec, "t-hooks", work_branch="w")
                    assert "Basic " + base64.b64encode(b"x-access-token:tok").decode() in seen, seen
                    seen.clear()
                    await push_head(rec, "t-hooks", work_branch="w")
                    assert seen and not any(seen), "another host never gets the token"
            finally:
                server.shutdown()
                server.server_close()
            assert not os.path.exists(stolen), "the planted credential helper never ran"

        # A merge the agent left in progress: commit_paths refuses to conclude it, and says why.
        run(fresh, f"git checkout -q -b side && echo m > m && git add m && git {mine} commit -qm side && "
                   f"git checkout -q decoy && git {mine} merge -q --no-ff --no-commit side")
        try:
            await commit_paths(rec, "t-hooks", [WORKFLOW_DIR], "ai-dev-workflow: bookkeeping")
        except RuntimeError as exc:
            assert "during a merge" in str(exc), exc
        else:
            raise AssertionError("commit_paths concluded the agent's merge")
        run(fresh, "git merge --abort")
    finally:
        _PUSH_TOKENS.pop("t-hooks", None)
    assert not any(os.path.exists(m) for m in (hooked, signed, stolen)), "no planted hook, signing program or helper ran"
    return branch_naming, rec


async def _demo_sync_platform_writes(branch_naming: Any, patch: Any, rec: Any, session_store: Any) -> None:
    # Every platform write ran through platform exec, under _NO_AGENT_GIT, on the session's branch;
    # every exec this module sent said who runs it (R2).
    """Self-check that every platform write ran through a platform exec with agent git disabled, on the
    session's branch, and that an unreadable session row falls back to the derived work branch."""
    writes = [(c, t) for c, t in rec.calls if " commit -m " in c or "aidw_sync" in c]
    assert all(c.startswith(_NO_AGENT_GIT) and t == "platform" for c, t in writes), writes
    assert all(t in ("platform", "agent:verify") for _c, t in rec.calls), [c for c in rec.calls if c[1] not in ("platform", "agent:verify")]
    assert writes[0][0].endswith(f"--quiet -- {WORKFLOW_DIR}"), writes[0]
    assert all("b=w;" in c and "--abbrev-ref" not in c for c, _ in writes if "aidw_sync" in c), writes

    # The work branch comes from the session row, else branch_naming's name for the session --
    # never the sandbox's. A row that can't be read names no repository, so nothing is pushed.
    async def _unreadable(_t: str) -> dict[str, Any]:
        """Stand-in for get_session that fails as an unavailable database would."""
        raise RuntimeError("database unavailable")

    set_push_token("t-row", "tok")
    try:
        with patch.object(session_store, "get_session", _unreadable):
            assert await _session_work_branch("t-row") == branch_naming.work_branch_for("t-row")
            await push_head(rec, "t-row", work_branch="w")
        assert not get_last_push("t-row")["ok"] and "repository" in get_last_push("t-row")["error"], get_last_push("t-row")
    finally:
        _PUSH_TOKENS.pop("t-row", None)


async def _demo_sync_from_origin() -> None:
    """sync_from_origin + push_head's lease against REAL throwaway repos (a bare origin, the
    sandbox's clone, a reviewer's clone): someone else's commits always reach the sandbox or block
    the push -- never get overwritten -- while the platform's own rewinds still force through. Then
    R150(b): nothing the agent wrote into the clone's .git runs inside, or redirects, a platform
    commit, fetch or push."""
    import shutil
    import subprocess
    import sys
    import tempfile
    from contextlib import ExitStack
    from unittest.mock import patch

    from . import session_store
    from .sandbox.provider import ExecResult

    sh = shutil.which("sh")
    if sh is None or shutil.which("git") is None:
        print("git_ops sync self-check: skipped (no sh/git on PATH)")
        return

    _ShellProvider = _demo_shell_provider(sh)

    me = f"-c user.name={_COMMIT_AUTHOR_NAME} -c user.email={COMMIT_AUTHOR_EMAIL}"
    rev_id = "-c user.name=Rev -c user.email=rev@example.test"

    async def _row(_t: str) -> dict[str, Any]:
        """Stand-in session row naming the work branch w on o/r."""
        return {"owner": "o", "repo": "r", "work_branch": "w"}

    with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
        mod, origin_tip, rev, root, run = await _demo_sync_rewind_and_lease(
            _ShellProvider, _row, me, patch, rev_id, root, session_store, sh, stack, subprocess, sys,
        )
        branch_naming, rec = await _demo_sync_agent_git_tampering(
            ExecResult, _ShellProvider, me, mod, origin_tip, patch, rev, rev_id, root, run, sh, subprocess,
        )
        await _demo_sync_platform_writes(branch_naming, patch, rec, session_store)

    # R10/R12: the push token rides the exec's stdin (the credential helper), never a command, and
    # a failed push's error keeps no trace of it in last_push.
    from ratifyr_report.redaction import forget_secrets
    from .sandbox.provider import sandbox_command

    planted = "ghs_planted;'$(push) token"
    sent: list[tuple[str, bytes | None]] = []

    class _Fails:
        """Sandbox stand-in whose every exec fails with git's error carrying the planted token, to prove
        the recorded push error masks it."""
        async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str, stdin: bytes | None = None, **_kw: Any) -> ExecResult:
            """Records the command and answers exit 128 with an error that names the token."""
            sandbox_command(command, runs_as=runs_as)  # classified, and past R2's refusals
            sent.append((command, stdin))
            return ExecResult(128, "", f"fatal: unable to access 'https://x-access-token:{planted}@github.com/o/r.git/'")

    set_push_token("t-mask", planted)
    try:
        with patch.object(mod, "_session_row", lambda _t: asyncio.sleep(0, {"owner": "o", "repo": "r", "work_branch": "w"})):
            assert await sync_from_origin(_Fails(), "t-mask") == "failed"
            await push_head(_Fails(), "t-mask", work_branch="w")
    finally:
        _PUSH_TOKENS.pop("t-mask", None)
        forget_secrets("t-mask")
    assert len(sent) == 2 and all(stdin == _cred_helper(planted) and planted not in command for command, stdin in sent), sent
    assert all(command.startswith(_NO_AGENT_GIT + f"trap 'rm -f {_CRED_DIR}/cred-") for command, _ in sent), sent
    error = get_last_push("t-mask")["error"]
    assert planted not in error and "x-access-token:<redacted>@github.com" in error, error
    print("git_ops sync self-check: all assertions passed")


async def _demo_record_run_failure() -> None:
    """R2: the row closes first, keeping the sandbox; then the ledger entry and the commit; the
    teardown is scheduled last, in the `finally`, unless the caller keeps the sandbox -- registered
    or not (C1)."""
    import sys
    from unittest.mock import patch

    from . import repo_files, session_store
    from .sandbox import factory, registry

    mod = sys.modules[__name__]
    order: list[str] = []

    async def _close(_thread: str, **kw: Any) -> None:
        """Stand-in for close_session that records the keep_sandbox it was called with."""
        order.append(f"close_session(keep_sandbox={kw['keep_sandbox']})")

    async def _ledger(*_a: Any) -> None:
        """Stand-in for append_ledger_entry that records the call."""
        order.append("append_ledger_entry")

    async def _ledger_fails(*_a: Any) -> None:
        """Stand-in for append_ledger_entry that records the call, then fails."""
        order.append("append_ledger_entry")
        raise RuntimeError("disk full")

    async def _commit(*_a: Any) -> None:
        """Stand-in for the commit that records the call."""
        order.append("commit")

    close, ledger, commit, teardown = "close_session(keep_sandbox=True)", "append_ledger_entry", "commit", "schedule_teardown"
    payload = {"stage": "plan", "type": "gate_exhausted"}
    for registered, append, keep, want in (
        (True, _ledger, False, [close, ledger, commit, teardown]),
        (False, _ledger, False, [close, teardown]),  # no sandbox: close once, no ledger or commit
        (True, _ledger_fails, False, [close, ledger, teardown]),
        (True, _ledger, True, [close, ledger, commit]),  # the caller keeps it: nothing scheduled
    ):
        order.clear()
        with patch.object(session_store, "close_session", _close), patch.object(repo_files, "append_ledger_entry", append), \
                patch.object(mod, "commit_ai_dev_workflow", _commit), patch.object(mod, "_get_provider", lambda: object()), \
                patch.object(factory, "schedule_teardown", lambda _t: order.append(teardown)), \
                patch.object(registry, "get", lambda _t, r=registered: object() if r else None):
            assert await record_run_failure("t-fail", payload, "r1", keep_sandbox=keep) is payload
        assert order == want, (registered, keep, order)
    print("git_ops record_run_failure self-check: all assertions passed")


async def _demo_push_token_refresh() -> None:
    """R2: a refreshable user token is swapped for github_tokens' live one; a refused refresh is
    None with the reason, which push_head reports instead of the generic message."""
    from unittest.mock import AsyncMock, patch

    set_push_token("t-r2", "ghu_old", github_id="42")
    try:
        with patch.object(github_tokens, "access_token", AsyncMock(return_value="ghu_new")) as live:
            assert await get_push_token("t-r2") == "ghu_new" and _PUSH_TOKENS["t-r2"] == "ghu_new"
            live.assert_awaited_once_with("42")
        refused = github_tokens.GithubTokenError("GitHub refused the token refresh (bad_refresh_token); the user must sign in again")
        with patch.object(github_tokens, "access_token", AsyncMock(side_effect=refused)):
            assert await get_push_token("t-r2") is None
            await push_head(object(), "t-r2", work_branch="wb")  # type: ignore[arg-type]
            assert "bad_refresh_token" in _LAST_PUSH["t-r2"]["error"], _LAST_PUSH["t-r2"]
        with patch.object(github_tokens, "access_token", AsyncMock(side_effect=secret_store.SecretStoreError("db down"))):
            assert await get_push_token("t-r2") == "ghu_new"  # store unreadable: the token in hand
        set_push_token("t-pat", "ghp_pat")  # no GitHub id (PAT): never refreshed
        with patch.object(github_tokens, "access_token", AsyncMock(side_effect=AssertionError)):
            assert await get_push_token("t-pat") == "ghp_pat"
    finally:
        for d in (_PUSH_TOKENS, _PUSH_USERS, _PUSH_TOKEN_ERRORS, _LAST_PUSH):
            d.pop("t-r2", None)
            d.pop("t-pat", None)
    print("git_ops push-token refresh self-check: all assertions passed")


async def _demo_commit_files_to_branch() -> None:
    """commit_files_to_branch against a GitHub stand-in: an orphan commit and a new ref when the branch is
    missing; the parent's tree as base_tree and one retry on a 422 race; giving up after a second race; no
    commit when the tree is unchanged."""
    import json
    from unittest.mock import patch

    sent: list[tuple[str, str, Any]] = []
    gh = {"ref": None, "races": 0, "tree": "T2"}

    def _handler(request: httpx.Request) -> httpx.Response:
        """Answers the ref read, the parent commit, tree and commit creation, and the ref update or create."""
        path = request.url.path
        sent.append((request.method, path, json.loads(request.content) if request.content else None))
        if request.method == "GET" and path.endswith("/git/ref/heads/badges"):
            return httpx.Response(200, json={"object": {"sha": gh["ref"]}}) if gh["ref"] else httpx.Response(404, json={})
        if request.method == "GET":
            return httpx.Response(200, json={"tree": {"sha": "T1"}})
        if path.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": gh["tree"]})
        if path.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "C2"})
        if request.method == "PATCH" and gh["races"]:
            gh["races"] = int(gh["races"] or 0) - 1
            return httpx.Response(422, json={})
        return httpx.Response(200 if request.method == "PATCH" else 201, json={})

    real_client = httpx.AsyncClient
    with patch.object(httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(_handler), **kw)):
        async def _call() -> bool:
            """One commit of a single badge file."""
            return await commit_files_to_branch(owner="o", repo="r", branch="badges", files={"b/x.svg": "<svg/>"}, token="t", message="m")

        assert await _call()
        assert [s[:2] for s in sent] == [
            ("GET", "/repos/o/r/git/ref/heads/badges"), ("POST", "/repos/o/r/git/trees"),
            ("POST", "/repos/o/r/git/commits"), ("POST", "/repos/o/r/git/refs"),
        ], sent
        assert "base_tree" not in sent[1][2] and sent[2][2]["parents"] == [], sent
        assert sent[1][2]["tree"] == [{"path": "b/x.svg", "mode": "100644", "type": "blob", "content": "<svg/>"}], sent
        assert sent[3][2] == {"ref": "refs/heads/badges", "sha": "C2"}, sent

        sent.clear()
        gh.update(ref="C1", races=1)
        assert await _call()
        assert sent[1][1] == "/repos/o/r/git/commits/C1" and sent[2][2]["base_tree"] == "T1", sent
        assert sent[3][2]["parents"] == ["C1"] and [s[0] for s in sent].count("PATCH") == 2, sent

        gh.update(races=2)
        assert not await _call(), "two races in a row: gives up"

        sent.clear()
        gh.update(tree="T1")
        assert await _call() and sent[-1][1] == "/repos/o/r/git/trees", "an unchanged tree makes no commit"
    print("git_ops commit_files_to_branch self-check: all assertions passed")


async def _demo_drop_head_commit() -> None:
    """drop_head_commit on a real repository: the commit goes, the path returns to the parent's version (or goes
    when the parent has none), every other change stays staged; a HEAD whose parent is not the given one, or an id
    that is not one, changes nothing."""
    import os
    import shutil
    import tempfile

    sh = shutil.which("sh")
    if sh is None or shutil.which("git") is None:
        print("git_ops drop_head_commit self-check: skipped (no sh/git on PATH)")
        return
    shell = _demo_shell_provider(sh)
    removals: list[Any] = []

    class _Recording(shell):  # type: ignore[valid-type,misc]
        """Records who each `rm` runs as."""
        async def exec_in_sandbox(self, thread_id: str, command: str, **kwargs: Any) -> Any:
            """Runs command; notes the user of a removal."""
            if command.startswith("rm "):
                removals.append(kwargs.get("runs_as"))
            return await super().exec_in_sandbox(thread_id, command, **kwargs)
    with tempfile.TemporaryDirectory() as repo:
        provider = _Recording(repo)

        async def run(command: str) -> str:
            """Runs command in the test repository; asserts it succeeded; its trimmed stdout."""
            result = await provider.exec_in_sandbox("t", command, runs_as="platform")
            assert result.ok, (command, result.stderr)
            return result.stdout.strip()

        def write(path: str, text: str) -> None:
            """Writes text to path in the test repository, creating its directories."""
            os.makedirs(os.path.dirname(f"{repo}/{path}") or repo, exist_ok=True)
            with open(f"{repo}/{path}", "w", encoding="utf-8") as handle:
                handle.write(text)
        commit = "git -c user.name=t -c user.email=t@t commit -q"
        wf = ".github/workflows/ci.yml"
        await run("git init -q")
        write("a.json", "1\n")
        await run(f"git add -A && {commit} -m base")
        base = await head_commit(provider, "t")
        assert base
        write("a.json", "2\n")
        write(wf, "new\n")
        await run(f"git add -A && {commit} -m both")
        assert not await drop_head_commit(provider, "t", "f" * 40, wf), "HEAD's parent is another commit"
        assert not await drop_head_commit(provider, "t", "HEAD; rm -rf .", wf), "not a commit id"
        assert await head_commit(provider, "t") != base
        assert await drop_head_commit(provider, "t", base, wf)
        assert await head_commit(provider, "t") == base and not os.path.exists(f"{repo}/{wf}"), "new in the commit: removed"
        assert removals == ["agent"], "the platform never unlinks in the tree"
        assert await run("git diff --cached --name-only") == "a.json", "the rest stays staged"
        await run(f"{commit} -m routes")
        write(wf, "old\n")
        await run(f"git add -A && {commit} -m wf")
        mid = await head_commit(provider, "t")
        assert mid
        write(wf, "newer\n")
        await run(f"git add -A && {commit} -m change")
        assert await drop_head_commit(provider, "t", mid, wf)
        assert open(f"{repo}/{wf}", encoding="utf-8").read() == "old\n" and await run("git status --porcelain") == ""
    print("git_ops drop_head_commit self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
    asyncio.run(_demo_commit_files_to_branch())
    asyncio.run(_demo_push_token_refresh())
    asyncio.run(_demo_record_run_failure())
    asyncio.run(_demo_async())
    asyncio.run(_demo_set_aside())
    asyncio.run(_demo_drop_head_commit())
    asyncio.run(_demo_sync_from_origin())
