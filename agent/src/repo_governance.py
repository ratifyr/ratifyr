"""Who may change a repo's settings (design spec 2026-10-04, T6).

The agent never trusts a caller-supplied identity. The Next.js server forwards the signed-in user's
GitHub token, and this module asks GitHub itself who that is and what they may do on the repo.
- Any settings write needs push.
- A write that LOOSENS the repo's auth posture needs admin (repo_auth_settings.loosens decides).

Fail-closed: no `permissions` object, an unreachable GitHub, or a rejected token never allows a
write.

Offline self-check: `cd agent && uv run python -m src.repo_governance`.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import httpx
from fastapi import HTTPException

from . import config

_GITHUB_API = "https://api.github.com"


@dataclass(frozen=True)
class RepoPermissions:
    """A user's access to one repository as GitHub reports it: their login and whether they can push and
    administer."""
    login: str
    push: bool
    admin: bool


def _raise_for_sso_or_rate_limit(resp: httpx.Response, owner: str) -> None:
    """R124: raises the HTTPException for a GitHub answer that is an SSO or rate-limit refusal, not a
    missing permission. GitHub also answers 403 when the org's SAML SSO hasn't authorized this
    sign-in, and 403 or 429 on a rate limit. Neither means "no access", and saying so sends the user
    hunting for a permission they already have. Told apart by GitHub's documented headers, never by
    message text. Returns for any other answer."""
    sso = resp.headers.get("x-github-sso", "")
    if sso.startswith("required"):
        url = sso.partition("url=")[2].strip()
        raise HTTPException(status_code=403, detail=(
            f"{owner} requires SAML single sign-on: authorize SSO for this app on GitHub"
            + (f" ({url})" if url else "") + ", then try again"
        ))
    if resp.status_code == 429 or (
        resp.status_code == 403
        and (resp.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in resp.headers)
    ):
        raise HTTPException(status_code=429, detail="GitHub rate limit, try again in a few minutes")


async def fetch_repo_permissions(
    owner: str, repo: str, github_token: str, *, client: httpx.AsyncClient | None = None
) -> RepoPermissions:
    """GET /user (who) and GET /repos/{owner}/{repo} (what they may do), with the caller's own
    token. `client` is test-only dependency injection, same convention as
    sessions_api._fetch_default_branch."""
    if not github_token:
        raise HTTPException(status_code=401, detail="a GitHub sign-in is required to change repository settings")
    headers = {
        "Authorization": f"Bearer {github_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    async def both(c: httpx.AsyncClient) -> tuple[httpx.Response, httpx.Response]:
        """Fetches the user and the repository from the GitHub API concurrently."""
        return await asyncio.gather(
            c.get(f"{_GITHUB_API}/user", headers=headers),
            c.get(f"{_GITHUB_API}/repos/{owner}/{repo}", headers=headers),
        )

    try:
        if client is None:
            async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as c:
                user_resp, repo_resp = await both(c)
        else:
            user_resp, repo_resp = await both(client)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502, detail=f"could not reach GitHub to check your permissions on {owner}/{repo}: {exc}"
        ) from None
    for resp in (user_resp, repo_resp):
        _raise_for_sso_or_rate_limit(resp, owner)
    if user_resp.status_code == 401:
        raise HTTPException(status_code=401, detail="GitHub rejected your sign-in token -- sign in again")
    if repo_resp.status_code in (403, 404):
        raise HTTPException(status_code=403, detail="You do not have access to this repository")
    if user_resp.status_code != 200 or repo_resp.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"GitHub permission lookup failed ({user_resp.status_code}/{repo_resp.status_code})",
        )
    perms = repo_resp.json().get("permissions") or {}
    return RepoPermissions(
        login=str(user_resp.json().get("login") or ""),
        push=bool(perms.get("push")),
        admin=bool(perms.get("admin")),
    )


def require_write(perms: RepoPermissions, *, loosening: bool, what: str, admin_detail: str | None = None) -> None:
    """403 unless the caller may make this change. `what` names the setting in the message.
    `admin_detail` replaces the admin-needed message for an admin act that isn't a loosening (a
    posture decision, ruling R5); the check itself is the same."""
    if not perms.push:
        raise HTTPException(status_code=403, detail=f"Changing {what} requires write (push) access to this repository")
    if loosening and not perms.admin:
        raise HTTPException(
            status_code=403,
            detail=admin_detail or (
                f"Only a repository admin can loosen {what}: this change would let people reach "
                "routes without signing in that currently require it"
            ),
        )


def _demo() -> None:
    """`cd agent && uv run python -m src.repo_governance`."""

    def mock_client(
        *, user_status: int = 200, repo_status: int = 200, perms: dict | None = None, repo_headers: dict | None = None,
    ) -> httpx.AsyncClient:
        """An httpx client over a mock GitHub that answers /user and /repos/acme/app with the given statuses
        and permissions."""
        def handler(request: httpx.Request) -> httpx.Response:
            """The mock GitHub: checks the bearer token and answers the two endpoints."""
            assert request.headers.get("authorization") == "Bearer tok", dict(request.headers)
            if request.url.path == "/user":
                return httpx.Response(user_status, json={"login": "octocat"})
            assert request.url.path == "/repos/acme/app", request.url.path
            body: dict = {"name": "app"}
            if perms is not None:
                body["permissions"] = perms
            return httpx.Response(repo_status, json=body, headers=repo_headers)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def fetch(**kw: object) -> RepoPermissions:
        """fetch_repo_permissions against the mock GitHub configured by `kw`."""
        async with mock_client(**kw) as c:  # type: ignore[arg-type]
            return await fetch_repo_permissions("acme", "app", "tok", client=c)

    assert asyncio.run(fetch(perms={"admin": True, "push": True})) == RepoPermissions("octocat", True, True)
    writer = asyncio.run(fetch(perms={"admin": False, "push": True}))
    assert writer.push and not writer.admin, writer
    nothing = asyncio.run(fetch(perms=None))
    assert not nothing.push and not nothing.admin, "no permissions object = no rights (fail closed)"

    for kw, status in (
        ({"repo_status": 404}, 403),
        ({"repo_status": 403}, 403),
        ({"user_status": 401}, 401),
        ({"repo_status": 500}, 502),
    ):
        try:
            asyncio.run(fetch(**kw))
            raise AssertionError(f"{kw} must raise")
        except HTTPException as exc:
            assert exc.status_code == status, (kw, exc.status_code)
    try:
        asyncio.run(fetch_repo_permissions("acme", "app", ""))
        raise AssertionError("an empty token must raise")
    except HTTPException as exc:
        assert exc.status_code == 401, exc.status_code

    def raising_client() -> httpx.AsyncClient:
        """An httpx client whose every request fails with a connection error."""
        def handler(request: httpx.Request) -> httpx.Response:
            """Raises a connection error for any request."""
            raise httpx.ConnectError("down", request=request)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def fetch_down() -> RepoPermissions:
        """fetch_repo_permissions while GitHub is unreachable."""
        async with raising_client() as c:
            return await fetch_repo_permissions("acme", "app", "tok", client=c)

    try:
        asyncio.run(fetch_down())
        raise AssertionError("GitHub down must raise")
    except HTTPException as exc:
        assert exc.status_code == 502, exc.status_code

    require_write(RepoPermissions("a", True, False), loosening=False, what="x")
    require_write(RepoPermissions("a", True, True), loosening=True, what="x")
    for perms, loosening in ((RepoPermissions("a", False, False), False), (RepoPermissions("a", True, False), True)):
        try:
            require_write(perms, loosening=loosening, what="the setting")
            raise AssertionError((perms, loosening))
        except HTTPException as exc:
            assert exc.status_code == 403 and "the setting" in exc.detail, exc.detail
    # R5: a posture decision is an admin act that isn't a loosening -- its 403 says so.
    try:
        require_write(RepoPermissions("a", True, False), loosening=True, what="x", admin_detail="only admins decide")
        raise AssertionError("push-only must not pass an admin act")
    except HTTPException as exc:
        assert exc.status_code == 403 and exc.detail == "only admins decide", exc.detail
    # R124: GitHub also answers 403 for an org whose SAML SSO hasn't authorized this sign-in, and 403/429
    # on a rate limit. Neither means "no access", and each says what to do instead.
    sso_url = "https://github.com/orgs/acme/sso?authorization_request=abc"
    for kw, status, needle in (
        ({"repo_status": 403, "repo_headers": {"X-GitHub-SSO": f"required; url={sso_url}"}}, 403,
         f"authorize SSO for this app on GitHub ({sso_url})"),
        ({"repo_status": 403, "repo_headers": {"X-RateLimit-Remaining": "0"}}, 429, "GitHub rate limit, try again"),
        ({"repo_status": 403, "repo_headers": {"Retry-After": "60"}}, 429, "GitHub rate limit, try again"),
        ({"repo_status": 429}, 429, "GitHub rate limit, try again"),
        ({"repo_status": 403}, 403, "You do not have access to this repository"),
    ):
        try:
            asyncio.run(fetch(**kw))
            raise AssertionError(f"{kw} must raise")
        except HTTPException as exc:
            assert exc.status_code == status and needle in exc.detail, (kw, exc.status_code, exc.detail)
    print("repo_governance self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.repo_governance
    _demo()
