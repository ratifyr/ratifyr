"""Each user's GitHub token pair, kept and refreshed by the agent (public-release design D14, R2).

Sign-in is a GitHub App (or OAuth App) whose user tokens may expire after 8 hours. The frontend
forwards the signed-in user's pair -- access token, refresh token, expiries -- in the provision and
review bodies and after each refresh it does itself (POST /github-tokens); store() keeps the pair as
a row in the database secret store keyed by GitHub user id (secret_store.GITHUB_SCOPE). A run that
outlives the token -- long autonomous stages, headless runs -- gets a live one from access_token(),
which refreshes through GitHub's token endpoint with the App's client id/secret (AUTH_GITHUB_ID /
AUTH_GITHUB_SECRET in the agent's boot env) before expiry.

GitHub rotates the refresh token on every refresh, so the frontend's copy dies when the agent
refreshes (the user signs in again) and the agent's dies when the frontend refreshes -- which is why
the frontend forwards every pair it gets. A pair is only replaced by one that expires later, and a
per-user lock keeps two runs of one user from spending the same refresh token. Non-expiring tokens
(a classic OAuth App, the E2E/headless PAT) carry no refresh token and are never stored here.

Offline self-check: `cd agent && uv run python -m src.github_tokens`.
"""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any

import httpx

from . import config, secret_store

TOKEN_URL = "https://github.com/login/oauth/access_token"
# Refresh this long before expiry: enough for the push or API call about to use the token.
# Not an operator knob -- GitHub fixes the token life; this only has to cover one call.
_REFRESH_MARGIN_SECONDS = 300
_LOCKS: dict[str, asyncio.Lock] = {}


class GithubTokenError(Exception):
    """No live token for the user: nothing stored, or GitHub refused the refresh. Never carries a token."""


def _lock(github_id: str) -> asyncio.Lock:
    """The per-user lock that keeps two refreshes of one GitHub user's token from racing in this process."""
    # ponytail: per-process lock; two agent replicas could still race one refresh token (the agent runs one replica)
    return _LOCKS.setdefault(github_id, asyncio.Lock())


async def store(
    github_id: str, *, access_token: str, refresh_token: str, expires_at: int | None,
    refresh_token_expires_at: int | None = None, login: str | None = None,
) -> bool:
    """Keep this pair for the user unless the stored one expires later. False (nothing stored) for a
    pair without a refresh token or expiry: a non-expiring token needs no refresh."""
    if not (github_id and access_token and refresh_token and expires_at):
        return False
    async with _lock(github_id):
        current = await secret_store.get_json(secret_store.GITHUB_SCOPE, github_id)
        if current and int(current.get("expires_at") or 0) > int(expires_at):
            return True
        await _put(github_id, {
            "access_token": access_token, "refresh_token": refresh_token, "expires_at": int(expires_at),
            "refresh_token_expires_at": int(refresh_token_expires_at) if refresh_token_expires_at else None,
            "login": login,
        })
    return True


async def access_token(github_id: str, *, client: Any = None) -> str:
    """A live access token for the user: the stored one, refreshed first when it expires within
    _REFRESH_MARGIN_SECONDS. Raises GithubTokenError when nothing is stored or GitHub refuses."""
    async with _lock(github_id):
        row = await secret_store.get_json(secret_store.GITHUB_SCOPE, github_id)
        if not row:
            raise GithubTokenError(f"no stored GitHub tokens for user {github_id}; the user must sign in again")
        if int(row.get("expires_at") or 0) - time.time() > _REFRESH_MARGIN_SECONDS:
            return str(row["access_token"])
        data = await _refresh(str(row.get("refresh_token") or ""), client=client)
        now = int(time.time())
        row.update(
            access_token=data["access_token"],
            expires_at=now + int(data.get("expires_in") or 28800),
            refresh_token=data.get("refresh_token") or row.get("refresh_token"),
        )
        if data.get("refresh_token_expires_in"):
            row["refresh_token_expires_at"] = now + int(data["refresh_token_expires_in"])
        await _put(github_id, row)
        return str(row["access_token"])


async def _put(github_id: str, row: dict[str, Any]) -> None:
    """Stores the user's token row in the secret store under their GitHub id."""
    await secret_store.put_json(secret_store.GITHUB_SCOPE, github_id, row, set_by=row.get("login"))


async def _refresh(refresh_token: str, *, client: Any = None) -> dict[str, Any]:
    """Exchanges a refresh token for new GitHub tokens through the GitHub App. Raises GithubTokenError when
    the app credentials or refresh token are missing, GitHub is unreachable, or GitHub refuses the refresh."""
    client_id, client_secret = os.environ.get("AUTH_GITHUB_ID", ""), os.environ.get("AUTH_GITHUB_SECRET", "")
    if not (client_id and client_secret):
        raise GithubTokenError("the GitHub token expired and the agent cannot refresh it: set AUTH_GITHUB_ID and AUTH_GITHUB_SECRET in the agent's environment")
    if not refresh_token:
        raise GithubTokenError("the GitHub token expired and no refresh token is stored; the user must sign in again")
    form = {"client_id": client_id, "client_secret": client_secret, "grant_type": "refresh_token", "refresh_token": refresh_token}
    try:
        if client is None:
            async with httpx.AsyncClient(timeout=config.GIT_OPS_HTTP_TIMEOUT_SECONDS) as own:
                res = await own.post(TOKEN_URL, data=form, headers={"Accept": "application/json"})
        else:
            res = await client.post(TOKEN_URL, data=form, headers={"Accept": "application/json"})
        data = res.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise GithubTokenError(f"could not reach GitHub to refresh the token: {type(exc).__name__}") from None
    if not isinstance(data, dict) or not data.get("access_token"):
        # GitHub answers 200 with {"error": "bad_refresh_token", ...} for a spent or revoked token.
        reason = data.get("error") if isinstance(data, dict) else None
        raise GithubTokenError(f"GitHub refused the token refresh ({reason or f'HTTP {res.status_code}'}); the user must sign in again")
    return data


def _demo() -> None:
    """`cd agent && uv run python -m src.github_tokens`: an in-memory store, a fake GitHub."""
    from unittest.mock import patch

    rows: dict[str, dict[str, Any]] = {}

    async def get_json(scope: str, name: str) -> dict[str, Any] | None:
        """Stand-in for secret_store.get_json over the in-memory rows."""
        assert scope == secret_store.GITHUB_SCOPE
        return dict(rows[name]) if name in rows else None

    async def put_json(scope: str, name: str, value: dict[str, Any], *, set_by: str | None) -> None:
        """Stand-in for secret_store.put_json over the in-memory rows."""
        rows[name] = dict(value)

    class _Res:
        """Minimal httpx response stand-in."""
        def __init__(self, body: Any, status: int = 200) -> None:
            """A response with this JSON body and status."""
            self.body, self.status_code = body, status

        def json(self) -> Any:
            """The canned JSON body."""
            return self.body

    class _GitHub:
        """Fake GitHub token endpoint that records every POST and answers a fixed body."""
        def __init__(self, body: Any) -> None:
            """Answers `body` to every call; no calls yet."""
            self.body = body
            self.calls: list[tuple[str, dict[str, str]]] = []

        async def post(self, url: str, *, data: dict[str, str], headers: dict[str, str]) -> _Res:
            """Records the URL and form and returns the canned body."""
            self.calls.append((url, data))
            return _Res(self.body)

    now = int(time.time())
    env = {"AUTH_GITHUB_ID": "Iv1.app", "AUTH_GITHUB_SECRET": "app-secret"}
    with patch.object(secret_store, "get_json", get_json), patch.object(secret_store, "put_json", put_json), \
            patch.dict(os.environ, env):
        # A pair without a refresh token (classic OAuth App, PAT) is not stored.
        assert asyncio.run(store("1", access_token="gho_x", refresh_token="", expires_at=None)) is False and not rows
        assert asyncio.run(store("1", access_token="ghu_old", refresh_token="ghr_old", expires_at=now + 3600, login="octo"))
        # An older pair never replaces a newer one.
        asyncio.run(store("1", access_token="ghu_stale", refresh_token="ghr_stale", expires_at=now + 60))
        assert rows["1"]["access_token"] == "ghu_old", rows

        # Fresh token: returned as-is, GitHub not called.
        gh = _GitHub({"access_token": "never"})
        assert asyncio.run(access_token("1", client=gh)) == "ghu_old" and not gh.calls

        # Expired token -> refreshed with the App credentials; the rotated pair is stored.
        rows["1"]["expires_at"] = now - 10
        gh = _GitHub({"access_token": "ghu_new", "refresh_token": "ghr_new", "expires_in": 28800, "refresh_token_expires_in": 15897600})
        assert asyncio.run(access_token("1", client=gh)) == "ghu_new"
        url, form = gh.calls[0]
        assert url == TOKEN_URL and form == {"client_id": "Iv1.app", "client_secret": "app-secret",
                                             "grant_type": "refresh_token", "refresh_token": "ghr_old"}, form
        assert rows["1"]["refresh_token"] == "ghr_new" and rows["1"]["expires_at"] >= now + 28000, rows
        assert rows["1"]["refresh_token_expires_at"] >= now + 15897000, rows

        # Refresh refused (spent refresh token) -> a clear error, no token in it, the row untouched.
        rows["1"]["expires_at"] = now - 10
        before = dict(rows["1"])
        try:
            asyncio.run(access_token("1", client=_GitHub({"error": "bad_refresh_token", "error_description": "x"})))
            raise AssertionError("a refused refresh must raise")
        except GithubTokenError as exc:
            assert "bad_refresh_token" in str(exc) and "sign in again" in str(exc) and "ghr_" not in str(exc), exc
        assert rows["1"] == before, rows

        # Nothing stored for the user -> a clear error.
        try:
            asyncio.run(access_token("2", client=_GitHub({})))
            raise AssertionError("an unknown user must raise")
        except GithubTokenError as exc:
            assert "no stored GitHub tokens" in str(exc), exc

    # No App credentials in the agent's env -> says which variables to set.
    with patch.object(secret_store, "get_json", get_json), patch.object(secret_store, "put_json", put_json), \
            patch.dict(os.environ, {"AUTH_GITHUB_ID": "", "AUTH_GITHUB_SECRET": ""}):
        try:
            asyncio.run(access_token("1", client=_GitHub({"access_token": "x"})))
            raise AssertionError("missing App credentials must raise")
        except GithubTokenError as exc:
            assert "AUTH_GITHUB_ID" in str(exc), exc
    print("github_tokens self-check: ok")


if __name__ == "__main__":
    _demo()
