"""Each person's own settings (My settings): their own Claude subscription token.

A person runs `claude setup-token` on their own computer and saves the token it prints here. It is
sealed in the secret store (secret_store.CLAUDE_USER_SCOPE, keyed by GitHub user id) and used only
while that person is the one acting on a Claude session: every provision and review action hands the
signed-in caller's own token to the session's sandbox (sessions_api._hand_claude_token, cli.env), so
the turns that follow run on their plan -- never on the plan of whoever acted before them, and never as
the organization's credential. Only the Claude Code CLI in the sandbox sees it
(CLAUDE_CODE_OAUTH_TOKEN, run-as-agent's cli mode). There is no live probe on save:
calling Anthropic's API with a subscription token outside Claude Code is what Anthropic's terms
forbid, so a bad token shows up on the session's first turn instead.

The frontend calls these with the shared secret and the signed-in user's GitHub id taken from the
session JWT (src/app/api/settings/personal/route.ts), never an id the browser sent.

The response is the page's view model: whether a token is saved and when, whether a session this
person opens would get a credential (the settings banner), and what the token does under the
organization's current coding agent.

Offline self-check: `cd agent && uv run python -m src.personal_settings`.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Request
from pydantic import BaseModel

from . import chat_model, org_settings, secret_store
from .sessions_api import SUBSCRIPTION_TOKEN_PREFIX, _check_shared_secret, no_credential_detail, org_session_ready

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/personal-settings", tags=["personal-settings"])

# A GitHub user id is digits; E2E mode's synthetic one is "e2e-user" (src/lib/e2e.ts).
GithubId = Annotated[str, Path(pattern=r"^[A-Za-z0-9-]{1,32}$")]
# A setup token is about 110 characters; anything far longer is not one and never reaches the store.
_MAX_TOKEN_CHARS = 512


class Notice(BaseModel):
    """One line the page shows beside the token, in a tone it maps to a notice role."""
    tone: Literal["info", "warning"]
    text: str


class PersonalSettingsResponse(BaseModel):
    """The My settings view model."""
    claude_token_configured: bool
    claude_token_saved_at: datetime | None
    # Whether a session this person opens now would get a coding-agent credential, and if not, why
    # and who fixes it (the settings banner shows readiness_detail).
    session_ready: bool
    readiness_detail: str | None
    # What the saved token does under the organization's current coding agent.
    notice: Notice | None


class ClaudeTokenPutRequest(BaseModel):
    """A token to save, and who saved it (from the session JWT)."""
    token: str
    updated_by: str | None = None


def _notice(provider: str, saved: bool, org_ready: bool) -> Notice | None:
    """What the token does now: used, waiting on the provider, or absent with the org key covering."""
    if provider != "claude":
        if saved:
            return Notice(tone="warning", text=(
                "This organization's coding agent is GitHub Copilot, so your token is not used. It applies "
                "once an admin switches the coding agent to Claude."
            ))
        return Notice(tone="info", text=(
            "This organization's coding agent is GitHub Copilot. A Claude token applies only once an admin "
            "switches it to Claude."
        ))
    if saved:
        return Notice(tone="info", text=(
            "Every session you open or act on runs on your own Claude plan from then on: its usage limits "
            "apply, and Anthropic's terms govern your account."
        ))
    if org_ready:
        return Notice(tone="info", text="Until you save a token, sessions you open use the organization's Anthropic API key.")
    return None


async def _response(github_id: str) -> PersonalSettingsResponse:
    """The view model for `github_id`, read fresh."""
    saved_at = await secret_store.saved_at(secret_store.CLAUDE_USER_SCOPE, github_id)
    provider = await chat_model.get_provider()
    personal = provider == "claude" and saved_at is not None
    org_ready = await org_session_ready(await org_settings.get_org_settings())
    ready = personal or org_ready
    return PersonalSettingsResponse(
        claude_token_configured=saved_at is not None,
        claude_token_saved_at=saved_at,
        session_ready=ready,
        readiness_detail=None if ready else no_credential_detail(provider),
        notice=_notice(provider, saved_at is not None, org_ready),
    )


def _checked_token(raw: str) -> str:
    """The token, trimmed, or a 422 when it cannot be a `claude setup-token` token."""
    token = raw.strip()
    if not token.startswith(SUBSCRIPTION_TOKEN_PREFIX) or len(token) > _MAX_TOKEN_CHARS or any(c.isspace() for c in token):
        raise HTTPException(status_code=422, detail=(
            f"That is not a Claude subscription token. Run `claude setup-token` and paste the token it prints "
            f"(it starts with {SUBSCRIPTION_TOKEN_PREFIX}). An Anthropic API key belongs in the organization's settings."
        ))
    return token


@router.get("/{github_id}", response_model=PersonalSettingsResponse)
async def get_personal_settings(request: Request, github_id: GithubId) -> PersonalSettingsResponse:
    """GET one person's settings view model."""
    _check_shared_secret(request)
    return await _response(github_id)


@router.put("/{github_id}/claude-token", response_model=PersonalSettingsResponse)
async def put_claude_token(request: Request, github_id: GithubId, body: ClaudeTokenPutRequest) -> PersonalSettingsResponse:
    """Save (or replace) one person's Claude subscription token."""
    _check_shared_secret(request)
    token = _checked_token(body.token)
    try:
        await secret_store.put(secret_store.CLAUDE_USER_SCOPE, github_id, token, set_by=body.updated_by)
    except secret_store.SecretStoreError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    logger.info("Claude subscription token saved for GitHub user %s", github_id)
    return await _response(github_id)


@router.delete("/{github_id}/claude-token", response_model=PersonalSettingsResponse)
async def delete_claude_token(request: Request, github_id: GithubId) -> PersonalSettingsResponse:
    """Remove one person's Claude subscription token; their next sessions use the organization's key."""
    _check_shared_secret(request)
    await secret_store.delete(secret_store.CLAUDE_USER_SCOPE, github_id)
    logger.info("Claude subscription token removed for GitHub user %s", github_id)
    return await _response(github_id)


def _demo() -> None:
    """`cd agent && uv run python -m src.personal_settings`: the endpoints over an in-memory store."""
    import os
    from unittest.mock import AsyncMock, patch

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    store: dict[tuple[str, str], str] = {}

    async def _put(scope: str, name: str, value: str, *, set_by: str | None) -> None:
        """Fake secret_store.put."""
        store[(scope, name)] = value

    async def _saved_at(scope: str, name: str) -> datetime | None:
        """Fake secret_store.saved_at: a fixed time for any stored row."""
        return datetime(2026, 12, 5, 12, 0) if (scope, name) in store else None

    async def _delete(scope: str, name: str) -> None:
        """Fake secret_store.delete."""
        store.pop((scope, name), None)

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    ok = {"x-aidw-secret": "demo-secret"}
    provider, org_ready = AsyncMock(return_value="claude"), AsyncMock(return_value=False)
    with patch.dict(os.environ, {"AIDW_AGENT_SHARED_SECRET": "demo-secret"}), \
            patch.object(secret_store, "put", _put), patch.object(secret_store, "saved_at", _saved_at), \
            patch.object(secret_store, "delete", _delete), patch.object(chat_model, "get_provider", provider), \
            patch.object(org_settings, "get_org_settings", AsyncMock(return_value=None)), \
            patch(f"{__name__}.org_session_ready", org_ready):
        # Nothing saved, no org key: not ready, and the detail says who fixes it.
        body = client.get("/personal-settings/42", headers=ok).json()
        assert body["claude_token_configured"] is False and body["session_ready"] is False, body
        assert "My settings" in body["readiness_detail"] and body["notice"] is None, body
        # Only the shared secret gets in; the id is a short plain token.
        assert client.get("/personal-settings/42").status_code == 401
        assert client.get("/personal-settings/" + "9" * 33, headers=ok).status_code == 422
        assert client.get("/personal-settings/a.b", headers=ok).status_code == 422
        # An API key or anything that is not a setup token is refused and never stored.
        for bad in ("sk-ant-api03-key", "sk-ant-oat01-a b", "sk-ant-oat01-" + "x" * _MAX_TOKEN_CHARS):
            response = client.put("/personal-settings/42/claude-token", headers=ok, json={"token": bad})
            assert response.status_code == 422 and bad not in response.text, response.text
        assert store == {}
        # A saved token makes this person ready, on their own plan; nobody else's view changes.
        response = client.put("/personal-settings/42/claude-token", headers=ok, json={"token": " sk-ant-oat01-t \n", "updated_by": "ada"})
        body = response.json()
        assert response.status_code == 200 and "sk-ant-oat01-t" not in response.text, response.text
        assert store == {(secret_store.CLAUDE_USER_SCOPE, "42"): "sk-ant-oat01-t"}
        assert body["claude_token_configured"] and body["session_ready"] and body["readiness_detail"] is None, body
        assert body["claude_token_saved_at"].startswith("2026-12-05") and "own Claude plan" in body["notice"]["text"]
        assert client.get("/personal-settings/43", headers=ok).json()["session_ready"] is False
        # Under Copilot the token is kept but unused, and readiness is the org's alone.
        provider.return_value = "copilot"
        body = client.get("/personal-settings/42", headers=ok).json()
        assert body["session_ready"] is False and body["notice"]["tone"] == "warning", body
        assert "Settings > Organization" in body["readiness_detail"], body
        # Removing it falls back to the org key, which the notice says.
        provider.return_value, org_ready.return_value = "claude", True
        body = client.delete("/personal-settings/42/claude-token", headers=ok).json()
        assert store == {} and body["session_ready"] and "organization's Anthropic API key" in body["notice"]["text"], body
        # A store without its key is a 503 naming the store's own fix, never a 500 or a blank save.
        with patch.object(secret_store, "put", AsyncMock(side_effect=secret_store.SecretStoreError("not configured"))):
            response = client.put("/personal-settings/42/claude-token", headers=ok, json={"token": "sk-ant-oat01-t"})
            assert response.status_code == 503 and response.json()["detail"] == "not configured", response.text
    print("personal_settings self-check: ok")


if __name__ == "__main__":  # pragma: no cover
    _demo()
