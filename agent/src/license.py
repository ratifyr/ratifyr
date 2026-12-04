"""The commercial license token: offline verification, no online check (design D6, R3).

A token is `<payload>.<signature>`, both base64url without padding. `payload` is JSON
{license_id, licensee, seats, issued, expires, kid}; `signature` is Ed25519 over the payload segment's
bytes, by the issuer key named `kid`. The public keyring ships in license_keys.json (a placeholder
today -- see its `_note`); the issuer CLI and its private key live in the ops repo.

R3, perpetual per version: `expires` is the last release date the token covers. A build released on or
before it stays licensed forever; a newer build runs in evaluation mode with "license covers versions
released before <date>". Perpetual tokens omit `expires`. RELEASE_DATE is set by the release process.

Self-check: `cd agent && uv run python -m src.license`.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import config

logger = logging.getLogger(__name__)

PRODUCT = "ratifyr"
COMPANY = "Bancroftway Systems"

# The date this build was released (YYYY-MM-DD). The release workflow stamps it; a development build
# keeps the date of its last release line. R3 compares it with a token's `expires`.
RELEASE_DATE = "2026-11-21"

# Evaluation = no commercial license token. Under LICENSE (BUSL-1.1) personal, non-profit and open
# source production use is free, so the banner names who must buy rather than forbidding deployment.
EVALUATION_BANNER = (
    "Evaluation mode — no commercial license installed. "
    "A for-profit needs one before deploying generated code; personal, non-profit and open source use is free."
)

# The free uses LICENSE's Additional Use Grant names, keyed as the AIDW_LICENSE_FREE_USE setting spells them.
FREE_USES = {
    "personal": "personal use by an individual",
    "non-profit": "a non-profit organization or government institution",
    "open-source": "an open source project",
}

_KEYRING_PATH = Path(__file__).with_name("license_keys.json")


def _b64decode(segment: str) -> bytes:
    """Decodes an unpadded base64url segment (the token's encoding)."""
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


@lru_cache(maxsize=1)
def _baked_keyring() -> dict[str, bytes]:
    """The public keys baked into the agent (license_keys.json), as {kid: raw Ed25519 public key bytes}."""
    keys = json.loads(_KEYRING_PATH.read_text(encoding="utf-8"))["keys"]
    return {kid: _b64decode(value) for kid, value in keys.items()}


def verify(token: str, *, keyring: dict[str, bytes] | None = None) -> dict[str, Any] | None:
    """The token's payload when its signature verifies under the keyring, else None. Never raises."""
    try:
        payload_b64, signature_b64 = token.strip().split(".")
        payload = json.loads(_b64decode(payload_b64))
        key = (keyring if keyring is not None else _baked_keyring())[payload["kid"]]
        Ed25519PublicKey.from_public_bytes(key).verify(_b64decode(signature_b64), payload_b64.encode("ascii"))
    except (ValueError, KeyError, TypeError, InvalidSignature, binascii.Error, UnicodeError):
        return None
    if not isinstance(payload, dict) or not payload.get("license_id") or not payload.get("licensee"):
        return None
    return payload


def status(token: str | None, *, free_use: str = "", release_date: str = RELEASE_DATE,
           keyring: dict[str, bytes] | None = None) -> dict[str, Any]:
    """The license status a view model, the report and the provenance record use. `mode` is "licensed"
    (a valid token), "free" (no valid token, but a declared FREE_USES basis in `free_use`) or
    "evaluation"; `banner` is the evaluation text (None otherwise); `footer` the licensed or free-use
    line (None in evaluation); `reason` says why a token or the declaration did not count."""
    result = _token_status(token, release_date=release_date, keyring=keyring)
    basis = (free_use or "").strip().lower()
    if result["mode"] == "licensed" or not basis:
        return result
    if basis not in FREE_USES:
        return {**result, "reason": f"the free-use setting {basis!r} is not one of {', '.join(FREE_USES)}"}
    token_problem = result["reason"] if token and token.strip() else None
    return {**result, "mode": "free", "free_use": basis, "banner": None, "reason": token_problem,
            "footer": f"Free use declared: {FREE_USES[basis]} (LICENSE, Additional Use Grant)"}


def _token_status(token: str | None, *, release_date: str, keyring: dict[str, bytes] | None) -> dict[str, Any]:
    """status() from the token alone: "licensed" or "evaluation" with the reason."""
    evaluation = {"mode": "evaluation", "license_id": None, "licensee": None, "seats": None, "free_use": None,
                  "banner": EVALUATION_BANNER, "footer": None, "reason": "no license is configured"}
    if not token or not token.strip():
        return evaluation
    payload = verify(token, keyring=keyring)
    if payload is None:
        return {**evaluation, "reason": "the license token could not be verified"}
    expires = payload.get("expires")
    if expires and date.fromisoformat(release_date) > date.fromisoformat(expires):
        return {**evaluation, "reason": f"license covers versions released before {expires}"}
    seats = payload.get("seats")
    return {"mode": "licensed", "license_id": str(payload["license_id"]), "licensee": str(payload["licensee"]),
            "seats": int(seats) if isinstance(seats, int) else None, "free_use": None, "banner": None,
            "footer": f"Licensed to {payload['licensee']}", "reason": None}


def current_status() -> dict[str, Any]:
    """status() of the deployment's own token and free-use declaration (config.LICENSE_ID and
    config.LICENSE_FREE_USE, read live)."""
    return status(str(config.LICENSE_ID or ""), free_use=str(config.LICENSE_FREE_USE or ""))


def _issue_for_tests(payload: dict[str, Any], private_key: Any) -> str:
    """Dev-only issuer for self-checks: the real issuer CLI lives in the ops repo with the private key."""
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()).decode().rstrip("=")
    signature = private_key.sign(payload_b64.encode("ascii"))
    return f"{payload_b64}.{base64.urlsafe_b64encode(signature).decode().rstrip('=')}"


def _demo() -> None:
    """Self-check with a throwaway key: licensed, perpetual, forged, unknown-kid and junk tokens, and a build
    released before or after the token's `expires`."""
    from unittest.mock import patch

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    issuer = Ed25519PrivateKey.generate()
    keyring = {"k1": issuer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)}
    base = {"license_id": "lic-0001", "licensee": "Acme Corp", "seats": 25, "issued": "2026-11-01", "kid": "k1"}

    # No token, a valid token, a perpetual token.
    assert status("")["mode"] == "evaluation" and status("")["banner"] == EVALUATION_BANNER
    good = status(_issue_for_tests({**base, "expires": "2027-11-01"}, issuer), keyring=keyring)
    assert good["mode"] == "licensed" and good["footer"] == "Licensed to Acme Corp" and good["seats"] == 25, good
    assert good["banner"] is None and good["license_id"] == "lic-0001"
    assert status(_issue_for_tests(base, issuer), keyring=keyring)["mode"] == "licensed", "no expires = perpetual"

    # A forged token: someone else's key, an edited payload, an unknown kid, junk.
    forger = Ed25519PrivateKey.generate()
    assert status(_issue_for_tests({**base, "expires": "2027-11-01"}, forger), keyring=keyring)["mode"] == "evaluation"
    payload_b64, signature_b64 = _issue_for_tests({**base, "seats": 25}, issuer).split(".")
    edited = base64.urlsafe_b64encode(json.dumps({**base, "seats": 9999}).encode()).decode().rstrip("=")
    forged = status(f"{edited}.{signature_b64}", keyring=keyring)
    assert forged["mode"] == "evaluation" and forged["reason"] == "the license token could not be verified", forged
    assert status(_issue_for_tests({**base, "kid": "nope"}, issuer), keyring=keyring)["mode"] == "evaluation"
    for junk in ("x", "a.b.c", "!!!.???", "e30.AAAA"):
        assert status(junk, keyring=keyring)["mode"] == "evaluation", junk

    # R3: an expired token keeps an OLD build licensed forever; a NEWER build is evaluation.
    token = _issue_for_tests({**base, "expires": "2026-12-31"}, issuer)
    assert status(token, release_date="2026-12-31", keyring=keyring)["mode"] == "licensed", "released on the date: covered"
    assert status(token, release_date="2026-06-01", keyring=keyring)["mode"] == "licensed"
    newer = status(token, release_date="2027-01-15", keyring=keyring)
    assert newer["mode"] == "evaluation" and newer["reason"] == "license covers versions released before 2026-12-31", newer

    # The baked keyring is the placeholder: no token verifies against it; the setting is read live.
    assert set(_baked_keyring()) == {"placeholder-2026-11"}
    with patch.object(config, "LICENSE_ID", token):
        assert current_status()["mode"] == "evaluation", "the test issuer is not in the baked keyring"
    with patch.object(config, "LICENSE_ID", ""):
        assert current_status()["reason"] == "no license is configured"

    # Free use: a declared basis replaces evaluation, a valid token wins, junk is ignored with a reason.
    free = status("", free_use=" Open-Source ")
    assert free["mode"] == "free" and free["free_use"] == "open-source" and free["banner"] is None, free
    assert free["footer"] == "Free use declared: an open source project (LICENSE, Additional Use Grant)" and free["reason"] is None
    assert status(_issue_for_tests(base, issuer), free_use="personal", keyring=keyring)["mode"] == "licensed"
    bad_token = status("junk", free_use="non-profit")
    assert bad_token["mode"] == "free" and bad_token["reason"] == "the license token could not be verified", bad_token
    unknown = status("", free_use="startup")
    assert unknown["mode"] == "evaluation" and "not one of personal, non-profit, open-source" in unknown["reason"], unknown
    with patch.object(config, "LICENSE_ID", ""), patch.object(config, "LICENSE_FREE_USE", "personal"):
        assert current_status()["mode"] == "free", "the free-use setting is read live"
    print("license self-check: ok")


if __name__ == "__main__":
    _demo()
