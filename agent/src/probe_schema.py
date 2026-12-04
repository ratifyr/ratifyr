"""Route-security prober wire schema (Auth Phase 3b.1, R2; ruling C1): the stdin document the host
sends /opt/aidw/probe/probe.py and the stdout document it prints back.

A dependency-free leaf: standard library only, no project import -- the schema plus small pure stdlib
helpers shared by host and prober (C8). The sandbox image takes it from this file (the Dockerfile's
`src` build context, like the hook helpers; pipeline_layout asserts it stays a leaf), so the host
(route_model re-exports it) and the prober, which runs as `python3 -I` from its own root-owned
directory, read one schema and apply one rule. There is no second copy to keep in step.

Every TypedDict is total: each key is always present, `None` where it has no value. The `*_FIELDS`
tuples name each document's keys in order; route_model's self-check pins them to the TypedDicts.
"""

from __future__ import annotations

from typing import TypedDict
from urllib.parse import urljoin, urlsplit

# A request's `kind`: one plain request, or an R7 account session flow started at its URL.
REQUEST_KINDS = ("probe", "session")
# R1: the header the prober's mint POSTs carry the mint secret in -- and nothing else does. fake_idp
# imports it; server.js holds the same literal (lowercased), and the IdP selftest pins the two equal.
MINT_HEADER = "X-AIDW-Mint-Secret"
# R1's mint variants. `None` in a request's `variant` sends no bearer token.
VARIANTS = (
    "valid", "wrong_aud", "aud_graph", "id_token", "app_only", "expired", "nbf_future", "unknown_key",
    "wrong_issuer", "other_tenant", "unknown_role",
)
# An answer's `error` when no HTTP answer was recorded: the per-request deadline passed, the request
# raised, its token's mint POST got no HTTP answer (the IdP is down) or a non-2xx one, its URL was not a
# given base or the IdP, or the budget ran out before it was sent.
ERRORS = ("timeout", "error", "mint_unanswered", "mint_refused", "off_host", "not_run")


class ProbeTunables(TypedDict):
    """Every tunable the prober uses (R15); it holds no tunable constant of its own."""

    time_budget_seconds: float
    concurrency: int
    request_timeout_seconds: float  # the per-request wall-clock deadline, body read included
    evidence_bytes: int


class ProbeRequest(TypedDict):
    """One entry of the host's request list. Requests run in list order; requests sharing a `phase`
    may run concurrently, and a phase starts only after the one before it has finished."""

    id: str  # unique within the list; each result names the request it answers
    phase: int
    kind: str  # one of REQUEST_KINDS
    method: str
    url: str  # absolute, built by the host; its origin is a given base or the IdP
    account: str | None  # a prober account name (a key of ProbeInput.accounts); None = anonymous
    variant: str | None  # one of VARIANTS: mint this account's token and send it as the bearer
    cookie: bool  # send the account's session cookie jar for this URL's origin
    headers: dict[str, str]  # extra request headers (the identity-header battery)


class ProbeInput(TypedDict):
    """The stdin document."""

    requests: list[ProbeRequest]
    mint_secret: str  # sent only on the prober's own mint POSTs; never echoed
    mint_url: str
    idp_url: str  # the IdP origin
    ca_bundle: str  # the CA bundle that verifies the IdP's TLS certificate
    bases: list[str]  # every app origin a request may target
    accounts: dict[str, str]  # prober account name -> its oid (the mint subject and sign-in choice)
    tunables: ProbeTunables


class ProbeAnswer(TypedDict):
    """One HTTP answer, recorded mechanically. It never holds a token, a cookie, or a Set-Cookie or
    Authorization value."""

    status: int | None  # None: no HTTP answer (see `error`)
    location: str | None
    content_type: str | None
    body_length: int | None  # Content-Length, else the bytes read
    truncated: bool  # the read stopped at the prober's hash cap
    digest: str | None  # SHA-256 hex of the bytes read
    json_body: bool  # the bytes read are untruncated and parse as a JSON object or array
    evidence: str  # the first `evidence_bytes` of the body, tokens masked; never feeds a verdict
    error: str | None  # one of ERRORS when no answer was recorded
    elapsed: float


class ProbeResult(ProbeAnswer):
    """One request's answer, plus the R3 slash re-probe's answer when that rule fired."""

    id: str
    retried: bool  # a 429/503 was retried once
    reprobe: ProbeAnswer | None


class FlowHop(TypedDict):
    """One request of an R7 session flow."""

    method: str
    url: str  # without its query or fragment
    status: int | None
    param_keys: list[str]  # the names (never the values) of the query or form parameters it sent
    cookie_set: bool  # the answer set a cookie
    error: str | None  # one of ERRORS


class ProbeOutput(TypedDict):
    """The stdout document. Exit 0 means it is complete; a timed-out run still prints one."""

    results: list[ProbeResult]
    elapsed: float
    timed_out: bool
    minted_count: int
    flows: dict[str, list[FlowHop]]  # account name -> its session flow's hops


TUNABLE_FIELDS = ("time_budget_seconds", "concurrency", "request_timeout_seconds", "evidence_bytes")
REQUEST_FIELDS = ("id", "phase", "kind", "method", "url", "account", "variant", "cookie", "headers")
INPUT_FIELDS = ("requests", "mint_secret", "mint_url", "idp_url", "ca_bundle", "bases", "accounts", "tunables")
ANSWER_FIELDS = (
    "status", "location", "content_type", "body_length", "truncated", "digest", "json_body", "evidence", "error",
    "elapsed",
)
RESULT_FIELDS = (*ANSWER_FIELDS, "id", "retried", "reprobe")
HOP_FIELDS = ("method", "url", "status", "param_keys", "cookie_set", "error")
OUTPUT_FIELDS = ("results", "elapsed", "timed_out", "minted_count", "flows")


def is_slash_redirect(url: str, location: str | None) -> bool:
    """R3's slash re-probe rule (mechanical, every subject): whether a 3xx's `Location`, resolved
    against the probed URL, is that URL's path with a trailing slash added or removed, on the same
    origin and with the same query."""
    if not location:
        return False
    try:
        probed, target = urlsplit(url), urlsplit(urljoin(url, location))
        same_origin = (probed.scheme.lower(), probed.hostname, probed.port) == (
            target.scheme.lower(), target.hostname, target.port)
    except ValueError:  # a malformed port or host
        return False
    a, b = probed.path, target.path
    return same_origin and target.query == probed.query and (a + "/" == b or b + "/" == a)
