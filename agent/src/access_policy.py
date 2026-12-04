"""The generated app's sign-in posture (design spec 2026-10-04 §1, contract C3/C5): what the platform
does about the app's sign-in, from the repo's auth_mode setting, the server-held detection
(repo_auth_settings.detected_auth, config_inventory's DetectedAuth) and any repo-admin decision.
Pure: no I/O -- callers read the DB and pass the values in.

  enforce   the platform's Entra sign-in is required, built and checked -- also the default
            wherever a repo admin may decide (another provider, multi-tenant Entra, a sign-in the
            scan couldn't tell) and hasn't (user directive 2026-10-16, ruling P31)
  preserve  the app keeps its own sign-in; the platform neither changes nor checks it (a repo
            admin's opt-out, or auth_mode 'none' on an app that signs in)
  off       auth_mode 'none' and the app has no sign-in of its own
  blocked   never resolved any more (P31). Only a checkpoint seeded before 2026-10-16 can carry
            it; every reader still fails closed on it (graph.load_app_auth treats such a snapshot
            as none, R67).

Also next_detected_auth: what each scan stores as the repo's detection record (seq, R55; the
platform-scaffolded lock, R114) -- pure, so its rules are pinned here, in CI (G2-08) -- and
sign_in_evidence_files: the app's own sign-in files a preserve run keeps unchanged (every sign-in file
but one that only uses sign-in, R146, R159), the one list exit's tamper check and the fixers' freeze
both use (R133).

Self-check: `cd agent && uv run python -m src.access_policy`.
"""

from __future__ import annotations

from typing import Any

from . import repo_auth_settings
from .config_inventory import detected_fingerprint, platform_scaffolded_auth

POSTURES = ("enforce", "preserve", "off", "blocked")
POLICY_VERSION = "1"

MULTI_TENANT_WARN = ("multi-tenant Entra app (common/organizations): the platform enforces Entra sign-in pinned "
                     "to one tenant unless a repo admin keeps the app's own")

_KIND_LABELS = {
    "entra": "Microsoft Entra", "google": "Google", "generic-oidc": "OpenID Connect",
    "custom": "its own or a third-party provider",
}
_OPT_OUT = "a repo admin can choose to keep the app's own sign-in instead."
# For is_loosening_decision. blocked (a pre-P31 checkpoint's) ranks with enforce.
_STRICTNESS = {"off": 0, "preserve": 1, "enforce": 2, "blocked": 2}
# What makes two detections "the same answer" (detected_at only says when we looked). `signatures`
# is Task 2's complete, uncapped signature set when the record carries one (R117), and
# `evidence_files` its complete, uncapped protected set (R146, R159: every sign-in file but a read one
# whose signature hits are all usage): a scan that changes only
# that set -- a 21st file with a known signature -- must rewrite the stored record, or the new file is
# never frozen or compared. The fingerprint ignores files, so that rewrite keeps the seq and any
# decision. Absent on both sides, a field compares equal.
_DETECTION_FIELDS = ("status", "kind", "tenancy", "evidence", "evidence_files", "signatures")


def _posture(posture: str, reason: str, *, decidable: bool = False, locked_entra: bool = False,
             warn: str | None = None) -> dict[str, Any]:
    """A resolved posture record: the posture, its reason, whether an admin may decide it, the platform Entra
    lock, and any warning."""
    return {"posture": posture, "reason": reason, "decidable": decidable, "locked_entra": locked_entra, "warn": warn}


def decision_matches(decision: dict[str, Any], detected: dict[str, Any] | None) -> bool:
    """The decision was made for exactly this stored detection: the same identity (fingerprint,
    R26) AND the same write generation (seq, R55). The seq is what stops X -> Y -> X from reviving
    a decision made for the first X when the clear that should have followed X -> Y never ran.
    Detections without a seq (legacy hints) match decisions stored with None."""
    return (decision.get("detected_fingerprint") == detected_fingerprint(detected)
            and decision.get("detection_seq") == (detected or {}).get("seq"))


def resolve_posture(auth_mode: str, detected: dict[str, Any] | None, decision: dict[str, Any] | None) -> dict[str, Any]:
    """Spec §1's table, in order. A decision counts only where the table allows one (another
    provider, multi-tenant Entra, or unknown) and only while it was made for this exact detection
    (decision_matches: fingerprint and seq): it can never unlock a platform-scaffolded app or relax
    a no-sign-in / single-tenant Entra app. `decidable` is exactly "an admin decision applies here"
    (with or without one on record). With no matching decision those rows resolve enforce (user
    directive 2026-10-16, P31): nothing waits for an admin, and preserve is only ever an admin's
    explicit opt-out. Multi-tenant Entra included (R8): later tickets re-detect, and agent-written
    code switching the authority to `common` must never turn enforce into preserve on its own. Any
    auth_mode other than 'none' reads as required (fail closed). Under 'none', only a `detected`
    sign-in is described as the app's own; anything else (unknown, a failed scan) says the platform
    couldn't tell (G2-12)."""
    d = detected or {}
    status, kind = d.get("status"), d.get("kind")
    if auth_mode == "none":
        return _posture_without_auth(detected)
    if d.get("platform_scaffolded"):
        return _posture("enforce", "The platform set this app up with Entra sign-in, so it is always enforced.",
                        locked_entra=True)
    if status == "no_auth":
        return _posture("enforce", "No sign-in was found in the app, so the platform adds Entra sign-in and checks it.")
    multi_tenant = status == "detected" and kind == "entra" and d.get("tenancy") == "multi"
    if status == "detected" and kind == "entra" and not multi_tenant:
        return _posture("enforce", "The app signs in with single-tenant Microsoft Entra; the platform keeps that "
                                   "setup and checks it.")
    chosen = _admin_choice(detected, decision)
    if chosen is not None:
        return chosen
    if multi_tenant:
        return _posture("enforce", "The app signs in with multi-tenant Microsoft Entra, so by default the platform "
                                   f"enforces Entra sign-in pinned to one tenant and checks it; {_OPT_OUT}",
                        decidable=True, warn=MULTI_TENANT_WARN)
    if status == "detected" and kind in _KIND_LABELS:
        return _posture("enforce", f"The app signs in with {_KIND_LABELS[kind]}, so by default the platform adds "
                                   f"Entra sign-in and checks it; {_OPT_OUT}", decidable=True)
    return _posture("enforce", "The platform couldn't tell how this app signs users in, so it adds Entra sign-in "
                               f"and checks it by default; {_OPT_OUT}", decidable=True)


def _posture_without_auth(detected: dict[str, Any] | None) -> dict[str, Any]:
    """resolve_posture's rows for auth_mode 'none': off when the app has no sign-in of its own (or the
    platform scaffolded it), preserve when it has one or the platform couldn't tell (G2-12)."""
    d = detected or {}
    if detected is None or d.get("platform_scaffolded") or d.get("status") == "no_auth":
        return _posture("off", "Application authentication is set to none and the app has no sign-in of its own, "
                               "so the platform doesn't add or check sign-in.")
    if d.get("status") == "detected":
        return _posture("preserve", "Application authentication is set to none, but the app has its own sign-in; "
                                    "it is kept as is.")
    return _posture("preserve", "Application authentication is set to none; the platform couldn't tell whether "
                                "the app signs users in, so it leaves sign-in as is.")


def _admin_choice(detected: dict[str, Any] | None, decision: dict[str, Any] | None) -> dict[str, Any] | None:
    """The posture a repo admin chose, when the decision on record is enforce or preserve and was made
    for exactly this detection (decision_matches); None otherwise."""
    if not (isinstance(decision, dict) and decision.get("posture") in ("enforce", "preserve")
            and decision_matches(decision, detected)):
        return None
    verb = "enforce Entra sign-in" if decision["posture"] == "enforce" else "keep the app's own sign-in"
    return _posture(decision["posture"], f"A repo admin ({decision.get('decided_by')}) chose to {verb}.",
                    decidable=True)

def is_loosening_decision(current_posture: str, decided_posture: str) -> bool:
    """True when an admin decision relaxes what the platform does now (enforce -- the default with
    no decision, P31 -- to preserve): the history row's `loosening` flag. Every decision is an admin
    act anyway (ruling R5)."""
    return _STRICTNESS[decided_posture] < _STRICTNESS[current_posture]


def legacy_detected(auth_kind: str | None) -> dict[str, Any] | None:
    """A pre-Phase-1 checkpoint resumed with no server-held detection (contract C5): the approved
    tech-stack's old auth_kind is a hint for a real kind -- shown, and fingerprinted by a decision
    taken on it, but it never loosens what a legacy run does (G2-01: it comes from the agent-writable
    sidecar and the old substring detector; with no decision every hint resolves enforce, P31).
    "none"/missing is no hint -- the old scan also said "none" when its listing failed -- so the
    posture resolves enforce, like any unknown. `legacy_hint` marks the record: its evidence names
    no file (and its evidence_files is empty, R146), so sign_in_evidence_files returns [] for it
    (R133); detected_fingerprint ignores both keys."""
    if auth_kind not in _KIND_LABELS:
        return None
    return {
        "status": "detected", "kind": auth_kind, "tenancy": "single" if auth_kind == "entra" else None,
        "evidence": [{"file": "(earlier tech-stack approval)", "signature": f"auth_kind {auth_kind}"}],
        "evidence_files": [], "platform_scaffolded": False, "detected_at": "", "legacy_hint": True,
    }


def sign_in_evidence_files(app_auth: dict[str, Any] | None) -> list[str]:
    """The app's own sign-in files a preserve run keeps unchanged (R53, R106, R107, R133) -- the ONE
    owner of this list: graph's config_inventory.sign_in_changes input (Task 5, exit criterion 0) and
    fixer_guard's freeze (Task 10) both call it, so what exit compares and what the fixers may not
    touch can never differ. Under posture "preserve" with no repo admin's auth-change acknowledgment
    (app_auth.auth_change_ack, Task 11): the run detection's uncapped `evidence_files` (R146) --
    every file with a sign-in setup hit plus every #auth-listed file except a read one whose signature
    hits are all usage needles (R159; an unread one, or one listed only for the Entra authority or an
    Auth.js provider path, stays, so the read cap can't narrow it, R152), never just the 20-entry
    display evidence, which would leave a 21st sign-in file (or a real middleware pushed past the cap
    by dead decoy files) unfrozen and uncompared. A file that only USES sign-in (a guarded controller,
    a session read) is not in it: config_inventory.sign_in_changes' R151 check flags a removed
    signature line or an added bypass marker there instead. A record stored before that field existed falls back to its
    evidence paths. Detection
    already leaves out tests, mocks, the platform's scratch and its quarantine copies. Deduplicated and
    sorted, so every lap sees the same set. [] for any other posture, after an acknowledgment, and for
    a legacy hint (legacy_detected), which names no file. A legacy session resolved from a real stored
    detection is included: the tamper check covers every preserve run."""
    auth = app_auth or {}
    detected = auth.get("detected") or {}
    if auth.get("posture") != "preserve" or auth.get("auth_change_ack") or detected.get("legacy_hint"):
        return []
    files = detected.get("evidence_files")
    if not isinstance(files, list):  # stored before R146: the (capped) evidence's paths
        files = [e.get("file") for e in detected.get("evidence") or [] if isinstance(e, dict)]
    return sorted({f for f in files if isinstance(f, str) and f})


def build_app_auth(settings: dict[str, Any], detected: dict[str, Any] | None, decision: dict[str, Any] | None,
                   roles: list[dict[str, Any]], secrets_present: bool, policy_version: str) -> dict[str, Any]:
    """GraphState.app_auth (contract C5) -- the ONE builder: graph.load_app_auth (both seeding nodes,
    the Specification gate's re-seed, the Tech Stack gate) and the legacy resolution all call it.
    `settings` goes through repo_auth_settings.normalize here (R49), so no caller can hand the model
    or e2e's auth probe anonymous routes under any mode but 'anonymous_list'. `posture` is the
    table's answer (resolve_posture): never "blocked", since nothing waits for an admin any more
    (P31), so no run is held on its posture -- a LEGACY session (seeded before posture existed,
    policy_version "legacy") included, whose hint never loosens it (G2-01: the table's default is
    enforce). `decidable` says a repo admin may still opt out (Settings, the Tech Stack review).
    Never "off" while auth_mode isn't 'none', legacy checkpoints included (spec §1): the table
    already guarantees it, and the self-check pins it. `detected` and `decision` are carried as the
    run's snapshot (R29): a mid-run re-seed reuses them."""
    clean = repo_auth_settings.normalize(settings)
    mode = clean["auth_mode"]
    p = resolve_posture(mode, detected, decision)
    return {
        "auth_mode": mode,
        "anonymous_routes": clean["anonymous_routes"],
        "roles": list(roles or []),
        "secrets_present": bool(secrets_present),
        "detected": detected,
        "decision": decision,
        "posture": p["posture"],
        "posture_reason": p["reason"],
        "decidable": p["decidable"],
        "locked_entra": p["locked_entra"],
        "posture_warn": p["warn"],
        "policy_version": policy_version,
    }


def ack_needed(app_auth: dict[str, Any], ack: dict[str, Any] | None) -> bool:
    """The one-time post-rollout acknowledgment (spec §4/§12, R37) is owed: the posture that RUNS is
    enforce or preserve (an admin's decision acknowledges too), it isn't the platform's own locked
    Entra, and nobody acknowledged under this POLICY_VERSION. The Tech
    Stack gate, its verify hold and the Settings page all ask this one question."""
    return (
        app_auth.get("posture") in ("enforce", "preserve") and not app_auth.get("locked_entra")
        and (ack or {}).get("policy_version") != POLICY_VERSION
    )


def next_detected_auth(
    prior: dict[str, Any] | None, scanned: dict[str, Any], *, lock: bool
) -> dict[str, Any] | None:
    """What repo_auth_settings.detected_auth becomes after this scan, or None to keep the stored
    record. Pure; preflight_nodes.record_detected_auth writes the result.
    - A platform_scaffolded record is LOCKED: no later scan replaces it (spec §1: a platform-scaffolded
      repo is always Entra, whatever its code later looks like to the scanner). Phase 1 has no unlock.
    - `lock` (R28, R61: an approval on a repo with no source at all -- the caller has checked) writes
      that locked record only when NO detection was ever recorded for the repo (R114). Any record on
      file -- another branch's Clerk app, even an evidence-free unknown -- means the repo has a
      history the platform didn't create: the scan is stored instead, so an empty or docs-only
      branch can never overwrite an established detection or void the admin decision made for it.
    - Otherwise the scan -- unless it says exactly what the stored record says (no write, no history
      row). A scan never claims platform_scaffolded itself.
    Every record returned carries `seq` (R55): the prior's seq + 1 when the detection's identity
    (config_inventory.detected_fingerprint) changes -- the lock included -- else the prior's seq, so a
    moved file keeps the decision made for it. A decision stores the seq it was made for and
    decision_matches applies it only while the seq still matches, so X -> Y -> X can never revive
    it, even when the clear after X -> Y was lost."""
    if prior and prior.get("platform_scaffolded"):
        return None
    if lock and prior is None:
        nxt = platform_scaffolded_auth()
    elif prior is not None and all(prior.get(f) == scanned.get(f) for f in _DETECTION_FIELDS):
        return None
    else:
        nxt = {**scanned, "platform_scaffolded": False}
    seq = int((prior or {}).get("seq") or 0)
    same = prior is not None and detected_fingerprint(prior) == detected_fingerprint(nxt)
    return {**nxt, "seq": seq if same else seq + 1}


def _demo_stored_record_carries_seq():
    """Self-check fixtures: one detection per kind, the expected posture table under required and
    anonymous_list, the kinds that are off under none, and the det and shape helpers."""

    def det(status: str, kind: str = "none", tenancy: str | None = None, *,
            evidence: list[dict[str, str]] | None = None, seq: int | None = 7) -> dict[str, Any]:
        """A detection record fixture with the given status, kind, tenancy and evidence; a seq only when one is
        given."""
        # A stored record carries a seq, +1 only when its fingerprint changes (R55); a fresh scan
        # (seq=None) has none yet.
        d = {"status": status, "kind": kind, "tenancy": tenancy, "evidence": evidence or [],
             "platform_scaffolded": False, "detected_at": ""}
        return d if seq is None else {**d, "seq": seq}

    def shape(p: dict[str, Any]) -> tuple:
        """A posture reduced to what the table compares: posture, decidable, the Entra lock and whether it
        warns."""
        return p["posture"], p["decidable"], p["locked_entra"], p["warn"] is not None

    detections = {
        "missing": None, "scaffolded": platform_scaffolded_auth(), "no_auth": det("no_auth"),
        "entra-single": det("detected", "entra", "single"), "entra-multi": det("detected", "entra", "multi"),
        "google": det("detected", "google"), "oidc": det("detected", "generic-oidc"),
        "custom": det("detected", "custom"), "unknown": det("unknown"),
    }
    # required / anonymous_list with no (applicable) decision: (posture, decidable, locked_entra, warned).
    # P31 (user directive 2026-10-16): every row enforces; `decidable` marks where an admin may opt out.
    table = {
        "missing": ("enforce", True, False, False), "scaffolded": ("enforce", False, True, False),
        "no_auth": ("enforce", False, False, False), "entra-single": ("enforce", False, False, False),
        "entra-multi": ("enforce", True, False, True), "google": ("enforce", True, False, False),
        "oidc": ("enforce", True, False, False), "custom": ("enforce", True, False, False),
        "unknown": ("enforce", True, False, False),
    }
    off_under_none = {"missing", "scaffolded", "no_auth"}
    return detections, det, table, off_under_none, shape


def _demo_g2_under_auth_mode(detections, shape):
    """Self-check: reasons under auth_mode none, multi-tenant Entra, route handling per mode, legacy resumes,
    the Phase 1 done-when cases through the real detector, the rollout acknowledgment, and the sign-in files a
    preserve run freezes; returns a legacy hint and a request for the next check."""
    _demo_none_multi_tenant_routes(detections)
    legacy_req, hint_decision = _demo_legacy_resume(detections, shape)
    req, clerk, confirmed = _demo_done_when_and_ack(shape)
    hint = _demo_sign_in_evidence(req, clerk, confirmed, legacy_req, hint_decision)
    return hint, req


def _demo_none_multi_tenant_routes(detections):
    """G2-12 reasons under auth_mode none, R8 multi-tenant Entra enforced unless an admin opts out, R49
    routes dropped under other modes, and which decisions loosen a posture."""
    # G2-12: under auth_mode none, only a detected sign-in is described as the app's own.
    assert "couldn't tell" in resolve_posture("none", detections["unknown"], None)["reason"]
    assert "has its own sign-in" in resolve_posture("none", detections["custom"], None)["reason"]

    # R8: multi-tenant Entra stays enforced unless an admin opts out -- agent code that switches a
    # single-tenant app's authority to `common` on a later ticket can never turn enforce into preserve
    # by itself. P31: it runs (enforced, warned), never held.
    built = build_app_auth({"auth_mode": "anonymous_list", "anonymous_routes": ["/health"]}, detections["entra-multi"],
                           None, [{"value": "Admin", "display_name": "Admin", "description": ""}], True, POLICY_VERSION)
    assert set(built) == {"auth_mode", "anonymous_routes", "roles", "secrets_present", "detected", "decision",
                          "posture", "posture_reason", "decidable", "locked_entra", "posture_warn", "policy_version"}, built
    assert (built["posture"], built["decidable"], built["posture_warn"],
            built["anonymous_routes"], built["secrets_present"], built["policy_version"]) == (
        "enforce", True, MULTI_TENANT_WARN, ["/health"], True, "1"), built
    assert "by default" in built["posture_reason"] and "keep the app's own sign-in" in built["posture_reason"], built
    multi_ok = {"posture": "preserve", "decided_by": "ada",
                "detected_fingerprint": detected_fingerprint(detections["entra-multi"]), "detection_seq": 7}
    assert build_app_auth({"auth_mode": "required", "anonymous_routes": []}, detections["entra-multi"], multi_ok, [],
                          False, POLICY_VERSION)["posture"] == "preserve", "an admin's opt-out keeps the app's own"
    # R49: routes stored or passed under any other mode never reach the model or the auth probe.
    for mode in ("required", "none"):
        loose = build_app_auth({"auth_mode": mode, "anonymous_routes": ["/api/*"]}, detections["no_auth"], None, [], False,
                               POLICY_VERSION)
        assert loose["anonymous_routes"] == [], (mode, loose)

    assert is_loosening_decision("enforce", "preserve") and is_loosening_decision("blocked", "preserve")
    assert not is_loosening_decision("preserve", "preserve") and not is_loosening_decision("preserve", "enforce")
    assert not is_loosening_decision("blocked", "enforce") and not is_loosening_decision("enforce", "enforce")


def _demo_legacy_resume(detections, shape):
    """G2-01/P31: a legacy auth_kind is a display hint only -- with no decision it resolves enforce, an
    admin's opt-out on the hint applies to that hint, and real detection is a new one (R26). Returns
    (the legacy request, the decision taken on the hint)."""
    # Legacy resume: the old auth_kind is a hint for display and for a decision's fingerprint only.
    # With no decision a legacy run resolves like any run (P31): enforce, whatever the hint says and
    # whatever the pre-Phase-1 trigger was -- nothing holds, so nothing needs a legacy fallback. The
    # hint comes from the agent-writable sidecar and the old substring detector (a
    # `UserManagerService` class read as "custom"), so it can never loosen a run by itself (G2-01).
    assert legacy_detected("none") is None and legacy_detected(None) is None and legacy_detected("bogus") is None
    assert resolve_posture("required", legacy_detected("none"), None)["posture"] == "enforce"
    assert resolve_posture("required", legacy_detected("entra"), None)["posture"] == "enforce"
    assert shape(resolve_posture("required", legacy_detected("custom"), None)) == ("enforce", True, False, False)
    legacy_req = {"auth_mode": "required", "anonymous_routes": []}
    for hint in ("custom", "none", "entra"):
        legacy = build_app_auth(legacy_req, legacy_detected(hint), None, [], False, "legacy")
        assert (legacy["posture"], legacy["posture_warn"], legacy["policy_version"]) == ("enforce", None, "legacy"), (hint, legacy)
    hint_decision = {"posture": "preserve", "decided_by": "ada",
                     "detected_fingerprint": detected_fingerprint(legacy_detected("custom")), "detection_seq": None}
    assert build_app_auth(legacy_req, legacy_detected("custom"), hint_decision, [], False, "legacy")["posture"] == "preserve", (
        "an admin's opt-out applies to a legacy run too")
    assert resolve_posture("required", detections["custom"], hint_decision)["posture"] == "enforce", (
        "R26: a decision taken on a legacy hint is for that hint -- real detection is a new detection: enforced again")
    return legacy_req, hint_decision


def _demo_done_when_and_ack(shape):
    """Phase 1 done-when through the real detector (P31): a Clerk app enforced until an admin opts out, a
    changed or flipped-back detection voids the decision (R55), unknown and data-only imports enforce; and
    R37's one-time rollout acknowledgment. Returns (request, the Clerk detection, the admin decision)."""
    from .config_inventory import detect_auth

    # Phase 1 done-when, through the real detector -- as amended by P31.
    # 1. A Clerk brownfield app: enforced by default, never held; preserve once an admin opts out.
    #    (Stored as write 4: next_detected_auth stamps the seq.)
    clerk = {**detect_auth({"middleware.ts": "export default clerkMiddleware();", "app/layout.tsx": "<ClerkProvider>"},
                           complete=True, app_found=True), "seq": 4}
    assert shape(resolve_posture("required", clerk, None)) == ("enforce", True, False, False)
    confirmed = {"posture": "preserve", "decided_by": "ada", "detected_fingerprint": detected_fingerprint(clerk),
                 "detection_seq": clerk["seq"]}
    assert shape(resolve_posture("required", clerk, confirmed)) == ("preserve", True, False, False)
    req = {"auth_mode": "required", "anonymous_routes": []}
    assert build_app_auth(req, clerk, None, [], False, POLICY_VERSION)["posture"] == "enforce", "enforced until an admin opts out"
    assert build_app_auth(req, clerk, confirmed, [], False, POLICY_VERSION)["posture"] == "preserve", "admin-confirmed preserve"
    #    A later scan that finds something else falls back to enforce (the decision's fingerprint no longer matches).
    changed = {**detect_auth({"middleware.ts": "clerkMiddleware()", "Program.cs": "AddMicrosoftIdentityWebApi(c)"},
                             complete=True, app_found=True), "seq": 5}
    assert shape(resolve_posture("required", changed, confirmed)) == ("enforce", True, False, False)
    #    ...and when it flips back to Clerk (write 6), the old decision stays dead even if the clear
    #    after write 5 was lost: same fingerprint, stale seq (R55).
    flipped_back = {**clerk, "seq": 6}
    assert detected_fingerprint(flipped_back) == detected_fingerprint(clerk), "the fingerprint ignores seq"
    assert shape(resolve_posture("required", flipped_back, confirmed)) == ("enforce", True, False, False)
    assert build_app_auth(req, flipped_back, confirmed, [], False, POLICY_VERSION)["posture"] == "enforce"
    # 2. unknown (a failed or inconclusive scan) enforces by default, with an honest reason.
    unknown_p = resolve_posture("required", detect_auth({}, complete=False, app_found=True), None)
    assert shape(unknown_p) == ("enforce", True, False, False), unknown_p
    assert unknown_p["reason"].startswith("The platform couldn't tell how this app signs users in, so it adds Entra sign-in"), unknown_p
    # 3. A supabase-data-only import doesn't flip posture: still no sign-in -> enforce.
    supa = detect_auth({"package.json": '{"dependencies": {"@supabase/supabase-js": "^2"}}',
                        "lib/db.ts": "export const supabase = createClient(url, key); await supabase.from('t').select();"},
                       complete=True, app_found=True)
    assert shape(resolve_posture("required", supa, None)) == ("enforce", False, False, False)

    # R37: the one-time rollout acknowledgment is owed on a RUNNING enforce/preserve posture that
    # isn't the platform's lock, until someone acknowledges under this POLICY_VERSION.
    plain = build_app_auth(req, supa, None, [], False, POLICY_VERSION)
    assert ack_needed(plain, None) and not ack_needed(plain, {"policy_version": POLICY_VERSION})
    assert ack_needed(plain, {"policy_version": "0"}), "a new policy version asks again"
    assert ack_needed(build_app_auth(req, clerk, confirmed, [], False, POLICY_VERSION), None), "a confirmed preserve too"
    assert ack_needed(build_app_auth(req, clerk, None, [], False, POLICY_VERSION), None), (
        "P31: an undecided Clerk app runs enforce, so it owes the acknowledgment like any run")
    assert not ack_needed(build_app_auth(req, platform_scaffolded_auth(), None, [], False, POLICY_VERSION), None)
    assert not ack_needed(build_app_auth({"auth_mode": "none", "anonymous_routes": []}, supa, None, [], False, POLICY_VERSION), None)
    return req, clerk, confirmed


def _demo_sign_in_evidence(req, clerk, confirmed, legacy_req, hint_decision):
    """R133/R146/R159: the sign-in files a preserve run freezes -- setup files only, every file with a
    setup hit, rewritten when one more gains it, none once acknowledged or for a legacy hint. Returns the
    legacy hint."""
    from .config_inventory import detect_auth

    # R133: the app's own sign-in files a preserve run keeps unchanged. ONE owner: graph's
    # sign_in_changes input (Task 5, exit criterion 0) and fixer_guard's freeze (Task 10) both call it.
    preserved = build_app_auth(req, clerk, confirmed, [], False, POLICY_VERSION)
    assert sign_in_evidence_files(preserved) == ["app/layout.tsx", "middleware.ts"], preserved["detected"]
    # A record stored before evidence_files existed (R146) falls back to its evidence paths.
    pre_r146 = {k: v for k, v in clerk.items() if k != "evidence_files"}
    repeated = {**pre_r146, "evidence": [{"file": "middleware.ts", "signature": "clerkMiddleware"},
                                         {"file": "app/layout.tsx", "signature": "ClerkProvider"},
                                         {"file": "middleware.ts", "signature": "authMiddleware"}]}
    assert sign_in_evidence_files({**preserved, "detected": repeated}) == ["app/layout.tsx", "middleware.ts"], "unique, sorted"
    # R159: a file that only USES sign-in is not frozen or compared whole. 25 controllers carrying [Authorize] (a
    # usage signature; an admin decided preserve on the unknown) protect no file -- ordinary feature work
    # edits them, and R151 still flags a removed [Authorize] or an added [AllowAnonymous] in any of them.
    controllers = {f"Controllers/C{i:02}Controller.cs": "[Authorize] public class C : ControllerBase {}" for i in range(25)}
    guarded = detect_auth(controllers, complete=True, app_found=True)
    assert len(guarded["evidence"]) == 20 and sign_in_evidence_files({**preserved, "detected": guarded}) == [], guarded
    # R146: the protected set is every file with a setup hit, not the 20-entry display evidence. 25
    # files each registering AddJwtBearer (one signature) are 25 files, so deleting the registration
    # from the 21st is restored by the freeze and caught at exit.
    setups = {f"Auth/S{i:02}Setup.cs": "services.AddAuthentication().AddJwtBearer(o => {});" for i in range(25)}
    wide = detect_auth(setups, complete=True, app_found=True)
    wide_files = sign_in_evidence_files({**preserved, "detected": wide})
    assert len(wide["evidence"]) == 20 and len(wide_files) == 25 and wide_files == sorted(setups), wide_files
    # ...and a 26th that gains one changes neither the evidence nor the signatures, only evidence_files:
    # the stored record is rewritten (same fingerprint, same seq, so a decision on it stands), or the
    # new file would never be frozen or compared.
    wider = detect_auth({**setups, "Auth/S25Setup.cs": "services.AddAuthentication().AddJwtBearer(o => {});"},
                        complete=True, app_found=True)
    assert (wider["evidence"], wider["signatures"]) == (wide["evidence"], wide["signatures"]), wider
    assert len(sign_in_evidence_files({**preserved, "detected": wider})) == 26, wider["evidence_files"]
    assert next_detected_auth({**wide, "seq": 4}, wider, lock=False) == {**wider, "seq": 4}
    assert sign_in_evidence_files({**preserved, "posture": "enforce"}) == [] and sign_in_evidence_files(None) == []
    assert sign_in_evidence_files({**preserved, "auth_change_ack": {"acknowledged_by": "ada"}}) == [], (
        "an admin acknowledged a sign-in change: nothing to keep unchanged")
    assert sign_in_evidence_files({**preserved, "policy_version": "legacy"}) == ["app/layout.tsx", "middleware.ts"], (
        "a legacy session resolved from a real stored detection is checked like any preserve run")
    hint = legacy_detected("custom")
    hint_run = build_app_auth(legacy_req, hint, hint_decision, [], False, "legacy")  # an admin's opt-out on the hint
    assert hint["legacy_hint"] is True and hint["evidence_files"] == [] and hint_run["posture"] == "preserve", hint
    assert sign_in_evidence_files(hint_run) == [], "a legacy hint names no file"
    return hint


def _demo_next_detected_auth_what(hint, det, req):
    """Self-check of next_detected_auth: what each scan stores, how the seq moves, the platform-scaffolded lock,
    and that a decision made for an earlier identical detection is dead."""
    from .config_inventory import detect_auth
    assert detected_fingerprint(hint) == detected_fingerprint(
        {k: v for k, v in hint.items() if k not in ("legacy_hint", "evidence_files")}), (
        "the fingerprint ignores the hint flag and evidence_files, so a decision taken on a hint still matches it")

    # next_detected_auth: what each scan stores (T1). Every record carries a seq (R55): +1 whenever
    # the detection's identity (fingerprint) changes, the lock included; a same-identity refresh (a
    # moved file) rewrites the evidence and keeps it.
    clerk_scan = det("detected", "custom", evidence=[{"file": "middleware.ts", "signature": "clerkMiddleware"}], seq=None)
    moved_scan = {**clerk_scan, "evidence": [{"file": "src/middleware.ts", "signature": "clerkMiddleware"}]}
    entra_scan = det("detected", "entra", "single", seq=None)
    unknown_scan = detect_auth({}, complete=False, app_found=True)
    assert next_detected_auth(None, clerk_scan, lock=False) == {**clerk_scan, "seq": 1}
    assert next_detected_auth({**clerk_scan, "seq": 1}, {**clerk_scan, "detected_at": "later"}, lock=False) is None, (
        "same answer: no write")
    assert next_detected_auth({**clerk_scan, "seq": 1}, entra_scan, lock=False) == {**entra_scan, "seq": 2}
    assert next_detected_auth({**clerk_scan, "seq": 3}, moved_scan, lock=False) == {**moved_scan, "seq": 3}, (
        "a moved file is the same detection: fresh evidence, same seq")
    assert next_detected_auth({**entra_scan, "seq": 2}, unknown_scan, lock=False)["status"] == "unknown", (
        "a failed scan is recorded as unknown (enforced by default, P31), never kept as the old answer")
    assert next_detected_auth(None, {**clerk_scan, "platform_scaffolded": True}, lock=False)["platform_scaffolded"] is False, (
        "a scan never claims the platform-scaffolded lock")
    # The lock (R28, R61, R114): only on a repo with no detection EVER recorded.
    locked = next_detected_auth(None, det("no_auth", seq=None), lock=True)
    assert locked["platform_scaffolded"] and (locked["status"], locked["kind"], locked["tenancy"], locked["seq"]) == (
        "detected", "entra", "single", 1)
    assert next_detected_auth({**clerk_scan, "seq": 3}, clerk_scan, lock=True) is None, (
        "a lock never overwrites an established detection")
    assert next_detected_auth({**clerk_scan, "seq": 3}, unknown_scan, lock=True) == {**unknown_scan, "seq": 4}, (
        "R114: an empty branch of a repo with a detection on record stores the scan, not the lock")
    assert not next_detected_auth(det("unknown", seq=2), det("no_auth", seq=None), lock=True)["platform_scaffolded"], (
        "even an evidence-free record is a detection on record")
    assert next_detected_auth(locked, clerk_scan, lock=False) is None, "a platform-scaffolded record is never downgraded"
    assert next_detected_auth(locked, det("no_auth", seq=None), lock=True) is None
    # R55 end to end as the stored record moves (G2-08): a decision made for X at write 1 is dead
    # once the detection goes X -> Y -> X (write 3), even when nothing cleared it.
    first_x = next_detected_auth(None, clerk_scan, lock=False)
    for_x = {"posture": "preserve", "decided_by": "ada", "detected_fingerprint": detected_fingerprint(first_x),
             "detection_seq": first_x["seq"]}
    later_x = next_detected_auth(next_detected_auth(first_x, entra_scan, lock=False), clerk_scan, lock=False)
    assert (first_x["seq"], later_x["seq"]) == (1, 3) and detected_fingerprint(later_x) == detected_fingerprint(first_x)
    assert decision_matches(for_x, first_x) and not decision_matches(for_x, later_x)
    assert build_app_auth(req, first_x, for_x, [], False, POLICY_VERSION)["posture"] == "preserve"
    assert build_app_auth(req, later_x, for_x, [], False, POLICY_VERSION)["posture"] == "enforce", (
        "a decision made for an earlier X never applies to a later X: back to the default")

    print("access_policy self-check: ok")


def _demo_decisions(d):
    """(valid, stale, stale_seq, bogus) decisions for detection `d`: enforce/preserve made for it, one for
    another fingerprint, one at a later write generation (R55), and an unknown posture."""
    fp, seq = detected_fingerprint(d), (d or {}).get("seq")
    valid = [{"posture": p, "decided_by": "ada", "detected_fingerprint": fp, "detection_seq": seq}
             for p in ("enforce", "preserve")]
    stale = {"posture": "preserve", "decided_by": "ada", "detected_fingerprint": "0" * 16, "detection_seq": seq}
    # R55: the same identity at a later write generation (X -> Y -> X, the clear lost) is stale too.
    stale_seq = {"posture": "preserve", "decided_by": "ada", "detected_fingerprint": fp, "detection_seq": (seq or 0) + 1}
    bogus = {"posture": "off", "decided_by": "ada", "detected_fingerprint": fp, "detection_seq": seq}
    return valid, stale, stale_seq, bogus


def _demo_required_modes(name, d, table, shape, decisions) -> None:
    """Under required-like modes (an unknown one included) a detection resolves to its table row, and a
    decision applies exactly where the table allows one."""
    valid, stale, stale_seq, bogus = decisions
    for decision in (*valid, stale, stale_seq, bogus):
        assert decision_matches(decision, d) == (decision is not stale and decision is not stale_seq), (name, decision)
    for mode in ("required", "anonymous_list", "sideways"):  # an unknown mode reads as required
        for decision in (None, stale, stale_seq, bogus):
            assert shape(resolve_posture(mode, d, decision)) == table[name], (mode, name, decision)
        for decision in valid:
            got = resolve_posture(mode, d, decision)
            if table[name][1]:  # a decision applies exactly where the table allows one
                assert shape(got) == (decision["posture"], True, False, False) and "ada" in got["reason"], (mode, name, got)
            else:
                assert shape(got) == table[name], (mode, name, decision, got)


def _demo_built_matches(name, d, table, decision, valid) -> None:
    """build_app_auth runs what resolve_posture says for one decision, in every mode and policy version:
    never off under required, never blocked (P31), preserve only as an admin's opt-out or under none."""
    for mode in ("required", "anonymous_list", "none"):
        for version in (POLICY_VERSION, "legacy"):
            built = build_app_auth({"auth_mode": mode, "anonymous_routes": []}, d, decision, [], False, version)
            assert built["posture"] in POSTURES and built["posture_reason"], built
            assert built["posture"] != "off" or mode == "none", ("never off under required", name, version)
            p = resolve_posture(mode, d, decision)
            # P31: what runs is the table's answer -- never "blocked", a legacy session included
            # (nothing holds a run for an admin, so there is no legacy fallback either).
            assert (built["posture"], built["decidable"], built["posture_warn"]) == (
                p["posture"], p["decidable"], p["warn"]), (name, mode, version, built)
            # ...and preserve only ever runs as an admin's explicit opt-out, or under mode none.
            opted_out = decision in valid and decision["posture"] == "preserve" and table[name][1]
            assert built["posture"] != "preserve" or mode == "none" or opted_out, (name, mode, decision, built)
            assert built["decision"] is decision and built["detected"] is d, "R29: the run's snapshot rides along"


def _demo() -> None:
    """Self-check: every detection under every mode and decision resolves to the table's posture, a decision
    applies only where allowed, build_app_auth runs what resolve_posture says, then the later checks."""
    detections, det, table, off_under_none, shape = _demo_stored_record_carries_seq()
    for name, d in detections.items():
        decisions = _demo_decisions(d)
        _demo_required_modes(name, d, table, shape, decisions)
        valid, stale, stale_seq, bogus = decisions
        for decision in (None, stale, stale_seq, bogus, *valid):
            expected = "off" if name in off_under_none else "preserve"
            assert shape(resolve_posture("none", d, decision)) == (expected, False, False, False), (name, decision)
            _demo_built_matches(name, d, table, decision, valid)
    hint, req = _demo_g2_under_auth_mode(detections, shape)
    _demo_next_detected_auth_what(hint, det, req)

if __name__ == "__main__":  # pragma: no cover
    _demo()
