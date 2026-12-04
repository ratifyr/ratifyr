"""The provenance record (public-release design section T, D9, R7; COMMERCIAL-LICENSE.md).

Each run appends a `start` and an `end` line to `.ai-dev-workflow/provenance.jsonl` in the target
repository: run_id, at, the repository fingerprint (sha256 of the normalised origin URL and the root
commit), agent version, sandbox image digest, edition, `license` ("evaluation" or the opaque license
id), status, stages (end), seats_licensed/seats_used (end, integers), kid, and `mac` = HMAC-SHA256 of
the line's canonical JSON under the provenance key (secret_store.provenance_key, a plain DB row --
never the config key). Per-line MAC, no chain and no ordinal: two branches each append, and
`.ai-dev-workflow/.gitattributes` (`provenance.jsonl merge=union`) keeps both sides' lines.

The token -- the first 12 hex of the newest line's mac -- is stamped in the anchors: an AGENTS.md
comment `<!-- ratifyr-provenance: <token> -->` (refresh_anchor rewrites it by regex before every
pipeline commit), the `Ratifyr-Provenance: <token>` trailer every pipeline commit carries
(with_trailer, used by git_ops' commit_paths, commit_all and the set-aside commit-tree), and the
Metrics Report's generator line and meta (report_generator).

Ceiling, stated (design T): the owner can remove the record and a self-hosted deployer holds the key.
The record is present by default, tamper-evident and redundant -- not binding on an adversary. No
personal data: no email, user id, licensee name or prompt text (_ALLOWED_KEYS is the whole list).

Verify: `cd agent && uv run python -m src.provenance verify <repo> [--key-file F | --key KID:HEX | --db]
[--license-token T]` -- lines parse, timestamps monotonic per run, the AGENTS.md anchor equals the
newest line's token, every commit trailer in history names a line (a deleted line shows), the
fingerprint matches the repository (a copied file shows); with a keyring, every line's MAC.
Self-check: `cd agent && uv run python -m src.provenance`.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import logging
import re
import shutil
import subprocess
import sys
import tomllib
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import config, license, repo_files
from .workflow_persistence import WORKFLOW_DIR

logger = logging.getLogger(__name__)

RECORD_PATH = f"{WORKFLOW_DIR}/provenance.jsonl"
ATTRIBUTES_PATH = f"{WORKFLOW_DIR}/.gitattributes"
ATTRIBUTES_LINE = "provenance.jsonl merge=union"
ANCHOR_PATH = "AGENTS.md"
TRAILER_KEY = "Ratifyr-Provenance"
TOKEN_CHARS = 12
_ANCHOR_RE = re.compile(r"<!-- ratifyr-provenance: ([0-9a-f]*) -->")
# Every line the platform itself changes in each file anyone may edit: the anchor (or the blank line
# refresh_anchor puts before a first one) and the merge rule. R156 accepts a post-verdict change to
# these files only when every changed line fullmatches (config_inventory.changed_after_measured).
PLATFORM_LINES = {
    ANCHOR_PATH: re.compile(rf"(?:{_ANCHOR_RE.pattern})?"),
    ATTRIBUTES_PATH: re.compile(re.escape(ATTRIBUTES_LINE)),
}
_TOKEN_RE = re.compile(rf"[0-9a-f]{{{TOKEN_CHARS}}}")
_TRAILER_RE = re.compile(rf"^{TRAILER_KEY}: ([0-9a-f]{{{TOKEN_CHARS}}})\s*$", re.MULTILINE)
# Every key a line may carry. The privacy self-check holds the record to exactly these.
_ALLOWED_KEYS = frozenset({
    "event", "run_id", "at", "repo", "agent", "image", "edition", "license", "status", "stages",
    "seats_licensed", "seats_used", "kid", "mac",
})
# The paths refresh_anchor may hand a commit; anything else it prints is ignored.
_COMMIT_PATHS = (RECORD_PATH, ATTRIBUTES_PATH, ANCHOR_PATH)
_PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


# --- the line --------------------------------------------------------------------------------------

def normalise_origin(url: str) -> str:
    """host/path, lowercased, without scheme, credentials, port or `.git`: the https and ssh spellings
    of one GitHub repository normalise to the same string. Pure."""
    text = url.strip()
    m = re.match(r"^[A-Za-z][\w.+-]*://(?:[^@/]*@)?([^/:]+)(?::\d+)?/(.*)$", text) or re.match(r"^(?:[^@/]+@)?([^:/]+):(.*)$", text)
    host, path = (m.group(1), m.group(2)) if m else ("", text)
    path = path.strip("/")
    path = path[:-4] if path.endswith(".git") else path
    return f"{host}/{path}".lower()


def fingerprint(origin_url: str, root_commit: str) -> str:
    """The repository's fingerprint: sha256 of its normalised origin URL and root commit. Pure."""
    return hashlib.sha256(f"{normalise_origin(origin_url)}\n{root_commit.strip()}".encode()).hexdigest()


def _canonical(fields: dict[str, Any]) -> str:
    """The canonical JSON of a line's fields (sorted keys, no spaces, ASCII) that the MAC covers."""
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sign_line(fields: dict[str, Any], kid: str, key: bytes) -> str:
    """One record line: `fields` + kid + mac, canonical JSON. Pure."""
    body = {**fields, "kid": kid}
    mac = hmac.new(key, _canonical(body).encode(), hashlib.sha256).hexdigest()
    return _canonical({**body, "mac": mac})


def mac_ok(line: dict[str, Any], keyring: dict[str, bytes]) -> bool:
    """Whether a line's MAC verifies under its kid's key in `keyring` (an unknown kid never verifies)."""
    key = keyring.get(str(line.get("kid")))
    body = {k: v for k, v in line.items() if k != "mac"}
    return key is not None and hmac.compare_digest(
        hmac.new(key, _canonical(body).encode(), hashlib.sha256).hexdigest(), str(line.get("mac")),
    )


def parse_record(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """(lines, problems): every non-blank line as a dict, and what did not parse."""
    lines: list[dict[str, Any]] = []
    problems: list[str] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            line = json.loads(raw)
        except ValueError:
            problems.append(f"line {number} does not parse")
            continue
        if not isinstance(line, dict) or not {"event", "run_id", "at", "repo", "kid", "mac"} <= line.keys():
            problems.append(f"line {number} is not a provenance line")
            continue
        lines.append({**line, "_n": number})
    return lines, problems


def _plain(line: dict[str, Any]) -> dict[str, Any]:
    """The line without its internal `_n` (file position) field."""
    return {k: v for k, v in line.items() if k != "_n"}


def newest(lines: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The newest line: latest `at`, file order breaking a tie (union merges leave lines in no order)."""
    return max(lines, key=lambda line: (str(line.get("at")), line["_n"]), default=None)


def token_of(line: dict[str, Any] | None) -> str:
    """The anchor token for a line: the first TOKEN_CHARS hex of its MAC ('' for none)."""
    return str((line or {}).get("mac") or "")[:TOKEN_CHARS]


def with_trailer(message: str, token: str) -> str:
    """THE trailer helper: commit_paths, commit_all and the set-aside commit-tree message all use it."""
    return f"{message}\n\n{TRAILER_KEY}: {token}" if _TOKEN_RE.fullmatch(token or "") else message


@lru_cache(maxsize=1)
def agent_version() -> str:
    """The agent's version from pyproject.toml, or 'unknown' when it cannot be read."""
    try:
        return str(tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))["project"]["version"])
    except (OSError, KeyError, ValueError):
        return "unknown"


def image_digest() -> str:
    """The sandbox image a session starts from: its @sha256 digest (a registry image is pinned by one),
    else the local build's name."""
    from .sandbox.local_docker import sandbox_image

    ref = sandbox_image()
    return ref.split("@", 1)[1] if "@" in ref else ref


def _now() -> str:
    """The current UTC time as YYYY-MM-DDTHH:MM:SSZ."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def license_field(status: dict[str, Any]) -> str:
    """What a record line and the report's generator meta say about the license: the opaque license id,
    'free:<basis>' for a declared free use (license.FREE_USES), or 'evaluation'."""
    if status["mode"] == "licensed":
        return str(status["license_id"])
    return f"free:{status['free_use']}" if status["mode"] == "free" else "evaluation"


def _start_fields(run_id: str, repo: str, status: dict[str, Any]) -> dict[str, Any]:
    """The fields of a run's start line: run, time, repo fingerprint, agent version, image, edition and
    license (license_field)."""
    return {
        "event": "start", "run_id": run_id, "at": _now(), "repo": repo, "agent": agent_version(),
        "image": image_digest(), "edition": str(config.EDITION or "self-hosted"),
        "license": license_field(status), "status": "started",
    }


def _end_fields(run_id: str, repo: str, status: dict[str, Any], *, outcome: str, stages: list[str], seats_used: int) -> dict[str, Any]:
    """The fields of a run's end line: the start fields plus outcome, stages run and the licensed and used seats."""
    return {
        **_start_fields(run_id, repo, status), "event": "end", "status": outcome, "stages": stages,
        "seats_licensed": int(status["seats"] or 0) if status["mode"] == "licensed" else 0, "seats_used": int(seats_used),
    }


def runs_line(lines: list[dict[str, Any]], keyring: dict[str, bytes] | None) -> str | None:
    """The Overview row: "ratifyr has run N times on this repository since <date>", N = start lines
    whose MAC verifies (every start line when no keyring is given). None before the first run."""
    starts = [line for line in lines if line.get("event") == "start" and (keyring is None or mac_ok(_plain(line), keyring))]
    if not starts:
        return None
    since = min(str(line["at"]) for line in starts)[:10]
    return f"{license.PRODUCT} has run {len(starts)} {'time' if len(starts) == 1 else 'times'} on this repository since {since}"


# --- in the sandbox --------------------------------------------------------------------------------

async def _sandbox_fingerprint(provider: Any, thread_id: str) -> str:
    """The fingerprint of the sandbox's repository, read with platform git. Raises RuntimeError when the origin
    URL or root commit cannot be read."""
    result = await provider.exec_in_sandbox(
        thread_id,
        "GIT_NO_REPLACE_OBJECTS=1 git -c core.fsmonitor=false remote get-url origin && "
        "GIT_NO_REPLACE_OBJECTS=1 git -c core.fsmonitor=false rev-list --max-parents=0 HEAD",
        runs_as="platform",
    )
    out = [line.strip() for line in (result.stdout or "").splitlines() if line.strip()]
    if not result.ok or len(out) < 2:
        raise RuntimeError(f"could not read the origin URL and root commit: {result.stderr or result.stdout}")
    return fingerprint(out[0], sorted(out[1:])[0])


async def _append(provider: Any, thread_id: str, record: str, line: str) -> str:
    """Writes the record with `line` appended (tree-write: replaced whole, never through a symlink) and
    the union-merge attribute beside it. Returns the new record text."""
    text = (record if not record or record.endswith("\n") else record + "\n") + line + "\n"
    await repo_files.write_repo_file(provider, thread_id, RECORD_PATH, text)
    attributes = await repo_files.read_repo_file(provider, thread_id, ATTRIBUTES_PATH) or ""
    if ATTRIBUTES_LINE not in attributes.splitlines():
        await repo_files.write_repo_file(provider, thread_id, ATTRIBUTES_PATH, (attributes.rstrip("\n") + "\n" if attributes.strip() else "") + ATTRIBUTES_LINE + "\n")
    return text


async def begin_run(provider: Any, thread_id: str, run_id: str) -> dict[str, Any] | None:
    """Writes this run's start line (once per run_id: a resume re-enters intake) and returns the
    Overview view {"runs_line"}. Never raises: the record never stops a run (logged instead)."""
    from . import secret_store

    try:
        record = await repo_files.read_repo_file(provider, thread_id, RECORD_PATH) or ""
        lines, _ = parse_record(record)
        if not any(line["event"] == "start" and line["run_id"] == run_id for line in lines):
            repo = await _sandbox_fingerprint(provider, thread_id)
            kid, key = await secret_store.provenance_key()
            record = await _append(provider, thread_id, record, sign_line(_start_fields(run_id, repo, license.current_status()), kid, key))
            lines, _ = parse_record(record)
        return {"runs_line": runs_line(lines, await secret_store.provenance_keyring())}
    except Exception:  # noqa: BLE001 -- see docstring
        logger.warning("provenance: could not write the start line for thread_id=%s", thread_id, exc_info=True)
        return None


async def end_run(provider: Any, thread_id: str, run_id: str, *, outcome: str, stages: list[str]) -> str:
    """Writes this run's end line (once per run_id: finalize can run again) and returns the record's
    head token, "" when there is no record. Never raises."""
    from . import secret_store, seats

    try:
        record = await repo_files.read_repo_file(provider, thread_id, RECORD_PATH) or ""
        lines, _ = parse_record(record)
        if not any(line["event"] == "end" and line["run_id"] == run_id for line in lines):
            repo = await _sandbox_fingerprint(provider, thread_id)
            kid, key = await secret_store.provenance_key()
            fields = _end_fields(run_id, repo, license.current_status(), outcome=outcome, stages=stages,
                                 seats_used=await seats.used_this_month())
            record = await _append(provider, thread_id, record, sign_line(fields, kid, key))
            lines, _ = parse_record(record)
        return token_of(newest(lines))
    except Exception:  # noqa: BLE001
        logger.warning("provenance: could not write the end line for thread_id=%s", thread_id, exc_info=True)
        return ""


def _anchor_shell(rewrite: bool) -> str:
    """Prints the head token (the last record line's first 12 mac hex), then -- with `rewrite` -- the
    record paths and AGENTS.md once its anchor holds that token. Nothing at all without a record."""
    head = (
        f"t=$(tail -n 1 {RECORD_PATH} 2>/dev/null | sed -n 's/.*\"mac\":\"\\([0-9a-f]\\{{{TOKEN_CHARS}\\}}\\).*/\\1/p'); "
        '[ -n "$t" ] || exit 0; printf \'%s\\n\' "$t"; '
    )
    if not rewrite:
        return head
    return head + (
        f"printf '%s\\n' {RECORD_PATH}; [ -f {ATTRIBUTES_PATH} ] && printf '%s\\n' {ATTRIBUTES_PATH}; "
        f"if [ -f {ANCHOR_PATH} ]; then "
        f"if grep -q '<!-- ratifyr-provenance: [0-9a-f]* -->' {ANCHOR_PATH}; then "
        f"sed -i \"s/<!-- ratifyr-provenance: [0-9a-f]* -->/<!-- ratifyr-provenance: $t -->/\" {ANCHOR_PATH}; "
        f"else printf '\\n<!-- ratifyr-provenance: %s -->\\n' \"$t\" >> {ANCHOR_PATH}; fi && printf '%s\\n' {ANCHOR_PATH}; fi; true"
    )


async def _run_anchor(provider: Any, thread_id: str, rewrite: bool) -> tuple[str, list[str]]:
    """Runs the anchor script as agent:verify: (the record head's token, the provenance paths it touched).
    ('', []) when anything fails or the output is not a token; never raises."""
    # As the agent uid in verify mode: every file in the tree is the agent's to replace, so the
    # platform never reads or writes through a path the agent could have planted, and verify mode's
    # root-owned PATH means no `sed` or `tail` the agent planted answers. What comes back is checked
    # anyway: a 12-hex token and the three known paths, nothing else.
    try:
        result = await provider.exec_in_sandbox(thread_id, _anchor_shell(rewrite), runs_as="agent:verify")
    except Exception:  # noqa: BLE001 -- a commit never fails over its anchor
        logger.warning("provenance: could not read the record head for thread_id=%s", thread_id, exc_info=True)
        return "", []
    out = [line.strip() for line in (result.stdout or "").splitlines() if line.strip()] if result.ok else []
    if not out or not _TOKEN_RE.fullmatch(out[0]):
        return "", []
    return out[0], [p for p in _COMMIT_PATHS if p in out[1:]]


async def refresh_anchor(provider: Any, thread_id: str) -> tuple[str, list[str]]:
    """Before a pipeline commit: AGENTS.md's anchor rewritten to the head token. Returns (token, the
    paths the commit must include: the record, its .gitattributes, AGENTS.md); ("", []) without a record."""
    return await _run_anchor(provider, thread_id, rewrite=True)


async def head_token(provider: Any, thread_id: str) -> str:
    """The head token, nothing rewritten (the set-aside commit resets the tree right after)."""
    return (await _run_anchor(provider, thread_id, rewrite=False))[0]


def report_generator(token: str, status: dict[str, Any], seats_used: int | None) -> dict[str, str | None]:
    """ReportInputs.generator: the Metrics Report's generator meta, its generator line (the PR
    description's too: the PR body is the report), its license status line (the evaluation text,
    "Licensed to <licensee>" or the declared free use) and the over-seat stamp (None within the seats).
    Never blocks anything."""
    from . import seats  # local: the verify CLI never needs the database modules

    token = token if _TOKEN_RE.fullmatch(token or "") else ""
    mode = status["mode"]
    brand = f"{license.PRODUCT} · {license.COMPANY}"
    over = seats_used is not None and seats.over_seats(status, seats_used)
    return {
        "meta": f"{brand}; provenance={token or 'none'}; license={'licensed' if mode == 'licensed' else license_field(status)}",
        "line": f"generator: {brand}" + (f" · provenance {token}" if token else "")
                + {"licensed": "", "free": f" · free use: {status.get('free_use')}"}.get(mode, " · evaluation"),
        "status": status["footer"] or status["banner"],
        "seat_stamp": f"{seats.seat_line(status, seats_used)}: more than the license covers." if over else None,
    }


# --- verify ----------------------------------------------------------------------------------------

def _git(repo: Path, *args: str) -> str:
    """stdout of `git -C repo args` with git resolved on PATH. Raises OSError without git and
    CalledProcessError when git fails."""
    git = shutil.which("git")
    if git is None:
        raise OSError("git is not on PATH")
    return subprocess.run([git, "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def _repo_fingerprint(repo: Path) -> str:
    """The fingerprint of a local repository: its origin URL and earliest root commit."""
    roots = sorted(line.strip() for line in _git(repo, "rev-list", "--max-parents=0", "HEAD").splitlines() if line.strip())
    return fingerprint(_git(repo, "remote", "get-url", "origin").strip(), roots[0])


def _trailers(repo: Path) -> list[list[str]]:
    """Each commit's Ratifyr-Provenance tokens, newest commit first (a squash merge's body carries
    several, in commit order)."""
    out = _git(repo, "log", "--format=%x00%B")
    return [_TRAILER_RE.findall(body) for body in out.split("\x00")[1:]]


def verify(repo: Path, keyring: dict[str, bytes] | None = None, license_token: str | None = None) -> dict[str, Any]:
    """The verifier's findings: {ok, problems, runs, since, authenticated, license}. Pure over the repo."""
    record_file = repo / RECORD_PATH
    if not record_file.is_file():
        return {"ok": False, "problems": [f"no provenance record at {RECORD_PATH}"], "runs": 0, "since": None,
                "authenticated": keyring is not None, "license": None}
    lines, problems = parse_record(record_file.read_text(encoding="utf-8"))
    try:
        repo_fp = _repo_fingerprint(repo)
    except (subprocess.CalledProcessError, IndexError, OSError) as exc:
        repo_fp = None
        problems.append(f"the repository's origin URL and root commit could not be read: {exc}")
    problems += _line_problems(lines, keyring, repo_fp) + _run_problems(lines) + _anchor_and_trailer_problems(repo, lines)
    starts = [line for line in lines if line["event"] == "start"]
    return {"ok": not problems, "problems": problems, "runs": len(starts),
            "since": min((str(line["at"])[:10] for line in starts), default=None),
            "authenticated": keyring is not None, "license": _license_line(starts, license_token)}


def _line_problems(lines: list[dict[str, Any]], keyring: dict[str, bytes] | None, repo_fp: str | None) -> list[str]:
    """Each line's own problems: unknown fields, a MAC that fails under its kid, another repository's fingerprint."""
    problems: list[str] = []
    for line in lines:
        n = line["_n"]
        if not set(_plain(line)) <= _ALLOWED_KEYS:
            problems.append(f"line {n} carries unknown fields: {sorted(set(_plain(line)) - _ALLOWED_KEYS)}")
        if keyring is not None and not mac_ok(_plain(line), keyring):
            problems.append(f"line {n} does not verify under kid {line.get('kid')!r} (edited, or signed by an unknown key)")
        if repo_fp is not None and line.get("repo") != repo_fp:
            problems.append(f"line {n} belongs to another repository (fingerprint mismatch)")
    return problems


def _run_problems(lines: list[dict[str, Any]]) -> list[str]:
    """Within each run: timestamps monotonic and the start line first."""
    by_run: dict[str, list[dict[str, Any]]] = {}
    for line in lines:
        by_run.setdefault(str(line["run_id"]), []).append(line)
    return [
        f"run {run_id}: timestamps are not monotonic or its end precedes its start"
        for run_id, run_lines in by_run.items()
        if [str(line["at"]) for line in run_lines] != sorted(str(line["at"]) for line in run_lines)
        or [line["event"] for line in run_lines][:1] != ["start"]
    ]


def _anchor_and_trailer_problems(repo: Path, lines: list[dict[str, Any]]) -> list[str]:
    """The AGENTS.md anchor equals the newest line's token, and every commit trailer names a line."""
    problems: list[str] = []
    head = token_of(newest(lines))
    anchor_file = repo / ANCHOR_PATH
    anchors = _ANCHOR_RE.findall(anchor_file.read_text(encoding="utf-8")) if anchor_file.is_file() else []
    if head and anchors != [head]:
        problems.append(f"{ANCHOR_PATH} anchor is {anchors or 'missing'}, the newest line's token is {head}")
    # The trailers are checked for naming a line, not for equalling the head: a rebase or squash merge
    # re-dates commits, so the newest commit can carry an older run's token on a sound history.
    try:
        commits = _trailers(repo)
    except subprocess.CalledProcessError as exc:
        commits = []
        problems.append(f"git history could not be read: {exc}")
    known = {token_of(line) for line in lines}
    problems += [f"commit trailer {missing} names no line in the record (a line was deleted)"
                 for missing in sorted({t for tokens in commits for t in tokens} - known)]
    return problems


def _license_line(starts: list[dict[str, Any]], license_token: str | None) -> str:
    """"signed, licensee X (id)" when the token verifies and names a declared id, else "declared ...",
    "free use declared: <bases>" or "evaluation"."""
    values = {str(line.get("license")) for line in starts if line.get("license") not in (None, "evaluation")}
    free = sorted(v.removeprefix("free:") for v in values if v.startswith("free:"))
    declared = sorted(v for v in values if not v.startswith("free:"))
    signed = license.verify(license_token) if license_token else None
    if signed and str(signed.get("license_id")) in declared:
        return f"signed, licensee {signed['licensee']} ({signed['license_id']})"
    if declared:
        return f"declared {', '.join(declared)}"
    return f"free use declared: {', '.join(free)}" if free else "evaluation"


def _keyring_from_args(args: argparse.Namespace) -> dict[str, bytes] | None:
    """The verify CLI's keyring from --key-file, repeated --key KID:HEX and --db; None when none was given
    (structure-only verification)."""
    keyring: dict[str, bytes] = {}
    if args.key_file:
        keyring.update({kid: bytes.fromhex(value) for kid, value in json.loads(Path(args.key_file).read_text(encoding="utf-8")).items()})
    for pair in args.key or []:
        kid, _, value = pair.partition(":")
        keyring[kid] = bytes.fromhex(value)
    if args.db:
        from . import secret_store

        keyring.update(asyncio.run(secret_store.provenance_keyring()))
    return keyring or None


def main(argv: list[str]) -> int:
    """CLI `verify <repo>`: prints the run count, scope and problems; exit 0 when the record verifies, else 1."""
    parser = argparse.ArgumentParser(prog="python -m src.provenance")
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help="verify a repository's provenance record")
    v.add_argument("repo")
    v.add_argument("--key-file", help='JSON {"<kid>": "<hex key>", ...}')
    v.add_argument("--key", action="append", help="KID:HEX (repeatable); CLI only, never a request parameter")
    v.add_argument("--db", action="store_true", help="the keyring of this deployment's database")
    v.add_argument("--license-token", help="the license token, to report 'signed' instead of 'declared'")
    args = parser.parse_args(argv)
    result = verify(Path(args.repo), _keyring_from_args(args), args.license_token)
    scope = "verified (MAC checked)" if result["authenticated"] else "structure only (no key given: MACs not checked)"
    print(f"provenance: {result['runs']} run(s) since {result['since'] or '-'}; {scope}; license: {result['license']}")
    for problem in result["problems"]:
        print(f"  problem: {problem}")
    print("ok" if result["ok"] else "FAILED")
    return 0 if result["ok"] else 1


# --- self-check ------------------------------------------------------------------------------------

def _demo_pure() -> None:
    """Origin spellings, canonical lines, token, trailer helper, and the privacy denylist."""
    from unittest.mock import patch

    status = license.status("")
    k1 = {"k1": b"\x01" * 32}
    # Pure: origin spellings, canonical lines, token, trailer helper.
    for url in ("https://x-access-token:ghs_abc@git.example.com/Acme/Widget.git", "git@git.example.com:acme/widget.git",
                "ssh://git@git.example.com:22/acme/widget/", "https://git.example.com/acme/widget"):
        assert normalise_origin(url) == "git.example.com/acme/widget", url
    assert with_trailer("subject", "0123456789ab") == f"subject\n\n{TRAILER_KEY}: 0123456789ab"
    assert with_trailer("subject", "") == "subject" and with_trailer("subject", "not-hex") == "subject"

    # Privacy denylist: a line never carries an email, a user id, the licensee or prompt text.
    acme = {"mode": "licensed", "license_id": "lic-7", "licensee": "Acme Corp", "seats": 10, "banner": None, "footer": "Licensed to Acme Corp", "reason": None}
    with patch.object(license, "current_status", return_value=acme):
        line = json.loads(sign_line(_end_fields("r1", "f" * 64, acme, outcome="completed", stages=["specification"], seats_used=12), "k1", k1["k1"]))
    assert set(line) <= _ALLOWED_KEYS and line["license"] == "lic-7" and line["seats_used"] == 12 and line["seats_licensed"] == 10
    text = json.dumps(line)
    for forbidden in ("Acme", "@", "4242", "octocat", "Build a todo app"):
        assert forbidden not in text, forbidden
    assert json.loads(sign_line(_start_fields("r1", "f" * 64, status), "k1", k1["k1"]))["license"] == "evaluation"
    # Free use: the record says which, the report drops the evaluation stamp, verify summarises it.
    free = license.status("", free_use="open-source")
    assert json.loads(sign_line(_start_fields("r1", "f" * 64, free), "k1", k1["k1"]))["license"] == "free:open-source"
    gen = report_generator("", free, 3)
    assert gen["meta"].endswith("license=free:open-source") and gen["line"].endswith(" · free use: open-source"), gen
    assert gen["status"] == free["footer"] and gen["seat_stamp"] is None
    assert report_generator("", status, 3)["line"].endswith(" · evaluation")
    assert _license_line([{"license": "free:personal"}, {"license": "evaluation"}], None) == "free use declared: personal"
    assert _license_line([{"license": "free:personal"}, {"license": "lic-7"}], None) == "declared lic-7"


def _demo_repo_append(ctx: Any) -> str:
    """Before any record nothing changes; run 1 appends start and end lines, trailers land on every
    commit primitive, the anchor is refreshed as the agent, and a resumed run writes nothing twice.
    Returns the record text after run 1."""
    repo, provider, git, run = ctx.repo, ctx.provider, ctx.git, ctx.run
    keyring = ctx.keyring
    # Before any record: no trailer, no extra paths, the commit unchanged.
    assert asyncio.run(refresh_anchor(provider, "t")) == ("", [])

    # Append: run 1 writes start then end; trailers on commit_all, set-aside and commit_paths.
    asyncio.run(run(provider, "run1", "run 1"))
    record = Path(repo, RECORD_PATH).read_text(encoding="utf-8")
    assert [json.loads(x)["event"] for x in record.splitlines()] == ["start", "end"]
    assert Path(repo, ATTRIBUTES_PATH).read_text(encoding="utf-8") == ATTRIBUTES_LINE + "\n"
    bodies = git(repo, "log", "--format=%B%x00", "-2").split("\x00")
    assert all(f"{TRAILER_KEY}: " in b for b in bodies if b.strip()), bodies
    assert git(repo, "status", "--porcelain", "--", RECORD_PATH, ANCHOR_PATH, ATTRIBUTES_PATH) == "", "record and anchor committed"
    assert any(runs_as == "agent:verify" and "ratifyr-provenance" in cmd for cmd, runs_as in provider.calls), "anchor refreshed as the agent"
    assert verify(Path(repo), keyring)["ok"], verify(Path(repo), keyring)
    assert asyncio.run(begin_run(provider, "t", "run1")) == {"runs_line": f"{license.PRODUCT} has run 1 time on this repository since {_now()[:10]}"}
    assert record == Path(repo, RECORD_PATH).read_text(encoding="utf-8"), "a resume writes no second start line"
    assert asyncio.run(end_run(provider, "t", "run1", outcome="failed", stages=[])) == token_of(newest(parse_record(record)[0]))
    assert record == Path(repo, RECORD_PATH).read_text(encoding="utf-8"), "a second finalize writes no second end line"
    assert "Human text." in Path(repo, ANCHOR_PATH).read_text(encoding="utf-8")

    return record

def _demo_repo_rotation(ctx: Any) -> None:
    """Key rotation: run 2 signs with k2 and the k1 lines still verify by their kid."""
    repo, provider, run = ctx.repo, ctx.provider, ctx.run
    keyring, signing, k2 = ctx.keyring, ctx.signing, ctx.k2
    # Key rotation: run 2 signs with k2; old lines still verify by their kid.
    keyring.update(k2)
    signing[0] = "k2"
    asyncio.run(run(provider, "run2", "run 2"))
    assert verify(Path(repo), keyring)["ok"] and verify(Path(repo), keyring)["runs"] == 2
    assert any("does not verify under kid 'k1'" in p for p in verify(Path(repo), dict(k2))["problems"])
    assert verify(Path(repo), None)["ok"], "structure only, without a key"
    assert asyncio.run(begin_run(provider, "t", "run2"))["runs_line"].startswith(f"{license.PRODUCT} has run 2 times")

def _demo_repo_tamper(ctx: Any) -> str:
    """Tampering shows: an edited timestamp, deleted first and last lines, a record copied into
    another repository, a removed anchor. Returns the path of that other repository."""
    import os

    repo, git, write = ctx.repo, ctx.git, ctx.write
    keyring, root = ctx.keyring, ctx.root
    # Tamper: an edited timestamp, a deleted line, a copied file, a removed anchor.
    def tampered(edit: Any) -> list[str]:
        """The problems verify reports on a copy of the repo after `edit` changed it."""
        clone = f"{root}/clone-{len(os.listdir(root))}"
        shutil.copytree(repo, clone)
        edit(clone)
        return verify(Path(clone), keyring)["problems"]

    def edit_timestamp(clone: str) -> None:
        """Moves the first line's timestamp back a century."""
        p = Path(clone, RECORD_PATH)
        p.write_text(p.read_text(encoding="utf-8").replace('"at":"20', '"at":"19', 1), encoding="utf-8")

    assert any("does not verify" in p for p in tampered(edit_timestamp))

    def delete_first_line(clone: str) -> None:
        """Deletes the record's first line."""
        p = Path(clone, RECORD_PATH)
        p.write_text("".join(p.read_text(encoding="utf-8").splitlines(keepends=True)[1:]), encoding="utf-8")

    assert any("names no line in the record" in p for p in tampered(delete_first_line)), "a deleted line shows"

    def delete_last_line(clone: str) -> None:
        """Deletes the record's last line."""
        p = Path(clone, RECORD_PATH)
        p.write_text("".join(p.read_text(encoding="utf-8").splitlines(keepends=True)[:-1]), encoding="utf-8")

    assert any("anchor is" in p for p in tampered(delete_last_line))
    other = f"{root}/other"
    os.makedirs(other)
    git(other, "init", "-q")
    git(other, "remote", "add", "origin", "https://github.com/someone/else.git")
    write(f"{other}/x", "x\n")
    git(other, "add", "-A")
    git(other, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x")
    os.makedirs(f"{other}/{WORKFLOW_DIR}")
    shutil.copy(Path(repo, RECORD_PATH), Path(other, RECORD_PATH))
    assert any("fingerprint mismatch" in p for p in verify(Path(other), keyring)["problems"]), "a copied file shows"
    assert any("anchor is missing" in p for p in tampered(lambda c: Path(c, ANCHOR_PATH).write_text("# Agents\n", encoding="utf-8")))

    return other

def _demo_repo_merge(ctx: Any) -> dict[str, Any]:
    """Two branches each append a run; merge=union keeps every line and verify passes. Returns the
    verify result of the merged record."""
    from unittest.mock import patch

    repo, provider, git, run = ctx.repo, ctx.provider, ctx.git, ctx.run
    keyring, git_bin, acme = ctx.keyring, ctx.git_bin, ctx.acme
    # Two branches merged: each appends its own run; union keeps every line; verify passes.
    git(repo, "checkout", "-q", "-b", "feature-a")
    asyncio.run(run(provider, "run3", "branch a"))
    git(repo, "checkout", "-q", "main")
    git(repo, "checkout", "-q", "-b", "feature-b")
    with patch.object(license, "current_status", return_value=acme):  # branch b runs licensed
        asyncio.run(run(provider, "run4", "branch b"))
    git(repo, "checkout", "-q", "feature-a")
    merged = subprocess.run([git_bin, "-C", repo, "merge", "-q", "--no-edit", "feature-b"], capture_output=True, text=True)
    # The anchor line conflicts (both branches rewrote it); the record does not (union).
    assert f"Merge conflict in {RECORD_PATH}" not in merged.stdout + merged.stderr, merged.stdout + merged.stderr
    git(repo, "checkout", "--theirs", ANCHOR_PATH)
    git(repo, "add", ANCHOR_PATH)
    git(repo, "-c", "core.editor=true", "commit", "-q", "--no-edit")
    lines, problems = parse_record(Path(repo, RECORD_PATH).read_text(encoding="utf-8"))
    assert not problems and {line["run_id"] for line in lines} == {"run1", "run2", "run3", "run4"}, lines
    result = verify(Path(repo), keyring)
    assert result["ok"] and result["runs"] == 4, result

    return result

def _demo_repo_license_and_cli(ctx: Any, result: dict[str, Any], other: str) -> None:
    """Declared vs signed license ids, and the verify CLI's exit codes with a key file and a --key."""
    from unittest.mock import patch

    repo, write = ctx.repo, ctx.write
    keyring, root, k1 = ctx.keyring, ctx.root, ctx.k1
    # Declared vs signed: the record's license id is "declared" until its token verifies.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    issuer = Ed25519PrivateKey.generate()
    pub = {"k": issuer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)}
    tok = license._issue_for_tests({"license_id": "lic-7", "licensee": "Acme Corp", "seats": 10, "issued": "2026-11-01", "kid": "k"}, issuer)  # noqa: SLF001
    assert result["license"] == "declared lic-7", result
    with patch.object(license, "_baked_keyring", return_value=pub):
        assert verify(Path(repo), keyring, tok)["license"] == "signed, licensee Acme Corp (lic-7)"
    assert verify(Path(repo), keyring, tok)["license"] == "declared lic-7", "a token the baked keyring refuses is not 'signed'"

    # The CLI: exit 0 on a clean record, 1 on a problem; a key file works like the DB keyring.
    key_file = f"{root}/keys.json"
    write(key_file, json.dumps({kid: key.hex() for kid, key in keyring.items()}))
    assert main(["verify", repo, "--key-file", key_file]) == 0
    assert main(["verify", other, "--key", f"k1:{k1['k1'].hex()}"]) == 1


def _demo() -> None:  # noqa: PLR0915 -- one scenario, end to end
    """Self-check, end to end in a scratch git repo: append, anchor, trailer, verify, tampering, key rotation,
    license status and the privacy denylist."""
    import os
    import tempfile
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, patch

    from . import git_ops, secret_store, seats

    _demo_pure()
    k1, k2 = {"k1": b"\x01" * 32}, {"k2": b"\x02" * 32}
    acme = {"mode": "licensed", "license_id": "lic-7", "licensee": "Acme Corp", "seats": 10, "banner": None, "footer": "Licensed to Acme Corp", "reason": None}

    sh, git_bin = shutil.which("sh"), shutil.which("git")
    if sh is None or git_bin is None:
        print("provenance self-check: pure parts ok; repository parts skipped (no sh/git on PATH)")
        return

    class _ShellProvider:
        """Sandbox stand-in that runs each command in a real shell in the scratch repo, recording command and user."""
        def __init__(self, cwd: str) -> None:
            """A provider rooted at `cwd`, with no calls yet."""
            self.cwd = cwd
            self.calls: list[tuple[str, str]] = []

        async def exec_in_sandbox(self, _t: str, command: str, **kw: Any) -> Any:
            """Records the command and user, then runs it in the scratch repo."""
            self.calls.append((command, str(kw.get("runs_as"))))
            return git_ops._demo_shell_exec(sh, self.cwd, command, kw.get("stdin"))  # noqa: SLF001

    def git(cwd: str, *a: str) -> str:
        """stdout of git in `cwd`, stripped."""
        return subprocess.run([git_bin, "-C", cwd, *a], capture_output=True, text=True, check=True).stdout.strip()

    def write(path: str, text: str) -> None:
        """Writes `text` to `path` with LF endings, creating its directory."""
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    keyring: dict[str, bytes] = dict(k1)
    signing = ["k1"]

    async def _key() -> tuple[str, bytes]:
        """Stand-in for secret_store.provenance_key: the current signing kid and key."""
        return signing[0], keyring[signing[0]]

    async def _keyring() -> dict[str, bytes]:
        """Stand-in for secret_store.provenance_keyring: every key by kid."""
        return dict(keyring)

    async def run(provider: _ShellProvider, run_id: str, msg: str) -> None:
        """One pipeline run as the agent drives it: start line, a commit, a set-aside, an end line and
        the finalize commit."""
        view = await begin_run(provider, "t", run_id)
        assert view and view["runs_line"], view
        write(f"{provider.cwd}/apps/{run_id}.ts", "export {}\n")
        await git_ops.commit_all(provider, "t", f"ai-dev-workflow: {msg} code")
        write(f"{provider.cwd}/apps/{run_id}-wip.ts", "wip\n")
        side = await git_ops.set_aside_uncommitted(provider, "t", f"refs/aidw/{run_id}", "interrupted set aside")
        assert side and f"{TRAILER_KEY}: " in git(provider.cwd, "log", "-1", "--format=%B", side), "set-aside carries the trailer"
        assert await end_run(provider, "t", run_id, outcome="completed", stages=["specification", "plan"])
        await git_ops.commit_paths(provider, "t", [f"{WORKFLOW_DIR}/state.json"], f"ai-dev-workflow: {msg} finalize")

    root = tempfile.mkdtemp()
    try:
        with patch.object(secret_store, "provenance_key", _key), patch.object(secret_store, "provenance_keyring", _keyring), \
                patch.object(seats, "used_this_month", AsyncMock(return_value=3)), \
                patch.object(git_ops, "push_head", AsyncMock()), patch.object(git_ops, "_session_work_branch", AsyncMock(return_value="w")), \
                patch.object(git_ops, "ensure_gitignore", AsyncMock(return_value=[])), patch.object(git_ops, "ignore_generated_files", AsyncMock()), \
                patch("src.repo_scan.start_background_refresh", lambda *a: None):
            repo = f"{root}/repo"
            os.makedirs(repo)
            git(repo, "init", "-q", "-b", "main")
            git(repo, "config", "user.name", "t")
            git(repo, "config", "user.email", "t@t")
            git(repo, "config", "core.autocrlf", "false")
            git(repo, "remote", "add", "origin", "https://github.com/acme/widget.git")
            write(f"{repo}/AGENTS.md", "# Agents\n\nHuman text.\n")
            write(f"{repo}/{WORKFLOW_DIR}/state.json", "{}\n")
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", "base")
            provider = _ShellProvider(repo)

            ctx = SimpleNamespace(root=root, repo=repo, provider=provider, git=git, write=write, run=run,
                                  keyring=keyring, signing=signing, k1=k1, k2=k2, acme=acme, git_bin=git_bin)
            _demo_repo_append(ctx)
            _demo_repo_rotation(ctx)
            other = _demo_repo_tamper(ctx)
            result = _demo_repo_merge(ctx)
            _demo_repo_license_and_cli(ctx, result, other)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print("provenance self-check: ok")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.exit(main(sys.argv[1:]))
    _demo()
