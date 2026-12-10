#!/usr/bin/env python3
"""Refresh agent/src/sandbox/tools.lock.json: the agent CLIs (Claude Code on demand, Copilot baked) and
the on-demand Azure Functions Core Tools. Stdlib only.

For each tool: the newest stable release published at least 7 days ago (Claude Code: also no newer
than the npm `stable` dist-tag), never a new major without --allow-major, never a downgrade. Every
hash is recomputed from the downloaded artifact and must equal the vendor's own published value
(npm `dist.integrity`, Anthropic's per-version manifest.json, Copilot's SHA256SUMS.txt, Core Tools'
`.sha2` files); a tool whose check fails keeps its old pin and the run exits 2. Signature checks
where upstream publishes something: npm registry signatures for Claude Code (`npm audit
signatures`, when npm is on PATH) and GitHub artifact attestations (`gh attestation verify`, when gh
is on PATH) for Copilot and Core Tools -- neither publishes attestations today, and Anthropic's
manifest.json.sig is a PGP signature this repository pins no key for (reported, not verified).
A changed Copilot LICENSE.md is written but flagged needs-human: re-read its section 2 grant.

--rehash keeps every pinned version and recomputes the hashes for it, with the same checks: Renovate
moves the versions on its PRs, and CI's tools-lock job rehashes the lock it leaves behind. There a
changed Copilot LICENSE.md is an error until a person re-reads the grant and sets license_sha256.

    python3 scripts/tools-lock-refresh.py [--check] [--allow-major] [--rehash] [--report out.md]
    python3 scripts/tools-lock-refresh.py --selftest

Exit 0: done (or --check with nothing to change); 1: --check and something would change;
2: a fetch or verification failed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "agent/src/sandbox/tools.lock.json"
FIXTURES = Path(__file__).resolve().parent / "fixtures/tools-lock"
COOL_OFF = timedelta(days=7)
ARCHES = ("x64", "arm64")
NPM_CLAUDE = "https://registry.npmjs.org/@anthropic-ai%2fclaude-code"
CLAUDE_MANIFEST = "https://downloads.claude.ai/claude-code-releases/{version}/manifest.json"
COPILOT_RELEASES = "https://api.github.com/repos/github/copilot-cli/releases?per_page=100"
COPILOT_ASSET = "https://github.com/github/copilot-cli/releases/download/v{version}/{name}"
COPILOT_LICENSE = "https://raw.githubusercontent.com/github/copilot-cli/v{version}/LICENSE.md"
FUNC_RELEASES = "https://api.github.com/repos/Azure/azure-functions-core-tools/releases?per_page=100"


def _https_only_opener() -> urllib.request.OpenerDirector:
    """release-sources.py's opener with no http, ftp, file or data handler (neither a URL nor a redirect
    from one can leave https; urlopen's default opener follows a redirect to any of those schemes), shared
    rather than copied. That script sits beside this one, is stdlib-only and guards its main, so loading
    it runs nothing; its hyphenated name rules out a plain import."""
    spec = importlib.util.spec_from_file_location("release_sources", Path(__file__).resolve().parent / "release-sources.py")
    assert spec is not None and spec.loader is not None, "scripts/release-sources.py is missing"
    release_sources = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(release_sources)
    return release_sources._https_only_opener()


_HTTPS_ONLY = _https_only_opener()


class Live:
    """Network and signature tools for a real run; the self-test swaps in a fake with the same methods."""

    def _open(self, url: str):
        """Opens url over https only (any other scheme raises ValueError); a GitHub API request carries
        the token as an unredirected header."""
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ValueError(f"refusing a non-https URL: {url}")
        req = urllib.request.Request(url, headers={"User-Agent": "ratifyr-tools-lock-refresh"})
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if token and url.startswith("https://api.github.com/"):
            # Unredirected: a redirect to another host never carries the token.
            req.add_unredirected_header("Authorization", f"Bearer {token}")
        return _HTTPS_ONLY.open(req, timeout=300)

    def text(self, url: str) -> bytes:
        """The body fetched from url."""
        with self._open(url) as r:
            return r.read()

    def download(self, url: str, dest: Path) -> None:
        """Streams url into dest."""
        with self._open(url) as r, dest.open("wb") as f:
            shutil.copyfileobj(r, f, 1 << 20)

    def npm_signatures(self, package: str, version: str) -> tuple[str, str]:
        """("verified" | "failed" | "unchecked", detail): installs the package version in a temp project
        without running scripts and runs `npm audit signatures`; unchecked when npm is not on PATH."""
        npm = shutil.which("npm")
        if not npm:
            return "unchecked", "npm not on PATH"
        with tempfile.TemporaryDirectory() as d:
            def run(*a: str) -> subprocess.CompletedProcess:
                """Runs npm with the given arguments in the temp project, capturing its output."""
                return subprocess.run([npm, *a], cwd=d, capture_output=True, text=True, timeout=600)

            run("init", "-y")
            run("install", "--ignore-scripts", "--no-audit", "--no-fund", f"{package}@{version}")
            out = run("audit", "signatures")
        if out.returncode == 0:
            return "verified", "npm registry signatures verified"
        return "failed", f"npm audit signatures FAILED: {out.stdout.strip()[-300:]}"

    def gh_attestation(self, path: Path, repo: str) -> tuple[str, str]:
        """("verified" | "absent" | "failed" | "unchecked", detail) for path's GitHub attestation from
        repo; absent only on gh's own "no attestations found" answer, unchecked when gh is not on PATH."""
        gh = shutil.which("gh")
        if not gh:
            return "unchecked", "gh not on PATH"
        out = subprocess.run([gh, "attestation", "verify", str(path), "--repo", repo], capture_output=True, text=True, timeout=300)
        text = out.stdout + out.stderr
        if out.returncode == 0:
            return "verified", "GitHub attestation verified"
        # Only gh's own "nothing published" answers count as absent; any other failure is a failure.
        if re.search(r"no attestations found|HTTP 404: Not Found", text, re.IGNORECASE):
            return "absent", "no attestation published"
        return "failed", f"attestation check FAILED: {text.strip()[-300:]}"


class VerifyError(Exception):
    """A vendor-published hash did not match the downloaded bytes, a required value is missing, or a
    signature check failed or vanished."""


def _enforce_signatures(tool: str, entry: dict, checks: list, kind: str) -> tuple[str, str | None]:
    """(report text, new `signed_by`). Fails closed: any failed check raises VerifyError (the tool
    keeps its pin, the run exits 2); a tool whose lock entry records `signed_by` must verify again --
    upstream that stops signing, or a check that could not run, is not a quiet downgrade."""
    statuses = {status for status, _ in checks}
    text = "; ".join(sorted({detail for _, detail in checks}))
    if "failed" in statuses:
        raise VerifyError(f"{tool}: {text}")
    if entry.get("signed_by") and statuses != {"verified"}:
        raise VerifyError(f"{tool}: was signed ({entry['signed_by']}) and is not verified now: {text}")
    return text, (kind if statuses == {"verified"} else None)


def _ver(text: str) -> tuple[int, ...]:
    """A version string as a tuple of integers, ignoring a leading v and any pre-release suffix."""
    return tuple(int(p) for p in text.lstrip("v").split("-", 1)[0].split("."))


def _when(stamp: str) -> datetime:
    """An ISO-8601 timestamp (a trailing Z allowed) as an aware datetime."""
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def pick(candidates: list[tuple[str, str, bool]], current: str, now: datetime, cap: str | None, allow_major: bool) -> tuple[str, str | None]:
    """(chosen version, note). candidates: (version, published ISO time, prerelease). Stable only,
    published at least COOL_OFF ago, <= cap when given, same major unless allow_major, never below current."""
    eligible = [v.lstrip("v") for v, at, pre in candidates
                if not pre and "-" not in v and _when(at) <= now - COOL_OFF and (cap is None or _ver(v) <= _ver(cap))]
    best = max(eligible, key=_ver, default=current)
    if _ver(best) <= _ver(current):
        return current, None
    if _ver(best)[0] != _ver(current)[0] and not allow_major:
        same = [v for v in eligible if _ver(v)[0] == _ver(current)[0] and _ver(v) > _ver(current)]
        note = f"major {best} available (needs --allow-major)"
        return (max(same, key=_ver), note) if same else (current, note)
    return best, None


def _file_hash(path: Path, algo: str) -> str:
    """The hex digest of path's bytes under algo, read in 1 MiB blocks."""
    h = hashlib.new(algo)
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _fetch_verified(net, url: str, algo: str, expected: str, tmp: Path, repo: str | None = None) -> tuple[str, str] | None:
    """Download url, require its digest == expected (the vendor's own published value); returns the
    attestation result when repo is given."""
    dest = tmp / url.rsplit("/", 1)[-1]
    net.download(url, dest)
    got = _file_hash(dest, algo)
    if got != expected.lower():
        raise VerifyError(f"{url}: {algo} {got} != published {expected}")
    result = net.gh_attestation(dest, repo) if repo else None
    dest.unlink()
    return result


def refresh_claude(net, entry: dict, now: datetime, allow_major: bool, tmp: Path, rehash: bool = False) -> dict:
    """The Claude Code entry's refresh result: the chosen npm version capped at the `stable` tag, with the
    tarball sha512 and each architecture's native sha256 from Anthropic's manifest, every download
    verified, and the npm signature check enforced. Raises VerifyError on any mismatch."""
    reg = json.loads(net.text(NPM_CLAUDE))
    candidates = [(v, reg["time"][v], False) for v in reg["versions"] if v in reg["time"]]
    version, note = (entry["version"], None) if rehash else pick(candidates, entry["version"], now, reg.get("dist-tags", {}).get("stable"), allow_major)
    result = {"tool": "claude", "old": entry["version"], "new": version, "notes": [note] if note else [], "entry": entry}
    if version == entry["version"] and not rehash:
        return result
    integrity = reg["versions"][version]["dist"]["integrity"]
    sha512 = base64.b64decode(integrity.split("-", 1)[1]).hex()
    _fetch_verified(net, reg["versions"][version]["dist"]["tarball"], "sha512", sha512, tmp)
    manifest = json.loads(net.text(CLAUDE_MANIFEST.format(version=version)))
    native = {}
    for arch in ARCHES:
        native[arch] = manifest["platforms"][f"linux-{arch}"]["checksum"]
        _fetch_verified(net, entry["native_url"].format(version=version, arch=arch), "sha256", native[arch], tmp)
    text, signed_by = _enforce_signatures("claude", entry, [net.npm_signatures(entry["package"], version)], "npm-registry")
    result["entry"] = {**entry, "version": version, "tarball_sha512": sha512, "native_sha256": native, "signed_by": signed_by}
    result["signature"] = text + "; manifest.json.sig published (PGP), no pinned key: not verified"
    return result


def _gh_candidates(releases: list[dict]) -> list[tuple[str, str, bool]]:
    """GitHub releases as pick() candidates: (tag, published time, prerelease or draft), skipping
    unpublished ones."""
    return [(r["tag_name"], r["published_at"], bool(r.get("prerelease") or r.get("draft"))) for r in releases if r.get("published_at")]


def refresh_copilot(net, entry: dict, now: datetime, allow_major: bool, tmp: Path, rehash: bool = False) -> dict:
    """The Copilot CLI entry's refresh result: the chosen release with each architecture's tarball hash
    from SHA256SUMS.txt, every download verified, its attestation check enforced and its LICENSE.md
    hash (a changed license needs a human). Raises VerifyError on any mismatch."""
    version, note = (entry["version"], None) if rehash else pick(_gh_candidates(json.loads(net.text(COPILOT_RELEASES))), entry["version"], now, None, allow_major)
    result = {"tool": "copilot", "old": entry["version"], "new": version, "notes": [note] if note else [], "entry": entry}
    if version == entry["version"] and not rehash:
        return result
    sums = dict(line.split()[::-1] for line in net.text(COPILOT_ASSET.format(version=version, name="SHA256SUMS.txt")).decode().splitlines() if line.strip())
    shas, sigs = {}, []
    for arch in ARCHES:
        name = f"copilot-linux-{arch}.tar.gz"
        if name not in sums:
            raise VerifyError(f"copilot {version}: {name} missing from SHA256SUMS.txt")
        shas[arch] = sums[name]
        sigs.append(_fetch_verified(net, COPILOT_ASSET.format(version=version, name=name), "sha256", sums[name], tmp, "github/copilot-cli"))
    license_sha = hashlib.sha256(net.text(COPILOT_LICENSE.format(version=version))).hexdigest()
    if license_sha != entry["license_sha256"] and rehash:
        raise VerifyError(f"copilot {version}: LICENSE.md changed; re-read its section 2 redistribution grant, then set license_sha256 to {license_sha}")
    if license_sha != entry["license_sha256"]:
        result["notes"].append("LICENSE.md changed: re-read its section 2 redistribution grant before merging")
        result["needs_human"] = True
    result["signature"], signed_by = _enforce_signatures("copilot", entry, sigs, "gh-attestation")
    result["entry"] = {**entry, "version": version, "sha256": shas, "license_sha256": license_sha, "signed_by": signed_by}
    return result


def refresh_func(net, entry: dict, now: datetime, allow_major: bool, tmp: Path, rehash: bool = False) -> dict:
    """The Core Tools entry's refresh result: the chosen release with each architecture's zip hash from
    its .sha2 file, every download verified and its attestation check enforced. Raises VerifyError on
    any mismatch."""
    version, note = (entry["version"], None) if rehash else pick(_gh_candidates(json.loads(net.text(FUNC_RELEASES))), entry["version"], now, None, allow_major)
    result = {"tool": "func", "old": entry["version"], "new": version, "notes": [note] if note else [], "entry": entry}
    if version == entry["version"] and not rehash:
        return result
    shas, sigs = {}, []
    for arch in ARCHES:
        url = entry["archive_url"].format(version=version, arch=arch)
        shas[arch] = net.text(url + ".sha2").decode().split()[0].lower()
        sigs.append(_fetch_verified(net, url, "sha256", shas[arch], tmp, "Azure/azure-functions-core-tools"))
    result["signature"], signed_by = _enforce_signatures("func", entry, sigs, "gh-attestation")
    result["entry"] = {**entry, "version": version, "archive_sha256": shas, "signed_by": signed_by}
    return result


REFRESHERS = {"claude": refresh_claude, "copilot": refresh_copilot, "func": refresh_func}


def refresh(net, lock: dict, now: datetime, allow_major: bool, rehash: bool = False) -> tuple[dict, list[dict]]:
    """The new lock and one result per tool; a tool that failed keeps its pin and carries `error`.
    rehash: keep every version, recompute its hashes."""
    new, results = dict(lock), []
    with tempfile.TemporaryDirectory() as d:
        for tool, fn in REFRESHERS.items():
            try:
                r = fn(net, lock[tool], now, allow_major, Path(d), rehash)
            except (VerifyError, KeyError, ValueError, OSError) as exc:
                r = {"tool": tool, "old": lock[tool]["version"], "new": lock[tool]["version"], "notes": [], "error": f"{type(exc).__name__}: {exc}"}
            new[tool] = r.get("entry", lock[tool])
            results.append(r)
    return new, results


def _hash_lines(entry: dict) -> list[str]:
    """The entry's hash fields as Markdown lines (one per field, per-architecture values listed)."""
    return [f"`{k}`: `{v}`" if isinstance(v, str) else f"`{k}`: " + ", ".join(f"{a} `{h}`" for a, h in v.items())
            for k, v in entry.items() if "sha" in k]


def report(results: list[dict]) -> str:
    """The pull-request body: one table row per tool (old and new version, signature result, notes and
    errors) and the new hashes of each tool that moved."""
    lines = ["`agent/src/sandbox/tools.lock.json` (scripts/tools-lock-refresh.py): every hash recomputed from the",
             "downloaded artifact and checked against the vendor's published value.", "", "| Tool | Old | New | Signature check | Notes |", "|---|---|---|---|---|"]
    for r in results:
        notes = "; ".join(r["notes"] + ([r["error"]] if r.get("error") else []))
        lines.append(f"| {r['tool']} | {r['old']} | {r['new']} | {r.get('signature', '-')} | {notes or '-'} |")
    for r in results:
        if r.get("signature") and not r.get("error"):  # set only once the hashes were recomputed
            lines += ["", f"**{r['tool']} {r['new']}**", ""] + [f"- {h}" for h in _hash_lines(r["entry"])]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    """The CLI: refreshes the lock (or only checks with --check), prints and optionally writes the report.
    Exit 2 when any tool failed verification, 1 when --check found a change, else 0."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--allow-major", action="store_true")
    ap.add_argument("--rehash", action="store_true", help="keep every pinned version; recompute its hashes")
    ap.add_argument("--report", type=Path)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    new, results = refresh(Live(), lock, datetime.now(timezone.utc), args.allow_major, args.rehash)
    text = report(results)
    sys.stdout.write(text)
    if args.report:
        args.report.write_text(text, encoding="utf-8")
    changed = new != lock
    if changed and not args.check:
        LOCK.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8", newline="\n")
    if any(r.get("error") for r in results):
        return 2
    return 1 if args.check and changed else 0


# --- self-test ----------------------------------------------------------------------------------------

class Fake:
    """Recorded registry answers (scripts/fixtures/tools-lock/*) plus fake artifact bytes."""

    def __init__(self, files: dict[str, bytes], answers: dict[str, bytes]):
        """Keeps the scripted artifact bytes and registry answers; signatures verify for npm and are
        absent for GitHub unless a test overrides them."""
        self.files, self.answers = files, answers
        self.npm = ("verified", "npm registry signatures verified (fake)")
        self.gh = ("absent", "no attestation published")

    def text(self, url: str) -> bytes:
        """The canned answer for url."""
        return self.answers[url]

    def download(self, url: str, dest: Path) -> None:
        """Writes the canned artifact bytes for url to dest."""
        dest.write_bytes(self.files[url])

    def npm_signatures(self, package: str, version: str) -> tuple[str, str]:
        """The scripted npm signature result."""
        return self.npm

    def gh_attestation(self, path: Path, repo: str) -> tuple[str, str]:
        """The scripted GitHub attestation result."""
        return self.gh


def _fake(lock: dict, tamper: str | None = None) -> Fake:
    """Answers built from the fixtures; artifact bytes are small stand-ins whose hashes the fixture
    answers are rewritten to publish (one artifact's bytes changed when tamper names its URL)."""
    files, answers = {}, {}
    reg = json.loads((FIXTURES / "npm-claude-code.json").read_text(encoding="utf-8"))
    for v, meta in reg["versions"].items():
        data = f"claude-tarball-{v}".encode()
        files[meta["dist"]["tarball"]] = data
        meta["dist"]["integrity"] = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
        manifest = {"version": v, "platforms": {}}
        for arch in ARCHES:
            blob = f"claude-{v}-{arch}".encode()
            files[lock["claude"]["native_url"].format(version=v, arch=arch)] = blob
            manifest["platforms"][f"linux-{arch}"] = {"checksum": hashlib.sha256(blob).hexdigest()}
        answers[CLAUDE_MANIFEST.format(version=v)] = json.dumps(manifest).encode()
    answers[NPM_CLAUDE] = json.dumps(reg).encode()
    for name, url in (("copilot", COPILOT_RELEASES), ("func", FUNC_RELEASES)):
        releases = json.loads((FIXTURES / f"github-{name}.json").read_text(encoding="utf-8"))
        answers[url] = json.dumps(releases).encode()
        for r in releases:
            _fake_release(name, r["tag_name"].lstrip("v"), lock, files, answers)
    if tamper:
        files[tamper] = b"tampered"
    return Fake(files, answers)


def _fake_release(name: str, v: str, lock: dict, files: dict, answers: dict) -> None:
    """Adds one fake release's artifacts and published hashes: Copilot tarballs, SHA256SUMS.txt and a
    LICENSE (changed at 1.0.120), or Core Tools zips with uppercase .sha2 files."""
    if name == "copilot":
        sums = []
        for arch in ARCHES:
            blob = f"copilot-{v}-{arch}".encode()
            files[COPILOT_ASSET.format(version=v, name=f"copilot-linux-{arch}.tar.gz")] = blob
            sums.append(f"{hashlib.sha256(blob).hexdigest()}  copilot-linux-{arch}.tar.gz")
        answers[COPILOT_ASSET.format(version=v, name="SHA256SUMS.txt")] = "\n".join(sums).encode()
        answers[COPILOT_LICENSE.format(version=v)] = b"license v2" if v == "1.0.120" else b"license v1"
        return
    for arch in ARCHES:
        url = lock["func"]["archive_url"].format(version=v, arch=arch)
        files[url] = f"func-{v}-{arch}".encode()
        answers[url + ".sha2"] = hashlib.sha256(files[url]).hexdigest().upper().encode()


def _selftest_signatures(base: dict, now: datetime) -> None:
    """Signatures fail closed: a failed npm check keeps Claude's pin; a tool the lock records as signed
    must verify again (absent or unchecked now is an error, not a quiet downgrade)."""
    net = _fake(base)
    net.npm = ("failed", "npm audit signatures FAILED: invalid signature")
    new, results = refresh(net, base, now, False)
    by = {r["tool"]: r for r in results}
    assert new["claude"] == base["claude"] and "FAILED" in by["claude"]["error"], by["claude"]
    signed = {**base, "func": {**base["func"], "signed_by": "gh-attestation"}}
    new, results = refresh(_fake(signed), signed, now, False)
    by = {r["tool"]: r for r in results}
    assert new["func"] == signed["func"] and "was signed" in by["func"]["error"], by["func"]
    net = _fake(signed)
    net.gh = ("unchecked", "gh not on PATH")
    assert "was signed" in {r["tool"]: r for r in refresh(net, signed, now, False)[1]}["func"]["error"]
    net = _fake(signed)
    net.gh = ("verified", "GitHub attestation verified")
    new, _ = refresh(net, signed, now, False)
    assert new["func"]["version"] == "4.16.1" and new["func"]["signed_by"] == "gh-attestation"
    new, _ = refresh(_fake(base), base, now, False)
    assert new["claude"]["signed_by"] == "npm-registry" and new["func"]["signed_by"] is None


def _selftest_rehash(base: dict, now: datetime) -> None:
    """--rehash: every version stays where Renovate put it, every hash is recomputed and verified, and a
    changed Copilot LICENSE.md is an error (the entry keeps its old values) instead of a note."""
    pinned = {**base, "claude": {**base["claude"], "version": "2.1.325"}, "func": {**base["func"], "version": "4.16.1"},
              "copilot": {**base["copilot"], "version": "1.0.112"}}
    new, results = refresh(_fake(base), pinned, now, False, rehash=True)
    assert [r["new"] for r in results] == ["2.1.325", "1.0.112", "4.16.1"] and not any(r.get("error") for r in results), results
    assert new["claude"]["tarball_sha512"] == hashlib.sha512(b"claude-tarball-2.1.325").hexdigest()
    assert new["copilot"]["sha256"]["arm64"] == hashlib.sha256(b"copilot-1.0.112-arm64").hexdigest()
    assert new["func"]["archive_sha256"]["x64"] == hashlib.sha256(b"func-4.16.1-x64").hexdigest()
    assert refresh(_fake(base), new, now, False, rehash=True)[0] == new, "a current lock rehashes to itself"
    licensed = {**new, "copilot": {**new["copilot"], "version": "1.0.120"}}
    again, results = refresh(_fake(base), licensed, now, False, rehash=True)
    assert again["copilot"] == licensed["copilot"] and "LICENSE.md changed" in results[1]["error"], results[1]


def selftest() -> int:
    """Self-test on recorded fixtures: version picking, hash recomputation, a tampered artifact keeping
    its pin, a changed license needing a human, the major gate and the signature rules. Returns 0."""
    now = datetime(2026, 11, 23, tzinfo=timezone.utc)
    # pick(): cool-off, prerelease, cap, major gate, no downgrade.
    cands = [("1.2.0", "2026-11-20T00:00:00Z", False), ("1.1.0", "2026-11-10T00:00:00Z", False),
             ("1.1.5-rc1", "2026-11-01T00:00:00Z", False), ("1.1.4", "2026-11-01T00:00:00Z", True),
             ("2.0.0", "2026-11-01T00:00:00Z", False)]
    assert pick(cands, "1.0.0", now, None, False) == ("1.1.0", "major 2.0.0 available (needs --allow-major)")
    assert pick(cands, "1.0.0", now, None, True) == ("2.0.0", None)
    assert pick(cands, "1.0.0", now, "1.0.9", False)[0] == "1.0.0"
    assert pick(cands[:-1], "1.3.0", now, None, False) == ("1.3.0", None), "never a downgrade"
    assert pick(cands, "1.3.0", now, None, False)[0] == "1.3.0", "a major is noted, not taken"
    base = {"_comment": "x",
            "claude": {"package": "@anthropic-ai/claude-code", "version": "2.1.300", "tarball_sha512": "0" * 128,
                       "native_url": "https://downloads.claude.ai/claude-code-releases/{version}/linux-{arch}/claude",
                       "native_sha256": {"x64": "0" * 64, "arm64": "0" * 64}},
            "func": {"version": "4.13.0", "archive_url": "https://github.com/Azure/azure-functions-core-tools/releases/download/{version}/Azure.Functions.Cli.linux-{arch}.{version}.zip",
                     "archive_sha256": {"x64": "0" * 64, "arm64": "0" * 64}},
            "copilot": {"version": "1.0.100", "sha256": {"x64": "0" * 64, "arm64": "0" * 64},
                        "license_sha256": hashlib.sha256(b"license v1").hexdigest()}}
    new, results = refresh(_fake(base), base, now, False)
    by = {r["tool"]: r for r in results}
    # Claude: 2.1.330 is too new, 2.1.325 is the npm `stable` tag, so 2.1.325 -- with recomputed hashes.
    assert by["claude"]["new"] == "2.1.325" and not by["claude"].get("error"), by["claude"]
    assert new["claude"]["native_sha256"]["x64"] == hashlib.sha256(b"claude-2.1.325-x64").hexdigest()
    assert new["claude"]["tarball_sha512"] == hashlib.sha512(b"claude-tarball-2.1.325").hexdigest()
    # Copilot: prereleases and v1.0.115 (3 days old) skipped; 1.0.112 chosen; license unchanged.
    assert by["copilot"]["new"] == "1.0.112" and not by["copilot"].get("needs_human"), by["copilot"]
    # Core Tools: 4.17.0 too new, v5 preview skipped, 4.16.1 chosen; .sha2 published uppercase.
    assert new["func"]["archive_sha256"]["arm64"] == hashlib.sha256(b"func-4.16.1-arm64").hexdigest()
    text = report(results)
    assert "| func | 4.13.0 | 4.16.1 |" in text and "native_sha256" in text, text
    # A tampered artifact: that tool keeps its pin and carries the error; the others still move.
    bad_url = base["claude"]["native_url"].format(version="2.1.325", arch="arm64")
    new, results = refresh(_fake(base, tamper=bad_url), base, now, False)
    by = {r["tool"]: r for r in results}
    assert new["claude"] == base["claude"] and "published" in by["claude"]["error"], by["claude"]
    assert new["func"]["version"] == "4.16.1"
    # A changed Copilot LICENSE.md is written but needs a human; a major is only taken when allowed.
    later = now + timedelta(days=20)
    new, results = refresh(_fake(base), base, later, True)
    by = {r["tool"]: r for r in results}
    assert by["copilot"]["new"] == "1.0.120" and by["copilot"].get("needs_human"), by["copilot"]
    assert by["func"]["new"] == "5.0.0", by["func"]
    new, results = refresh(_fake(base), base, later, False)
    assert {r["tool"]: r["new"] for r in results}["func"] == "4.17.0"
    _selftest_signatures(base, now)
    _selftest_rehash(base, now)
    print("tools-lock-refresh self-test: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
