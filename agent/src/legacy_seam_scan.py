"""Find the legacy AIDW_TEST_AUTH sign-in seam in repos the platform already generated
(design spec 2026-10-04 §12, Phase 0a sweep).

Earlier platform versions told every enforce-mode app to build a test sign-in shortcut that is
active when AIDW_TEST_AUTH=1 (anyone signs in as any user, any role); custom-auth apps also seeded
users with the fixed password `AidwTest!1`. This module is the pure scanner plus thin GitHub
helpers. The CLI is agent/sweep_legacy_seam.py.

The scan reads the tarball IN MEMORY and never extracts to disk, so archive member names can't
traverse paths.

Offline self-check: `cd agent && uv run python -m src.legacy_seam_scan`.
"""

from __future__ import annotations

import io
import tarfile
import zlib
from dataclasses import dataclass

import httpx

MARKERS = ("AIDW_TEST_AUTH", "AidwTest!1")
ISSUE_TITLE = "Security: remove the AIDW_TEST_AUTH test sign-in seam"
_GITHUB_API = "https://api.github.com"
# Text files only, and nothing huge: generated source files are far below this; a bigger file is a
# bundle or a data dump, not where the seam lives. One-time sweep constant, not an operator knob.
_MAX_FILE_BYTES = 1_000_000
_DOCS_PREFIX = ".ai-dev-workflow/"


@dataclass(frozen=True)
class Hit:
    """One legacy test-auth marker found in a repository: file, line, marker, and whether it sits in pipeline docs."""
    path: str
    line: int
    marker: str
    in_docs: bool  # under .ai-dev-workflow/ (pipeline artifacts), not application code


def scan_tarball(data: bytes) -> list[Hit]:
    """Every marker occurrence in text files of a GitHub `tarball` (gzip). GitHub nests the tree
    under `<owner>-<repo>-<sha>/`; that prefix is stripped from reported paths."""
    hits: list[Hit] = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile() or member.size > _MAX_FILE_BYTES:
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            raw = handle.read()
            if b"\x00" in raw[:8192]:
                continue  # binary
            path = member.name.split("/", 1)[1] if "/" in member.name else member.name
            in_docs = path.startswith(_DOCS_PREFIX)
            for lineno, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
                for marker in MARKERS:
                    if marker in line:
                        hits.append(Hit(path, lineno, marker, in_docs))
    return hits


async def fetch_default_branch_tarball(client: httpx.AsyncClient, owner: str, repo: str) -> bytes | None:
    """The default branch's tarball, or None when this token can't see the repo (403/404).
    GitHub redirects to codeload with a short-lived URL; httpx drops the Authorization header on
    that cross-origin hop, as it should."""
    resp = await client.get(f"{_GITHUB_API}/repos/{owner}/{repo}/tarball", follow_redirects=True)
    if resp.status_code in (403, 404):
        return None
    resp.raise_for_status()
    return resp.content


def issue_body(owner: str, repo: str, hits: list[Hit]) -> str:
    """The GitHub issue text warning the repo owner about the leftover test sign-in shortcut, listing the code hits."""
    code_hits = [h for h in hits if not h.in_docs]
    lines = "\n".join(f"- `{h.path}:{h.line}` -- `{h.marker}`" for h in code_hits)
    return (
        f"An earlier version of the AI dev workflow generated a **test sign-in shortcut** in "
        f"`{owner}/{repo}`. When the environment variable `AIDW_TEST_AUTH=1` is set, anyone can sign "
        "in as any user with any role (some apps also seeded users with the fixed password "
        "`AidwTest!1`). If that variable is ever set in a deployed environment, authentication is "
        "bypassed.\n\n"
        f"Found in application code:\n{lines}\n\n"
        "**What to do:** remove the test sign-in handler/endpoint and any seeded test users, and make "
        "sure `AIDW_TEST_AUTH` is not set in any deployed configuration. The platform's own tests no "
        "longer rely on this shortcut. Running a new ticket on this repo with the updated platform "
        "also flags it."
    )


async def ensure_issue(client: httpx.AsyncClient, owner: str, repo: str, hits: list[Hit]) -> str:
    """Opens ISSUE_TITLE unless an open issue with that exact title already exists."""
    resp = await client.get(
        f"{_GITHUB_API}/repos/{owner}/{repo}/issues", params={"state": "open", "per_page": 100}
    )
    resp.raise_for_status()
    for issue in resp.json():
        if issue.get("title") == ISSUE_TITLE:
            return f"already open #{issue.get('number')}"
    created = await client.post(
        f"{_GITHUB_API}/repos/{owner}/{repo}/issues",
        json={"title": ISSUE_TITLE, "body": issue_body(owner, repo, hits)},
    )
    created.raise_for_status()
    return f"opened #{created.json().get('number')}"


async def sweep_repo(client: httpx.AsyncClient, owner: str, repo: str, *, open_issues: bool) -> list[str]:
    """Scan one repo and return report lines (outcome machine-checkable via line suffix).

    First line suffix: ": SEAM FOUND", ": error: ...", or "unreachable with this token"/"clean"/
    "(mentioned only in .ai-dev-workflow docs)". Returns one or more lines.
    """
    try:
        data = await fetch_default_branch_tarball(client, owner, repo)
        if data is None:
            return [f"{owner}/{repo}: unreachable with this token"]
        hits = scan_tarball(data)
        code_hits = [h for h in hits if not h.in_docs]
        if not code_hits:
            first = f"{owner}/{repo}: clean"
            if hits:
                first += " (mentioned only in .ai-dev-workflow docs)"
            return [first]
        lines = [f"{owner}/{repo}: SEAM FOUND"]
        for h in code_hits:
            lines.append(f"    {h.path}:{h.line}  {h.marker}")
        if open_issues:
            lines.append(f"    issue: {await ensure_issue(client, owner, repo, hits)}")
        return lines
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 401:
            return [f"{owner}/{repo}: error: GitHub rejected the token (401)"]
        msg = f"{type(e).__name__}: {e}"[:100]  # truncate to sane length
        return [f"{owner}/{repo}: error: {msg}"]
    except (httpx.HTTPError, tarfile.TarError, EOFError, zlib.error, OSError) as e:
        msg = f"{type(e).__name__}: {e}"[:100]  # truncate to sane length
        return [f"{owner}/{repo}: error: {msg}"]


def _make_tarball(files: dict[str, bytes]) -> bytes:
    """A gzipped tarball shaped like GitHub's repository download (one top-level directory) holding `files`."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name=f"acme-app-abc123/{name}")
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _demo() -> None:
    """`cd agent && uv run python -m src.legacy_seam_scan`."""
    import asyncio

    data = _make_tarball({
        "apps/api/Program.cs": b'var on = Environment.GetEnvironmentVariable("AIDW_TEST_AUTH") == "1";\n',
        "apps/api/Seed.cs": b"// seed\nconst string Pw = \"AidwTest!1\";\n",
        ".ai-dev-workflow/04-plan.md": b"Step 3: add the AIDW_TEST_AUTH seam\n",
        "assets/logo.png": b"\x89PNG\x00\x00AIDW_TEST_AUTH",
        "README.md": b"nothing to see\n",
    })
    hits = scan_tarball(data)
    assert Hit("apps/api/Program.cs", 1, "AIDW_TEST_AUTH", False) in hits, hits
    assert Hit("apps/api/Seed.cs", 2, "AidwTest!1", False) in hits, hits
    assert Hit(".ai-dev-workflow/04-plan.md", 1, "AIDW_TEST_AUTH", True) in hits, hits
    assert not any(h.path == "assets/logo.png" for h in hits), "binary files are skipped"
    assert len(hits) == 3, hits

    body = issue_body("acme", "app", hits)
    assert "apps/api/Program.cs:1" in body and "AIDW_TEST_AUTH" in body and "04-plan.md" not in body, body

    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Fake GitHub API: issue listing and creation, tarball downloads, and error answers per repo name."""
        calls.append((request.method, request.url.path))
        if request.method == "GET" and request.url.path == "/repos/acme/app/issues":
            return httpx.Response(200, json=[{"title": "unrelated", "number": 1}])
        if request.method == "POST" and request.url.path == "/repos/acme/app/issues":
            return httpx.Response(201, json={"number": 7})
        if request.url.path == "/repos/acme/dup/issues":
            return httpx.Response(200, json=[{"title": ISSUE_TITLE, "number": 3}])
        if request.url.path == "/repos/acme/app/tarball":
            return httpx.Response(200, content=data)
        if request.url.path == "/repos/acme/gone/tarball":
            return httpx.Response(404, json={"message": "Not Found"})
        if request.url.path == "/repos/acme/boom/tarball":
            return httpx.Response(500, json={"message": "Internal Server Error"})
        if request.url.path == "/repos/acme/bad/tarball":
            return httpx.Response(200, content=b"not a tarball")
        if request.url.path == "/repos/acme/trunc/tarball":
            return httpx.Response(200, content=data[:20])  # real gzip header, truncated body -> EOFError
        raise AssertionError(f"unexpected {request.method} {request.url}")

    async def run() -> None:
        """Drives the scan, issue and error paths against the fake API and asserts each outcome."""
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            assert await fetch_default_branch_tarball(c, "acme", "app") == data
            assert await fetch_default_branch_tarball(c, "acme", "gone") is None
            assert await ensure_issue(c, "acme", "app", hits) == "opened #7"
            assert await ensure_issue(c, "acme", "dup", hits) == "already open #3"

            # sweep_repo error handling
            boom_lines = await sweep_repo(c, "acme", "boom", open_issues=False)
            assert len(boom_lines) == 1, boom_lines
            assert ": error: " in boom_lines[0], boom_lines

            bad_lines = await sweep_repo(c, "acme", "bad", open_issues=False)
            assert len(bad_lines) == 1, bad_lines
            assert ": error: " in bad_lines[0], bad_lines

            trunc_lines = await sweep_repo(c, "acme", "trunc", open_issues=False)
            assert len(trunc_lines) == 1, trunc_lines
            assert ": error: " in trunc_lines[0], trunc_lines

            app_lines = await sweep_repo(c, "acme", "app", open_issues=False)
            assert app_lines[0].endswith(": SEAM FOUND"), app_lines
            assert len(app_lines) == 3, app_lines  # first line + two code hits
            assert "apps/api/Program.cs:1" in app_lines[1], app_lines
            assert "apps/api/Seed.cs:2" in app_lines[2], app_lines

    asyncio.run(run())
    assert ("POST", "/repos/acme/dup/issues") not in calls, "never open a duplicate issue"
    print("legacy_seam_scan self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.legacy_seam_scan
    _demo()
