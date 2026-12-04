#!/usr/bin/env python3
"""Corresponding source for a release (license-compliance segment, step 3; design §S).

  release-sources.py --policy license-policy.json --sbom A.spdx.json [--sbom B ...] --out DIR [--cache DIR]
                     [--artifact NAME]
  release-sources.py --selftest

Reads the release images' SPDX SBOMs (as the license gate filled them), selects every component whose
license the policy classes copyleft_process -- no permissive OR-alternative; a distro package matched
by a copyleft_process exception unless every id it declares is permissive -- and fetches the source of
that exact version:
  deb     Launchpad's source files for the source package (.dsc, orig, debian), via its API
  pypi    the sdist, checked against PyPI's sha256
  npm     the registry tarball, checked against its sha512 integrity
  golang  the module zip from proxy.golang.org
  cargo   the .crate from static.crates.io
  github  the tag's source tarball
An exceptions entry may name its own "source_urls" (templates with {name} and {version}) where the
type's default is not the source -- a prebuilt binary shipped in an npm package, whose source is the
upstream project's tag. Writes every file plus SOURCES.md (component -> file -> sha256) into DIR;
release.yml pushes DIR as
ghcr.io/ratifyr/<NAME>:<tag> (--artifact; default ratifyr-sources, the ratifyr release; ratifyr/images
passes <image>-sources). Any source it cannot get fails the run (exit 1), after trying
all of them. --cache keeps fetched files between runs (security-pocket versions leave Launchpad).
Components the SBOM gives no license (dependencies read out of a compiled binary) are the license
gate's to judge, not this script's. Stdlib only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "ratifyr-release-sources"


def _https_only_opener() -> urllib.request.OpenerDirector:
    """An opener with no http, ftp, file or data handler: neither a source URL nor a redirect from
    one can leave https (urlopen's default opener follows a redirect to any of those schemes)."""
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.ProxyHandler(), urllib.request.UnknownHandler(), urllib.request.HTTPSHandler(),
                    urllib.request.HTTPRedirectHandler(), urllib.request.HTTPDefaultErrorHandler(),
                    urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


_HTTPS_ONLY = _https_only_opener()


RETRIES = 3  # Launchpad and PyPI answer 503 for minutes at a time; a 4xx is never retried


def http_get(url: str, *, pause: float = 10.0, send=None) -> bytes:
    """Fetches an https URL through the https-only opener (`send` replaces it in the selftest); any other scheme
    raises ValueError. A 5xx or 429 reply, or a network error, is retried RETRIES times after pause, 2*pause, ...
    seconds, then raised."""
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError(f"refusing a non-https source URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    send = send or _HTTPS_ONLY.open
    for attempt in range(RETRIES + 1):
        try:
            with send(req, timeout=120) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:  # before URLError, its base class
            if attempt == RETRIES or (exc.code < 500 and exc.code != 429):
                raise
        except urllib.error.URLError as exc:
            if attempt == RETRIES or not isinstance(exc.reason, OSError):
                raise
        except OSError:  # timeouts and resets while reading
            if attempt == RETRIES:
                raise
        time.sleep(pause * (attempt + 1))
    raise AssertionError("unreachable")


def parse_purl(purl: str) -> dict:
    """pkg:type/namespace/name@version?qualifiers -> parts (percent-decoded)."""
    m = re.fullmatch(r"pkg:([^/]+)/([^@?#]+)(?:@([^?#]+))?(?:\?([^#]*))?(?:#.*)?", purl)
    if not m:
        raise ValueError(f"not a purl: {purl}")
    path = [urllib.parse.unquote(p) for p in m.group(2).split("/")]
    quals = dict(urllib.parse.parse_qsl(m.group(4) or ""))
    return {"type": m.group(1), "namespace": "/".join(path[:-1]), "name": path[-1],
            "version": urllib.parse.unquote(m.group(3) or ""), "qualifiers": quals}


def _ids(expr: str) -> list[str]:
    """The license ids in an SPDX expression, with AND, OR and parentheses removed."""
    return [s.strip() for s in re.split(r"\s+(?:AND|OR)\s+", expr.replace("(", " ").replace(")", " ")) if s.strip()]


def _match(pattern: str, value: str) -> bool:
    """Whether `value` matches `pattern`: an exact match, `*`, or a trailing-`*` prefix."""
    return pattern in ("*", value) or (pattern.endswith("*") and value.startswith(pattern[:-1]))


def exception_for(pkg: dict, policy: dict) -> dict | None:
    """The policy exception that applies to a package (by purl prefix or name, and version range), or None."""
    purl = purl_of(pkg)
    return next((e for e in policy.get("exceptions", [])
                 if (purl.startswith(e["purl_prefix"]) if e.get("purl_prefix") else _match(e["name"], pkg.get("name", "")))
                 and _match(e.get("version_range", "*"), pkg.get("versionInfo", ""))), None)


def needs_source(pkg: dict, policy: dict) -> bool:
    """Whether a package's license makes it a copyleft_process component whose source the release must publish
    (a permissive OR choice does not)."""
    expr = pkg.get("licenseConcluded") if pkg.get("licenseConcluded") not in (None, "", "NOASSERTION") else pkg.get("licenseDeclared")
    if not expr or expr in ("NOASSERTION", "NONE"):
        return False
    ids, permissive, copyleft = _ids(expr), set(policy["permissive"]), set(policy["copyleft_process"])
    if re.search(r"\bOR\b", expr) and any(i in permissive for i in ids):
        return False
    if any(i in copyleft for i in ids):
        return True
    exc = exception_for(pkg, policy)
    return bool(exc and exc.get("class") == "copyleft_process" and not all(i in permissive for i in ids))


def purl_of(pkg: dict) -> str:
    """A package's purl from its SPDX external references, or empty."""
    return next((r["referenceLocator"] for r in pkg.get("externalRefs", []) if r.get("referenceType") == "purl"), "")


def _go_escape(path: str) -> str:
    """A Go module path escaped for the module proxy (each capital letter becomes `!` plus its lower case)."""
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)


def _deb_sources(p: dict, name: str, version: str, get_json) -> list[tuple[str, str, str | None]]:
    """A Debian/Ubuntu package's source files (the upstream source package's, by Launchpad), no digest."""
    src, _, srcver = p["qualifiers"].get("upstream", name).partition("@")
    api = ("https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&exact_match=true"
           f"&source_name={urllib.parse.quote(src)}&version={urllib.parse.quote(srcver or version)}")
    entries = get_json(api).get("entries", [])
    if not entries:
        raise LookupError(f"Launchpad has no source {src} {srcver or version}")
    urls = get_json(entries[0]["self_link"] + "?ws.op=sourceFileUrls")
    return [(u, urllib.parse.unquote(u.rsplit("/", 1)[-1]), None) for u in urls]


def _pypi_sources(name: str, version: str, get_json) -> list[tuple[str, str, str | None]]:
    """A PyPI release's sdist with its sha256; LookupError when the release has none."""
    meta = get_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json")
    sdist = next((u for u in meta.get("urls", []) if u.get("packagetype") == "sdist"), None)
    if not sdist:
        raise LookupError(f"PyPI has no sdist for {name} {version}")
    return [(sdist["url"], sdist["filename"], "sha256:" + sdist["digests"]["sha256"])]


def _npm_sources(p: dict, name: str, version: str, get_json) -> list[tuple[str, str, str | None]]:
    """An npm version's registry tarball, with its sha512 integrity when the registry gives one."""
    full = f"{p['namespace']}/{name}" if p["namespace"] else name
    dist = get_json(f"https://registry.npmjs.org/{full.replace('/', '%2F')}/{urllib.parse.quote(version)}")["dist"]
    integrity = dist.get("integrity", "")
    return [(dist["tarball"], dist["tarball"].rsplit("/", 1)[-1],
             "sha512b64:" + integrity.split("-", 1)[1] if integrity.startswith("sha512-") else None)]


def plan(p: dict, get_json, source_urls: list[str] | None = None) -> list[tuple[str, str, str | None]]:
    """(url, file name, expected digest "algo:hex-or-b64" or None) for one component's source."""
    name, version = p["name"], p["version"]
    if source_urls:
        urls = [u.format(name=name, version=version) for u in source_urls]
        return [(u, f"{name}-{version}-{u.rsplit('/', 1)[-1]}", None) for u in urls]
    if p["type"] == "deb":
        return _deb_sources(p, name, version, get_json)
    if p["type"] == "pypi":
        return _pypi_sources(name, version, get_json)
    if p["type"] == "npm":
        return _npm_sources(p, name, version, get_json)
    if p["type"] == "golang":
        module = f"{p['namespace']}/{name}" if p["namespace"] else name
        return [(f"https://proxy.golang.org/{_go_escape(module)}/@v/{_go_escape(version)}.zip",
                 f"{module.replace('/', '_')}-{version}.zip", None)]
    if p["type"] == "cargo":
        return [(f"https://static.crates.io/crates/{name}/{name}-{version}.crate", f"{name}-{version}.crate", None)]
    if p["type"] == "github":
        return [(f"https://github.com/{p['namespace']}/{name}/archive/refs/tags/{version}.tar.gz",
                 f"{p['namespace']}_{name}-{version}.tar.gz", None)]
    raise LookupError(f"no source fetcher for purl type {p['type']!r}")


def _verify(data: bytes, expected: str | None) -> None:
    """Raises when downloaded bytes do not match the expected `algo:digest` (sha512b64 or any hashlib name);
    no expectation passes."""
    if not expected:
        return
    algo, _, want = expected.partition(":")
    got = (base64.b64encode(hashlib.sha512(data).digest()).decode() if algo == "sha512b64"
           else hashlib.new(algo, data).hexdigest())
    if got != want:
        raise ValueError(f"checksum mismatch ({algo})")


def _select(sboms: list[dict], policy: dict) -> dict[tuple, tuple[dict, str]]:
    """Every package across the SBOMs that needs its source published (not the product itself), once per
    (purl type, upstream source or name, version): its parsed purl, license expression and any source URLs
    its policy exception names."""
    selected: dict[tuple, tuple[dict, str]] = {}
    for sbom in sboms:
        for pkg in sbom.get("packages", []):
            purl = purl_of(pkg)
            if not purl or pkg.get("name") in policy.get("self", []) or not needs_source(pkg, policy):
                continue
            p = parse_purl(purl)
            key = (p["type"], p["qualifiers"].get("upstream", p["name"]) if p["type"] == "deb" else p["namespace"] + "/" + p["name"], p["version"])
            expr = pkg.get("licenseConcluded") if pkg.get("licenseConcluded") not in (None, "", "NOASSERTION") else pkg.get("licenseDeclared")
            selected.setdefault(key, (p, expr, (exception_for(pkg, policy) or {}).get("source_urls")))
    return selected


def _store_archive(url: str, fname: str, expected: str | None, out: pathlib.Path, cache: pathlib.Path | None, fetch) -> bytes:
    """Fetches one archive (from `cache` when it holds it), checks its digest, writes it into `out` as `fname`,
    keeps a cached copy, and returns its bytes."""
    cached = cache / fname if cache else None
    if cached and cached.exists():
        data = cached.read_bytes()
    else:
        data = fetch(url)
    _verify(data, expected)
    (out / fname).write_bytes(data)
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
        if not cached.exists():
            cached.write_bytes(data)
    return data


def collect(sboms: list[dict], policy: dict, out: pathlib.Path, cache: pathlib.Path | None,
            fetch=http_get, get_json=None, artifact: str = "ratifyr-sources") -> tuple[list[tuple], list[str]]:
    """Selects every package across the SBOMs that needs its source published, fetches each archive once into
    `out` (through `cache`), and returns the SOURCES.md rows and the components whose source could not be
    fetched."""
    get_json = get_json or (lambda url: json.loads(fetch(url)))
    selected = _select(sboms, policy)
    out.mkdir(parents=True, exist_ok=True)
    rows, failures = [], []
    stored: dict[str, tuple[str, str]] = {}  # url -> (file, sha256): one archive several components share
    for (kind, ident, version), (p, expr, source_urls) in sorted(selected.items()):
        try:
            for url, fname, expected in plan(p, get_json, source_urls):
                if url in stored:
                    rows.append((f"{kind}:{ident.strip('/')}", version, expr) + stored[url])
                    continue
                fname = f"{kind}-{fname}"
                data = _store_archive(url, fname, expected, out, cache, fetch)
                stored[url] = (fname, hashlib.sha256(data).hexdigest())
                rows.append((f"{kind}:{ident.strip('/')}", version, expr) + stored[url])
        except Exception as exc:  # noqa: BLE001 -- every failure is listed, then the run fails
            failures.append(f"{kind}:{ident.strip('/')} {version}: {exc}")
    lines = ["# Corresponding source", "",
             "The exact source of every copyleft component in this release's images, pushed beside them as",
             f"`ghcr.io/ratifyr/{artifact}:<tag>` (GPLv2 §3(a), GPLv3 §6(d)). Generated by",
             "scripts/release-sources.py from the image SBOMs.", "",
             "| Component | Version | License | File | sha256 |", "|---|---|---|---|---|"]
    lines += [f"| {c} | {v} | {e} | {f} | {h} |" for c, v, e, f, h in rows]
    (out / "SOURCES.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rows, failures


def _selftest() -> None:
    """Self-check against a fixture SBOM and policy with faked fetches: selection, deb, PyPI, npm, Go and
    Temurin sources, one fetch for a shared URL, checksum mismatches, unavailable sources and https-only
    fetching."""
    TEMURIN = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/OpenJDK21U-jdk-sources_21.0.13_9.tar.gz"
    policy = {"permissive": ["MIT", "Apache-2.0"], "copyleft_process": ["GPL-2.0-only", "LGPL-2.1-only", "LGPL-3.0-or-later"],
              "self": ["ratifyr"], "exceptions": [
                  {"name": "*", "purl_prefix": "pkg:deb/ubuntu/", "version_range": "*", "any_expression": True, "class": "copyleft_process"},
                  {"name": "@img/sharp-libvips-*", "version_range": "*", "class": "copyleft_process",
                   "source_urls": ["https://github.com/lovell/sharp-libvips/archive/refs/tags/v{version}.tar.gz"]},
                  # A jar bundled in ZAP: Maven purls have no default fetcher, and syft may guess the groupId
                  # (com.sun here, javax.help on Central), so the entry names the real sources jar.
                  {"name": "javahelp", "version_range": "2.0.05", "class": "copyleft_process",
                   "source_urls": ["https://repo1.maven.org/maven2/javax/help/javahelp/{version}/javahelp-{version}-sources.jar"]},
                  # ZAP's pinned Temurin JRE: the generic openjdk component and the jrt-fs jar inside it share
                  # one Adoptium -sources tarball (jrt-fs's version carries no build number to template).
                  {"name": "openjdk", "version_range": "21.0.13+9-LTS", "class": "copyleft_process", "source_urls": [TEMURIN]},
                  {"name": "jrt-fs", "purl_prefix": "pkg:maven/jrt-fs/", "version_range": "21.0.13", "class": "copyleft_process",
                   "source_urls": [TEMURIN]}]}
    def pkg(name, purl, lic):
        """A minimal SPDX package entry with the given name, purl and declared license."""
        return {"name": name, "versionInfo": urllib.parse.unquote(purl.split("@")[1].split("?")[0]), "licenseDeclared": lic,
                                       "externalRefs": [{"referenceType": "purl", "referenceLocator": purl}]}
    sbom = {"packages": [
        pkg("bash", "pkg:deb/ubuntu/bash@5.2-1?arch=amd64&distro=ubuntu-24.04", "GPL-3.0-or-later"),
        pkg("libc6", "pkg:deb/ubuntu/libc6@2.39-0ubuntu8?arch=amd64&upstream=glibc", "LGPL-2.1-only AND GPL-2.0-only"),
        pkg("libc-bin", "pkg:deb/ubuntu/libc-bin@2.39-0ubuntu8?arch=amd64&upstream=glibc", "LGPL-2.1-only"),
        pkg("libmit", "pkg:deb/ubuntu/libmit@1.0?arch=amd64", "MIT"),
        pkg("chardet", "pkg:pypi/chardet@5.2.0", "LGPL-2.1-only"),
        pkg("dual", "pkg:npm/dual@1.0.0", "GPL-2.0-only OR MIT"),
        pkg("left-pad", "pkg:npm/left-pad@1.3.0", "MIT"),
        pkg("unknown-go", "pkg:golang/github.com/x/y@v1.0.0", "NOASSERTION"),
        pkg("ratifyr", "pkg:npm/ratifyr@0.1.0", "GPL-2.0-only"),
        pkg("missing", "pkg:pypi/missing@1.0", "GPL-2.0-only"),
        pkg("@img/sharp-libvips-linux-x64", "pkg:npm/%40img/sharp-libvips-linux-x64@1.3.4", "LGPL-3.0-or-later"),
        pkg("javahelp", "pkg:maven/com.sun/javahelp@2.0.05", "GPL-2.0-only WITH Classpath-exception-2.0"),
        pkg("openjdk", "pkg:generic/oracle/openjdk@21.0.13%2B9-LTS?repository_url=https%3A%2F%2Fgithub.com%2Fadoptium%2Fjdk21u.git",
            "GPL-2.0-only WITH Classpath-exception-2.0"),
        pkg("jrt-fs", "pkg:maven/jrt-fs/jrt-fs@21.0.13", "GPL-2.0-only WITH Classpath-exception-2.0"),
    ]}
    assert needs_source(sbom["packages"][0], policy) and not needs_source(sbom["packages"][3], policy)
    assert not needs_source(sbom["packages"][5], policy) and not needs_source(sbom["packages"][7], policy)
    blobs = {"https://lp/bash.dsc": b"dsc", "https://lp/bash.orig.tar.gz": b"orig",
             "https://github.com/lovell/sharp-libvips/archive/refs/tags/v1.3.4.tar.gz": b"upstream",
             "https://lp/glibc.dsc": b"gdsc", "https://files/chardet-5.2.0.tar.gz": b"sdist",
             "https://repo1.maven.org/maven2/javax/help/javahelp/2.0.05/javahelp-2.0.05-sources.jar": b"jar",
             TEMURIN: b"temurin-src"}
    calls: list[str] = []

    def fetch(url: str) -> bytes:
        """Stub fetch: records the URL and serves the fixture bytes, or fails as a 404."""
        calls.append(url)
        if url not in blobs:
            raise OSError("404")
        return blobs[url]

    def get_json(url: str):
        """Stub for the Launchpad API: answers the archive and source-file lookups the fixture needs."""
        if "source_name=bash" in url:
            return {"entries": [{"self_link": "https://lp/api/bash"}]}
        if "source_name=glibc" in url and "version=2.39-0ubuntu8" in url:
            return {"entries": [{"self_link": "https://lp/api/glibc"}]}
        if url == "https://lp/api/bash?ws.op=sourceFileUrls":
            return ["https://lp/bash.dsc", "https://lp/bash.orig.tar.gz"]
        if url == "https://lp/api/glibc?ws.op=sourceFileUrls":
            return ["https://lp/glibc.dsc"]
        if url.startswith("https://pypi.org/pypi/chardet/"):
            return {"urls": [{"packagetype": "sdist", "url": "https://files/chardet-5.2.0.tar.gz", "filename": "chardet-5.2.0.tar.gz",
                              "digests": {"sha256": hashlib.sha256(b"sdist").hexdigest()}}]}
        if url.startswith("https://pypi.org/pypi/missing/"):
            return {"urls": []}
        raise OSError(f"unexpected {url}")

    with tempfile.TemporaryDirectory() as tmp:
        out, cache = pathlib.Path(tmp, "out"), pathlib.Path(tmp, "cache")
        rows, failures = collect([sbom], policy, out, cache, fetch, get_json)
        md = _selftest_first_run(rows, failures, calls, out, TEMURIN)
        # The cache answers the second run: no archive is fetched again.
        calls.clear()
        shutil.rmtree(out)
        collect([sbom], policy, out, cache, fetch, get_json)
        assert not [c for c in calls if not c.startswith("https://lp/api") and "pypi.org" not in c], calls
        assert "`ghcr.io/ratifyr/ratifyr-sources:<tag>`" in md  # the ratifyr release's default name
        collect([sbom], policy, pathlib.Path(tmp, "out3"), cache, fetch, get_json, artifact="imagescan-sources")
        assert "`ghcr.io/ratifyr/imagescan-sources:<tag>`" in (pathlib.Path(tmp, "out3") / "SOURCES.md").read_text(encoding="utf-8")
        # A checksum mismatch is a failure, never a silently wrong archive.
        blobs["https://files/chardet-5.2.0.tar.gz"] = b"tampered"
        shutil.rmtree(cache)
        _, failures = collect([sbom], policy, pathlib.Path(tmp, "out2"), None, fetch, get_json)
        assert any("chardet" in f and "checksum mismatch" in f for f in failures), failures
    _selftest_https_only()
    print("release-sources self-check: ok")


def _selftest_first_run(rows: list[tuple], failures: list[str], calls: list[str], out: pathlib.Path, temurin: str) -> str:
    """Self-check of the first collect run: the archives stored, one source package for libc6 and libc-bin, the
    JRE and its jar sharing one archive fetched once, the missing sdist listed, and the SOURCES.md row; returns
    SOURCES.md's text."""
    files = {r[3] for r in rows}
    assert files == {"deb-bash.dsc", "deb-bash.orig.tar.gz", "deb-glibc.dsc", "pypi-chardet-5.2.0.tar.gz",
                     "npm-sharp-libvips-linux-x64-1.3.4-v1.3.4.tar.gz",  # the upstream tag, not the binary package
                     "maven-javahelp-2.0.05-javahelp-2.0.05-sources.jar",  # Central's sources jar, real groupId
                     "generic-openjdk-21.0.13+9-LTS-OpenJDK21U-jdk-sources_21.0.13_9.tar.gz"}, files
    assert sum(1 for r in rows if r[0] == "deb:glibc") == 1, "one source package for libc6 and libc-bin"
    # The JRE and the jar inside it: two rows, one stored archive, fetched once.
    temurin_rows = [r for r in rows if r[0] in ("generic:oracle/openjdk", "maven:jrt-fs/jrt-fs")]
    assert len(temurin_rows) == 2 and len({r[3] for r in temurin_rows}) == 1, temurin_rows
    assert calls.count(temurin) == 1 and len(list(out.glob("*OpenJDK21U*"))) == 1, calls
    assert failures == ["pypi:missing 1.0: PyPI has no sdist for missing 1.0"], failures
    md = (out / "SOURCES.md").read_text(encoding="utf-8")
    assert f"| pypi:chardet | 5.2.0 | LGPL-2.1-only | pypi-chardet-5.2.0.tar.gz | {hashlib.sha256(b'sdist').hexdigest()} |" in md
    return md


def _selftest_https_only() -> None:
    """Self-check that fetching is https only, redirects included, and of purl namespace decoding and Go
    module-path escaping."""
    # https only, redirects included: the opener has no handler for any other scheme.
    for url in ("http://example.invalid/a.tar.gz", "file:///etc/passwd", "ftp://example.invalid/a"):
        try:
            http_get(url)
            raise AssertionError(f"fetched {url}")
        except ValueError:
            pass
    try:
        _HTTPS_ONLY.open("http://127.0.0.1:9/redirected")  # what a redirect to http would reach
        raise AssertionError("the https-only opener opened an http URL")
    except urllib.error.URLError as exc:
        assert "unknown url type" in str(exc.reason), exc
    # retries: a 503 then 200 succeeds on the second try; a 404 fails at once; RETRIES 503s in a row fail.
    import io
    for codes, want, calls in (([503, 200], b"ok", 2), ([404, 200], 404, 1), ([503] * (RETRIES + 1), 503, RETRIES + 1)):
        replies, sent = list(codes), []

        def fake_send(req, timeout, replies=replies, sent=sent):
            """One scripted reply per call: 200 is a body, anything else an HTTPError."""
            sent.append(req.full_url)
            code = replies.pop(0)
            if code != 200:
                raise urllib.error.HTTPError(req.full_url, code, "fake", {}, None)
            return io.BytesIO(b"ok")

        try:
            got = http_get("https://example.invalid/a.tar.gz", pause=0, send=fake_send)
        except urllib.error.HTTPError as exc:
            got = exc.code
        assert (got, len(sent)) == (want, calls), (codes, got, len(sent))
    assert parse_purl("pkg:npm/%40scope/pkg@1.0.0")["namespace"] == "@scope"
    assert _go_escape("github.com/BurntSushi/toml") == "github.com/!burnt!sushi/toml"


def main(argv: list[str]) -> int:
    """Command line: --selftest, or --policy/--sbom/--out (and optional --cache, --artifact) to fetch and
    record every source; exits 1 when any is unavailable."""
    if argv[:1] == ["--selftest"]:
        _selftest()
        return 0
    def opt(name):
        """Every value given for one option."""
        return [argv[i + 1] for i, a in enumerate(argv) if a == name]
    if not (opt("--policy") and opt("--sbom") and opt("--out")):
        print(__doc__)
        return 2
    policy = json.loads(pathlib.Path(opt("--policy")[0]).read_text(encoding="utf-8"))
    sboms = [json.loads(pathlib.Path(s).read_text(encoding="utf-8")) for s in opt("--sbom")]
    cache = pathlib.Path(opt("--cache")[0]) if opt("--cache") else None
    artifact = opt("--artifact")[0] if opt("--artifact") else "ratifyr-sources"
    rows, failures = collect(sboms, policy, pathlib.Path(opt("--out")[0]), cache, artifact=artifact)
    print(f"release-sources: {len(rows)} source files, {len(failures)} unavailable")
    for f in failures:
        print(f"::error::source unavailable: {f}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
