#!/usr/bin/env python3
"""Classify a captured network trace against scripts/telemetry-hosts.json (design §R, telemetry
segment step 4). scripts/telemetry-egress-capture.sh produces the trace (`tcpdump -n -r` text of DNS
plus TCP SYN / UDP 443); this file reads it.

    telemetry_egress.py classify <capture.txt> [--hosts scripts/telemetry-hosts.json] [--json <out>]
    telemetry_egress.py --selftest

Every DNS name queried and every connection made counts. A connection maps to the name whose DNS
answer carried its address; one with no matching answer is an unresolved address. Exit 1 when any
name is on the telemetry list. Names on neither list, and unresolved addresses, are reported as
unknown and do not fail the run: a human classifies them (data host -> both host files and
docs/DATA-FLOW.md; anything else -> a missing opt-out). Stdlib only."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOSTS = ROOT / "scripts" / "telemetry-hosts.json"

# `IP 172.17.0.2.39245 > 192.168.65.7.53: 4242+ [1au] A? telemetry.nextjs.org. (49)`
_QUERY = re.compile(r"IP6? \S+\.(\d+) > \S+\.53: (\d+)\+?%? ?(?:\[\w+\] )?([A-Z]+)\? (\S+?)\.? \(")
# `IP 192.168.65.7.53 > 172.17.0.2.39245: 4242 2/0/0 CNAME x.y., A 1.2.3.4 (90)`
_ANSWER = re.compile(r"IP6? \S+\.53 > \S+\.(\d+): (\d+)[*\-|$]* \d+/\d+/\d+ (.*?) \(\d+\)\s*$")
_ADDR = re.compile(r"\b(?:A|AAAA) ([0-9a-fA-F:.]+)")
_SYN = re.compile(r"IP6? \S+ > (\S+)\.(\d+): Flags \[S\]")
_UDP443 = re.compile(r"IP6? \S+ > (\S+)\.443: UDP")
_HOSTNAME = re.compile(r"(?<![\w.-])((?:[a-z0-9-]+\.)+[a-z]{2,})(?![\w-])")
_NOT_HOST = (".sh", ".json", ".md", ".py", ".yml", ".yaml", ".toml", ".env", ".txt", ".lock", ".mjs", ".js", ".ts", ".tsx", ".cs")


def load_lists(path: Path = HOSTS) -> tuple[list[str], list[str]]:
    """The telemetry and data host patterns from scripts/telemetry-hosts.json."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    return [e["host"] for e in doc["telemetry"]], [e["host"] for e in doc["data"]]


def matches(host: str, pattern: str) -> bool:
    """`*.x` matches x and every subdomain of x; anything else matches exactly."""
    host = host.lower().rstrip(".")
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


def classify(host: str, telemetry: list[str], data: list[str]) -> str:
    """'telemetry', 'data' or 'unknown' for a contacted host; telemetry wins when a host matches both."""
    if any(matches(host, p) for p in telemetry):
        return "telemetry"
    return "data" if any(matches(host, p) for p in data) else "unknown"


def parse(text: str) -> tuple[set[str], dict[str, set[str]], list[tuple[str, str]]]:
    """(names queried, address -> names whose answers carried it, connections as (address, port))."""
    pending: dict[tuple[str, str], str] = {}
    names: set[str] = set()
    addr_names: dict[str, set[str]] = {}
    conns: list[tuple[str, str]] = []
    for line in text.splitlines():
        if m := _QUERY.search(line):
            port, qid, _qtype, name = m.groups()
            name = name.lower().rstrip(".")
            pending[(port, qid)] = name
            names.add(name)
        elif m := _ANSWER.search(line):
            port, qid, answers = m.groups()
            name = pending.get((port, qid))
            if name:
                for addr in _ADDR.findall(answers):
                    addr_names.setdefault(addr, set()).add(name)
        elif m := _SYN.search(line):
            conns.append((m.group(1), m.group(2)))
        elif m := _UDP443.search(line):
            conns.append((m.group(1), "443/udp"))
    return names, addr_names, conns


def report(text: str, telemetry: list[str], data: list[str]) -> dict[str, list[str]]:
    """The capture's contacted hosts grouped by class, plus connections whose address no DNS answer named."""
    names, addr_names, conns = parse(text)
    unresolved = sorted({f"{a}:{p}" for a, p in conns if a not in addr_names})
    contacted = names | {n for a, _ in conns for n in addr_names.get(a, ())}
    out: dict[str, list[str]] = {"telemetry": [], "data": [], "unknown": []}
    for name in sorted(contacted):
        out[classify(name, telemetry, data)].append(name)
    out["unresolved_addresses"] = unresolved
    out["connections"] = sorted({f"{'/'.join(sorted(addr_names.get(a, {a})))}:{p}" for a, p in conns})
    return out


def hosts_in(text: str) -> set[str]:
    """Hostnames mentioned in `text`, excluding file names that only look like hosts."""
    return {h for h in _HOSTNAME.findall(text.lower()) if not h.endswith(_NOT_HOST)}


def data_flow_hosts(path: Path) -> set[str]:
    """Every backticked host name in DATA-FLOW.md's `## Hosts` table."""
    section = path.read_text(encoding="utf-8").split("## Hosts", 1)[1].split("\n## ", 1)[0]
    found: set[str] = set()
    for span in re.findall(r"`([^`]+)`", section):
        found |= hosts_in(span)
    return found


def env_hosts(path: Path) -> tuple[set[str], set[str]]:
    """(telemetry, data): host names on telemetry-optouts.env's `# telemetry-host:` lines -- there must
    be none, scripts/telemetry-hosts.json is the one telemetry list -- and its `# data-host:` lines (a
    data line's text after ` -- ` says where it runs, so it is not read)."""
    tel: set[str] = set()
    dat: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# telemetry-host:"):
            tel.add(line.split(":", 1)[1].strip())
        elif line.startswith("# data-host:"):
            dat |= hosts_in(line.split(":", 1)[1].split(" -- ", 1)[0])
    return tel, dat


def list_problems(telemetry: list[str], data: list[str], flow: set[str], env: tuple[set[str], set[str]]) -> list[str]:
    """Consistency problems in the host lists: a host on both lists, a DATA-FLOW.md host missing from the data
    list, or telemetry hosts listed again in telemetry-optouts.env."""
    def sample(p: str) -> list[str]:
        """Concrete hostnames to test a pattern with: a wildcard's apex and one subdomain, else the host itself."""
        return [p[2:], "probe." + p[2:]] if p.startswith("*.") else [p]

    problems = [f"{t} is on both lists" for t in telemetry for s in sample(t) if any(matches(s, d) for d in data)]
    problems += [f"{d} is on both lists" for d in data for s in sample(d) if any(matches(s, t) for t in telemetry)]
    problems += [f"DATA-FLOW.md names {h}, which the data list lacks" for h in sorted(flow) if classify(h, telemetry, data) != "data"]
    problems += [f"telemetry-optouts.env lists telemetry host {h}: keep telemetry hosts in scripts/telemetry-hosts.json only"
                 for h in sorted(env[0])]
    problems += [f"telemetry-optouts.env lists data host {h}, which the data list lacks" for h in sorted(env[1]) if classify(h, telemetry, data) != "data"]
    return sorted(set(problems))


_FIXTURE = """\
10:00:00.000001 IP 172.17.0.2.40001 > 192.168.65.7.53: 11+ A? registry.npmjs.org. (36)
10:00:00.000002 IP 192.168.65.7.53 > 172.17.0.2.40001: 11 2/0/0 CNAME npm.cdn., A 104.16.1.34 (80)
10:00:00.000003 IP 172.17.0.2.51000 > 104.16.1.34.443: Flags [S], seq 1, win 64240, length 0
10:00:00.000004 IP 172.17.0.2.40002 > 192.168.65.7.53: 12+ [1au] AAAA? telemetry.nextjs.org. (49)
10:00:00.000005 IP 192.168.65.7.53 > 172.17.0.2.40002: 12 0/1/0 (100)
10:00:00.000006 IP 172.17.0.2.40003 > 192.168.65.7.53: 13+ A? weird.example.net. (35)
10:00:00.000007 IP 192.168.65.7.53 > 172.17.0.2.40003: 13 1/0/0 A 203.0.113.9 (51)
10:00:00.000008 IP 172.17.0.2.51001 > 203.0.113.9.443: UDP, length 1200
10:00:00.000009 IP 172.17.0.2.51002 > 198.51.100.7.443: Flags [S], seq 1, win 64240, length 0
10:00:00.000010 IP 172.17.0.2.40004 > 192.168.65.7.53: 14+ A? featuregates.statsig.com. (42)
"""


def _selftest() -> None:
    """Self-check: the real lists are consistent, the parser reads a canned trace, and seeded mistakes are caught."""
    telemetry, data = load_lists()
    problems = list_problems(telemetry, data, data_flow_hosts(ROOT / "docs" / "DATA-FLOW.md"), env_hosts(ROOT / "telemetry-optouts.env"))
    assert not problems, "\n".join(problems)
    # A deliberate overlap and a DATA-FLOW host missing from `data` are caught.
    assert list_problems(["x.example.com"], ["*.example.com"], set(), (set(), set()))
    assert list_problems(telemetry, [d for d in data if d != "mirror.gcr.io"], {"mirror.gcr.io"}, (set(), set()))
    # A second telemetry list growing back in telemetry-optouts.env is caught (one source of truth).
    assert list_problems(telemetry, data, set(), ({"telemetry.nextjs.org"}, set()))
    assert matches("a.b.statsig.com", "*.statsig.com") and matches("statsig.com", "*.statsig.com") and not matches("notstatsig.com", "*.statsig.com")
    got = report(_FIXTURE, telemetry, data)
    assert got["telemetry"] == ["featuregates.statsig.com", "telemetry.nextjs.org"], got
    assert got["data"] == ["registry.npmjs.org"] and got["unknown"] == ["weird.example.net"], got
    assert got["unresolved_addresses"] == ["198.51.100.7:443"], got
    assert "registry.npmjs.org:443" in got["connections"] and "weird.example.net:443/udp" in got["connections"], got
    clean = "\n".join(line for line in _FIXTURE.splitlines() if "nextjs" not in line and "statsig" not in line and "40002" not in line)
    assert report(clean, telemetry, data)["telemetry"] == []
    print(f"telemetry_egress self-check: ok ({len(telemetry)} telemetry, {len(data)} data hosts)")


def main(argv: list[str] | None = None) -> int:
    """CLI: `classify <capture>` prints the classified hosts and exits 1 on any telemetry hit; `--selftest` runs
    the self-check."""
    ap = argparse.ArgumentParser(prog="telemetry_egress")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("classify")
    c.add_argument("capture", type=Path)
    c.add_argument("--hosts", type=Path, default=HOSTS)
    c.add_argument("--json", type=Path)
    args = ap.parse_args(argv)
    if args.selftest:
        _selftest()
        return 0
    if args.cmd != "classify":
        ap.error("classify <capture.txt> or --selftest")
    telemetry, data = load_lists(args.hosts)
    got = report(args.capture.read_text(encoding="utf-8", errors="replace"), telemetry, data)
    for kind in ("telemetry", "unknown", "data"):
        print(f"{kind}: {', '.join(got[kind]) or '-'}")
    print(f"unresolved addresses: {', '.join(got['unresolved_addresses']) or '-'}")
    print(f"connections: {len(got['connections'])}")
    if args.json:
        args.json.write_text(json.dumps(got, indent=2) + "\n", encoding="utf-8")
    if got["telemetry"]:
        print(f"FAIL: {len(got['telemetry'])} telemetry host(s) contacted", file=sys.stderr)
        return 1
    print("OK: no telemetry host contacted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
