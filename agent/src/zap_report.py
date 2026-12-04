"""ZAP's `traditional-json` report -> masked alerts, fix-loop entries and findings (ZAP design 2026-10-24
§4-5, plan Task 3). Pure.

Field names are the 2026-10-24 spike's (Q5): site[].alerts[] with pluginid, name, riskcode,
confidence, cweid and solution, and instances[] with uri, method, param, attack and evidence. Every
value is a string. An admin filter (zap_plan's alertFilter, newRisk "False Positive") arrives as
confidence "0": those alerts go to `filtered`, never `alerts`, so they never block.

Masking happens as the report is read, before anything else touches the text: every instance field,
the alert name and the solution, with redaction.encoded_masker (raw, percent-encoded, HTML-entity
and JSON-escaped spellings). An instance's path is decoded ONCE, here, and the decoded form is masked
too; nothing downstream decodes again, so no decode can bring a secret back.

Self-check: `cd agent && uv run python -m src.zap_report`.
"""

from __future__ import annotations

import dataclasses
import html
import json
import re
from typing import Any, Callable, Iterable, Literal, TypedDict
from urllib.parse import unquote, urlsplit

from . import config, redaction, sarif, zap_plan
from .text_truncate import truncate_middle


class ZapInstance(TypedDict):
    """One place a ZAP alert was seen: method, masked URL and path, parameter, attack and evidence."""
    method: str
    url: str  # as ZAP wrote it, masked
    path: str  # the URL's path, percent-decoded once and then masked (titles, finding keys)
    param: str
    attack: str
    evidence: str


class ZapAlert(TypedDict):
    """One ZAP alert as the platform keeps it: rule id, name, risk, confidence, CWE, plain-text solution and
    its instances."""
    rule_id: str  # ZAP's pluginid, the id an alertFilter names
    name: str
    risk: str  # Informational | Low | Medium | High
    confidence: str
    cwe: str | None  # "CWE-693"
    solution: str  # plain text
    instances: list[ZapInstance]


class ZapResult(TypedDict):
    """A parsed ZAP scan: its status, the open alerts, the alerts filters moved aside, and how the app was booted."""
    status: Literal["complete", "incomplete", "failed"]
    alerts: list[ZapAlert]
    filtered: list[ZapAlert]
    boot: str


_RISKS = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
_RISK_RANK = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3}
_CONFIDENCES = {"0": "False Positive", "1": "Low", "2": "Medium", "3": "High", "4": "Confirmed"}
_FALSE_POSITIVE = "0"
BLOCKING_RISKS = frozenset({"Medium", "High"})  # user decision (design §5): Medium+ blocks
_SEVERITY = {"Informational": "info", "Low": "low", "Medium": "medium", "High": "high"}
_TAG = re.compile(r"<[^>]+>")


class _Unreadable(Exception):
    """The report parsed as JSON but isn't ZAP's report shape."""


def _plain(text: object) -> str:
    """ZAP's solution is HTML (`<p>...</p>`): tags out, entities decoded, whitespace collapsed."""
    return " ".join(html.unescape(_TAG.sub(" ", str(text or ""))).split())


def _decoded_path(url: str) -> str:
    """The URL's path percent-decoded once, '/' when it has none or does not parse."""
    try:
        path = urlsplit(url).path
    except ValueError:
        path = ""
    return unquote(path) or "/"


def _listed(value: object) -> list:
    """`value` as a list ([] for None); raises _Unreadable for anything else."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise _Unreadable
    return value


def _alert(raw: object, mask: Callable[[object], str]) -> tuple[ZapAlert, bool]:
    """One raw ZAP alert as a masked ZapAlert, and whether a filter moved it aside. Raises _Unreadable for a
    shape or risk this parser cannot rank, so it never reads as not blocking."""
    if not isinstance(raw, dict):
        raise _Unreadable
    risk = _RISKS.get(str(raw.get("riskcode")))
    if risk is None or not raw.get("pluginid"):
        raise _Unreadable  # a risk this parser can't rank must not read as "not blocking"
    instances = _listed(raw.get("instances"))
    if not all(isinstance(i, dict) for i in instances):
        raise _Unreadable
    confidence = str(raw.get("confidence"))
    cwe = str(raw.get("cweid") or "").strip()
    alert: ZapAlert = {
        "rule_id": str(raw["pluginid"]),
        "name": mask(raw.get("name") or raw.get("alert")),
        "risk": risk,
        "confidence": _CONFIDENCES.get(confidence, confidence),
        "cwe": f"CWE-{cwe}" if cwe.isdigit() and cwe != "0" else None,  # ZAP writes -1 for none
        "solution": mask(_plain(raw.get("solution"))),
        "instances": [
            {
                "method": str(i.get("method") or "").upper(),
                "url": mask(i.get("uri")),
                "path": mask(_decoded_path(str(i.get("uri") or ""))),
                "param": mask(i.get("param")),
                "attack": mask(i.get("attack")),
                "evidence": mask(i.get("evidence")),
            }
            for i in instances
        ],
    }
    return alert, confidence == _FALSE_POSITIVE


def _apply_filters(found: list[tuple[ZapAlert, bool]], usable: list[tuple[object, str]]) -> list[tuple[ZapAlert, bool]]:
    """Defense against spike Q2 (traditional-json can copy instance lists between a rule's open and
    False Positive groups): each filter's own regex -- a repo admin's AND the platform default ones
    (`/_next/**`, favicon, the anti-CSRF origin filter), which hit the highest instance counts and so
    are the likeliest to be copied -- is applied again here. An open instance it covers moves to
    `filtered`. An open alert never loses EVERY instance this way: ZAP itself judged something under
    it unfiltered, so its listing is the suspect one and the alert stays open (fail closed).
    `usable` is already-resolved (rule_id, url_regex) pairs."""
    if not usable:
        return found
    out: list[tuple[ZapAlert, bool]] = []
    for alert, filtered in found:
        regexes = [re.compile(rx) for rule, rx in usable if str(rule) == alert["rule_id"]]
        covered = [any(rx.fullmatch(i["url"]) for rx in regexes) for i in alert["instances"]]
        if filtered or not any(covered) or all(covered):
            out.append((alert, filtered))
            continue
        out.append(({**alert, "instances": [i for i, c in zip(alert["instances"], covered) if not c]}, False))
        out.append(({**alert, "confidence": _CONFIDENCES[_FALSE_POSITIVE],
                     "instances": [i for i, c in zip(alert["instances"], covered) if c]}, True))
    return out


def _is_bare_origin(url: str) -> bool:
    """True if `url` is an origin with an EMPTY path (`scheme://host[:port]`, no '/') -- ZAP's
    site-node construct, not a page. The real root is '/' (path '/', seeded and scanned on its own),
    and a genuine header gap there fires on '/'. A bare-origin message is whatever the server returns
    to ZAP's first/odd contact at the authority -- a normalization redirect, a HEAD/OPTIONS, or a
    server-layer 400 to a malformed request -- which can skip the app's header pipeline while every
    real page carries the header (verified live 2026-10-27: the authed Next root returns 307 WITH
    CSP + X-Frame on both `http://h:3000` and `http://h:3000/`, yet ZAP flagged only the bare form)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.path == "" and not parts.query and not parts.fragment


def _strip_bare_origin(found: list[tuple[ZapAlert, bool]]) -> list[tuple[ZapAlert, bool]]:
    """Move every open alert's bare-origin instances (empty path) to `filtered`, keeping its real-page
    instances open. Framework-independent and scanner-level: the bare-origin site node is ZAP's own
    construct, never a navigable page, so a finding recorded only there is an artifact no app change
    clears (the e2e fixer otherwise loops to its cap on it). An active-scan finding needs a param or
    injection point, which an empty-path no-query URL has none of, so this never hides a real one; and
    a real header gap on the root still fires on '/' (non-empty path), which is untouched here."""
    out: list[tuple[ZapAlert, bool]] = []
    for alert, filtered in found:
        if filtered:
            out.append((alert, filtered))
            continue
        bare = [i for i in alert["instances"] if _is_bare_origin(i["url"])]
        if not bare:
            out.append((alert, filtered))
            continue
        real = [i for i in alert["instances"] if not _is_bare_origin(i["url"])]
        if real:
            out.append(({**alert, "instances": real}, False))
        out.append(({**alert, "confidence": _CONFIDENCES[_FALSE_POSITIVE], "instances": bare}, True))
    return out


def _report_sites(text: str) -> list[dict] | str:
    """The report's site list, or the status a document that is not a usable report reads as:
    "incomplete" for empty text, a report cut off mid-JSON or one that reached no site; "failed" for
    text that is not a ZAP report, or a site without an alerts list. Pure."""
    if not text:
        return "incomplete"
    try:
        doc = json.loads(text)
    except RecursionError:
        return "failed"  # nesting no ZAP report has
    except ValueError:
        # ponytail: any "{"-led text that fails to parse counts as a report cut off mid-write; a
        # report corrupted mid-file would read incomplete, not failed. Both are NOT_MEASURED.
        return "incomplete" if text.startswith("{") else "failed"
    sites = doc.get("site") if isinstance(doc, dict) else None
    if not isinstance(sites, list) or not all(isinstance(s, dict) and isinstance(s.get("alerts"), list) for s in sites):
        return "failed"  # a site without an alerts list is not "a site with no alerts"
    if not sites:
        return "incomplete"
    return sites


def parse_report(
    raw: str | None,
    *,
    secrets: Iterable[str],
    boot: Literal["production", "development"],
    filters: Iterable[dict] = (),
    default_filters: Iterable[dict] = (),
) -> ZapResult:
    """`raw` is the report file's text. P20: the caller (T7) applies P15 first -- a bad exit code or
    no report file at all is the caller's `failed`, decided before this parser runs. Here:
    - complete: a ZAP report naming at least one site, each with an alerts list;
    - incomplete: empty content, a report cut off mid-JSON, or one that reached no site at all
      (`{"site": []}`: nothing was scanned, so it must never read clean);
    - failed: text that isn't a ZAP report, including a risk code this parser can't rank.
    `filters` are the admin rows the plan was built with; `default_filters` are the platform's own
    `alertFilter` dicts ({ruleId, url, urlRegex}); both are re-applied by _apply_filters."""
    if boot not in ("production", "development"):
        raise ValueError(f"unknown ZAP boot {boot!r}")
    usable = zap_plan.usable_filters(filters) + [(d["ruleId"], d["url"]) for d in default_filters]
    masker = redaction.encoded_masker(secrets)

    def mask(value: object) -> str:
        """`value` with every known secret masked."""
        return masker(str(value or ""))

    def result(status: str, found: Iterable[tuple[ZapAlert, bool]] = ()) -> ZapResult:
        """The ZapResult for `status`, splitting the found alerts into open and filtered."""
        found = list(found)
        return {
            "status": status,
            "alerts": [alert for alert, filtered in found if not filtered],
            "filtered": [alert for alert, filtered in found if filtered],
            "boot": boot,
        }

    sites = _report_sites((raw or "").strip())
    if isinstance(sites, str):
        return result(sites)
    try:
        found = [_alert(a, mask) for site in sites for a in site["alerts"]]
    except _Unreadable:
        return result("failed")
    return result("complete", _strip_bare_origin(_apply_filters(found, usable)))


def blocking(result: ZapResult) -> list[ZapAlert]:
    """The alerts that block merge-ready and go to the fixer: Medium or High, from a complete scan of
    a production boot. Callers check result["status"] first: a scan that is not complete is not
    measured (criterion 13 NOT_MEASURED), and this returns [] for it. Filtered alerts live in
    result["filtered"] and never block."""
    if result["status"] != "complete" or result["boot"] != "production":
        return []  # a development-boot scan is reported, never blocking (design §11)
    return [alert for alert in result["alerts"] if alert["risk"] in BLOCKING_RISKS]


# Plan 2026-11-02 rev 4 D3: Low alerts go to the fixer for a bounded number of laps
# (AIDW_ZAP_LOW_FIX_LAPS) and never block; Informational alerts are not defects and stay report-only.
LOW_RISKS = frozenset({"Low"})


def fixable(result: ZapResult, risks: frozenset[str] = BLOCKING_RISKS) -> list[ZapAlert]:
    """The alerts of `risks` from a production-boot scan, WHATEVER its status: a partial scan's
    findings are real (plan rev 4 B), so they go to the fixer -- while blocking(), which needs a
    complete scan, stays criterion 13's judge. A development boot's alerts are never fixed (§11)."""
    if result.get("boot") != "production":
        return []
    return [alert for alert in result.get("alerts") or [] if alert["risk"] in risks]


def scan_status(returncode: int, *, final: bool, anonymous: bool, export: bool) -> tuple[str, str | None]:
    """(status, which report to parse: "final" | "anonymous" | None) from ZAP's exit code and the
    files its plan wrote (zap_plan: the anonymous pass's report, the final report, then the site-tree
    export LAST). The plan runs with failOnError, so the final report on disk proves every scan job
    finished: with exit 0/2 (2 = a ZAP warning), 1 (the export failed: spike 2026-11-02, an unwritable
    export exits 1 with both reports written) or 124 (the budget ran out in the export or the shutdown)
    the scan is complete, whatever the export did. Any other exit (a kill) is incomplete. Without it,
    the anonymous report is a partial scan (incomplete, its alerts salvaged); with neither, the budget
    ran out (124: incomplete) or ZAP failed. Pure."""
    if final:
        if returncode in (0, 1, 2, 124):
            return "complete", "final"
        return "incomplete", "final"
    if anonymous:
        return "incomplete", "anonymous"
    return ("incomplete" if returncode == 124 else "failed"), None


def _by_path(alert: ZapAlert) -> list[tuple[tuple[str, str], list[ZapInstance]]]:
    """The alert's instances grouped by (method, decoded path): query, fragment, origin and port
    dropped, so the grouping is stable across laps and ports."""
    groups: dict[tuple[str, str], list[ZapInstance]] = {}
    for instance in alert["instances"]:
        groups.setdefault((instance["method"], instance["path"]), []).append(instance)
    return list(groups.items()) or [(("", ""), [])]


def _instance_line(instance: ZapInstance) -> str:
    """One instance as a line for the fix prompt: method and URL, then parameter, attack and evidence."""
    parts = [f"{instance['method']} {instance['url']}".strip()]
    for label in ("param", "attack", "evidence"):  # evidence last: truncate_middle keeps its end
        if instance[label]:
            parts.append(f"{'parameter' if label == 'param' else label}: {instance[label]}")
    return " | ".join(parts)


def fix_entries(alerts: list[ZapAlert]) -> list[dict]:
    """The fixer's entries, `{"title", "error"}`, highest risk first (report order within a risk).
    - One entry per alert. It lists up to AIDW_ZAP_FIX_ENTRY_PATHS_MAX of its pages (method + path)
      with each instance's URL, parameter, attack and evidence, then "and K more pages". The error
      also carries risk, CWE and ZAP's solution, and is cut with truncate_middle (both ends survive).
    - At most AIDW_ZAP_FIX_ENTRIES_MAX alerts get an entry; one more entry names the rest, which
      still block and come back on the next lap's scan."""
    head, tail = config.AIDW_ZAP_FEEDBACK_HEAD_CHARS, config.AIDW_ZAP_FEEDBACK_TAIL_CHARS
    most, pages_max = config.AIDW_ZAP_FIX_ENTRIES_MAX, config.AIDW_ZAP_FIX_ENTRY_PATHS_MAX
    ranked = sorted(alerts, key=lambda alert: -_RISK_RANK[alert["risk"]])
    entries: list[dict] = []
    for alert in ranked[:most]:
        groups = _by_path(alert)
        (method, path), _ = groups[0]
        more = len(groups) - 1
        about = f"Risk: {alert['risk']} (confidence {alert['confidence']})" + (f", {alert['cwe']}" if alert["cwe"] else "")
        lines = [about, f"Solution: {alert['solution']}"]
        lines += [_instance_line(i) for _, instances in groups[:pages_max] for i in instances]
        if len(groups) > pages_max:
            lines.append(f"... and {len(groups) - pages_max} more pages with the same alert")
        entries.append({
            "title": " ".join(part for part in ("ZAP:", alert["name"], method, path) if part) + (f" and {more} more" if more else ""),
            "error": truncate_middle("\n".join(lines), head, tail),
        })
    rest = ranked[most:]
    if rest:
        entries.append({
            "title": f"ZAP: {len(rest)} more alerts",
            "error": truncate_middle("Not listed in this lap: " + "; ".join(f"{a['risk']}: {a['name']}" for a in rest), head, tail),
        })
    return entries


def to_findings(result: ZapResult) -> list[sarif.Finding]:
    """The open alerts as Findings, category "dast" (never a SECURITY_CATEGORIES one, P6), one per
    rule + method + path. The key is line-free and port-free, so it is stable across laps."""
    found: dict[str, sarif.Finding] = {}
    for alert in result["alerts"]:
        severity = _SEVERITY[alert["risk"]]
        for (method, path), instances in _by_path(alert):
            key = sarif.make_finding_key("zap", alert["rule_id"], f"{method} {path}")
            count = max(len(instances), 1)
            held = found.get(key)
            if held:  # the same rule on the same path of another tier
                worse = _RISK_RANK[alert["risk"]] > _RISK_RANK[held.raw_severity]
                found[key] = dataclasses.replace(
                    held, occurrences=held.occurrences + count,
                    **({"severity": severity, "raw_severity": alert["risk"]} if worse else {}),
                )
                continue
            found[key] = sarif.Finding(
                finding_key=key, tool="zap", rule_id=alert["rule_id"], severity=severity,
                raw_severity=alert["risk"], file=path, line=None,
                message=" ".join(part for part in (alert["name"], method, path) if part), cwe=alert["cwe"],
                category="dast", title=alert["name"], occurrences=count,
            )
    return list(found.values())


def blocking_fingerprints(result: ZapResult) -> dict[str, str]:
    """Each blocking alert's stable id (rule + method + decoded path -- port- and line-free, like
    to_findings' key) mapped to a short human title. The found-but-fixed record accumulates these
    across a run's scans; a fix lap that clears one leaves its id out of the next scan, so
    (ever seen) minus (final scan's) is what the run fixed. Pure; [] for a non-blocking scan."""
    return _fingerprints(blocking(result))


def fixable_fingerprints(result: ZapResult) -> dict[str, str]:
    """blocking_fingerprints over every alert the fixer is sent (fixable: Medium, High and Low, any
    status) -- the found-but-fixed record's two sides (plan rev 4 D3). Pure."""
    return _fingerprints(fixable(result, BLOCKING_RISKS | LOW_RISKS))


def _fingerprints(alerts: list[ZapAlert]) -> dict[str, str]:
    """A stable 'rule method path' key for each alert instance, mapped to a readable label."""
    out: dict[str, str] = {}
    for alert in alerts:
        for (method, path), _ in _by_path(alert):
            out[f"{alert['rule_id']} {method} {path}".strip()] = \
                " ".join(part for part in (alert["name"], method, path) if part)
    return out


_SITE_NODES_MAX = 50_000  # walk cap: a pathological export can't stall the e2e node (a bound, not a knob)


def seed_coverage(sites_yaml: str | None, seed_urls: list[str], *, secrets: Iterable[str]) -> dict | None:
    """What ZAP's site-tree export (zap_plan's export job: exim `yaml`/`sitestree`) shows it reached:
    {"mapped": {origin: distinct (method, path) nodes ZAP has a response for}, "unseen": [each seed
    URL with no such node]}, over the seeds' origins only (an IdP the spider followed to is not the
    app). Path-only parent nodes carry no status code and are not counted. None when the export is
    missing or not a site tree -- the report then says "not recorded", never "all reached". The
    whole tree is never kept: only these counts reach state. Pure."""
    import yaml  # local: only the scan reads it

    try:
        tree = yaml.safe_load(sites_yaml) if sites_yaml and sites_yaml.strip() else None
    except yaml.YAMLError:
        return None
    if not isinstance(tree, list):
        return None
    mapped = _mapped_nodes(tree, seed_urls)
    reached = {(origin, path) for origin, nodes in mapped.items() for _, path in nodes}
    masker = redaction.encoded_masker(secrets)
    return {"mapped": {origin: len(nodes) for origin, nodes in mapped.items()},
            "unseen": [masker(url) for url in seed_urls if _origin_path(url) not in reached]}


def _origin_path(url: object) -> tuple[str, str]:
    """(lower-cased origin, path) for a URL, for matching seeded routes against scanned ones. Pure."""
    parts = urlsplit(str(url))
    return f"{parts.scheme}://{parts.netloc}".lower(), parts.path or "/"


def _mapped_nodes(tree: list, seed_urls: list[str]) -> dict[str, set[tuple[str, str]]]:
    """{origin: the distinct (method, path) nodes ZAP has a response for} over the seeds' origins,
    walking at most _SITE_NODES_MAX nodes of the exported site tree; path-only nodes (no status) are
    not counted. Pure."""
    mapped: dict[str, set[tuple[str, str]]] = {origin: set() for origin in dict.fromkeys(_origin_path(u)[0] for u in seed_urls)}
    stack, walked = list(tree), 0
    while stack and walked < _SITE_NODES_MAX:
        node, walked = stack.pop(), walked + 1
        if not isinstance(node, dict):
            continue
        stack.extend(child for child in node.get("children") or [] if isinstance(child, dict))
        if node.get("statusCode") is None or not node.get("url"):
            continue
        origin, path = _origin_path(node["url"])
        if origin in mapped:
            mapped[origin].add((str(node.get("method") or "GET"), path))
    return mapped


def alert_rows(alerts: list[ZapAlert]) -> list[dict]:
    """Display rows for the Metrics Report's DAST detail (one per alert per (method, decoded path),
    highest risk first then report order): {risk, name, method, path, count}. Strings are already
    masked (parse_report masks as it reads). Pure."""
    rows: list[dict] = []
    for alert in sorted(alerts, key=lambda a: -_RISK_RANK[a["risk"]]):
        for (method, path), instances in _by_path(alert):
            rows.append({"risk": alert["risk"], "name": alert["name"], "method": method,
                         "path": path, "count": max(len(instances), 1)})
    return rows


def _demo() -> None:
    """`cd agent && uv run python -m src.zap_report`. No default is pinned here: sizes are read
    through config (or patched), so an operator's env override can't fail this check."""
    alert: Any
    by_rule: Any
    csp: Any
    d_open: Any
    dflt: Any
    parsed: Any
    patch: Any
    raw: Any
    report: Any
    rows: Any
    secret: Any
    site: Any
    two: Any
    wide: Any
    def _s01_a_secret_raw_percent_encoded() -> None:
        """Self-check part 1: parsing masks a secret in every form it appears (raw, percent- and plus-encoded) and
        groups instances by path."""
        nonlocal alert, by_rule, csp, parsed, patch, raw, report, rows, secret
        from unittest.mock import patch
        from urllib.parse import quote, quote_plus

        secret = "s3cr+t/val=ue"
        encoded = quote(secret, safe="")

        def alert(rule, name, risk, confidence, cwe, instances, solution="<p>Set the header &amp; reload.</p>"):
            """A raw ZAP alert dict with these fields and instances."""
            return {
                "pluginid": rule, "alertRef": rule, "alert": name, "name": name, "riskcode": risk,
                "confidence": confidence, "riskdesc": "x", "desc": "<p>d</p>", "count": str(len(instances)),
                "systemic": False, "solution": solution, "otherinfo": "", "reference": "", "cweid": cwe,
                "wascid": "15", "sourceid": "1",
                "instances": [
                    {"id": "1", "uri": u, "nodeName": u, "method": m, "param": p, "attack": a, "evidence": e, "otherinfo": ""}
                    for m, u, p, a, e in instances
                ],
            }

        def report(port=3100, query="tab=1", evidence="no CSP header", extra=()):
            """A raw ZAP JSON report for one site on `port` with a CSP alert and the given query, evidence and extra alerts."""
            site = f"http://127.0.0.1:{port}"
            return json.dumps({"@programName": "ZAP", "@version": "2.17.0", "insights": [], "site": [
                {"@name": site, "@host": "127.0.0.1", "@port": str(port), "@ssl": "false", "alerts": [
                    alert("10038", "Content Security Policy (CSP) Header Not Set", "2", "3", "693", [
                        ("GET", f"{site}/account?{query}", "", "", evidence), ("GET", f"{site}/", "", "", evidence),
                        ("GET", f"{site}/account", "", "", evidence)]),
                    alert("40012", "Cross Site Scripting (Reflected)", "3", "2", "79", [
                        ("GET", f"{site}/search?q={secret}", "q", f"<script>{secret}</script>",
                         f"<p>Hello <script>{secret}</script></p>")]),
                    alert("10036", "Server Leaks Version Information", "1", "3", "497", [("GET", f"{site}/", "", "", "Kestrel")]),
                    alert("10027", f"Information Disclosure {secret}", "0", "2", "-1", [
                        ("GET", f"{site}/p/{encoded}?x={encoded.lower()}", quote_plus(secret), html.escape(secret),
                         "s3cr&#43;t/val=ue")], solution=f"<p>Rotate s3cr&plus;t&sol;val&equals;ue</p>"),
                    alert("10020", "Missing Anti-clickjacking Header", "2", "0", "1021", [("GET", f"{site}/api/x", "", "", "")]),
                    *extra,
                ]},
                {"@name": "http://127.0.0.1:3101", "@host": "127.0.0.1", "@port": "3101", "@ssl": "false", "alerts": []},
            ]})

        raw = report()
        parsed = parse_report(raw, secrets=iter([secret]), boot="production")  # a one-shot iterable on purpose
        assert parsed["status"] == "complete" and parsed["boot"] == "production", parsed["status"]
        by_rule = {a["rule_id"]: a for a in parsed["alerts"]}
        assert set(by_rule) == {"10038", "40012", "10036", "10027"}, by_rule.keys()
        assert [a["rule_id"] for a in parsed["filtered"]] == ["10020"], parsed["filtered"]
        assert [by_rule[r]["risk"] for r in ("10027", "10036", "10038", "40012")] == ["Informational", "Low", "Medium", "High"]
        assert by_rule["40012"]["cwe"] == "CWE-79" and by_rule["10027"]["cwe"] is None
        assert by_rule["10038"]["solution"] == "Set the header & reload.", by_rule["10038"]["solution"]
        assert parsed["filtered"][0]["confidence"] == "False Positive" and parsed["filtered"][0]["risk"] == "Medium"

        # A secret -- raw, percent-encoded (either case), '+'-encoded, HTML-escaped or as an entity, in the
        # URL, path, parameter, attack, evidence, name or solution -- never survives, and decoding any
        # output can't bring it back.
        xss = by_rule["40012"]["instances"][0]
        assert xss["evidence"] == "<p>Hello <script><redacted></script></p>" and "<redacted>" in xss["attack"]
        assert xss["url"].endswith("q=<redacted>") and xss["param"] == "q" and xss["method"] == "GET"
        leak = by_rule["10027"]
        assert leak["name"] == "Information Disclosure <redacted>" and leak["solution"] == "Rotate <redacted>", leak
        assert leak["instances"][0]["path"] == "/p/<redacted>" and leak["instances"][0]["evidence"] == "<redacted>"
        outputs = json.dumps(parsed) + json.dumps(fix_entries(parsed["alerts"])) + json.dumps(
            [f.to_dict() for f in to_findings(parsed)])
        for decode in (str, unquote, html.unescape, lambda t: html.unescape(unquote(t)), lambda t: unquote(unquote(t))):
            assert secret not in decode(outputs), decode
        assert any(f.file == "/p/<redacted>" for f in to_findings(parsed))

    _s01_a_secret_raw_percent_encoded()
    def _s01b_blocking_dev_boot_and_rows() -> None:
        """Self-check part 1b: Medium+ blocks only a complete production scan, a development boot never does, and alert rows group by path."""
        nonlocal rows, csp
        # Medium+ blocks on a complete production scan; Low, Informational and filtered alerts never do.
        assert [a["rule_id"] for a in blocking(parsed)] == ["10038", "40012"], blocking(parsed)
        assert blocking({**parsed, "status": "incomplete"}) == [] and blocking({**parsed, "status": "failed"}) == []
        # A development-boot scan is reported but never blocks.
        dev = parse_report(raw, secrets=[secret], boot="development")
        assert dev["alerts"] == parsed["alerts"] and blocking(dev) == []

        # alert_rows: highest risk first (40012 High leads), grouped by (method, decoded path) with counts.
        rows = alert_rows(parsed["alerts"])
        assert rows[0]["risk"] == "High" and rows[0]["name"].startswith("Cross Site Scripting"), rows[0]
        csp = [r for r in rows if r["name"].startswith("Content Security")]
    _s01b_blocking_dev_boot_and_rows()
    def _s02_blocking_fingerprints_the_fo() -> None:
        """Self-check part 2: blocking fingerprints and the found-but-fixed difference across scans, and filters."""
        nonlocal d_open, dflt, rows, site
        assert {(r["path"], r["count"]) for r in csp} == {("/account", 2), ("/", 1)}, csp  # ?tab folds into /account
        assert all(secret not in json.dumps(r) for r in rows)
        # blocking_fingerprints + the found-but-fixed diff: 10038 (2 paths) + 40012 (1) block; a scan that
        # clears them leaves an empty final set, so (ever seen) - (final) == everything fixed.
        ever = blocking_fingerprints(parsed)
        assert len(ever) == 3 and all(" GET /" in k for k in ever), ever
        clean = {**parsed, "alerts": [by_rule["10036"], by_rule["10027"]]}  # only Low + Info remain
        fixed = {k: v for k, v in ever.items() if k not in blocking_fingerprints(clean)}
        assert fixed == ever, fixed  # nothing blocking in the final scan -> all three were fixed
        assert blocking_fingerprints({**parsed, "status": "incomplete"}) == {}
        try:
            parse_report(raw, secrets=[], boot="prod")  # type: ignore[arg-type]
        except ValueError:
            pass
        else:
            raise AssertionError("an unknown boot must be refused, never read as non-blocking")

        # Empty content, cut off mid-JSON, or reaching no site: incomplete, never clean. (A missing report
        # file is the caller's `failed`, P20.)
        for text in (None, "", "  \n", raw[: len(raw) // 2], raw[:-1], raw[:40], '{"site": []}'):
            cut = parse_report(text, secrets=[secret], boot="production")
            assert cut["status"] == "incomplete" and cut["alerts"] == [] and cut["filtered"] == [], text
        # Not a ZAP report at all: failed -- including a site with no alerts list, and deep nesting.
        unrankable = raw.replace('"riskcode": "3"', '"riskcode": "7"')
        for text in ("not json", "<html>502 Bad Gateway</html>", "[]", '"x"', "{}", '{"site": "x"}', '{"site": [1]}',
                     '{"site":[{}]}', '{"site":[{"@name":"x"}]}', '{"site":[{"alerts":null}]}', '{"site": [{"alerts": 7}]}',
                     '{"site": [{"alerts": [{"pluginid": "1"}]}]}', '{"site": [{"alerts": [7]}]}',
                     '{"site": [{"alerts": [{"pluginid": "1", "riskcode": "1", "instances": "x"}]}]}',
                     "[" * 100000, '{"a":' * 100000, unrankable):
            bad = parse_report(text, secrets=[], boot="production")
            assert bad["status"] == "failed" and bad["alerts"] == [], text[:60]
            assert blocking(bad) == []

    _s02_blocking_fingerprints_the_fo()
    def _s02b_filters_reapplied() -> None:
        """Self-check part 2b: admin filter rows and the platform's default filters are re-applied, failing closed."""
        nonlocal d_open, dflt, rows, site
        # Filters applied again (spike Q2): an open instance a filter covers moves to `filtered`; an open
        # alert whose every instance is covered stays open (fail closed); other rules and bad rows don't move.
        site = "http://127.0.0.1:3100"
        mixed = alert("10202", "Absence of Anti-CSRF Tokens", "2", "1", "352", [
            ("GET", f"{site}/api/x", "", "", ""), ("GET", f"{site}/home", "", "", ""), ("GET", f"{site}/api%2Fy?z=1", "", "", "")])
        covered = alert("10021", "X-Content-Type-Options Header Missing", "1", "2", "693", [("GET", f"{site}/api/z", "", "", "")])
        rows = [{"rule_id": "10202", "path": "/api/**", "reason": "r"}, {"rule_id": 10021, "path": "/api/**", "reason": "r"},
                {"rule_id": "10038", "path": "/**", "reason": "bad: whole app"}]
        refiltered = parse_report(report(extra=(mixed, covered)), secrets=[], boot="production", filters=rows)
        open_by_rule = {a["rule_id"]: a for a in refiltered["alerts"]}
        assert [i["path"] for i in open_by_rule["10202"]["instances"]] == ["/home"], open_by_rule["10202"]
        moved = [a for a in refiltered["filtered"] if a["rule_id"] == "10202"]
        assert len(moved) == 1 and [i["path"] for i in moved[0]["instances"]] == ["/api/x", "/api/y"], moved
        assert moved[0]["confidence"] == "False Positive"
        assert [i["path"] for i in open_by_rule["10021"]["instances"]] == ["/api/z"], "fail closed"
        assert len(open_by_rule["10038"]["instances"]) == 3, "a bad filter row moves nothing"

        # Platform default filters are re-applied too (not only admin rows): ZAP's copy bug can leave a
        # /_next CSP instance in the open group; the default filter moves it to filtered, while a real
        # document CSP finding on the same alert stays open (fail closed).
        defaults = zap_plan.default_filters([{"base_url": site + "/", "framework": "next"}])
        nextcsp = alert("10038", "CSP Header Not Set", "2", "1", "693", [
            ("GET", f"{site}/_next/static/chunks/a.js", "", "", ""), ("GET", f"{site}/home", "", "", "")])
        dflt = parse_report(report(extra=(nextcsp,)), secrets=[], boot="production", default_filters=defaults)
        d_open = {a["rule_id"]: a for a in dflt["alerts"]}
    _s02b_filters_reapplied()
    def _s03_bare_origin_strip_scanner_ar() -> None:
        """Self-check part 3: scanner artifacts on the bare origin are stripped, and filters move alerts aside per path."""
        nonlocal wide
        assert [i["path"] for i in d_open["10038"]["instances"]] == ["/home"], d_open.get("10038")
        d_moved = [a for a in dflt["filtered"] if a["rule_id"] == "10038"]
        assert len(d_moved) == 1 and [i["path"] for i in d_moved[0]["instances"]] == ["/_next/static/chunks/a.js"], d_moved

        # Bare-origin strip (scanner artifact, verified live 2026-10-27): a Medium header-absence alert
        # whose instances are the bare origin (empty path) plus a real page keeps the real page open (and
        # blocking) while the bare-origin instance moves to `filtered`; an alert recorded ONLY on the bare
        # origin stops blocking entirely. The '/' root (non-empty path) is never stripped.
        bare = "http://127.0.0.1:3100"
        both = alert("10038", "CSP Header Not Set", "2", "1", "693", [
            ("GET", bare, "", "", ""), ("GET", f"{bare}/notes", "", "", "")])  # bare origin + a real page
        only_bare = alert("10020", "Missing Anti-clickjacking Header", "2", "2", "1021", [("GET", bare, "", "", "")])
        slash_root = alert("10021", "X-Content-Type-Options Header Missing", "2", "2", "693", [("GET", f"{bare}/", "", "", "")])
        stripped = parse_report(json.dumps({"site": [{"alerts": [both, only_bare, slash_root]}]}), secrets=[], boot="production")
        s_open = {a["rule_id"]: a for a in stripped["alerts"]}
        assert [i["url"] for i in s_open["10038"]["instances"]] == [f"{bare}/notes"], s_open.get("10038")
        assert "10020" not in s_open, "an alert only on the bare origin no longer blocks"
        assert [i["path"] for i in s_open["10021"]["instances"]] == ["/"], "the '/' root (non-empty path) is never stripped"
        s_filt = {(a["rule_id"], tuple(i["url"] for i in a["instances"])) for a in stripped["filtered"]}
        assert ("10038", (bare,)) in s_filt and ("10020", (bare,)) in s_filt, stripped["filtered"]
        assert {a["rule_id"] for a in blocking(stripped)} == {"10038", "10021"}, blocking(stripped)  # not 10020 (bare-only)
        assert _is_bare_origin("http://127.0.0.1:3100") and not _is_bare_origin("http://127.0.0.1:3100/")
        assert not _is_bare_origin("http://127.0.0.1:3100?x=1"), "a query means an injection point -- not the bare site node"
        assert not _is_bare_origin("http://127.0.0.1:3100/notes")

    _s03_bare_origin_strip_scanner_ar()
    def _s03b_fix_entries_and_evidence() -> None:
        """Self-check part 3b: fix entries carry risk, CWE, parameter, evidence and solution; long evidence keeps head and tail."""
        nonlocal wide
        # Fix entries: one per alert, highest risk first, carrying CWE, parameter, evidence and solution.
        entries = fix_entries(blocking(parsed))
        assert [e["title"] for e in entries] == [
            "ZAP: Cross Site Scripting (Reflected) GET /search",
            "ZAP: Content Security Policy (CSP) Header Not Set GET /account and 1 more",
        ], [e["title"] for e in entries]
        assert entries[1]["error"].count("no CSP header") == 3, entries[1]["error"]
        error = entries[0]["error"]
        for part in ("Risk: High (confidence Medium), CWE-79", "Solution: Set the header & reload.", "parameter: q",
                     "attack: <script><redacted></script>", "evidence: <p>Hello <script><redacted></script></p>"):
            assert part in error, (part, error)

        # Long evidence keeps its head and its tail, sized live from the two settings.
        head, tail = config.AIDW_ZAP_FEEDBACK_HEAD_CHARS, config.AIDW_ZAP_FEEDBACK_TAIL_CHARS
        long = parse_report(report(evidence="EVHEAD" + "x" * 5000 + "EVTAIL"), secrets=[], boot="production")
        with patch.object(config, "AIDW_ZAP_FEEDBACK_HEAD_CHARS", 300), patch.object(config, "AIDW_ZAP_FEEDBACK_TAIL_CHARS", 200):
            long_error = fix_entries(blocking(long))[1]["error"]
            assert "EVHEAD" in long_error and long_error.endswith("EVTAIL") and "chars omitted" in long_error
            assert len(long_error) < 300 + 200 + 40, len(long_error)
        assert len(fix_entries(blocking(long))[1]["error"]) < head + tail + 40
        assert "AIDW_ZAP_FEEDBACK_HEAD_CHARS" not in vars(config)

        # The caps: a site-wide alert lists N pages and "and K more"; past the entry cap, the highest risks
        # are kept and one more entry names the rest.
        wide = alert("10038", "CSP Header Not Set", "2", "3", "693", [("GET", f"{site}/p{n}", "", "", "") for n in range(15)])
    _s03b_fix_entries_and_evidence()
    def _s04_findings_category_dast_one_p() -> None:
        """Self-check part 4: fix entries are capped by the settings, and findings merge per rule and path."""
        nonlocal csp, two
        many = [alert(str(20000 + n), f"Alert {n}", "3" if n % 3 == 0 else "2", "2", "79", [("GET", f"{site}/a{n}", "", "", "")])
                for n in range(9)]
        capped_result = parse_report(json.dumps({"site": [{"alerts": [wide, *many]}]}), secrets=[], boot="production")
        with patch.object(config, "AIDW_ZAP_FIX_ENTRIES_MAX", 4), patch.object(config, "AIDW_ZAP_FIX_ENTRY_PATHS_MAX", 3):
            capped = fix_entries(blocking(capped_result))
        assert len(capped) == 5, [e["title"] for e in capped]
        assert [e["title"].split(" GET")[0] for e in capped[:4]] == [
            "ZAP: Alert 0", "ZAP: Alert 3", "ZAP: Alert 6", "ZAP: CSP Header Not Set"], [e["title"] for e in capped]
        assert capped[3]["title"] == "ZAP: CSP Header Not Set GET /p0 and 14 more", capped[3]["title"]
        assert capped[3]["error"].count(f"GET {site}/p") == 3 and "and 12 more pages" in capped[3]["error"]
        assert capped[4]["title"] == "ZAP: 6 more alerts" and "Medium: Alert 1" in capped[4]["error"], capped[4]
        assert len(fix_entries(blocking(capped_result))) == min(10, config.AIDW_ZAP_FIX_ENTRIES_MAX) + (
            10 > config.AIDW_ZAP_FIX_ENTRIES_MAX)

    _s04_findings_category_dast_one_p()
    def _s04b_findings_keys_stable() -> None:
        """Self-check part 4b: findings are category dast, one per rule, method and path, with keys stable across laps."""
        nonlocal csp, two
        # Findings: category dast, one per rule + method + path, keys stable across laps -- the port, the
        # query string, the evidence and the instance order all move; the keys don't.
        findings = to_findings(parsed)
        assert {f.category for f in findings} == {"dast"} and {f.tool for f in findings} == {"zap"}
        assert {f.line for f in findings} == {None}
        csp = [f for f in findings if f.rule_id == "10038"]
        assert sorted((f.file, f.occurrences, f.severity, f.cwe) for f in csp) == [
            ("/", 1, "medium", "CWE-693"), ("/account", 2, "medium", "CWE-693")], csp
        assert {f.severity for f in findings if f.rule_id == "10027"} == {"info"}
        assert "10020" not in {f.rule_id for f in findings}, "a filtered alert is not an open finding"
        moved_report = json.loads(report(port=3107, query="tab=2&x=9", evidence="different text"))
        moved_report["site"][0]["alerts"][0]["instances"].reverse()
        keys = {f.finding_key for f in findings}
        assert {f.finding_key for f in to_findings(parse_report(json.dumps(moved_report), secrets=[secret], boot="production"))} == keys
        post = json.loads(raw)
        post["site"][0]["alerts"][0]["instances"][2]["method"] = "POST"
        assert len({f.finding_key for f in to_findings(parse_report(json.dumps(post), secrets=[secret], boot="production"))} - keys) == 1
        # The same rule on the same path of two tiers is one finding, at the higher severity.
        two = json.loads(raw)
        two["site"][1]["alerts"] = [alert("10038", "CSP Header Not Set", "3", "3", "693", [("GET", "http://127.0.0.1:3101/", "", "", "")])]
    _s04b_findings_keys_stable()
    def _s05_plan_2026_11_02_rev_4_b_scan() -> None:
        """Self-check part 5: scan status follows ZAP's exit code and which report files exist."""
        merged = [f for f in to_findings(parse_report(json.dumps(two), secrets=[], boot="production"))
                  if f.rule_id == "10038" and f.file == "/"]
        assert len(merged) == 1 and merged[0].occurrences == 2 and merged[0].severity == "high", merged

        # --- Plan 2026-11-02 rev 4 B: scan status from the exit code and the files present ---------------
        # (final report, anonymous-pass report, site-tree export) -> (status, which report to parse).
        assert scan_status(0, final=True, anonymous=True, export=True) == ("complete", "final")
        assert scan_status(2, final=True, anonymous=False, export=True) == ("complete", "final")  # 2 = ZAP warning
        # Spike: an export that fails exits 1 with both reports written -- the scan itself completed.
        assert scan_status(1, final=True, anonymous=True, export=False) == ("complete", "final")
        assert scan_status(124, final=True, anonymous=True, export=False) == ("complete", "final")  # budget ran out in the export
        # Final review M2: the final report proves every scan job finished, whatever the export did --
        # more evidence never reads worse (a timeout in ZAP's shutdown after the export is still complete).
        assert scan_status(1, final=True, anonymous=True, export=True) == ("complete", "final")
        assert scan_status(124, final=True, anonymous=True, export=True) == ("complete", "final")
        assert scan_status(137, final=True, anonymous=True, export=True) == ("incomplete", "final")  # killed: fail closed
        # Spike: killed in the signed-in pass -- only the anonymous report exists: its alerts are salvaged.
        assert scan_status(124, final=False, anonymous=True, export=False) == ("incomplete", "anonymous")
        assert scan_status(1, final=False, anonymous=True, export=False) == ("incomplete", "anonymous")
        assert scan_status(124, final=False, anonymous=False, export=False) == ("incomplete", None)
        assert scan_status(1, final=False, anonymous=False, export=False) == ("failed", None)
        assert scan_status(0, final=False, anonymous=False, export=False) == ("failed", None)

        # fixable: Medium/High (or `risks`) from a production boot, WHATEVER the status -- a partial
        # scan's findings are real and go to the fixer; blocking() still needs a complete scan.
        partial = {**parsed, "status": "incomplete"}
        assert blocking(partial) == [] and {a["risk"] for a in fixable(partial)} <= BLOCKING_RISKS and fixable(partial)
        assert {a["risk"] for a in fixable(parsed, LOW_RISKS)} == {"Low"}, fixable(parsed, LOW_RISKS)
        assert fixable({**parsed, "boot": "development"}) == [], "a development boot is reported, never fixed"
        assert set(fixable_fingerprints(partial)) >= set(blocking_fingerprints(parsed))
        lows = {fp for fp in fixable_fingerprints(parsed)} - set(blocking_fingerprints(parsed))
        assert lows == set(fixable_fingerprints({**parsed, "alerts": fixable(parsed, LOW_RISKS)})), lows

        # seed_coverage over a real exported site tree (spike 2026-11-02, ZAP 2.17.0 + exim 0.16.0): the
        # URLs ZAP mapped per scanned origin (nodes with a status code; parent-path nodes carry none),
        # and which seeds it never reached. Missing or garbage export -> None.
        sites = (
            "- node: Sites\n  children:\n"
            "  - node: http://127.0.0.1:3101\n    url: http://127.0.0.1:3101\n    method: GET\n    statusCode: 404\n    children:\n"
            "    - node: GET:/\n      url: http://127.0.0.1:3101/\n      method: GET\n      statusCode: 404\n"
            "    - node: api\n      url: http://127.0.0.1:3101/api\n      method: GET\n      children:\n"
            "      - node: GET:notes\n        url: http://127.0.0.1:3101/api/notes\n        method: GET\n        statusCode: 200\n"
            "  - node: http://127.0.0.1:3100\n    url: http://127.0.0.1:3100\n    method: GET\n    statusCode: 200\n    children:\n"
            "    - node: GET:/\n      url: http://127.0.0.1:3100/\n      method: GET\n      statusCode: 200\n"
            "    - node: GET:deep\n      url: http://127.0.0.1:3100/deep?tab=1\n      method: GET\n      statusCode: 200\n"
            "    - node: GET:notes\n      url: http://127.0.0.1:3100/notes\n      method: GET\n      statusCode: 200\n"
            "  - node: https://login.example.com\n    url: https://login.example.com\n    method: GET\n    statusCode: 200\n"
        )
        seeds = ["http://127.0.0.1:3100/", "http://127.0.0.1:3100/notes", "http://127.0.0.1:3100/gone",
                 "http://127.0.0.1:3101/api/notes", "http://127.0.0.1:3101/"]
        cov = seed_coverage(sites, seeds, secrets=[])
        assert cov == {"mapped": {"http://127.0.0.1:3100": 3, "http://127.0.0.1:3101": 2},
                       "unseen": ["http://127.0.0.1:3100/gone"]}, cov
        assert seed_coverage("", seeds, secrets=[]) is None and seed_coverage("{not: [yaml", seeds, secrets=[]) is None
        assert seed_coverage("- node: Sites\n", seeds, secrets=[]) == {"mapped": {"http://127.0.0.1:3100": 0, "http://127.0.0.1:3101": 0},
                                                                       "unseen": seeds}
        print("zap_report self-check: ok")
    _s05_plan_2026_11_02_rev_4_b_scan()


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.zap_report
    _demo()
