"""Text hygiene for the Metrics Report (design spec 2026-10-08, sections 3.2 and 4.1). Every
untrusted string -- repo content, scanner output, model slots -- passes through here before the
builder places it.

Order at every call site (metrics_report.py): clean_text -> neutralize_github -> clip / clip_middle,
then Jinja2's autoescape. clean_text first, because it strips U+2060 and would undo
neutralize_github; clip last, so the slot cap still holds after neutralization adds its U+2060s.
Clipping before escaping is what keeps the size bound honest (an escaped `&amp;` is never cut).

Stdlib only, pure. Grapheme handling approximates UAX #29 without a third-party segmenter: a base
character plus its combining marks / emoji modifiers / tag characters, a ZWJ and whatever it joins,
and a regional-indicator PAIR always stay together.

Self-check: `cd agent && uv run python -m src.report_text`.
"""

from __future__ import annotations

import re
import unicodedata
from decimal import ROUND_HALF_UP, Decimal

ELLIPSIS = "\u2026"
_ZWJ = "\u200d"
_WORD_JOINER = "\u2060"
# Bidi controls and zero-width characters. All are category Cf (U+061C included), so the Cf strip in
# clean_text already removes them; the set makes that contract explicit and the self-check proves it.
_BIDI_AND_ZERO_WIDTH = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
    "\u200b\u200c\u200d\u2060\ufeff"
)
# Cc (controls), Cf (format) and Cs (lone surrogates: legal in a str from json.loads, but they make
# .encode("utf-8") raise -- a failed DB or file write).
_STRIP_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})

_MENTION_RE = re.compile(r"@(?=[A-Za-z0-9])")
_ISSUE_REF_RE = re.compile(r"#(?=[0-9])")
# GitHub's closing keywords, when an issue reference follows (`fixes #12`, `Closes: owner/repo#3`,
# `fixes https://github.com/owner/repo/issues/12` -- the URL form has no `#` for _ISSUE_REF_RE).
_CLOSING_KEYWORD_RE = re.compile(
    r"\b(close[sd]?|fix(?:e[sd])?|resolve[sd]?)(?=:?\s+(?:(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#[0-9]"
    r"|https?://github\.com/[^/\s]+/[^/\s]+/(?:issues|pull)/[0-9]))",
    re.IGNORECASE,
)


def clean_text(value: object) -> str:
    """`str(value)` (None -> ""), with Cc/Cf/Cs characters removed -- whitespace controls such as
    newline, tab and carriage return become a space -- then NFC-normalized, whitespace runs
    collapsed, and stripped."""
    text = "" if value is None else str(value)
    kept = []
    for ch in text:
        if unicodedata.category(ch) in _STRIP_CATEGORIES or ch in _BIDI_AND_ZERO_WIDTH:
            if ch.isspace():
                kept.append(" ")
            continue
        kept.append(ch)
    return " ".join(unicodedata.normalize("NFC", "".join(kept)).split())


def _extends(ch: str) -> bool:
    """Whether the character joins the cluster before it: a mark or variation selector, an emoji skin-tone
    modifier, or an emoji tag character."""
    cp = ord(ch)
    return (
        unicodedata.category(ch).startswith("M")  # combining/enclosing/spacing marks, variation selectors
        or 0x1F3FB <= cp <= 0x1F3FF  # emoji skin-tone modifiers
        or 0xE0020 <= cp <= 0xE007F  # emoji tag characters (subdivision flags)
    )


def _is_regional_indicator(ch: str) -> bool:
    """Whether the character is a regional indicator symbol (half of a flag)."""
    return 0x1F1E6 <= ord(ch) <= 0x1F1FF


def graphemes(text: str) -> list[str]:
    """`text` split into approximate grapheme clusters (see the module docstring)."""
    clusters: list[str] = []
    i, n = 0, len(text)
    while i < n:
        j = i + 1
        if _is_regional_indicator(text[i]) and j < n and _is_regional_indicator(text[j]):
            j += 1  # a flag is exactly one RI pair
        while j < n:
            if _extends(text[j]):
                j += 1
            elif text[j] == _ZWJ:
                j += 2 if j + 1 < n else 1  # the ZWJ and the character it joins
            else:
                break
        clusters.append(text[i:j])
        i = j
    return clusters


def clip(value: str, limit: int) -> str:
    """`value` unchanged when it fits; otherwise the longest whole-grapheme prefix that, with a
    trailing ELLIPSIS, fits in `limit` code points (whitespace before the ELLIPSIS dropped)."""
    if len(value) <= limit:
        return value
    if limit < 1:
        return ""
    kept: list[str] = []
    used = 0
    for cluster in graphemes(value):
        if used + len(cluster) > limit - 1:
            break
        kept.append(cluster)
        used += len(cluster)
    return "".join(kept).rstrip() + ELLIPSIS


def clip_middle(value: str, limit: int) -> str:
    """Head and tail of `value` around an ELLIPSIS, whole graphemes only, at most `limit` code
    points. For paths and locations: the tail (file name, line) gets the larger half."""
    if len(value) <= limit:
        return value
    if limit < 1:
        return ""
    clusters = graphemes(value)
    budget = limit - 1
    tail: list[str] = []
    used = 0
    for cluster in reversed(clusters):
        if used + len(cluster) > (budget + 1) // 2:
            break
        tail.append(cluster)
        used += len(cluster)
    head: list[str] = []
    for cluster in clusters:
        if used + len(cluster) > budget:
            break
        head.append(cluster)
        used += len(cluster)
    return "".join(head) + ELLIPSIS + "".join(reversed(tail))


def neutralize_github(value: str) -> str:
    """Model text cannot ping people or close issues: U+2060 (WORD JOINER) goes after `@` before an
    alphanumeric, after `#` before a digit, and into a closing keyword that precedes an issue
    reference. Idempotent."""
    text = _CLOSING_KEYWORD_RE.sub(lambda m: m.group(1)[0] + _WORD_JOINER + m.group(1)[1:], value)
    text = _MENTION_RE.sub("@" + _WORD_JOINER, text)
    return _ISSUE_REF_RE.sub("#" + _WORD_JOINER, text)


def round_half_up(value: float) -> int:
    """Nearest integer, .5 away from zero (Decimal ROUND_HALF_UP): the one rounding every score and
    floor uses, never Python's banker's `round`."""
    return int(Decimal(str(value)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def _demo_clean_text() -> str:
    """clean_text: controls, bidi, zero-width, NFC, whitespace, surrogates; returns the CJK sample."""
    assert clean_text(None) == "" and clean_text(42) == "42"
    assert clean_text("a\nb\tc\r\nd") == "a b c d"
    assert clean_text("  x\x00\x07y \x1b[31m  ") == "xy [31m", clean_text("  x\x00\x07y \x1b[31m  ")
    for ch in _BIDI_AND_ZERO_WIDTH:
        assert unicodedata.category(ch) == "Cf", hex(ord(ch))  # the Cf strip covers the whole list
        assert clean_text(f"ab{ch}cd") == "abcd", hex(ord(ch))
    trojan = "access = \u202e\u2066 if admin \u2069\u2066 # ok"  # Trojan Source shape
    assert clean_text(trojan) == "access = if admin # ok", clean_text(trojan)
    assert clean_text("e\u0301") == "\u00e9"  # NFC: one code point
    assert clean_text("a\u00a0\u2028\u3000b") == "a b"  # Unicode whitespace collapses too
    assert clean_text("bad \ud800 surrogate") == "bad surrogate"
    clean_text("x\ud800").encode("utf-8")  # never raises after cleaning
    cjk = "\u6f22\u5b57\u30c6\u30b9\u30c8"
    assert clean_text(cjk) == cjk
    return cjk


def _demo_graphemes() -> tuple[str, str, str]:
    """graphemes: combining marks, ZWJ sequences, skin tones, flags, tags; returns family, coder, us."""
    family ="\U0001F468\u200d\U0001F469\u200d\U0001F467"
    coder = "\U0001F469\U0001F3FD\u200d\U0001F4BB"
    us, gb = "\U0001F1FA\U0001F1F8", "\U0001F1EC\U0001F1E7"
    england = "\U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F"
    assert graphemes(family) == [family] and graphemes(coder) == [coder] and graphemes(england) == [england]
    assert graphemes(us + gb) == [us, gb]
    assert graphemes(us + "\U0001F1EC") == [us, "\U0001F1EC"]  # the odd indicator stands alone
    assert graphemes("a\u0301\u0302b") == ["a\u0301\u0302", "b"]
    assert graphemes("\u0915\u093f") == ["\u0915\u093f"]  # Devanagari spacing mark (Mc)
    return family, coder, us


def _demo_clip(cjk: str, family: str, coder: str, us: str) -> tuple[str, set[str], set[str]]:
    """clip: fits unchanged; otherwise <= limit, ends in the ellipsis, never splits a cluster.
    Returns the mixed sample with its whole-cluster prefixes and suffixes, for clip_middle's check."""
    assert clip("short", 10) == "short" and clip("exact", 5) == "exact"
    assert clip("hello world", 7) == "hello" + ELLIPSIS, clip("hello world", 7)
    assert clip(cjk + cjk, 4) == cjk[:3] + ELLIPSIS
    assert clip("abc", 0) == "" and clip("abc", 1) == ELLIPSIS
    assert clip(family * 3, 7) == family + ELLIPSIS  # 5 + 1 fits; a second family (5 more) does not
    mixed = "e\u0301" * 3 + family + "x" + us + coder + cjk
    whole = graphemes(mixed)
    prefixes = {"".join(whole[:k]) for k in range(len(whole) + 1)}
    suffixes = {"".join(whole[k:]) for k in range(len(whole) + 1)}
    for limit in range(len(mixed) + 2):
        out = clip(mixed, limit)
        assert len(out) <= limit, (limit, out)
        if out not in ("", mixed):
            assert out.endswith(ELLIPSIS) and out[: -len(ELLIPSIS)] in prefixes, (limit, out)
    return mixed, prefixes, suffixes


def _demo_clip_middle(mixed: str, prefixes: set[str], suffixes: set[str]) -> None:
    """clip_middle: head + ellipsis + tail, tail-biased, whole clusters, <= limit."""
    path ="apps/web/src/components/very/deep/folder/NotificationSettingsPanel.tsx:128"
    mid = clip_middle(path, 40)
    assert len(mid) <= 40 and mid.startswith("apps/web/") and mid.endswith("Panel.tsx:128"), mid
    assert clip_middle("short.py:1", 40) == "short.py:1"
    for limit in range(len(mixed) + 2):
        out = clip_middle(mixed, limit)
        assert len(out) <= limit, (limit, out)
        if out not in ("", mixed):
            head, tail = out.split(ELLIPSIS, 1)
            assert head in prefixes and tail in suffixes, (limit, out)


def _demo_neutralize_github() -> None:
    """neutralize_github: mentions, issue refs, closing keywords; nothing else changes; idempotent."""
    wj = _WORD_JOINER
    assert neutralize_github("ping @octocat and @1team") == f"ping @{wj}octocat and @{wj}1team"
    assert neutralize_github("see #12, not # 12 or #x") == f"see #{wj}12, not # 12 or #x"
    for phrase in ("fixes #12", "Closes #7", "resolved: #3", "fix owner/repo#9", "RESOLVE #1"):
        out = neutralize_github(phrase)
        keyword = phrase.split()[0].rstrip(":")
        assert keyword not in out and keyword[0] + wj + keyword[1:] in out and "#" + wj in out, (phrase, out)
    # URL-form references close issues too (GitHub links an issue or PR URL like `#12`).
    for phrase in ("fixes https://github.com/o/r/issues/12", "Closes: http://GitHub.com/o/r/pull/3",
                   "resolved https://github.com/acme/app.web/issues/42"):
        out = neutralize_github(phrase)
        keyword = phrase.split()[0].rstrip(":")
        assert keyword not in out and keyword[0] + wj + keyword[1:] in out, (phrase, out)
    assert neutralize_github("fixes https://github.com/o/r/blob/main/a.py") == "fixes https://github.com/o/r/blob/main/a.py"
    assert neutralize_github("this fixes the bug") == "this fixes the bug"  # no issue ref: untouched
    assert neutralize_github("prefix #12") == f"prefix #{wj}12"  # `prefix` is not a keyword
    once = neutralize_github("fixes #12 @me")
    assert neutralize_github(once) == once
    assert clean_text(neutralize_github("@me")) == "@me"  # why clean_text must run FIRST


def _demo() -> None:
    """Self-check: clean_text, graphemes, clip, clip_middle, neutralize_github and round_half_up."""
    cjk = _demo_clean_text()
    family, coder, us = _demo_graphemes()
    _demo_clip_middle(*_demo_clip(cjk, family, coder, us))
    _demo_neutralize_github()
    # round_half_up: .5 always up (Python's round() gives 2, 0, 4 and 80 for the first four).
    assert [round_half_up(v) for v in (2.5, 0.5, 3.5, 80.5, 4.4999, 79.5, 0)] == [3, 1, 4, 81, 4, 80, 0]
    assert round_half_up(-2.5) == -3 and isinstance(round_half_up(1.0), int)

    print("report_text self-check: ok")


if __name__ == "__main__":
    _demo()
