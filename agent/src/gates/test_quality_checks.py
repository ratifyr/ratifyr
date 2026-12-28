"""Pure, dependency-free (stdlib `re`/`difflib` only) test-body quality checks -- extracted from
`ac_coverage_gate.py` (2026-09-19) specifically so the sandbox's own same-turn Stop hook
(sandbox-image/hooks/check-test-quality-stop.mjs) can run the REAL check by shelling out to
`python3` on this ONE file, instead of a hand-ported JavaScript reimplementation drifting from it.

Why a subprocess, not a straight import: `ac_coverage_gate.py` (and everything upstream of it --
`schemas.py`, `sandbox/provider.py`, `chat_model.py`, this pipeline's DB drivers and Azure SDKs)
lives entirely outside the sandbox and is never copied into the image; even if it were, importing
that module pulls in a dependency graph with no business running inside a per-turn Stop hook. This
module is the answer to "duplicate the logic, or ship the real thing": everything below is provably
pure (a string in, a list out, confirmed by this file's own self-check) and needs nothing beyond
what `python3`'s standard library already provides, so it is the ONE file this pipeline ships into
`/opt/aidw-hooks/` and calls directly -- the real implementation, not a port of it.

`ac_coverage_gate.py` imports every name below UNCHANGED (this is a pure code-move, not a fork);
its own self-check is the proof this extraction changed no behavior.

CLI mode (`python3 test_quality_checks.py`, stdin: JSON `{"path": "contents", ...}`, stdout: JSON
`{"absence_only": [label, ...], "fiat_stubs": [label, ...], "catch_all_throws": [label, ...],
"duplicates": [[dup_label, orig_label],
...], "ac_depth": {ac_id: {"non_e2e_count": int, "shortfalls": [str, ...], "kinds": [str, ...]}, ...},
"non_testid_locators": {path: [snippet, ...], ...},
"flaky_navigation_waits": {path: [snippet, ...], ...}}`) is what the Stop hook actually invokes. `absence_only`/`fiat_stubs` are unscoped by Acceptance Criterion on
purpose (the hook has no ledger to attribute tests to; a bad test is a bad test whichever criterion
it claims), unlike `ac_coverage_gate.py`'s own per-AC callers which filter `_iter_tests`' output
down to one AC's own tests via `_tests_for_ac`. `duplicates` is NOT unscoped this same way -- see
`duplicate_pairs_by_ac`'s own docstring for the live incident that proved near-duplicate detection
needs per-criterion grouping even without a ledger. `ac_depth` (2026-09-21) IS scoped, per AC, the
same way -- but its universe of AC ids comes from what the test files THEMSELVES claim
(`_ac_id_of` on each test's own declared label), not a ledger the hook has no access to; see
`ac_depth_report`'s own docstring.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable
from difflib import SequenceMatcher
from pathlib import Path

# How similar two test bodies may be before they count as one test. 0.92 is deliberately high --
# tests for one criterion legitimately share scaffolding, and the target is copy-paste-with-a-
# renamed-variable, not family resemblance. Read by ac_coverage_gate.py too (moved here unchanged,
# same env var name -- AGENTS.md's own rule: relocating a value that already reads its own env var
# keeps that exact name).
MAX_TEST_BODY_SIMILARITY = float(os.environ.get("MAX_TEST_BODY_SIMILARITY", "0.92"))

_ASSERTION_RE = re.compile(
    r"(?:expect|assert|Assert\.\w+|should)\s*\(\s*([^;\n]{3,120}?)\s*\)",
    re.IGNORECASE,
)
# What counts as "a line declaring a test". Three families, because three very different things
# are:
#
#   JS/TS:  test('...'), it('...'), describe('...')          -- keyword, CALLED (must see `(`)
#   C#:     [Fact] on one line, `public void TestUS00012...` on the NEXT
#
# The C# half is why the second alternative exists. `\b(test|...)\b` cannot match inside
# `TestUS00012ResolveStateDirectory` (no word boundary between "Test" and "US"), and the `[Fact]`
# line carries no criterion id -- so a file holding 14 real tests scored ZERO for every criterion.
# Measured live on apps/api.Tests/CounterApiIntegrationTests.cs.
#
# The JS/TS keywords require a following `(` -- root-caused 2026-09-19 (income-investor session
# f0fef8ba, LIVE, on the newly-added UNSCOPED path below): a bare `\btest\b`/`\bit\b` matches
# ordinary code that merely CONTAINS the word, with no call at all -- `import { test, expect } from
# '@playwright/test';` and `request.post('/api/test-support/tickers', ...)` were both misread as
# test-declaration lines, seeding a spurious "test" whose body (everything until the next real
# decl) was near-identical across files (every file's import line looks the same) and got reported
# as duplicates of each other. ac_coverage_gate.py's own per-AC callers never surfaced this: a
# false decl line almost never happens to also contain the ONE AC id being filtered for, so
# `_tests_for_ac` silently dropped it. `Fact`/`Theory` stay bare-word (a C# `[Fact]` attribute is
# never followed by `(`).
#
# `(?:\.each)?` added so a folded table-driven JS/TS test (`it.each([...])(...)`,
# `test.each([...])(...)`, `describe.each([...])(...)`) is still recognised as ONE declaration --
# without it, `it.each(` never matched at all (the keyword is followed by `.`, not `(`), so a
# table's entire body silently glommed onto whichever PREVIOUS declaration was still open instead of
# getting one of its own. A `for (const x of [...]) test(...)` fold needs no such change: the inner
# `test(` call already matches the plain keyword form.
#
# `def test_...(` / `async def test_...(` is Python's declaration (pytest, unittest). Without it every
# pytest test was invisible to the per-criterion counters: FastAPI run 4c08874d's code stage was told
# "only 0 test(s) below the browser layer" for all 22 criteria while each had two or more.
_TEST_DECL_RE = re.compile(
    r"\b(?:test|it|describe)(?:\.each)?\s*\("
    r"|\b(Fact|Theory)\b"
    r"|\b(?:public|internal|private)\s+(?:async\s+)?[\w<>\[\],\s]+?\s+\w+\s*\("
    r"|^\s*(?:async\s+)?def\s+test\w*\s*\(",
    re.IGNORECASE,
)

# A line that is NOTHING but a framework attribute/decorator (`[Theory]`, `[InlineData(0)]`,
# `[TestCase(-1)]`, ...) -- generic by SHAPE, not by which attribute name it carries, so any
# current or future one-case-per-line table-driven attribute is covered without a per-framework
# list. Used by `_iter_tests` below to tell "still inside one declaration's own header" apart from
# "into some other test's body".
_ATTR_ONLY_LINE_RE = re.compile(r"^\[.*\]$")

_TOKEN_RE = re.compile(r"[A-Za-z_]\w*|\d+|\S")


def _alpha_profile(body: str) -> tuple[list[str], frozenset[str]]:
    """(alpha token stream, alpha-normalised assertion-target set) for one test body.

    Type-2 clone normalisation with one deliberate deviation: identifiers are replaced by
    first-occurrence indexes (i1, i2, ...) so renaming a local/method never defeats the comparison
    -- EXCEPT tokens that immediately follow a '.', which stay literal. A member access names the
    API surface under test: alpha-mapping it would collapse `r.Count` and `r.Total` into the same
    stream, re-creating the tiny-test false positive this function exists to avoid (run d8b09f43,
    US-0005.1), while keeping it literal still catches the copy-and-rename-the-local dodge
    (`r.Count` vs `result.Count` -- receiver indexed, member identical). Numbers -> 'n', string
    literals -> 's', punctuation kept: structure stays, spelling doesn't."""
    stripped = re.sub(r'"[^"]*"|\'[^\']*\'', " s ", body)
    mapping: dict[str, str] = {}

    def alpha(tokens: list[str]) -> list[str]:
        """Normalises a token list: numbers become n, identifiers get first-occurrence indexes (i1, i2, ...)
        except a member name right after a '.', which stays literal."""
        out: list[str] = []
        prev = ""
        for token in tokens:
            if token.isdigit():
                out.append("n")
            elif re.match(r"[A-Za-z_]", token) and prev != ".":
                out.append(mapping.setdefault(token, f"i{len(mapping) + 1}"))
            else:
                out.append(token.lower())
            prev = token
        return out

    stream = alpha(_TOKEN_RE.findall(stripped))
    asserts = frozenset(
        " ".join(alpha(_TOKEN_RE.findall(re.sub(r'"[^"]*"|\'[^\']*\'', " s ", m.group(1)))))
        for m in _ASSERTION_RE.finditer(body)
    ) - {""}
    return stream, asserts


def _iter_tests(test_files: dict[str, str]) -> list[tuple[str, str, str]]:
    """(label, normalised body, raw decl line) per test-declaring line in every file -- the ONE
    parse both `all_tests` below and ac_coverage_gate.py's own `_tests_for_ac` build on, so the
    line-scanning/inline-body-seeding/whitespace-normalisation logic (all load-bearing, confirmed
    against real captured suites -- see git history) exists in exactly one place.

    The raw, UNTRUNCATED decl line is kept alongside the (already-truncated-to-100-chars) label
    specifically so a caller filtering by "does this AC id appear in the declaration" -- ledger
    attribution needs the real line, not what survived truncation -- gets the right answer even
    for a declaration line longer than the label's own display truncation."""
    tests: list[tuple[str, str, str]] = []
    for path, contents in test_files.items():
        current: list[str] | None = None
        decl = ""
        raw_line = ""

        def _flush() -> None:
            """Appends the current declaration as a test, borrowing a criterion id from later in its body when
            the declaration line names none."""
            # A declaration whose own line names no AC id might still name one on a LATER line of
            # its own body -- a multi-line `it.each([...])('[US-0010.1] ...', ...)` fold's id-bearing
            # name argument commonly lands below its array of cases. Borrow it here (same helper
            # `count_tests_per_ac` uses) rather than leaving the fold looking like 0 tests for its
            # criterion. `current` is exactly "this declaration's body, up to the next declaration".
            # Fix round 2: pass `raw_line` (the actual declaration line), not `push_decl` (the
            # path-prefixed, truncated label) -- `_decl_ac_id` needs the real line to tell whether
            # the body has already opened on it.
            push_decl, push_raw = decl, raw_line
            if _ac_id_of(push_decl) is None:
                found = _decl_ac_id(raw_line, current)
                if found:
                    push_decl = f"{push_decl} [{found}]"
                    push_raw = f"{push_raw} [{found}]"
            tests.append((push_decl, "\n".join(current), push_raw))

        for line in contents.splitlines():
            if _TEST_DECL_RE.search(line):
                # A table-driven xUnit/NUnit declaration spreads its id across several lines:
                # `[Theory(DisplayName = "[US-0003.4] ...")]` (carries the id), then one
                # `[InlineData(...)]`/`[TestCase(...)]` per case (carry nothing), then the method
                # signature that completes it -- and that signature line ALSO matches this same
                # regex (needed below for a bare `[Fact]`, whose id lives in the METHOD NAME
                # instead). Left alone, the signature line would be read as a brand-new
                # declaration, splitting the id-bearing attribute (left with an empty body) from
                # the real body (left attributed to a line with no id) -- the exact shape that
                # would make folding near-duplicate tests into one table LOSE the criterion's
                # attribution. Merge instead of splitting whenever (a) the already-open
                # declaration already names a criterion, so there is a good id to keep, and (b)
                # nothing but attribute lines (or nothing at all) has accumulated since it opened
                # -- i.e. we are still inside this declaration's own header, not into some other
                # test's body. A bare `[Fact]`/`[Theory]` (no id yet) is NOT merged: that case
                # relies on the method-signature line becoming its own declaration so the id
                # encoded in the method's own name is still found.
                #
                # Fix round 1 (task review on commit 998ce94): `all(...)` over an EMPTY `current`
                # is vacuously True, so without also checking the OPEN declaration's own line, this
                # merged the wrong pairs: `describe('[US-0001] notes', () => {` (id-bearing, empty
                # body so far) immediately followed by `it('[US-0001.1] ...', ...)` swallowed the
                # inner test whole -- its body and its OWN id were lost, filed under the outer
                # describe's id instead. Same for a braceless one-liner
                # (`it('[US-0001.1] a', () => expect(f(1)).toBe(1));`) followed by a normal
                # `it(...)`. The attribute-only merge is for an xUnit/NUnit ATTRIBUTE LINE
                # specifically (`[Theory(...)]`, `[InlineData(...)]`) -- a `describe(`/`it(`/`test(`
                # call is never one, so requiring the open declaration's own line to itself look
                # like a bare `[...]` attribute rules out both regressions while leaving the
                # Theory/Fact merge this block exists for untouched.
                if current is not None and _still_in_attribute_header(current, decl, raw_line):
                    inline = _inline_body(line)
                    if inline:
                        current.append(inline)
                    continue
                if current is not None:
                    _flush()
                # Seed with whatever follows the opening brace, so a one-line test
                # (`public void X(){ Assert.Equal(1, c.Value); }`) has a body at all -- without
                # this its assertion was invisible and it counted as a non-asserting stub.
                # Deliberately NOT the whole line: the test NAME must stay out of the body, or two
                # identical clones with different names stop looking like duplicates.
                inline = _inline_body(line)
                current = [inline] if inline else []
                decl = f"{path} :: {line.strip()[:100]}"
                raw_line = line
            elif current is not None:
                current.append(line.strip())
        if current:
            _flush()
    return [
        (decl, re.sub(r"\s+", " ", body).strip(), raw_line)
        for decl, body, raw_line in tests
        if body.strip()
    ]


def _still_in_attribute_header(current: list[str], decl: str, raw_line: str) -> bool:
    """Whether a new declaration-looking line belongs to the open xUnit/NUnit attribute header instead
    of starting a test: the open declaration names a criterion, its own line is a bare `[...]`
    attribute, and nothing but attribute lines has accumulated since (see `_iter_tests`)."""
    return (
        _ac_id_of(decl) is not None
        and bool(_ATTR_ONLY_LINE_RE.match(raw_line.strip()))
        and all(not c or _ATTR_ONLY_LINE_RE.match(c) for c in current)
    )


def _inline_body(line: str) -> str:
    """What follows a declaration line's opening brace, stripped ("" without one): a one-line test's body."""
    return line.split("{", 1)[1].strip() if "{" in line else ""


def all_tests(test_files: dict[str, str]) -> list[tuple[str, str]]:
    """(label, normalised body) per test-declaring line in every file -- the unscoped counterpart
    of ac_coverage_gate.py's own `_tests_for_ac`, which filters `_iter_tests`' identical walk down
    to lines mentioning one Acceptance Criterion id."""
    return [(decl, body) for decl, body, _raw_line in _iter_tests(test_files)]


# An assertion that something is ABSENT. On a page that never rendered, every one of these is
# trivially true -- so a test built only from them passes against a blank screen and proves nothing.
# Observed live (blazor-dotnet, US-0006.1 "no sign-in UI is present anywhere"): `goto('/')` followed
# by four `toHaveCount(0)` checks and nothing else. It passed while its screenshot was a 5,482-byte
# blank, and would have passed identically had the app been completely broken.
_ABSENCE_ASSERTION_RE = re.compile(
    r"toHaveCount\s*\(\s*0\s*\)"
    # Zero counts: what the presence list's `(?!\s*0\s*\))` leaves out is an absence, not nothing. Observed
    # live: `expect(screen.queryAllByTestId('note-row')).toHaveLength(0)` before any anchor, missed here and
    # caught by the stage audit a lap later.
    r"|to(?:HaveLength|HaveBeenCalledTimes|HaveReturnedTimes)\s*\(\s*0\s*\)"
    r"|\.not\s*\.\s*to\w+"
    r"|toBeNull\s*\(\s*\)"
    r"|toBeUndefined\s*\(\s*\)"
    r"|toBeEmpty\s*\(\s*\)"
    r"|Assert\.(?:Null|Empty|False|DoesNotContain)"
    r"|assertIsNone|assertFalse|assertNotIn",
    re.IGNORECASE,
)

# An assertion that something IS there -- the anchor that makes the absence checks meaningful,
# because it cannot pass until the app has actually rendered.
#
# `toContain\(` (plain, without "Text") added 2026-09-19 -- root-caused LIVE (income-investor
# session f0fef8ba): a unit test anchoring on `expect(SOCIAL_LOGIN_PROVIDERS).toContain('google')`
# BEFORE its own `.not.toContain('twitter')` absence check -- already exactly the discipline this
# check exists to enforce -- was still flagged absence-only, because vitest/jest's real array/
# string membership matcher (`toContain`) was missing; only Playwright's locator-content matcher
# (`toContainText`) was listed.
_PRESENCE_ASSERTION_RE = re.compile(
    r"toHaveText\s*\(|toContainText\s*\(|toContain\s*\(|toHaveValue\s*\(|toHaveAttribute\s*\("
    r"|toHaveCount\s*\(\s*[1-9]"
    r"|toBe\s*\(|toEqual\s*\(|toMatch\s*\("
    r"|Assert\.(?:NotNull|NotEmpty|True|Equal|Contains)"
    r"|assertEqual|assertTrue|assertIn|assertIsNotNone"
    # The other jest/vitest/Playwright matchers that assert something happened or is there, when
    # not negated (bodies are whitespace-collapsed, so `.not .toX` counts as negated too). An
    # explicit list, never `\.to\w+(`: that also matches `.toString(`, `.toLowerCase(`, `.toFixed(`,
    # so an absence-only test calling one would be cleared. Observed live: a refusal test asserting
    # `rejects.toThrow('Forbidden')` and `toHaveBeenCalledTimes(1)` before `.not.toHaveBeenCalled()`
    # was flagged absence-only, costing an ac-to-tests redraft lap. Never listed: a matcher that holds
    # on a blank page or spells an absence -- `toHaveURL`/`toHaveTitle` (true right after `goto`; a
    # static <title> survives a failed render), `toBeDefined` (a `queryBy*` miss is null, and null is
    # defined), `toBeLessThan(OrEqual)` (can assert zero).
    r"|(?<!\bnot)(?<!\bnot\s)\.to(?:"
    r"(?:Throw(?:Error)?|HaveBeenCalled(?:With)?|HaveBeenLastCalledWith|HaveBeenNthCalledWith"
    r"|HaveReturned(?:With)?|HaveLastReturnedWith|HaveProperty|StrictEqual|MatchObject|ContainEqual"
    r"|BeTruthy|BeInstanceOf|BeCloseTo|BeGreaterThan|HaveClass|HaveCSS|HaveId|HaveJSProperty"
    r"|HaveAccessibleName|HaveRole"
    # jest-dom (Testing Library): each throws on a `queryBy*` miss, so it cannot pass on a blank render.
    r"|HaveTextContent|HaveDisplayValue|HaveStyle|HaveFormValues|HaveAccessibleDescription|HaveErrorMessage)\s*\("
    # Option-taking boolean matchers: only the empty-paren form, since `{ visible: false }`,
    # `{ attached: false }`, `{ ratio: 0 }` or `{ editable: false }` spells an absence.
    r"|(?:BeVisible|BeEnabled|BeChecked|BeFocused|BeAttached|BeInViewport|BeEditable"
    r"|BeInTheDocument|BeDisabled|HaveFocus|BeRequired|BeInvalid|BeValid|BePartiallyChecked)\s*\(\s*\)"
    # A count or lower bound of 0 holds when nothing rendered (`toBeGreaterThan(0)` does not).
    r"|(?:HaveBeenCalledTimes|HaveReturnedTimes|HaveLength|BeGreaterThanOrEqual)\s*\((?!\s*0\s*\))"
    r")",
    re.IGNORECASE,
)


def absence_only_labels(tests: list[tuple[str, str]]) -> list[str]:
    """Labels of tests that assert an absence BEFORE any presence anchor (ruling P32).

    A test qualifies if its first absence assertion comes before its first presence assertion in
    the body's source order -- which includes "absence with no presence at all". Presence first is
    fine (the anchor forces a render before the absence checks are evaluated), and a test asserting
    neither is a RED-phase stub a separate (count-based) check already owns. Order matters, not just
    co-occurrence: observed live, a Playwright test made `expect(...origin).not.toBe(appOrigin)` its
    FIRST assertion and only then counted rows with `toHaveCount(0)` -- an anchor that comes after
    the absence checks proves nothing about the state they ran against, and the audit caught it a
    full redraft lap later.

    `.not.to*` is treated as absence even though `expect(x).not.toBe(y)` is a value comparison: on
    an unrendered page a locator-based `.not.` assertion is exactly the trivially-true shape this
    exists to catch, and a test that makes a positive assertion FIRST is cleared regardless. A
    negated matcher whose name is also a presence matcher (`.not.toBe(`, `.not.toEqual(`) still
    reads as absence-first: the absence match starts at `.not`, before the presence match inside it."""
    labels: list[str] = []
    for decl, body in tests:
        absence = _ABSENCE_ASSERTION_RE.search(body)
        if not absence:
            continue
        presence = _PRESENCE_ASSERTION_RE.search(body)
        if presence and presence.start() < absence.start():
            continue
        labels.append(decl)
    return labels


# A fiat-failure call: an assertion that fails unconditionally. Full-call patterns, case-sensitive
# on each language's own keyword casing, so a REAL assertion whose message merely mentions "false"
# is not caught.
_FIAT_FAIL_RE = re.compile(
    r"Assert\s*\.\s*(?:Is)?True\(\s*false\b[^)]*\)"      # xunit/nunit/mstest Assert.True(false, ...)
    r"|Assert\s*\.\s*Fail\s*\("                          # Assert.Fail("not implemented")
    r"|expect\(\s*true\s*\)\s*\.\s*toBe\(\s*false\s*\)"  # jest/vitest fiat
    r"|\b(?:expect|assert)\s*\.\s*fail\s*\("             # chai/node/vitest expect.fail()
    r"|pytest\s*\.\s*fail\s*\("                          # pytest.fail("...")
    r"|(?<![\w.])assert\s+False\b"                       # bare python assert False
)


def fiat_stub_labels(tests: list[tuple[str, str]]) -> list[str]:
    """Labels of tests that fail by fiat -- their only assertion is an unconditional failure.

    Distinct from the assertion-FREE stub a separate count-based check already tolerates: an empty
    skeleton is the documented RED-phase form, while `Assert.True(false, "RED: ...")` is red paint
    -- it makes the suite fail without encoding any behavior. A body with at least one real
    assertion alongside a fiat one is NOT counted -- e.g. Assert.Fail inside a catch block guarding
    a genuine act-assert path."""
    labels: list[str] = []
    for decl, body in tests:
        if not _FIAT_FAIL_RE.search(body):
            continue
        if not _ASSERTION_RE.search(_FIAT_FAIL_RE.sub("", body)):
            labels.append(decl)
    return labels


# A refusal assertion that accepts ANY error -- one regex per form ac_to_tests_draft.md names (JS/TS,
# .NET, pytest), no others. The scaffold's stubs throw, so it passes before the behavior exists.
# Observed live (run 1ae476bf): two `rejects.toThrow()` refusal tests cost an ac-to-tests redraft
# although the prompt already forbids them. `.not.toThrow()` asserts NO error, so it is not one;
# `pytest.raises(Exception, match=...)` pins the message, so only the bare-class call is.
_CATCH_ALL_THROW_RES = (
    re.compile(r"(?<!\bnot)(?<!\bnot\s)\.toThrow(?:Error)?\s*\(\s*\)"),
    re.compile(r"\bAssert\s*\.\s*ThrowsAny(?:Async)?\s*<\s*(?:System\s*\.\s*)?Exception\s*>"),
    # `as name` captured: an assertion on that name later in the test pins the error after all.
    re.compile(r"\bpytest\s*\.\s*raises\s*\(\s*(?:Base)?Exception\s*\)(?:\s+as\s+(\w+))?"),
)
# A string literal (contents blanked before the scan, so `toThrow('x')` stays non-empty) and a
# comment (dropped): a catch-all form quoted in either is not an assertion. `#` only after a line
# start or whitespace, so a JS `this.#field` survives.
_STRING_LITERAL_RE = re.compile(r""""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`""")
_LINE_COMMENT_RE = re.compile(r"//.*|(?:^|(?<=\s))#.*")
_NEXT_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s")


def _code_lines(contents: str) -> list[str]:
    """Each line of `contents` with string-literal contents blanked and comments (`//`, `#`,
    `/* ... */`, including one spanning lines) removed. Same count as `splitlines()`."""
    out: list[str] = []
    in_block = False
    for line in contents.splitlines():
        line = _STRING_LITERAL_RE.sub('""', line)
        if in_block:
            end = line.find("*/")
            if end < 0:
                out.append("")
                continue
            line, in_block = line[end + 2:], False
        line = re.sub(r"/\*.*?\*/", " ", line)
        if (start := line.find("/*")) >= 0:
            line, in_block = line[:start], True
        out.append(_LINE_COMMENT_RE.sub("", line))
    return out


def catch_all_throw_labels(test_files: dict[str, str]) -> list[str]:
    """Labels of tests asserting a catch-all error, deduplicated: `<path> :: <the enclosing test's
    declaration line>` (the `_iter_tests` label), or the offending line itself when no declaration
    precedes it. A line scan, not `_iter_tests`' bodies: those drop a braceless arrow one-liner. The
    scan reads code only (`_code_lines`),
    joins a line that opens with `.` onto the previous one (a chained call's line break, so a `.not`
    above `.toThrow()` still negates it), and treats `pytest.raises(Exception) as exc` followed, before
    the next `def`, by an assertion on `exc` as pinned."""
    labels: list[str] = []
    for path, contents in test_files.items():
        lines, code = contents.splitlines(), _code_lines(contents)
        decl, prev = "", ""
        for index, (line, scan) in enumerate(zip(lines, code)):
            if _TEST_DECL_RE.search(line):
                decl = line
            if scan.lstrip().startswith("."):
                scan = prev.rstrip() + scan.strip()
            if scan.strip():
                prev = scan
            hits = [m for m in (r.search(scan) for r in _CATCH_ALL_THROW_RES) if m]
            if hits and not any(m.lastindex and _asserted_later(m.group(1), code[index + 1:]) for m in hits):
                labels.append(f"{path} :: {(decl or line).strip()[:100]}")
    return list(dict.fromkeys(labels))


def _asserted_later(name: str, rest: list[str]) -> bool:
    """Whether a code line after a `pytest.raises(...) as <name>`, before the next `def`, asserts on
    <name> (`assert ... name ...` or `name.match(...)`): the error is pinned after all."""
    pinned = re.compile(rf"\bassert\b.*\b{re.escape(name)}\b|\b{re.escape(name)}\s*\.\s*match\s*\(")
    for line in rest:
        if _NEXT_DEF_RE.match(line):
            return False
        if pinned.search(line):
            return True
    return False


# A declaration that groups tests rather than being one: `describe(...)`, `describe.each(...)`,
# Playwright's `test.describe(...)`. (`test.describe.serial(`/`.parallel(`/`.only(`/`.skip(` are not
# declarations to _TEST_DECL_RE at all: their setup joins the previous test's body.) Its body, as
# _iter_tests cuts it, is just the group's setup up to its first test. `duplicate_pairs` already
# skips any id-less, assertion-free declaration; this covers a describe that names a criterion,
# whose setup would otherwise read as a near-duplicate of another one's. Not a tunable.
_CONTAINER_DECL_RE = re.compile(r"::\s*(?:test\.)?describe\b")


def duplicate_pairs(tests: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """(duplicate test label, original test label) per near-duplicate, so feedback names both.

    A pair is a duplicate only when the alpha token streams are similar AND the alpha-normalised
    assertion targets match (see `_alpha_profile` for what alpha means and why member names stay
    literal). Raw-text similarity alone false-positives on tiny tests: bodies are ~90% shared
    plumbing, so SequenceMatcher saturates past 0.92 for ANY two short tests -- observed live (run
    d8b09f43, US-0005.1): six laps rejected, by lap 6 flagging a singleton-registration store test
    against an accumulation-across-connections controller test. Different assertion targets =
    different tests, no matter how much scaffolding they share; renamed locals = the same test, no
    matter how thorough the rename."""
    pairs: list[tuple[str, str]] = []
    kept: list[tuple[str, list[str], frozenset[str]]] = []
    for decl, body in tests:
        # Not a test this check can judge: a declaration naming no criterion whose body asserts
        # nothing (a describe's setup, a C# test class's primary constructor, a shared helper --
        # _TEST_DECL_RE matches all three). Observed live: a describe's shared mock setup, and on
        # .NET a `ClientFor(...)` helper repeated per file, flagged as duplicates and told to fold
        # into a table -- unsatisfiable, and an ac-to-tests redraft lap.
        if (not ac_ids_in_name(decl) and not _ASSERTION_RE.search(body)) or _CONTAINER_DECL_RE.search(decl):
            continue
        stream, asserts = _alpha_profile(body)
        original = next(
            (k_decl for k_decl, k_stream, k_asserts in kept
             if asserts == k_asserts
             and SequenceMatcher(None, stream, k_stream).ratio() >= MAX_TEST_BODY_SIMILARITY),
            None,
        )
        if original is not None:
            pairs.append((decl, original))
        else:
            kept.append((decl, stream, asserts))
    return pairs


# The canonical bracketed form AC_TO_TESTS_NAMING_RULES (ac_coverage_gate.py) requires at the
# START of every test's display name -- `[US-0001.2] does X`. Deliberately NOT id_variants'
# (ac_coverage_gate.py) full six-spelling match: that function answers "does this body cite id X",
# which needs every spelling a test might use INTERNALLY; this answers "which criterion does this
# test's own declared name claim", which only ever needs the one canonical form the naming rule
# mandates authors write.
_AC_ID_IN_LABEL_RE = re.compile(r"\[([A-Za-z]{2,4}-\d{3,6}(?:\.\d+)?)\]")


def _ac_id_of(label: str) -> str | None:
    """The Acceptance Criterion id a test's own label claims, or None if it names none."""
    m = _AC_ID_IN_LABEL_RE.search(label)
    return m.group(1).upper() if m else None


# Same bracketed form as `_AC_ID_IN_LABEL_RE`, anchored to a QUOTE immediately in front of it --
# i.e. the start of a test-NAME string specifically, not any bracketed text that happens to appear
# somewhere in a body (an array literal of numbers, say). Used by `_decl_ac_id` below to find a
# declaration's id on a LATER line than the one that opened it.
_QUOTED_LABEL_ID_RE = re.compile(r"['\"]\[([A-Za-z]{2,4}-\d{3,6}(?:\.\d+)?)\]")


def _lines_until_next_decl(lines: list[str], start: int):
    """Lines strictly between `lines[start]` (a just-seen declaration) and whichever line next
    matches `_TEST_DECL_RE`, or end of file -- the window `_decl_ac_id` searches for a multi-line
    declaration's id."""
    for line in lines[start:]:
        if _TEST_DECL_RE.search(line):
            return
        yield line


# A line past which a declaration's own "header" (its name argument, still being written) has
# ended and its BODY has started: an arrow function marker, or a line ending in an opening brace.
# `_decl_ac_id` below must stop looking for an id at this point -- see that function's own Fix
# round 2 note for the live bug this boundary exists to fix.
_BODY_OPEN_RE = re.compile(r"=>|\{\s*$")


def _decl_ac_id(decl_line: str, following_lines) -> str | None:
    """The AC id a test declaration claims: from its own line if the canonical `[XX-####(.#)]` form
    (the naming rule's required form, same as `_ac_id_of`) appears there directly, else from the
    first entry of `following_lines` whose quoted test-name string starts with that same bracketed
    form -- but ONLY up to wherever the declaration's body opens (`_BODY_OPEN_RE`); past that point
    any quoted bracket belongs to the test's own CODE, not its name, and scanning must stop.

    Fix round 1 (task review on commit 998ce94): a folded `it.each([...])('[US-0010.1] ...', ...)`
    table's id-bearing name argument commonly lands on a LATER line than the `.each(` call itself
    (its array of cases comes first) -- checking only the declaring line counted such a fold as 0
    tests for its criterion in BOTH `_iter_tests` (this module's shared parse) and
    `count_tests_per_ac` (the independent per-line coverage count), which is exactly the "fold makes
    the criterion look uncovered" regression this whole feedback change must not cause.

    Fix round 2 (re-review on that same commit): round 1's version had no body boundary at all, so
    it scanned every line up to the NEXT declaration regardless -- which, for anything whose own
    name carries no id, reliably finds the WRONG id: a `describe('notes', () => {` (no id) followed
    by a skipped `it.todo('[US-0001.1] ...')` (not itself a declaration `_TEST_DECL_RE` recognises)
    wrongly credited the describe to US-0001.1; a plain `it('plain', () => {` followed by
    `it.only('[US-0001.2] ...')` misattributed "plain" the same way; a quoted id inside a test's
    own BODY (`expect(find('[US-0001.1] x'))`) was read as that test's own name; and an NUnit
    `[Test, Description("[US-0002.1] a")]` / method pair, repeated, credited each method to the
    NEXT pair's description (off by one), since a bare attribute line is never its own declaration
    and so always falls into whichever declaration is already open. Stopping at the first
    `_BODY_OPEN_RE` match -- on the declaring line itself, or on whichever following line reaches it
    first, checked AFTER the id check so a `('[id] name', (args) => {` on one line still matches --
    fixes all of these: once the body has started, nothing after it is this declaration's name
    argument any more. A long `test(...)` call whose own name string simply wraps onto the next
    line still works, since its body has not opened yet either. Keyed on the NAMING FORMAT (a quote
    immediately followed by the bracketed id) and the BODY-OPEN shape, not on any particular
    framework's call syntax, so one helper -- used by both callers -- covers
    `it.each`/`test.each`/`describe.each` and any future construct shaped like this pipeline's
    required test name."""
    own = _ac_id_of(decl_line)
    if own is not None:
        return own
    if _BODY_OPEN_RE.search(decl_line):
        return None
    for line in following_lines:
        m = _QUOTED_LABEL_ID_RE.search(line)
        if m:
            return m.group(1).upper()
        if _BODY_OPEN_RE.search(line):
            return None
    return None


def duplicate_pairs_by_ac(tests: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Same as `duplicate_pairs`, but grouped by each test's OWN claimed Acceptance Criterion id
    before comparing.

    Root-caused 2026-09-19 (income-investor session f0fef8ba, ac-to-tests cycle 1, LIVE):
    check-test-quality-stop.mjs's first real run flagged 35 "near-duplicates" that were tests for
    35 DIFFERENT criteria -- e.g. US-0003.2 (non-admin blocked from Admin Settings) "duplicating"
    US-0003.1 (non-admin blocked from Funds Universe Admin): two different screens, same
    authorization-guard shape. `duplicate_pairs` alone has no way to know that, since alpha
    normalisation deliberately erases the very literals (route paths, field names) that would
    distinguish them -- it was built to compare ONE criterion's OWN tests against each other
    (ac_coverage_gate.py's per-AC callers always pre-filter via `_tests_for_ac` before calling it),
    never a whole suite at once. `run_all_checks`/the Stop hook's unscoped CLI mode has no ledger
    to pre-filter by, so THIS function does the equivalent grouping from each test's own declared
    name instead. Tests naming no id (or a body seeded from a helper/setup line the naming rule
    doesn't reach) fall into one None-keyed group and are compared only against each other -- still
    strictly narrower, never broader, than the old unscoped comparison."""
    groups: dict[str | None, list[tuple[str, str]]] = {}
    for decl, body in tests:
        groups.setdefault(_ac_id_of(decl), []).append((decl, body))
    pairs: list[tuple[str, str]] = []
    for group_tests in groups.values():
        pairs.extend(duplicate_pairs(group_tests))
    return pairs


# --- AC depth (2026-09-21, extracted from ac_coverage_gate.py the same way as everything above:
# so check-coverage-stop.mjs's minimal-code-to-green sibling, check-test-quality-stop.mjs itself
# once its stage gate is widened, can run test_coverage_gate.check_ac_depth's SAME per-AC checks
# in-turn instead of costing a whole audit+redraft round trip to discover a shortfall this
# deterministic, non-LLM logic already knows about at draft time. Only the GREEN-phase subset:
# check_ac_depth always calls the host's own `depth_shortfalls` with `ui_relevant=set()` and
# `content_dict=None`, so the e2e-required-for-UI-criteria branch and the category_spread
# (happy-path-only) branch can never fire there and are correctly NOT ported here either -- see
# that function's own docstring in ac_coverage_gate.py for why.
_E2E_PATH_RE = re.compile(r"(^|/)e2e(/|$)|(^|/)playwright\.config\.[jt]sx?$|\.e2e\.[jt]sx?$", re.IGNORECASE)

# Symbols that make a .NET/JS test an INTEGRATION test. Detected by symbol, never by directory: a
# .NET repo keeps unit and integration tests in ONE project, so the path proves nothing. e2e is the
# one level a path does prove, which is why it is the only level matched by path above.
_INTEGRATION_SYMBOLS = ("WebApplicationFactory", "TestServer", "HttpClient", "createServer", "supertest", "TestClient")

_AC_IN_NAME_RE = re.compile(r"(?:US|AC)[^A-Za-z0-9]{0,2}(\d{4})[^A-Za-z0-9]{0,2}(\d+)(?!\d)", re.IGNORECASE)
# R4: a file that might name an AC, for `grep -l -i -E` over the per-AC test listing (ac_coverage_gate,
# test_coverage_gate, and hooks/lib/test-listing.mjs's JS copy, which a node test holds equal to this
# line). A case-insensitive superset of _AC_IN_NAME_RE: its prefix, without the criterion number, so
# a file a matcher could credit is never left unread. A regex, not a setting.
# ponytail: grep runs with no LANG set, so it matches bytes: a multi-byte separator (an en dash,
# U+2013, between US and the digits) is 3 bytes, not one character, so a file naming its AC only
# that way is not found past the 60th file, though _AC_IN_NAME_RE would credit it. Ids are copied
# verbatim from the ledger (ASCII); set LANG=C.UTF-8 on the grep if that ever stops holding.
AC_MENTION_ERE = "(US|AC)[^A-Za-z0-9]{0,2}[0-9]{4}"

# data-testid-only locator convention (2026-09-21, income-investor run c1458b23): every Playwright
# call of the form `<receiver>.<method>(<args>)` for the query methods below. `locator` is
# special-cased in `non_testid_locators` (allowed ONLY when its own argument string contains
# "data-testid") rather than being flagged outright, since `page.locator('[data-testid="x"]')` is
# the CSS-attribute-selector spelling of the same convention, not a violation of it.
_LOCATOR_METHOD_RE = re.compile(
    r"\.(getByRole|getByText|getByLabel|getByPlaceholder|getByAltText|getByTitle|getByTestId|locator)\s*\(([^)]*)\)"
)
# Legacy Playwright/Puppeteer-style shorthand (`page.$('sel')` / `page.$$('sel')`) -- rare in
# generated code but not caught by the method-name regex above (`$`/`$$` are not identifiers), and
# a real escape hatch around the convention if left unflagged.
_DOLLAR_LOCATOR_RE = re.compile(r"\.\${1,2}\s*\(")

# waitForNavigation()/networkidle anti-pattern (2026-09-23, income-investor commit fd6c91a, thread
# f0fef8ba): a shared `signIn()` test helper used `Promise.all([page.waitForNavigation({ waitUntil:
# "networkidle" }), page.getByTestId(...).click()])` to wait out a multi-hop auth redirect (POST ->
# callback -> home). `waitForNavigation()` can resolve on the WRONG intermediate hop of a
# multi-hop redirect, and `networkidle` is not guaranteed to ever fire -- Playwright's own docs
# discourage both, recommending a locator-based assertion instead. Because `signIn()` was called by
# every test in the spec, this one helper's flakiness regressed the WHOLE suite (67/74 passing ->
# 30/75), including tests that had nothing to do with sign-in. `expect(locator).toBeVisible()`
# auto-retries and is immune to how many redirects happen in between -- that's the replacement this
# rule steers toward. Two independent patterns, same as _LOCATOR_METHOD_RE/_DOLLAR_LOCATOR_RE
# above: the risky API itself, and the risky wait condition used anywhere ELSE (a `waitForNavigation`
# call's own "networkidle" option is already captured whole by the first pattern, so the second is
# scoped to `waitForLoadState`/`goto` to avoid double-reporting one call as two violations).
_NAV_WAIT_RE = re.compile(r"\.waitForNavigation\s*\([^)]*\)")
_NETWORKIDLE_WAIT_RE = re.compile(r"\.(?:waitForLoadState|goto)\s*\([^)]*networkidle[^)]*\)")

# GREEN phase (minimal-code-to-green, where the implementation exists and a unit test is a thing
# that can actually be written) -- see ac_coverage_gate.py's own MIN_NON_E2E_TESTS_PER_AC/
# MIN_NON_E2E_TESTS_PER_AC_RED comment for the full RED-vs-GREEN reasoning and the live incidents
# that set these numbers. Only the GREEN constant is needed here: this module's ac_depth_report is
# invoked exclusively from check-coverage-stop.mjs's minimal-code-to-green gate, never ac-to-tests'
# (RED-phase depth is far looser and enforced differently -- see that file's own comment).
MIN_NON_E2E_TESTS_PER_AC = int(os.environ.get("MIN_NON_E2E_TESTS_PER_AC", "2"))
MIN_DISTINCT_ASSERTIONS_PER_AC = int(os.environ.get("MIN_DISTINCT_ASSERTIONS_PER_AC", "2"))
MIN_TESTS_BEFORE_ASSERTION_CHECK = int(os.environ.get("MIN_TESTS_BEFORE_ASSERTION_CHECK", "3"))


def id_variants(ac_id: str) -> list[str]:
    """Spellings a test name may legitimately use for one ledger id. Models re-prefix US-0003.6
    as AC-0003.6 despite instructions, and identifier-safe names replace -/. with _
    (Test_US_0007_2). Numbering is what identifies the AC; tolerate the spellings. Public:
    metrics_nodes.py's traceability matrix reuses it (via ac_coverage_gate.py's re-export) so both
    scans accept the same spellings."""
    variants = {ac_id}
    if ac_id.startswith("US-"):
        variants.add("AC-" + ac_id[3:])
    variants.update(v.replace("-", "_").replace(".", "_") for v in list(variants))
    variants.update(v.replace("-", "").replace(".", "").replace("_", "") for v in list(variants))
    return sorted(variants)


def ac_ids_in_name(test_name: str) -> list[str]:
    """Every AC id mentioned in a test name/line, normalised to `US-0001.2`. One test/line can
    legitimately cover several criteria, so this returns a list rather than the first match."""
    seen: list[str] = []
    for story, criterion in _AC_IN_NAME_RE.findall(test_name or ""):
        normalized = f"US-{story}.{criterion}"
        if normalized not in seen:
            seen.append(normalized)
    return seen


def classify_test_level(path: str, contents: str, resolved_root: str | None = None) -> str:
    """'e2e' | 'integration' | 'unit'. Pure.

    `resolved_root` is the same tech-stack root `write_scope_gate._resolve_web_root` resolves.
    Optional and defaulting to None (the old location-only-regex behavior, unchanged): the
    GREEN-phase caller (`ac_depth_report`) never has a resolved root to check against and always
    omits it; ac_coverage_gate.py's own RED-phase depth check passes it explicitly so an e2e-shaped
    path outside `{resolved_root}/tests/e2e/` no longer counts as "e2e" -- the exact flattening bug
    this pipeline exists to catch, where crediting it here would let a UI story pass depth
    thresholds on a browser test that Playwright's own `testDir` will never actually run."""
    if _E2E_PATH_RE.search(path):
        if resolved_root is None:
            return "e2e"
        expected_prefix = f"{resolved_root}/tests/e2e/" if resolved_root else "tests/e2e/"
        if path.startswith(expected_prefix):
            return "e2e"
    if any(symbol in contents for symbol in _INTEGRATION_SYMBOLS):
        return "integration"
    return "unit"


def non_testid_locators(test_files: dict[str, str]) -> dict[str, list[str]]:
    """path -> [violating locator snippet, ...] for every disallowed (non-`data-testid`) Playwright
    locator call in each E2E-classified file. Pure.

    Scoped to `classify_test_level(...) == "e2e"` files only (via the SAME classifier
    `count_tests_per_ac`/`ac_depth_report` already use, `resolved_root=None` -- no caller here has
    one to pass, same as `ac_depth_report`'s own call): a unit/integration test using Testing
    Library's role/label queries is following a DIFFERENT, legitimate convention (those queries
    double as an accessibility check at that layer), so this rule only applies where DOM stability
    across hydration/routing matters more than accessibility-query fidelity -- the browser layer.

    Root-caused live (income-investor run c1458b23): `page.locator("input")` matched a Next.js
    Server Action's own hidden `<input type="hidden" name="$ACTION_ID_...">` -- rendered by the
    FRAMEWORK, ahead of the real form field -- instead of the field the test meant to check.
    `getByRole`/`getByText`/`getByLabel` LOOK safer than a raw CSS/tag locator but carry the exact
    same risk: any of them matches whatever the framework happens to render that satisfies the
    query, not necessarily the element the test author had in mind. `data-testid` is the one
    surface nothing but the app's own author writes onto an element, so it is the only locator this
    convention allows. `page.locator(...)` is exempted ONLY when its own argument text contains
    "data-testid" (the CSS-attribute-selector spelling of the same convention, e.g.
    `locator('[data-testid="save-button"]')`), not flagged as a bare-CSS violation."""

    def snippets(contents: str) -> list[str]:
        """Every non-testid locator call in one file, each trimmed to 80 characters."""
        found = [
            match.group(0).strip()[:80] for match in _LOCATOR_METHOD_RE.finditer(contents)
            if match.group(1) != "getByTestId" and not (match.group(1) == "locator" and "data-testid" in match.group(2))
        ]
        return found + [match.group(0).strip()[:80] for match in _DOLLAR_LOCATOR_RE.finditer(contents)]

    return _e2e_violations(test_files, snippets)


def _e2e_violations(test_files: dict[str, str], snippets: Callable[[str], list[str]]) -> dict[str, list[str]]:
    """path -> `snippets(contents)` for every E2E-classified file where it finds anything (the shared
    loop of the browser-layer conventions below; a `resolved_root=None` classification, since no
    caller has one to pass). Pure."""
    violations: dict[str, list[str]] = {}
    for path, contents in test_files.items():
        if classify_test_level(path, contents) != "e2e":
            continue
        found = snippets(contents)
        if found:
            violations[path] = found
    return violations


def flaky_navigation_waits(test_files: dict[str, str]) -> dict[str, list[str]]:
    """path -> [violating snippet, ...] for every `waitForNavigation()` call or `networkidle` wait
    condition in each E2E-classified file. Pure.

    Scoped to `classify_test_level(...) == "e2e"` files only, same reasoning and same classifier
    call shape as `non_testid_locators` (a `resolved_root=None` call -- no caller here has one to
    pass either): this is a browser-layer navigation-race pattern, not a claim about how a
    unit/integration test awaits a promise.

    Root-caused live (income-investor commit fd6c91a, thread f0fef8ba): see `_NAV_WAIT_RE`'s own
    comment above for the incident. `waitForNavigation()` is inherently racy on a multi-hop
    redirect (it can resolve on the wrong intermediate hop), and `networkidle` is not guaranteed to
    ever fire; a shared test helper built on either is unreliable for every test that calls it, not
    just one. `expect(locator).toBeVisible()` is the replacement: it auto-retries and needs no
    knowledge of how many redirects happen first."""

    def snippets(contents: str) -> list[str]:
        """Every waitForNavigation() call, then every networkidle wait, in one file, trimmed to 80 characters."""
        return [match.group(0).strip()[:80] for pattern in (_NAV_WAIT_RE, _NETWORKIDLE_WAIT_RE) for match in pattern.finditer(contents)]

    return _e2e_violations(test_files, snippets)


def count_tests_per_ac(
    ac_ids: list[str], test_files: dict[str, str], resolved_root: str | None = None
) -> dict[str, dict[str, int]]:
    """Per AC: how many tests name it, split by level. A "test" is counted per test-declaring line
    mentioning the id, not per file: one file commonly holds several tests for the same criterion.

    A declaring line naming no id directly falls back to `_decl_ac_id` (same helper `_iter_tests`
    uses): a multi-line `it.each([...])('[US-0010.1] ...', ...)` fold's id-bearing name argument
    commonly lands on a later line than the `.each(` call itself, below its array of cases, and
    without this fallback such a fold counted as 0 tests for its criterion here."""
    counts = {ac: {"unit": 0, "integration": 0, "e2e": 0} for ac in ac_ids}
    for path, contents in test_files.items():
        level = classify_test_level(path, contents, resolved_root)
        lines = contents.splitlines()
        for i, line in enumerate(lines):
            if not _TEST_DECL_RE.search(line):
                continue
            named = set(ac_ids_in_name(line))
            if not named:
                found = _decl_ac_id(line, _lines_until_next_decl(lines, i + 1))
                if found:
                    named = {found}
            for ac in ac_ids:
                if ac in named:
                    counts[ac][level] += 1
    return counts


def _normalise_assertion(target: str) -> str:
    """Collapse whitespace, quotes and numeric literals so `expect(count).toBe(1)` and
    `expect(count).toBe(2)` read as ONE assertion target -- they exercise the same expression."""
    collapsed = re.sub(r"\s+", "", target)
    collapsed = re.sub(r"[\"']", "", collapsed)
    return re.sub(r"\d+", "N", collapsed).lower()


def _tests_for_ac(ac_id: str, test_files: dict[str, str]) -> list[tuple[str, str]]:
    """(label, normalised body) per test naming this AC -- filters `_iter_tests`' shared parse by
    the UNTRUNCATED decl line so a declaration longer than the label's own 100-char truncation
    still matches. Matched through `ac_ids_in_name` (boundary-aware, every id_variants spelling),
    never a raw substring: `US-0002.1` in `[US-0002.10] ...` credited one criterion with another's
    tests, so unrelated tests read as near-duplicates "for the same criterion" (run cacc3a97)."""
    return [(decl, body) for decl, body, raw_line in _iter_tests(test_files) if ac_id in ac_ids_in_name(raw_line)]


def distinct_assertion_targets(ac_id: str, test_files: dict[str, str]) -> set[str]:
    """The distinct expressions asserted by tests naming this AC. Pure. Built on `_tests_for_ac` --
    the same parse `asserting_test_count` counts with -- so assertions belonging to a DIFFERENT
    criterion in the same file are not credited to this one, and a declaration split across an
    attribute line and its method signature (C# `[Fact(DisplayName = "[US-...]")]` then
    `public async Task X()`) has its body counted here exactly when it is counted there. A private
    line scan used to end the AC's scope at the method-signature line, so such tests read as
    "3 asserting test(s) but only 0 distinct assertion target(s)" (run f739e947)."""
    targets: set[str] = set()
    for _decl, body in _tests_for_ac(ac_id, test_files):
        for match in _ASSERTION_RE.finditer(body):
            normalised = _normalise_assertion(match.group(1))
            if normalised:
                targets.add(normalised)
    return targets


def asserting_test_count(ac_id: str, test_files: dict[str, str]) -> int:
    """How many of this AC's tests contain at least one assertion. Pure -- the denominator the
    diversity check must use, not the raw test count (a RED-phase stub asserts nothing)."""
    return sum(1 for _decl, body in _tests_for_ac(ac_id, test_files) if _ASSERTION_RE.search(body))


def _named(labels: list[str]) -> str:
    """The first three labels joined, then "; and N more" for the rest."""
    return "; ".join(labels[:3]) + (f"; and {len(labels) - 3} more" if len(labels) > 3 else "")


def _label_problems(ac_tests: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The fiat and absence-first shortfalls of one criterion's tests, as (kind, text)."""
    problems: list[tuple[str, str]] = []
    stub_labels = fiat_stub_labels(ac_tests)
    if stub_labels:
        problems.append(("fiat", f"{len(stub_labels)} of its test(s) fail by fiat: {_named(stub_labels)}"))
    absence_labels = absence_only_labels(ac_tests)
    if absence_labels:
        problems.append(("absence-first",
            f"{len(absence_labels)} of its test(s) assert absence before any presence anchor "
            f"(put a presence anchor first): {_named(absence_labels)}"
        ))
    return problems


def _assertion_problems(ac: str, test_files: dict[str, str], ac_tests: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The padding and near-duplicate shortfalls of one criterion, as (kind, text); none until it has
    MIN_TESTS_BEFORE_ASSERTION_CHECK asserting tests."""
    problems: list[tuple[str, str]] = []
    asserting = asserting_test_count(ac, test_files)
    if asserting < MIN_TESTS_BEFORE_ASSERTION_CHECK:
        return problems
    targets = distinct_assertion_targets(ac, test_files)
    if len(targets) < MIN_DISTINCT_ASSERTIONS_PER_AC:
        problems.append(("padding",
            f"{asserting} asserting test(s) but only {len(targets)} distinct assertion "
            f"target(s) (need {MIN_DISTINCT_ASSERTIONS_PER_AC})"
        ))
    pairs = duplicate_pairs(ac_tests)
    if pairs:
        named = _named([f"'{dup}' duplicates '{orig}'" for dup, orig in pairs])
        problems.append(("near-duplicate",
            f"{len(pairs)} of its test(s) are near-duplicate bodies: {named} -- if they "
            "differ only in the inputs and expected values plugged into the same shape, "
            "fold them into ONE table-driven test instead (it.each/test.each/describe.each, "
            "xUnit [Theory]+[InlineData], NUnit [TestCase], pytest "
            "@pytest.mark.parametrize, or a loop over cases calling test(...) once per "
            "case), keeping every case and its exact expected value; only make them assert "
            "different observables (or run at a different layer) when they are genuinely "
            "different behaviors. A table still counts as only ONE test toward the "
            f"{MIN_NON_E2E_TESTS_PER_AC} below-the-browser-layer minimum -- if folding "
            "leaves this criterion with fewer, keep a test of a genuinely different "
            "behavior (an error path, a boundary) or at another layer alongside it"
        ))
    return problems


def ac_depth_report(test_files: dict[str, str]) -> dict[str, dict[str, object]]:
    """Per AC (drawn from what the test files THEMSELVES claim via each test's own `[US-####.#]`
    label, not a ledger this hook has no access to): the GREEN-phase depth shortfalls
    test_coverage_gate.check_ac_depth would find. Pure.

    Mirrors `depth_shortfalls`'s GREEN-phase call shape exactly (ui_relevant=set(),
    content_dict=None) -- see this module's own header comment for why those two branches are
    correctly absent here, not merely deferred.

    `kinds` runs parallel to `shortfalls`: one fixed machine-readable tag per shortfall
    (below-browser, fiat, absence-first, padding, near-duplicate), so a Stop hook can tell a NEW
    shortfall from a re-worded or re-counted one without parsing the prose."""
    # Every id a declaration names, in any spelling the gate's count accepts (`ac_ids_in_name`), plus the
    # bracketed label: a pytest `def test_US_0001_6_...` carries no `[US-0001.6]`, so a label-only read
    # saw no criteria and the Stop hook stayed silent on depth the gate then rejected (run 871bae56).
    parsed = _iter_tests(test_files)
    ac_ids = sorted({ac for decl, _body, raw in parsed for ac in [*ac_ids_in_name(raw), _ac_id_of(decl)] if ac})
    report: dict[str, dict[str, object]] = {}
    if not ac_ids:
        return report
    counts = count_tests_per_ac(ac_ids, test_files)
    for ac in ac_ids:
        problems: list[tuple[str, str]] = []
        non_e2e = counts[ac]["unit"] + counts[ac]["integration"]
        if non_e2e < MIN_NON_E2E_TESTS_PER_AC:
            problems.append(("below-browser",
                f"only {non_e2e} test(s) below the browser layer (need "
                f"{MIN_NON_E2E_TESTS_PER_AC}: unit and/or integration -- a browser test cannot "
                "prove a rule beneath the UI)"
            ))

        ac_tests = _tests_for_ac(ac, test_files)
        problems.extend(_label_problems(ac_tests))
        problems.extend(_assertion_problems(ac, test_files, ac_tests))

        if problems:
            report[ac] = {
                "non_e2e_count": non_e2e,
                "shortfalls": [text for _kind, text in problems],
                "kinds": [kind for kind, _text in problems],
            }
    return report


def run_all_checks(test_files: dict[str, str]) -> dict[str, object]:
    """Everything the CLI entry point reports, computed once over one shared parse -- the same
    function a unit test can call directly, so the CLI wrapper below has no logic of its own to
    drift from what a caller importing this module gets."""
    tests = all_tests(test_files)
    return {
        "absence_only": absence_only_labels(tests),
        "fiat_stubs": fiat_stub_labels(tests),
        # Same-turn nudge only (check-test-quality-stop.mjs); no gate reads it -- the audit judges it.
        "catch_all_throws": catch_all_throw_labels(test_files),
        "duplicates": [list(pair) for pair in duplicate_pairs_by_ac(tests)],
        # Computed unconditionally (cheap -- pure string ops, no real cost). Fully ACTED on by
        # whichever hook is scoped to minimal-code-to-green (check-coverage-stop.mjs). The
        # ac-to-tests hook (check-test-quality-stop.mjs) reads this same JSON too, but filters its
        # `shortfalls` down to just the distinct-assertion-target anti-padding entries (2026-09-30) --
        # the rest of `ac_depth`'s shortfalls either duplicate what absence_only/fiat_stubs above
        # already report (unscoped by AC there, scoped here) or are a GREEN-phase-only threshold
        # (below the browser layer, minimum MIN_NON_E2E_TESTS_PER_AC) that does not apply at this
        # RED-phase stage (MIN_NON_E2E_TESTS_PER_AC_RED allows 0), so forwarding the field wholesale
        # there would nag on every valid RED-phase suite. See ac_depth_report's own docstring.
        "ac_depth": ac_depth_report(test_files),
        # Computed unconditionally too -- ACTED on by every stage that can write/edit an e2e spec
        # (ac-to-tests, minimal-code-to-green, e2e-fix), not just one of them, since a bad locator
        # introduced by any of the three is the same real defect. See non_testid_locators' own
        # docstring for the live incident this exists for.
        "non_testid_locators": non_testid_locators(test_files),
        # Same reasoning, same three stages, same call shape -- see flaky_navigation_waits' own
        # docstring for the live incident this exists for.
        "flaky_navigation_waits": flaky_navigation_waits(test_files),
    }


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.gates.test_quality_checks` (no sandbox, no DB
    -- every function here is pure). ac_coverage_gate.py's own self-check re-proves these same
    functions produce identical results through ITS per-AC callers -- this file's job is only to
    prove the newly-added unscoped path (`all_tests`/`run_all_checks`) behaves the same way.

    The sandbox's /opt/aidw-hooks/ copy of this file is copied into the sandbox image at build time
    through the `src` build context, checked by
    `pipeline_layout._assert_sandbox_leaves_dependency_free` -- there is no tracked copy to compare."""
    from typing import Any

    absence_only_body = "await page.goto('/'); await expect(page.getByText('Sign in')).toHaveCount(0);"
    anchored_body = "await expect(page.getByText('Admin')).toBeVisible(); await expect(page.getByText('Sign in')).toHaveCount(0);"
    files = {
        "apps/web/tests/e2e/nav.spec.ts": (
            f"test('[US-0006.1] no sign-in UI', async ({{ page }}) => {{ {absence_only_body} }});\n"
            f"test('[US-0006.2] admin sees no sign-in UI', async ({{ page }}) => {{ {anchored_body} }});\n"
        ),
    }
    tests = all_tests(files)
    assert len(tests) == 2, tests
    absence_only = absence_only_labels(tests)
    assert len(absence_only) == 1 and "US-0006.1" in absence_only[0], absence_only
    assert absence_only_labels([("x", anchored_body)]) == [], "a test with a presence anchor must clear"
    guard_body: Any
    js_multiline_each: Any
    one_unit_test: Any

    def _s01_anchors() -> None:
        """Cases: which assertions anchor a test (throws, call counts, call arguments) and which are
        absence-only, plus the catch-all-throw labels."""
        # Any non-negated JS matcher is an anchor (a throw, a call count, a call's arguments) -- but a
        # negated one, an absence-shaped one or a count of 0 never is.
        refusal = ("await expect(listAllNotes()).rejects.toThrow('Forbidden'); "
                   "expect(authMock).toHaveBeenCalledTimes(1); expect(createClientSpy).not.toHaveBeenCalled();")
        assert absence_only_labels([("refusal", refusal)]) == [], "a throw and a call count are anchors"
        assert absence_only_labels([("called", "expect(db.query).toHaveBeenCalledWith('notes'); expect(x).not.toBeNull();")]) == []
        for absent in ("expect(spy).not.toHaveBeenCalled();",
                       "expect(spy).toHaveBeenCalledTimes(0); expect(other).not.toHaveBeenCalled();",
                       "expect(r).toBeUndefined(); expect(list).toHaveLength(0);",
                       "expect(f).toBeFalsy(); expect(z).not.toHaveProperty('a');",
                       # an ordinary method starting with "to" is not a matcher, and a line-broken negation
                       # (bodies are whitespace-collapsed) is still a negation
                       "const s = name.toLowerCase(); expect(page.getByTestId('x')).toHaveCount(0);",
                       "expect(spy).not .toHaveBeenCalledWith('a'); const n = total.toFixed(2);",
                       # holds on a blank page: the URL right after goto, a static <title>
                       "await page.goto('/'); await expect(page).toHaveURL('/'); await expect(page.getByTestId('x')).toHaveCount(0);",
                       "await expect(page).toHaveTitle('Notes'); await expect(page.getByTestId('x')).toHaveCount(0);",
                       # an absence spelled through an option, or a negated boolean matcher
                       "await expect(page.getByTestId('x')).toBeAttached({ attached: false }); await expect(page.getByTestId('y')).toHaveCount(0);",
                       "await expect(l).toBeInViewport({ ratio: 0 }); await expect(l).toBeEditable({ editable: false }); expect(x).not.toBeNull();",
                       "await expect(page.getByTestId('sign-in')).not.toBeVisible();",
                       # a queryBy* miss is null, and null is defined
                       "expect(screen.queryByTestId('x')).toBeDefined(); expect(screen.queryByTestId('y')).toBeNull();",
                       # a bound that zero satisfies
                       "expect(rows.length).toBeLessThan(1); await expect(page.getByTestId('x')).toHaveCount(0);",
                       "expect(rows.length).toBeLessThanOrEqual(5); expect(rows.length).toBeGreaterThanOrEqual(0); expect(x).not.toBeNull();",
                       # zero counts, before any anchor (the live shape) or with none
                       "await user.type(box, 'zzz'); expect(screen.queryAllByTestId('note-row')).toHaveLength(0); "
                       "expect(screen.getByTestId('notes-no-matches')).toHaveTextContent('No matching notes');",
                       "expect(onSave).toHaveBeenCalledTimes( 0 );", "expect(fetchSpy).toHaveReturnedTimes(0);"):
            assert absence_only_labels([("a", absent)]) == ["a"], absent
        for anchored in ("expect(rows.length).toBeGreaterThan(0); expect(x).not.toBeNull();",
                         "expect(rows.length).toBeGreaterThanOrEqual(1); expect(x).not.toBeNull();",
                         "await expect(page.getByTestId('x')).toBeAttached(); await expect(page.getByTestId('y')).toHaveCount(0);",
                         "expect(screen.getByTestId('notes-no-matches')).toBeVisible(); expect(rows).toHaveLength(0);",
                         "expect(rows).toHaveLength(10); expect(onSave).toHaveBeenCalledTimes(1);",
                         # jest-dom anchors (Testing Library)
                         "expect(screen.getByTestId('a')).toBeInTheDocument(); expect(screen.queryByTestId('b')).not.toBeInTheDocument();",
                         "expect(screen.getByTestId('notes-count')).toHaveTextContent('3 notes'); expect(rows).toHaveLength(0);",
                         "expect(screen.getByTestId('clear')).toBeDisabled(); expect(rows).toHaveLength(0);"):
            assert absence_only_labels([("a", anchored)]) == [], anchored
        for negated in ("expect(screen.queryByTestId('b')).not.toBeInTheDocument(); expect(x).toBeInTheDocument();",
                        "expect(el).not.toHaveTextContent('x'); expect(rows).toHaveLength(0);"):
            assert absence_only_labels([("a", negated)]) == ["a"], negated
        # Ruling P32: source ORDER decides, not co-occurrence. The live shape: a `.not.toBe` on the
        # origin first (its `toBe(` must not read as an anchor), then a row count of 0, then a late anchor.
        presence = "await expect(page.getByTestId('note-list')).toBeVisible();"
        absence = "await expect(page.getByTestId('note-row')).toHaveCount(0);"
        live = "expect(new URL(page.url()).origin).not.toBe(appOrigin); " + absence
        for body, flagged in ((absence + " " + presence, True),   # absence then presence
                              (presence + " " + absence, False),  # presence then absence
                              (absence, True),                    # absence only
                              (presence, False),                  # presence only
                              ("await page.goto('/');", False),   # neither: a RED stub, not this check's
                              (live, True), (live + " " + presence, True), (presence + " " + live, False),
                              ("Assert.Null(result.Error); Assert.Equal(3, result.Value);", True),
                              ("Assert.Equal(3, result.Value); Assert.Null(result.Error);", False)):
            assert absence_only_labels([("t", body)]) == (["t"] if flagged else []), (body, flagged)

        fiat_body = "expect(true).toBe(false);"
        real_body = "expect(computeTotal(cart)).toBe(42);"
        assert fiat_stub_labels([("fiat", fiat_body)]) == ["fiat"]
        assert fiat_stub_labels([("real", real_body)]) == []
        assert fiat_stub_labels([("guarded", f"try {{ risky(); }} catch {{ {fiat_body} }} {real_body}")]) == [], (
            "a fiat call alongside a real assertion must not be flagged"
        )

        # Catch-all error assertions: each named form flagged, each near-miss not; the label is the
        # enclosing test's declaration (or the line itself), never a line number.
        def catch_all(line: str, path: str = "t.test.ts") -> list[str]:
            """catch_all_throw_labels for a one-test file whose body is `line`."""
            return catch_all_throw_labels({path: f"it('[US-0006.2] refuses', async () => {{\n  {line}\n}});\n"})
        for flagged in ("await expect(deleteNote('n1')).rejects.toThrow();", "expect(() => f()).toThrow( );",
                        "expect(() => f()).toThrowError();", "await Assert.ThrowsAnyAsync<Exception>(() => Act());",
                        "Assert.ThrowsAny<System.Exception>(() => Act());", "with pytest.raises(Exception):",
                        "with pytest.raises(BaseException):"):
            assert catch_all(flagged) == ["t.test.ts :: it('[US-0006.2] refuses', async () => {"], flagged
        for near_miss in ("await expect(f()).rejects.toThrow('Unauthorized');", "expect(f).toThrow(/x/);",
                          "expect(f).toThrowErrorMatchingSnapshot();", "expect(() => f()).not.toThrow();",
                          "Assert.Throws<UnauthorizedAccessException>(() => Act());",
                          "with pytest.raises(Exception, match=\"x\"):", "with pytest.raises(PermissionError):"):
            assert catch_all(near_miss) == [], near_miss
        pytest_file = "def test_refuses(client):\n    with pytest.raises(Exception):\n        client.delete('n1')\n"
        assert catch_all_throw_labels({"tests/test_notes.py": pytest_file}) == [
            "tests/test_notes.py :: def test_refuses(client):"
        ], "a pytest hit is labelled by its `def test_` like any other test"
        # Line-level false positives (item 9 of the T5 review): `.not` on its own line above the
        # matcher, the form quoted in a comment or a string, and a pinned `pytest.raises(...) as exc`.
        for near_miss in (
            "expect(() => f())\n    .not\n    .toThrow();",
            "expect(() => f()).not\n    .toThrow();",
            "// never write expect(f).toThrow() here",
            "/* expect(f).toThrow() */ expect(f).toThrow('Denied');",
            "const hint = 'expect(f).toThrow()';",
            'const hint = "Assert.ThrowsAny<Exception>(() => Act())";',
            "/*\n   avoid: expect(f).toThrow();\n*/",
        ):
            assert catch_all(near_miss) == [], near_miss
        for flagged in ("expect(() => f())\n    .toThrow();", "expect(f).toThrow(); // TODO pin it", "expect(this.#svc).toThrow();"):
            assert catch_all(flagged) == ["t.test.ts :: it('[US-0006.2] refuses', async () => {"], flagged
        pinned = ("def test_refuses(client):\n    # not pytest.raises(Exception): bare\n"
                  "    with pytest.raises(Exception) as exc:\n        client.delete('n1')\n"
                  "    assert 'Unauthorized' in str(exc.value)\n")
        assert catch_all_throw_labels({"tests/test_notes.py": pinned}) == [], "an assertion on exc pins it"
        unpinned = ("def test_refuses(client):\n    with pytest.raises(Exception) as exc:\n        client.delete('n1')\n"
                    "\ndef test_other():\n    assert exc\n")
        assert catch_all_throw_labels({"tests/test_notes.py": unpinned}) == [
            "tests/test_notes.py :: def test_refuses(client):"
        ], "an assertion after the next def is another test's"
        assert catch_all_throw_labels({"t.py": "with pytest.raises(Exception) as e:\n    f()\ne.match('Denied')\n"}) == []
        two_tests = ("it('[US-0006.2] a', async () => {\n  await expect(\n    a(),\n  ).rejects.toThrow();\n});\n"
                     "it('[US-0003.2] b', async () => await expect(b()).rejects.toThrow());\n")
        assert catch_all_throw_labels({"x.test.ts": two_tests}) == [
            "x.test.ts :: it('[US-0006.2] a', async () => {",
            "x.test.ts :: it('[US-0003.2] b', async () => await expect(b()).rejects.toThrow());",
        ]

        clone_a = "const r = optimize(inputs); expect(r.Count).toBe(3);"
        clone_b = "const result = optimize(otherInputs); expect(result.Count).toBe(3);"
        different_target = "const r = optimize(inputs); expect(r.Total).toBe(3);"
        dup_tests = [("a", clone_a), ("b", clone_b), ("c", different_target)]
        pairs = duplicate_pairs(dup_tests)
        assert pairs == [("b", "a")], pairs  # renamed locals collapse; a different assertion TARGET does not

    def _s02_continuations() -> None:
        """Cases: duplicate detection groups by each test's own criterion id first, and multi-line declarations
        (folds, continuations) keep their ids."""
        nonlocal guard_body, js_multiline_each
        # Root-caused 2026-09-19 (income-investor session f0fef8ba, ac-to-tests cycle 1, LIVE): the
        # unscoped `duplicate_pairs` call `run_all_checks` used to make flagged 35 tests for 35
        # DIFFERENT criteria as duplicates of each other -- two unrelated authorization-guard tests
        # for two different screens share arrange/act/assert SHAPE without being redundant coverage of
        # anything. duplicate_pairs_by_ac must group by each test's own claimed id first.
        guard_body = "await page.goto('/screen'); await expect(page).toHaveURL('/');"
        same_ac_variant_a = "apps/web/tests/e2e/guard.spec.ts :: test('[US-0003.1] non-admin blocked, phrasing A', async ({ page }) => {"
        same_ac_variant_b = "apps/web/tests/e2e/guard.spec.ts :: test('[US-0003.1] non-admin blocked, phrasing B', async ({ page }) => {"
        cross_ac_a = "apps/web/tests/e2e/guard.spec.ts :: test('[US-0003.1] a non-admin is blocked from screen A', async ({ page }) => {"
        cross_ac_b = "apps/web/tests/e2e/guard.spec.ts :: test('[US-0013.1] a non-admin is blocked from screen B', async ({ page }) => {"

        same_ac_tests = [(same_ac_variant_a, guard_body), (same_ac_variant_b, guard_body)]
        assert len(duplicate_pairs_by_ac(same_ac_tests)) == 1, "two tests for the SAME criterion, identical body, must still be flagged"

        cross_ac_tests = [(cross_ac_a, guard_body), (cross_ac_b, guard_body)]
        assert len(duplicate_pairs(cross_ac_tests)) == 1, "sanity: the flat, unscoped check WOULD flag this pair"
        assert duplicate_pairs_by_ac(cross_ac_tests) == [], (
            "two DIFFERENT criteria sharing one guard-test shape must not be flagged as duplicates of each other"
        )

        # Fix round 1 item 1 (task review on commit 998ce94): the continuation merge must NOT fire
        # just because the open declaration's body happens to be empty so far (`all()` over `[]` is
        # vacuously True) -- it must ALSO require the open declaration's own line to itself look like a
        # bare attribute. (a) a `describe('[US-0001] notes', () => {` (id-bearing, no body yet)
        # immediately followed by `it('[US-0001.1] ...', ...)` must NOT swallow the inner test: each
        # keeps its own id, and the inner test is its own declaration, not folded into the describe's.
        nested_describe = {
            "src/lib/__tests__/notes.test.ts": (
                "describe('[US-0001] notes', () => {\n"
                "  it('[US-0001.1] creates a note', () => { expect(create()).toBe(true); });\n"
                "});\n"
            ),
        }
        nested_tests = all_tests(nested_describe)
        assert len(nested_tests) == 1, (
            "the describe's own (empty-bodied) line must not swallow the inner it(...)", nested_tests,
        )
        assert _ac_id_of(nested_tests[0][0]) == "US-0001.1", (
            "the inner test must keep ITS OWN id, not the outer describe's", nested_tests,
        )
        assert "expect(create())" in nested_tests[0][1], nested_tests

        # (b) a braceless one-liner (`it('[US-0001.1] a', () => expect(f(1)).toBe(1));` -- its whole
        # body is on the declaration line itself, so `_iter_tests` never captures one) must not corrupt
        # the NEXT test: US-0001.2 still gets its own, uncontaminated body.
        braceless_then_normal = {
            "src/lib/__tests__/calc2.test.ts": (
                "it('[US-0001.1] a', () => expect(f(1)).toBe(1));\n"
                "it('[US-0001.2] b', () => { expect(f(2)).toBe(2); });\n"
            ),
        }
        b_tests = _tests_for_ac("US-0001.2", braceless_then_normal)
        assert len(b_tests) == 1, b_tests
        assert "expect(f(2))" in b_tests[0][1], b_tests
        assert "expect(f(1))" not in b_tests[0][1], (
            "US-0001.1's braceless one-liner must not be absorbed into US-0001.2's body", b_tests,
        )

        # RED/GREEN for the table-driven fold this check's own feedback now recommends (the live
        # incident this fix answers: ordinary pure-function unit tests -- same function, different
        # inputs and expected values -- rejected lap after lap because the old advice ("assert a
        # different observable") has no answer for same-shape variants). RED: three same-shape JS
        # tests for one AC, each calling the SAME function with a different input/expected pair --
        # near-duplicates, and the depth report's feedback must name the table-driven fix, not just
        # "assert something different".
        js_same_shape = {
            "src/lib/__tests__/formatTime.test.ts": (
                "test('[US-0010.1] pads minutes under ten', () => { expect(formatTime(65)).toBe('1:05 AM'); });\n"
                "test('[US-0010.1] keeps minutes at or above ten', () => { expect(formatTime(845)).toBe('2:05 PM'); });\n"
                "test('[US-0010.1] wraps past midnight', () => { expect(formatTime(1445)).toBe('12:05 AM'); });\n"
            ),
        }
        js_same_shape_depth = ac_depth_report(js_same_shape)
        assert "US-0010.1" in js_same_shape_depth, js_same_shape_depth
        js_dup_shortfall = next(p for p in js_same_shape_depth["US-0010.1"]["shortfalls"] if "near-duplicate" in p)
        assert "table-driven" in js_dup_shortfall, js_dup_shortfall

        # GREEN: the same three cases folded into ONE `test.each` table. Must stop being flagged (one
        # declaration has nothing left to compare against) AND must still be found as a test of
        # US-0010.1 -- a fold must not make the criterion look uncovered.
        js_folded = {
            "src/lib/__tests__/formatTime.test.ts": (
                "test.each([[65, '1:05 AM'], [845, '2:05 PM'], [1445, '12:05 AM']])"
                "('[US-0010.1] formats %i minutes as %s', (minutes, expected) => "
                "{ expect(formatTime(minutes)).toBe(expected); });\n"
            ),
        }
        assert len(_tests_for_ac("US-0010.1", js_folded)) == 1, (
            "test.each(...) must be recognised as ONE declaration, id and all"
        )
        js_folded_depth = ac_depth_report(js_folded)
        assert not any("near-duplicate" in p for p in js_folded_depth.get("US-0010.1", {}).get("shortfalls", [])), (
            js_folded_depth
        )

        # Fix round 1 item 2: the USUAL shape for a multi-line `.each` fold -- the array of cases comes
        # FIRST, and the id-bearing test-name string is on a LATER line, below it. `_ac_id_of` checked
        # only the `.each(` line itself, so both `count_tests_per_ac` and `_tests_for_ac` counted this
        # as 0 tests for its criterion -- exactly the shape the new guidance steers the model into.
        js_multiline_each = {
            "src/lib/__tests__/formatTime.test.ts": (
                "it.each([\n"
                "  [65, '1:05 AM'],\n"
                "])('[US-0010.3] formats %i', (m, e) => {\n"
                "  expect(formatTime(m)).toBe(e);\n"
                "});\n"
            ),
        }
        assert count_tests_per_ac(["US-0010.3"], js_multiline_each)["US-0010.3"]["unit"] == 1, (
            count_tests_per_ac(["US-0010.3"], js_multiline_each)
        )
        multiline_each_tests = _tests_for_ac("US-0010.3", js_multiline_each)
        assert len(multiline_each_tests) == 1, multiline_each_tests
        assert "expect(formatTime(m))" in multiline_each_tests[0][1], multiline_each_tests

    def _s03_mentions_and_names() -> None:
        """Cases: every spelling of a criterion id in a name is found, both by the in-name regex and by the
        grep-style mention pattern."""
        # R4: AC_MENTION_ERE, matched line by line as `grep -i -E` does, finds every file the matchers
        # here credit: each spelling _AC_IN_NAME_RE takes, and the fold above, titled on a later line.
        mention = re.compile(AC_MENTION_ERE, re.IGNORECASE)
        for sample in ("us_0001_2", "US-0001-2", "US0001.2", "AC_0001_2", "TestUS00012Foo"):
            assert _AC_IN_NAME_RE.search(sample) and mention.search(sample), sample
        fold_lines = js_multiline_each["src/lib/__tests__/formatTime.test.ts"].splitlines()
        assert not mention.search(fold_lines[0]) and any(mention.search(line) for line in fold_lines), fold_lines

        # A long `test(...)` call whose own name string simply wraps onto the next line -- the other
        # shape `_decl_ac_id`'s lookahead exists for, no `.each` involved.
        js_wrapped_name = {
            "src/lib/__tests__/compute.test.ts": (
                "test(\n"
                "  '[US-0010.4] a very long name that wraps onto the next line for readability',\n"
                "  () => { expect(compute()).toBe(1); }\n"
                ");\n"
            ),
        }
        assert count_tests_per_ac(["US-0010.4"], js_wrapped_name)["US-0010.4"]["unit"] == 1, (
            count_tests_per_ac(["US-0010.4"], js_wrapped_name)
        )
        assert len(_tests_for_ac("US-0010.4", js_wrapped_name)) == 1

        # Fix round 2 (re-review on commit 998ce94): round 1's `_decl_ac_id` had no body boundary, so it
        # scanned every line up to the NEXT declaration regardless of whether a body had already started
        # -- reliably finding the WRONG id for anything whose own name carries none. `describe('notes',
        # () => {` (no id) followed by `it.todo('[US-...]')` (a SKIPPED test, and not itself a
        # declaration `_TEST_DECL_RE` recognises) must NOT credit the describe with the skipped test's
        # id -- it must count 0, same as before `_decl_ac_id` existed.
        describe_then_todo = {
            "src/lib/__tests__/notes2.test.ts": (
                "describe('notes', () => {\n"
                "  it.todo('[US-0001.5] something not yet written');\n"
                "});\n"
            ),
        }
        assert count_tests_per_ac(["US-0001.5"], describe_then_todo)["US-0001.5"]["unit"] == 0, (
            count_tests_per_ac(["US-0001.5"], describe_then_todo)
        )
        assert all(_ac_id_of(decl) != "US-0001.5" for decl, _body in all_tests(describe_then_todo)), (
            "the describe must not be credited with the skipped it.todo's id"
        )

        # An NUnit `[Test, Description("[US-...] ...")]` / method pair, repeated, must not be off by
        # one: Description is never read as the id source by ANY mechanism here (NUnit has no
        # DisplayName-equivalent this pipeline reads), so round 1's bug was crediting method A to
        # criterion B's description instead of leaving both unattributed. Both must count 0 -- NOT a
        # 1/0 split shifted by one pair.
        nunit_description_pairs = {
            "Tests/FormatTimeTests.cs": (
                '[Test, Description("[US-0002.1] a")]\n'
                "public void MethodA()\n"
                "{\n"
                "    AssertSomething();\n"
                "}\n"
                '[Test, Description("[US-0002.2] b")]\n'
                "public void MethodB()\n"
                "{\n"
                "    AssertSomethingElse();\n"
                "}\n"
            ),
        }
        nunit_counts = count_tests_per_ac(["US-0002.1", "US-0002.2"], nunit_description_pairs)
        assert nunit_counts["US-0002.1"]["unit"] == 0, nunit_counts
        assert nunit_counts["US-0002.2"]["unit"] == 0, nunit_counts

        # pytest: `def test_...` declares a test, its name carrying the id in snake case (run 4c08874d).
        pytest_file = {
            "tests/test_tags.py": (
                "def test_us_0001_1_post_without_tags_returns_empty_list(client: TestClient) -> None:\n"
                "    assert client.post('/api/notes', json={}).json()['tags'] == []\n"
                "\n"
                "class TestTags:\n"
                "    async def test_us_0001_1_stores_no_tag_rows(self) -> None:\n"
                "        assert rows() == []\n"
                "\n"
                "def helper_test_us_0001_1() -> None:\n"
                "    pass\n"
            ),
        }
        py_counts = count_tests_per_ac(["US-0001.1"], pytest_file)["US-0001.1"]
        assert py_counts["unit"] + py_counts["integration"] == 2, py_counts
        # The Stop hook's depth report finds pytest's ids in the name too, not only in a `[US-...]` label:
        # one test for US-0001.6 is short, two for US-0001.1 are not (run 871bae56).
        py_depth = ac_depth_report({**pytest_file, "tests/test_more.py": (
            "def test_US_0001_6_tags_not_a_list_is_422(client: TestClient) -> None:\n"
            "    assert client.post('/api/notes', json={'tags': 1}).status_code == 422\n"
        )})
        assert list(py_depth) == ["US-0001.6"], py_depth
        assert py_depth["US-0001.6"]["kinds"][0] == "below-browser", py_depth

    def _s04_csharp() -> None:
        """Cases: the same duplicate and anchor rules for C# xUnit, with DisplayName attributes above the
        methods they complete."""
        # Same RED/GREEN for C# xUnit. RED: three near-duplicate [Fact]s, each DisplayName on its own
        # line ABOVE the method that completes it -- the real generated shape (see
        # AC_TO_TESTS_NAMING_RULES' own worked example in ac_coverage_gate.py).
        cs_same_shape = {
            "apps/api.Tests/FormatTimeTests.cs": (
                '[Fact(DisplayName = "[US-0010.2] pads minutes under ten")]\n'
                "public void PadsMinutesUnderTen() {\n"
                "    var r = FormatTime(65);\n"
                '    Assert.Equal("1:05 AM", r);\n'
                "}\n"
                '[Fact(DisplayName = "[US-0010.2] keeps minutes at or above ten")]\n'
                "public void KeepsMinutesAtOrAboveTen() {\n"
                "    var r = FormatTime(845);\n"
                '    Assert.Equal("2:05 PM", r);\n'
                "}\n"
                '[Fact(DisplayName = "[US-0010.2] wraps past midnight")]\n'
                "public void WrapsPastMidnight() {\n"
                "    var r = FormatTime(1445);\n"
                '    Assert.Equal("12:05 AM", r);\n'
                "}\n"
            ),
        }
        cs_same_shape_depth = ac_depth_report(cs_same_shape)
        assert "US-0010.2" in cs_same_shape_depth, cs_same_shape_depth
        cs_dup_shortfall = next(p for p in cs_same_shape_depth["US-0010.2"]["shortfalls"] if "near-duplicate" in p)
        assert "table-driven" in cs_dup_shortfall, cs_dup_shortfall

        # GREEN: folded into [Theory]+[InlineData]. The DisplayName line (carrying the id) is followed
        # by three bare [InlineData(...)] lines and THEN the method signature that completes the
        # declaration -- exactly the shape `_iter_tests`' merge-continuation fix exists for; without it
        # the id-bearing line is left with an empty body and the real body lands on the method-
        # signature line instead, which carries no id at all.
        cs_folded = {
            "apps/api.Tests/FormatTimeTests.cs": (
                '[Theory(DisplayName = "[US-0010.2] formats minutes correctly")]\n'
                '[InlineData(65, "1:05 AM")]\n'
                '[InlineData(845, "2:05 PM")]\n'
                '[InlineData(1445, "12:05 AM")]\n'
                "public void FormatsMinutesCorrectly(int minutes, string expected) {\n"
                "    var r = FormatTime(minutes);\n"
                "    Assert.Equal(expected, r);\n"
                "}\n"
            ),
        }
        assert len(_tests_for_ac("US-0010.2", cs_folded)) == 1, (
            "[Theory]+[InlineData] must merge into ONE declaration, id and all -- not split into an "
            "empty id-bearing entry and a bodyful no-id entry"
        )
        cs_folded_depth = ac_depth_report(cs_folded)
        assert cs_folded_depth.get("US-0010.2", {}).get("non_e2e_count") == 1, (
            "the fold must still count as test coverage for its criterion, not look uncovered"
        )
        cs_folded_shortfalls = cs_folded_depth.get("US-0010.2", {}).get("shortfalls", [])
        assert not any("near-duplicate" in p for p in cs_folded_shortfalls), cs_folded_shortfalls
        # Fix round 1 item 3: a lone Theory swaps the near-duplicate rejection for "only 1 test(s)
        # below the browser layer" -- assert the ACTUAL shortfall text names the real threshold rather
        # than trusting that silently; a stale/renamed MIN_NON_E2E_TESTS_PER_AC must fail this.
        cs_below_layer = next(p for p in cs_folded_shortfalls if "below the browser layer" in p)
        assert f"only 1 test(s) below the browser layer (need {MIN_NON_E2E_TESTS_PER_AC}" in cs_below_layer, (
            cs_below_layer
        )
        # Run f739e947: the C# shape the model actually writes -- DisplayName on its own attribute line,
        # the method signature on the next -- must have its assertions counted by the diversity check
        # exactly as asserting_test_count counts the test (it once read "3 asserting, 0 distinct").
        cs_split_decl = {
            "apps/api.Tests/NotesApiTests.cs": (
                '[Fact(DisplayName = "[US-0011.1] a long note is rejected")]\n'
                "public async Task RejectsLong()\n{\n"
                "    var response = await PostAsync(client, new string('x', 1000));\n"
                "    Assert.Equal(400, (int)response.StatusCode);\n}\n\n"
                '[Fact(DisplayName = "[US-0011.1] a rejected note is not stored")]\n'
                "public async Task StoresNothing()\n{\n"
                "    await PostAsync(client, new string('x', 1000));\n"
                "    Assert.Empty(await ListAsync(client));\n}\n"
            ),
        }
        assert asserting_test_count("US-0011.1", cs_split_decl) == 2, asserting_test_count("US-0011.1", cs_split_decl)
        assert len(distinct_assertion_targets("US-0011.1", cs_split_decl)) == 2, distinct_assertion_targets(
            "US-0011.1", cs_split_decl
        )
        assert not any(
            "distinct assertion target" in p for p in ac_depth_report(cs_split_decl).get("US-0011.1", {}).get("shortfalls", [])
        ), ac_depth_report(cs_split_decl)

        result = run_all_checks(files)
        assert result["absence_only"] == absence_only
        assert result["fiat_stubs"] == []
        assert result["duplicates"] == []
        cross_ac_source = (
            f"test('[US-0003.1] a non-admin is blocked from screen A', async ({{ page }}) => {{ {guard_body} }});\n"
            f"test('[US-0013.1] a non-admin is blocked from screen B', async ({{ page }}) => {{ {guard_body} }});\n"
        )
        assert run_all_checks({"apps/web/tests/e2e/guard.spec.ts": cross_ac_source})["duplicates"] == [], (
            "run_all_checks must use the AC-grouped path end to end, not the flat one"
        )

    def _s05_describe_blocks() -> None:
        """Cases: describe blocks with the same setup are not duplicate tests, while two identical tests still
        are."""
        # A describe block groups tests; its "body" is only its setup. Two groups with the same mock
        # setup (no id in either name) are not duplicate tests -- while two identical tests still are.
        group_setup = "vi.mock('@/lib/db'); beforeEach(() => { vi.resetAllMocks(); });"
        grouped = {
            "tests/unit/a.test.ts": f"describe('notes API', () => {{\n  {group_setup}\n  it('[US-0001.1] lists notes', () => {{ expect(list().length).toBe(3); }});\n}});\n",
            "tests/unit/b.test.ts": f"test.describe('admin page', () => {{\n  {group_setup}\n  it('[US-0002.1] shows ids', () => {{ expect(render().ids).toEqual([1]); }});\n}});\n",
        }
        assert run_all_checks(grouped)["duplicates"] == [], run_all_checks(grouped)["duplicates"]
        twin = "it('[US-0001.1] counts notes', () => { expect(list().length).toBe(3); });\n"
        assert len(run_all_checks({"tests/unit/c.test.ts": twin + twin.replace("counts", "tallies")})["duplicates"]) == 1
        # ...and a describe that names a criterion is still only setup.
        id_grouped = {path: src.replace("('notes API'", "('[US-0001.1] notes'").replace("('admin page'", "('[US-0001.1] admin'")
                      for path, src in grouped.items()}
        assert run_all_checks(id_grouped)["duplicates"] == [], run_all_checks(id_grouped)["duplicates"]
        # The same false duplicate on .NET, through the hook's own path: a C# 12 primary-constructor
        # test class and a shared `ClientFor` helper, per file, name no criterion and assert nothing.
        def xunit(cls: str, ac: str, route: str) -> str:
            """A minimal xUnit integration test class for `cls` that calls `route` as `ac`'s role."""
            return (
                f"public class {cls}(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>\n"
                "{\n"
                "    private static HttpClient ClientFor(WebApplicationFactory<Program> factory, string role)\n"
                "    {\n"
                "        var client = factory.CreateClient();\n"
                '        client.DefaultRequestHeaders.Add("X-Test-Role", role);\n'
                "        return client;\n"
                "    }\n\n"
                f'    [Fact(DisplayName = "[{ac}] lists {route}")]\n'
                f"    public async Task Lists()\n    {{\n"
                f'        var response = await ClientFor(factory, "User").GetAsync("/api/{route}");\n'
                f"        Assert.Equal(HttpStatusCode.OK, response.StatusCode);\n    }}\n"
                "}\n"
            )
        dotnet = {"apps/api.Tests/NotesApiTests.cs": xunit("NotesApiTests", "US-0001.1", "notes"),
                  "apps/api.Tests/AdminApiTests.cs": xunit("AdminApiTests", "US-0002.1", "admin")}
        assert run_all_checks(dotnet)["duplicates"] == [], run_all_checks(dotnet)["duplicates"]
        # Two genuinely duplicated tests of one criterion are still flagged.
        dotnet["apps/api.Tests/AdminApiTests.cs"] = xunit("AdminApiTests", "US-0001.1", "notes")
        dup = run_all_checks(dotnet)["duplicates"]
        assert len(dup) == 1 and all("[US-0001.1] lists notes" in label for label in dup[0]), dup

    def _s06_ac_depth() -> None:
        """Cases: test-level classification (unit, integration, e2e) and the per-criterion depth report of the
        green phase."""
        nonlocal one_unit_test
        # ac_depth_report: GREEN-phase per-AC checks (test_coverage_gate.check_ac_depth's own logic,
        # ui_relevant=set()/content_dict=None call shape).
        assert classify_test_level("apps/web/tests/e2e/nav.spec.ts", "") == "e2e"
        assert classify_test_level("apps/api.Tests/FooTests.cs", "var f = new WebApplicationFactory<Program>();") == "integration"
        assert classify_test_level("src/lib/foo.test.ts", "expect(1).toBe(1);") == "unit"
        assert ac_ids_in_name("public void TestUS00012ResolveStateDirectory()") == ["US-0001.2"]
        assert "AC-0003_6" in id_variants("US-0003.6") or "AC-0003.6" in id_variants("US-0003.6")
        # A criterion id is never a prefix match (run cacc3a97): `[US-0002.1]` must not own `[US-0002.10]`'s
        # tests, in any spelling.
        prefixed = {"tests/unit/a.test.ts": (
            "it('[US-0002.1] heading first', () => { expect(h).toBeTruthy(); });\n"
            "it('[US-0002.10] heading and panel', () => { expect(h).toBeTruthy(); });\n"
            "it('US_0002_10 snake spelling', () => { expect(p).toBeTruthy(); });\n"
        )}
        owned = [d for d, _ in _tests_for_ac("US-0002.1", prefixed)]
        assert len(owned) == 1 and "heading first" in owned[0], owned
        assert len(_tests_for_ac("US-0002.10", prefixed)) == 2

        one_unit_test = {
            "src/lib/__tests__/calc.test.ts": (
                "test('[US-0009.1] adds two numbers', () => { expect(add(1, 2)).toBe(3); });\n"
            ),
        }
        depth = ac_depth_report(one_unit_test)
        assert "US-0009.1" in depth and depth["US-0009.1"]["non_e2e_count"] == 1, depth
        assert any("below the browser layer" in p for p in depth["US-0009.1"]["shortfalls"]), depth

        two_unit_tests = {
            "src/lib/__tests__/calc.test.ts": (
                "test('[US-0009.1] adds two positive numbers', () => { expect(add(1, 2)).toBe(3); });\n"
                "test('[US-0009.1] adds a negative number', () => { expect(add(1, -2)).toBe(-1); });\n"
            ),
        }
        assert "US-0009.1" not in ac_depth_report(two_unit_tests), (
            "two below-browser tests for the same AC, distinct assertion targets, must clear the depth check"
        )

        padded_tests = {
            "src/lib/__tests__/calc.test.ts": (
                "test('[US-0009.2] adds 1', () => { expect(add(1, 1)).toBe(2); });\n"
                "test('[US-0009.2] adds 2', () => { expect(add(1, 2)).toBe(3); });\n"
                "test('[US-0009.2] adds 3', () => { expect(add(1, 3)).toBe(4); });\n"
            ),
        }
        padded_depth = ac_depth_report(padded_tests)
        assert "US-0009.2" in padded_depth, "three tests asserting the SAME normalised target must be flagged as padding"
        assert any("distinct assertion" in p for p in padded_depth["US-0009.2"]["shortfalls"]), padded_depth
        assert padded_depth["US-0009.2"]["kinds"] == ["padding", "near-duplicate"], padded_depth

        assert "ac_depth" in run_all_checks(one_unit_test), "run_all_checks must surface ac_depth for the coverage hook to read"

        # Task 13 item 1: check-test-quality-stop.mjs must now READ and ACT ON ac_depth (it always had
        # the field in `result`, but destructured only absence_only/fiat_stubs/duplicates -- ac_depth's
        # anti-padding shortfall sat in the JSON, computed, unused). A source-text assertion rather than
        # a live subprocess spawn: Node's child_process.spawnSync can't invoke a fake `python3` shim on
        # every platform without `shell: true` (which this hook deliberately omits, same as its
        # siblings), so a real end-to-end spawn test would be platform-fragile in a way this codebase's
        # existing hook tests aren't. check-coverage-stop.mjs's own identical spawnSync wiring (already
        # proven live, same command, same script) is what proves the subprocess call itself works;
        # this proves the FIX -- the destructure and the padding-only filter -- actually landed in the
        # one file the brief named.
        hook_source = (
            Path(__file__).resolve().parents[2] / "sandbox-image" / "hooks" / "check-test-quality-stop.mjs"
        ).read_text(encoding="utf-8")
        assert "ac_depth" in hook_source, (
            "check-test-quality-stop.mjs must destructure ac_depth from the check-hook result"
        )
        assert "distinct assertion target" in hook_source, (
            "check-test-quality-stop.mjs must filter ac_depth's shortfalls down to the anti-padding "
            "entries specifically -- forwarding the field wholesale would also surface the GREEN-phase-"
            "only 'below the browser layer' shortfall (MIN_NON_E2E_TESTS_PER_AC), which does not apply "
            "at this RED-phase stage"
        )

    def _s07_locators_and_waits() -> None:
        """Cases: e2e specs that locate by anything but data-testid, or wait for navigation or networkidle, are
        flagged."""
        # non_testid_locators: the live incident (Next.js Server Action's hidden $ACTION_ID_ input
        # colliding with a bare `input` locator) plus every other disallowed query method.
        bad_e2e = {
            "apps/web/tests/e2e/settings.spec.ts": (
                "test('[US-0013.2] admin settings inputs visible', async ({ page }) => {\n"
                "  await expect(page.locator('input')).toBeVisible();\n"
                "  await expect(page.getByRole('button', { name: 'Save' })).toBeVisible();\n"
                "});\n"
            )
        }
        bad_violations = non_testid_locators(bad_e2e)
        assert "apps/web/tests/e2e/settings.spec.ts" in bad_violations, bad_violations
        assert len(bad_violations["apps/web/tests/e2e/settings.spec.ts"]) == 2, bad_violations

        good_e2e = {
            "apps/web/tests/e2e/settings.spec.ts": (
                "test('[US-0013.2] admin settings inputs visible', async ({ page }) => {\n"
                "  await expect(page.getByTestId('risk-free-rate-input')).toBeVisible();\n"
                "  await expect(page.locator('[data-testid=\"save-button\"]')).toBeVisible();\n"
                "});\n"
            )
        }
        assert non_testid_locators(good_e2e) == {}, non_testid_locators(good_e2e)

        # Scoped to e2e files only: the SAME getByRole call in a unit test (Testing Library's own
        # legitimate convention there) must never be flagged.
        unit_with_role_query = {
            "src/components/__tests__/SettingsForm.test.tsx": (
                "test('[US-0013.2] renders the save button', () => {\n"
                "  expect(screen.getByRole('button', { name: 'Save' })).toBeInTheDocument();\n"
                "});\n"
            )
        }
        assert non_testid_locators(unit_with_role_query) == {}, non_testid_locators(unit_with_role_query)

        assert "non_testid_locators" in run_all_checks(one_unit_test), (
            "run_all_checks must surface non_testid_locators for the same-turn hook to read"
        )

        # flaky_navigation_waits: the live incident (a shared signIn() helper racing a multi-hop auth
        # redirect via waitForNavigation()+networkidle) plus the standalone networkidle-elsewhere case.
        bad_nav_e2e = {
            "apps/web/e2e/portfolio.spec.ts": (
                "test('[US-0001.1] sign in', async ({ page }) => {\n"
                "  await Promise.all([\n"
                "    page.waitForNavigation({ waitUntil: 'networkidle' }),\n"
                "    page.getByTestId('submit').click(),\n"
                "  ]);\n"
                "});\n"
            )
        }
        bad_nav_violations = flaky_navigation_waits(bad_nav_e2e)
        assert "apps/web/e2e/portfolio.spec.ts" in bad_nav_violations, bad_nav_violations
        assert len(bad_nav_violations["apps/web/e2e/portfolio.spec.ts"]) == 1, (
            "one waitForNavigation(...) call, whole-call snippet, must be reported once -- not once "
            "per pattern just because its own options happen to contain the word networkidle"
        )

        bad_goto_e2e = {
            "apps/web/e2e/home.spec.ts": (
                "test('[US-0002.1] loads home', async ({ page }) => {\n"
                "  await page.goto('/', { waitUntil: 'networkidle' });\n"
                "});\n"
            )
        }
        assert "apps/web/e2e/home.spec.ts" in flaky_navigation_waits(bad_goto_e2e)

        good_nav_e2e = {
            "apps/web/e2e/portfolio.spec.ts": (
                "test('[US-0001.1] sign in', async ({ page }) => {\n"
                "  await page.getByTestId('submit').click();\n"
                "  await expect(page.getByTestId('sign-out-button')).toBeVisible();\n"
                "});\n"
            )
        }
        assert flaky_navigation_waits(good_nav_e2e) == {}, flaky_navigation_waits(good_nav_e2e)

        # Scoped to e2e files only, same as non_testid_locators.
        unit_with_goto_lookalike = {
            "src/lib/__tests__/router.test.ts": (
                "test('[US-0002.1] navigates', () => { page.goto('/', { waitUntil: 'networkidle' }); });\n"
            )
        }
        assert flaky_navigation_waits(unit_with_goto_lookalike) == {}

        assert "flaky_navigation_waits" in run_all_checks(one_unit_test), (
            "run_all_checks must surface flaky_navigation_waits for the same-turn hook to read"
        )

    _s01_anchors()
    _s02_continuations()
    _s03_mentions_and_names()
    _s04_csharp()
    _s05_describe_blocks()
    _s06_ac_depth()
    _s07_locators_and_waits()

    print("test_quality_checks self-check: all assertions passed")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--check-hook":
        # The Stop hook's own entry point: JSON {"path": "contents", ...} on stdin, JSON results on
        # stdout. Deliberately the ONLY thing this branch does -- no sandbox access, no repo_files,
        # no network; the hook already read every file itself and hands the contents over as data.
        payload = json.loads(sys.stdin.read())
        json.dump(run_all_checks(payload), sys.stdout)
    else:
        _demo()
