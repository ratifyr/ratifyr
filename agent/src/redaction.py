"""Shared secret-shaped-string scrubber (Part 2 Task 5: redaction at the point of capture).

Extracted, not reinvented, from telemetry.py's own `traced_exec` -- which has redacted long
base64-ish runs out of sandbox exec commands before they become OTEL span attributes since before
this task existed (git_ops.push_head embeds its credential-helper script as exactly one such
blob). Tasks 1/3/4 built the first human-facing event log in this codebase that carries raw
captured tool-call input/output (RunEvent.payload/summary -- durable via run_event_store, live via
run_event_stream) -- nothing scrubbed THAT content before this task. Same detector, same 40-char
threshold, now reachable from both call sites instead of living only inside telemetry.py.

Detector: a contiguous run of base64-ish characters, >=40 long. 40 is deliberate (telemetry.py's
own original comment, preserved here verbatim): a classic 40-char `ghp_`-style token sits exactly
at that threshold -- never raise it.

Exact-value masking (Auth Phase 3a, R12): the shape detector misses a short or punctuated secret, so
the values the platform itself holds -- the push token, the CLI credential, the Key Vault values,
the fake IdP's client secret and AUTH_SECRET -- are registered per thread where each is created
(and again at reattach, which provisions again) and masked by value with mask_known in every sink a
person or a model reads: run events, llm-io.jsonl, boot-log tails and the last push error. Dropped
at session end (the providers' discard_workspace).
"""

from __future__ import annotations

import functools
import html.entities
import json
import re
from typing import Any, Callable, Iterable

SECRET_RUN = re.compile(r"[A-Za-z0-9+/=_-]{40,}")


def redact_text(text: str) -> str:
    """Replace every contiguous secret-shaped run in `text` with a fixed marker."""
    return SECRET_RUN.sub("<redacted>", text)


def _walk(value: Any, fn: Callable[[str], str]) -> Any:
    """Applies `fn` to every string inside a JSON-like value (dicts and lists recursively); other values pass
    through unchanged."""
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, dict):
        return {key: _walk(item, fn) for key, item in value.items()}
    if isinstance(value, list):
        return [_walk(item, fn) for item in value]
    return value


def redact_value(value: Any) -> Any:
    """Recursively apply redact_text to every string inside `value`.

    `value` is normally a RunEvent.payload dict -- both providers' _translate_intermediate_events
    build it from whatever the CLI's own JSONL happened to carry (a tool's raw `input`/`command`, a
    tool_result's raw `content`/output), arbitrarily nested and not just one flat string. Dicts and
    lists are walked structurally (real payloads are json.loads output, which never produces a
    tuple, so that type isn't handled separately); every other leaf type (int, float, bool, None)
    passes through unchanged -- there is nothing string-shaped to scrub in a bool or a None, and
    coercing one into a different type would corrupt the payload for no security benefit.
    """
    return _walk(value, redact_text)


MASK = "<redacted>"
# A value shorter than this is never masked or registered: masking "1" or "on" would shred every
# line of text while protecting nothing anyone would call a secret. Not a tunable: raising it would
# switch masking off for real secrets, and no setting may turn a security control down.
_MASK_MIN_CHARS = 4

# thread_id -> the secret values this agent process handed that thread's sandbox. Process-local,
# like the stores they mirror (git_ops._PUSH_TOKENS).
_KNOWN: dict[str, set[str]] = {}


def register_secrets(thread_id: str, *values: str | None) -> None:
    """Remember `values` as thread_id's secrets, for mask_known. Empty and too-short values are
    skipped (_MASK_MIN_CHARS)."""
    keep = {v for v in values if v and len(v) >= _MASK_MIN_CHARS}
    if keep:
        _KNOWN.setdefault(thread_id, set()).update(keep)


def secrets_for(thread_id: str | None) -> frozenset[str]:
    """The secret values registered for a thread, so its output can be masked; empty for an unknown or missing
    thread."""
    return frozenset(_KNOWN.get(thread_id or "", ()))


def forget_secrets(thread_id: str) -> None:
    """Drops a thread's registered secret values (when its session ends)."""
    _KNOWN.pop(thread_id, None)


def mask_known(text: str, values: Iterable[str]) -> str:
    """`text` with every occurrence of each value -- raw, or JSON-escaped the way a CLI's
    stream-json line carries it (non-ASCII escaped or not) -- replaced by MASK. Longest first, so a
    value that contains another is masked whole. Pure."""
    forms = {
        f for v in values if v and len(v) >= _MASK_MIN_CHARS
        for f in (v, json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1])
    }
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, MASK)
    return text


def mask_value(value: Any, values: Iterable[str]) -> Any:
    """mask_known over every string inside a dict/list structure (a RunEvent payload)."""
    values = list(values)
    return _walk(value, lambda s: mask_known(s, values)) if values else value


@functools.cache
def _named_entities() -> dict[str, tuple[str, ...]]:
    """char -> every HTML5 entity name that decodes to it ("plus;", "amp", "AMP;", ...)."""
    names: dict[str, list[str]] = {}
    for name, char in html.entities.html5.items():
        if len(char) == 1:
            names.setdefault(char, []).append(name)
    return {char: tuple(sorted(found, key=len, reverse=True)) for char, found in names.items()}  # "gt;" before "gt"


def _char_forms(char: str) -> str:
    """A regex alternation matching one character of a secret in every spelling it may appear in: literal,
    percent-encoded once or twice, `+` for a space, HTML numeric or named entities, and a JSON unicode
    escape."""
    code = ord(char)
    forms = [re.escape(char), "(?i:" + "".join(f"%{b:02x}" for b in char.encode("utf-8")) + ")"]
    # one extra percent-encoding layer (`%2B` -> `%252B`): a doubly-encoded value in a scanner URL
    # would otherwise survive masking and `unquote(unquote(...))` could restore it.
    forms.append("(?i:" + "".join(f"%25{b:02x}" for b in char.encode("utf-8")) + ")")
    if char == " ":
        forms.append(r"\+")
    forms.append(f"&#0*{code}(?![0-9]);?")
    forms.append(f"(?i:&#x0*{code:x}(?![0-9a-f]);?)")
    forms += [re.escape("&" + name) for name in _named_entities().get(char, ())]
    if code <= 0xFFFF:
        forms.append(rf"(?i:\\u{code:04x})")
    return "(?:" + "|".join(forms) + ")"


def encoded_masker(values: Iterable[str]) -> Callable[[str], str]:
    """A masker for text that echoes web traffic (a scanner's URLs and evidence): mask_known, plus
    every encoded spelling of each value -- each character raw, percent-encoded (either hex case,
    '+' for a space), an HTML numeric or named entity, or a JSON \\u escape, in any mix. So
    `s3cr%2Bt`, `s3cr%2bt` and `s3cr&#43;t` are all masked, and decoding the masked text can't bring
    the value back. Compiles once; the returned function is pure."""
    values = sorted({v for v in values if v and len(v) >= _MASK_MIN_CHARS}, key=len, reverse=True)
    if not values:
        return lambda text: text
    pattern = re.compile("|".join("".join(_char_forms(c) for c in v) for v in values))
    return lambda text: pattern.sub(MASK, mask_known(text, values))


def _demo() -> None:
    """`cd agent && .venv/Scripts/python.exe -m src.redaction`."""
    token = "ghp_" + "x1Y2z3" * 8  # 52 chars, base64-ish -- comfortably over the 40-char threshold

    # The boundary the module docstring calls out explicitly: 39 chars must pass through untouched,
    # 40 must be redacted. Never let this drift without noticing.
    assert redact_text("a" * 39) == "a" * 39, "39 chars must NOT be redacted"
    assert redact_text("a" * 40) == "<redacted>", "40 chars MUST be redacted"

    # A realistic sentence: the secret-shaped run is scrubbed, surrounding plain text is not.
    assert redact_text(f"Authorization: Bearer {token} sent") == "Authorization: Bearer <redacted> sent"
    # Two independent runs in one string both get caught.
    assert redact_text(f"{token} and also {token}") == "<redacted> and also <redacted>"
    # Plain text with nothing secret-shaped is untouched.
    assert redact_text("git status") == "git status"

    # redact_value walks nested dict/list structure -- the actual shape a RunEvent.payload takes (a
    # tool's `input` dict, a tool_result's `content` list) -- scrubbing every string leaf while
    # leaving keys, structure, and non-string leaves (bool/int/None) alone.
    nested = {
        "name": "Bash",
        "input": {"command": f"echo {token}", "description": "ordinary text"},
        "result": ["prefix", token, {"nested_again": token}],
        "is_error": False,
        "retries": 0,
        "detail": None,
    }
    scrubbed = redact_value(nested)
    assert scrubbed == {
        "name": "Bash",
        "input": {"command": "echo <redacted>", "description": "ordinary text"},
        "result": ["prefix", "<redacted>", {"nested_again": "<redacted>"}],
        "is_error": False,
        "retries": 0,
        "detail": None,
    }
    assert token not in str(scrubbed), "token must not survive anywhere in the scrubbed structure"

    # Exact-value masking (R12): a short, punctuated secret the shape detector can't see.
    planted = "pw;'$(x) y\nz"
    assert redact_text(f"DB={planted}") == f"DB={planted}", "the shape detector misses it"
    assert mask_known(f"DB={planted} end", [planted]) == "DB=<redacted> end"
    # ...also JSON-escaped, the way a CLI's stream-json line carries it, and inside a payload.
    line = json.dumps({"stdout": f"DB={planted}"})
    assert json.loads(mask_known(line, [planted])) == {"stdout": "DB=<redacted>"}, line
    for ascii_only in (True, False):  # node's JSON.stringify leaves non-ASCII raw; Python escapes it
        line = json.dumps({"stdout": 'mot de passe: "café"'}, ensure_ascii=ascii_only)
        assert json.loads(mask_known(line, ['"café"'])) == {"stdout": "mot de passe: <redacted>"}, line
    assert mask_value({"a": [f"x{planted}"], "n": 1}, [planted]) == {"a": ["x<redacted>"], "n": 1}
    # Longest first: a value that contains another is masked whole; tiny values are never masked.
    assert mask_known("abcdefgh", ["abcd", "abcdefgh"]) == "<redacted>"
    assert mask_known("on 1 off", ["on", "1", "", "off"]) == "on 1 off"
    # The per-thread registry: registered where created, dropped at session end.
    register_secrets("t-r", planted, "", None, "ab")
    register_secrets("t-r", "second-secret")
    assert secrets_for("t-r") == {planted, "second-secret"} and secrets_for("other") == frozenset()
    forget_secrets("t-r")
    assert secrets_for("t-r") == frozenset() and secrets_for(None) == frozenset()

    # encoded_masker: every encoded spelling, in any mix, and decoding the result can't restore it.
    import html as _html
    from urllib.parse import quote, quote_plus, unquote, unquote_plus

    value = "s3cr+t/val=ue <x>"
    mask = encoded_masker(iter([value, "ab"]))  # a one-shot iterable; "ab" is too short to mask
    spellings = (value, quote(value, safe=""), quote(value, safe="").lower(), quote_plus(value),
                 _html.escape(value), "s3cr&#43;t&sol;val&#x3D;ue <x>", "s3cr&#0043t/val=ue&#32;&LT;x>",
                 "s3cr&plus;t%2fval&equals;ue+&lt;x&gt;", json.dumps(value)[1:-1], "s3cr\\u002bt/val=ue <x>",
                 quote(quote(value, safe=""), safe=""))  # doubly percent-encoded: one extra layer
    for spelled in spellings:
        masked = mask(f"pre {spelled} post ab")
        assert masked == "pre <redacted> post ab", (spelled, masked)
        for decode in (unquote, unquote_plus, _html.unescape, lambda t: _html.unescape(unquote(t)),
                       lambda t: unquote(unquote(t))):
            assert value not in decode(masked), (spelled, masked)
    assert mask("s3cr&#431;t/val=ue <x>") != "<redacted>", "&#431; is another character"
    assert encoded_masker([])("text") == "text" and encoded_masker(["ab"])("ab") == "ab"

    print("redaction self-check: ok")


if __name__ == "__main__":  # pragma: no cover -- cd agent && <venv>/python -m src.redaction
    _demo()
