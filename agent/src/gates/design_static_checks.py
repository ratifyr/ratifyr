"""Pure, stdlib-only DESIGN.md color and responsive-width checks -- the ONE implementation behind the
code gate's `code.design_tokens` and `code.responsive_widths` (design_tokens_gate.py) and, through the
copy the sandbox image takes at build time (the `src` build context, checked by
`pipeline_layout._assert_sandbox_leaves_dependency_free`), the same-turn Stop hook.

Reads source text with a small lexer (regex plus a brace/context tracker), never a real CSS or JS
parser, so a rule that needs context works from these definitions:
- the same rule: one `{ ... }` block; a whole inline `style="..."` value; one `style={{...}}` object;
- the same class string: one string literal. Any literal holding a Tailwind utility as a whole token
  counts, so a hoisted constant or a cva() variant is read like a className;
- @media: every enclosing `@media ... (min-width: M)`, the widest M winning.

CLI (`python3 design_static_checks.py --check-hook`): stdin JSON `{"files": {path: text}, "changed":
{path: [line, ...] or null for the whole file} or null for everything, "tokens_css": str or null}`;
stdout a JSON list of findings `{"path", "line", "text", "rule", "fix"}`. See run_check_hook.
The same flag with `{"root": dir, "diff": `git diff -U0` text or null, "untracked": [path, ...]}` instead
reads, filters and judges the files itself (scan_tree): the Stop hook's payload. `--scan DIR [--rule R]`
judges every tracked and untracked file under DIR, whole: the repo-scan tools'.
"""

from __future__ import annotations

import bisect
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from fnmatch import fnmatchcase
from typing import Any, NamedTuple

RESPONSIVE_VIEWPORTS = ((320, 640, True), (768, 1024, True), (1280, 800, False))  # (width, height, mobile)
MIN_VIEWPORT_PX = min(width for width, _, _ in RESPONSIVE_VIEWPORTS)
REM_PX = 16
FILE_SKIP_BYTES = 512 * 1024

TOKENS_CSS_PATH = "design/tokens.css"
CSS_SUFFIXES = (".css", ".scss", ".sass", ".less")
MARKUP_SUFFIXES = (".tsx", ".jsx", ".ts", ".js", ".vue", ".svelte", ".html", ".razor", ".cshtml")
STYLE_SUFFIXES = (*CSS_SUFFIXES, *MARKUP_SUFFIXES)
_STYLE_BLOCK_SUFFIXES = (".vue", ".svelte", ".html", ".razor", ".cshtml")  # a <style> block here is CSS
RULE_COLORS = "design-colors"
RULE_WIDTHS = "responsive-widths"

# The CSS named colors, defined once here because this module imports nothing project-local:
# repo_design_settings._NAMED_COLORS adds transparent/currentcolor to this set.
NAMED_COLORS = frozenset("""
aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown
burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan
darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid
darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet
deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro
ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki
lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow
lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray
lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine
mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumspringgreen mediumturquoise
mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab
orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru
pink plum powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown
seagreen seashell sienna silver skyblue slateblue slategray slategrey snow springgreen steelblue tan
teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen
""".split())

# A property whose bare identifiers are names, not colors (`animation: tan 1s`, `grid-area: navy`).
# Hex and color functions are still read there.
_IDENT_PROPS = ("font", "animation", "transition", "grid", "counter", "container", "will-change",
                "content", "view-transition")
_TEXT_MAX = 200  # a finding quotes its source line: a minified one stays a snippet
_WINDOW = 200  # how far a lookup reads: before a literal for `style=` or a css tag, into a media query or an arbitrary value
_TW_STEP_PX = 4  # Tailwind's spacing scale: w-96 is 384px
_TW_BREAKPOINTS = {"sm": 640, "md": 768, "lg": 1024, "xl": 1280, "2xl": 1536}
_TW_WIDTH_PROPS = {"w": "width", "min-w": "min-width", "basis": "flex-basis", "grid-cols": "grid-template-columns"}
_PX_NUMBER_PROPS = {"width", "min-width", "max-width", "flex-basis"}  # a bare number in a style object is px
_LENGTH_PROPS = {"width", "min-width", "flex-basis"}

_MASK_RE = re.compile(
    r"""/\*.*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"""
    r"""|url\(\s*(?:"[^"\n]*"\s*\)|'[^'\n]*'\s*\)|[^)]*(?:\)|\Z))""",
    re.S | re.I,
)
_MASK_LINE_COMMENTS_RE = re.compile(_MASK_RE.pattern + r"|//[^\n]*", re.S | re.I)
_INTERPOLATION_RE = re.compile(r"[#$@]\{")
_SEPARATOR_RE = re.compile(r"[{};]|\Z")
_PROP_RE = re.compile(r"\s*(-{0,2}[A-Za-z_][\w-]*|[$@][\w-]+)\s*:")
_MEDIA_MIN_RE = re.compile(rf"@media\b[^{{]{{0,{_WINDOW}}}?\(\s*min-width\s*:\s*(\d*\.?\d+)(px|rem|em)\s*\)", re.I)

# A string literal, or a comment to blank. `(?<!\w)'`: an apostrophe in prose (don't) opens nothing.
_MARKUP_LEX_RE = re.compile(
    r"""(?P<string>"(?:\\.|[^"\\])*"|(?<!\w)'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)"""
    r"""|/\*.*?(?:\*/|\Z)|(?<![:\w(])//[^\n]*|<!--.*?(?:-->|\Z)|@\*.*?(?:\*@|\Z)""",
    re.S,
)
_STYLE_BLOCK_RE = re.compile(r"<style\b(?P<attrs>[^>]*)>(?P<css>.*?)(?:</style\s*>|\Z)", re.S | re.I)
_SASS_LANG_RE = re.compile(r"""\blang\s*=\s*["']?sass\b""", re.I)
_STYLE_ATTR_END_RE = re.compile(r"(?<![\w:.\[@-])style\s*=\s*$")
_CSS_TAG_END_RE = re.compile(
    r"(?<![\w$.])(?:styled(?:\.\w+|\([^()]*\))(?:\.attrs\([^`]*\))?(?:<[^`]*>)?|css|createGlobalStyle|keyframes)\s*$"
)
_JSX_STYLE_RE = re.compile(r"(?<![\w.-])(?:style|sx)\s*=\s*\{\s*\{")
_OBJECT_PAIR_RE = re.compile(
    r"""[{,\s]['"]?(?P<key>[A-Za-z][\w-]*)['"]?\s*:\s*"""
    r"""(?:(?P<str>"[^"\n]*"|'[^'\n]*'|`[^`]*`)|(?P<num>-?\d+(?:\.\d+)?)(?![\w.]))"""
)

_COLOR_FN_RE = re.compile(r"(?<![\w-])(rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|color-mix)\(", re.I)
_HEX_RE = re.compile(r"(?<![\w&#-])#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![\w-])")
_WORD_RE = re.compile(r"(?<![\w$@.#-])[A-Za-z]+(?![\w.(-])")
_VAR_RE = re.compile(r"var\(\s*--[\w-]+")  # the fallback of var(--x, #fff) stays readable
_LEGAL_MIX_ARG_RE = re.compile(r"var\(\s*--color-[\w-]+\s*\)|transparent|currentcolor|black|white", re.I)
_RELATIVE_COLOR_RE = re.compile(r"\s*from\s+(var\([^()]*\)|\S+)", re.I)
_PERCENT_RE = re.compile(r"(?<![\w-])\d*\.?\d+%")
_TW_COLOR_PREFIX = (
    r"(?:bg|text|border(?:-[xytrbl])?|ring(?:-offset)?|outline|decoration|accent|caret|fill|stroke"
    r"|divide|placeholder|shadow|from|via|to)"
)
_TW_COLOR_RE = re.compile(rf"(?<![\w-]){_TW_COLOR_PREFIX}-\[([^\]\s]{{1,{_WINDOW}}})\]")

# A Tailwind utility is a whole token: `tr=w-800` in an image URL is not one.
_TOKEN_START, _TOKEN_END = r"""(?<![^\s"'`])""", r"""(?![^\s"'`])"""
_TW_PALETTE = (
    "slate|gray|zinc|neutral|stone|taupe|mauve|mist|olive|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue"
    "|indigo|violet|purple|fuchsia|pink|rose"
)
_TW_PALETTE_RE = re.compile(
    _TOKEN_START + rf"""(?:[^\s"'`]*:)?!?(?P<util>{_TW_COLOR_PREFIX}-(?P<slug>(?:{_TW_PALETTE})-(?:50|[1-9]00|950)))"""
    r"""(?:/[^\s"'`]+)?!?""" + _TOKEN_END
)
_COLOR_SLUG_RE = re.compile(r"--color-([\w-]+)\s*:")
_TW_WIDTH_RE = re.compile(
    _TOKEN_START + r"""(?P<variants>(?:[^\s"'`]*:)?)!?(?P<util>min-w|w|basis|grid-cols)-"""
    r"""(?:(?P<num>\d+(?:\.\d+)?)|\[(?P<arb>[^\]\s]+)\])!?""" + _TOKEN_END
)
_FLUID_MAX = r"\d*\.?\d+(?:%|vw)"
_FLUID_MAX_VALUE_RE = re.compile(rf"\s*{_FLUID_MAX}\s*(?:!\s*important\s*)?", re.I)
_TW_FLUID_MAX_RE = re.compile(_TOKEN_START + rf"!?max-w-(?:full|screen|\[{_FLUID_MAX}\])!?" + _TOKEN_END)
_TW_NO_SHRINK_RE = re.compile(_TOKEN_START + r"!?(?:(?:flex-)?shrink-0|flex-none)!?" + _TOKEN_END)
_LENGTH_RE = re.compile(r"\s*(\d*\.?\d+)(px|rem|em)\s*(?:!\s*important\s*)?", re.I)
_TRACK_RE = re.compile(
    r"repeat\(\s*(\d+|auto-\w+)\s*,\s*((?:[^()]|\([^()]*\))*)\)|minmax\(\s*([^,()]+),[^()]*\)|[^\s()]+(?:\([^()]*\))?"
)
_SCROLL_X_RE = re.compile(r"""overflow-?x(?:['"]?\s*:\s*['"]?\s*|-)(?:auto|scroll)\b""", re.I)
_WIDTH_TAG_RE = re.compile(r"<(?:img|svg|iframe|video|canvas|table)\b[^>]*(?:>|\Z)")
_WIDTH_ATTR_RE = re.compile(r"""(?<![\w.:-])width\s*=\s*["'{]?\s*(\d+(?:\.\d+)?)(?:px)?\s*["'}]?(?=[\s/>]|\Z)""")
_TAG_FLUID_MAX_RE = re.compile(rf"""max-?width['"]?\s*:\s*['"]?\s*{_FLUID_MAX}""", re.I)
_NG_WIDTH_RE = re.compile(r"""\[style\.(min-width|width)\.px\]\s*=\s*["'](\d+(?:\.\d+)?)["']""")
_HUNK_RE = re.compile(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class _Decl(NamedTuple):
    """One CSS declaration found in a file: property, masked value, line, the rule it belongs to and the widest
    enclosing min-width breakpoint."""
    prop: str  # lower-case kebab-case
    value: str  # strings, comments and interpolations already blanked
    line: int  # where the value starts
    block: int  # one id per rule: what "the same rule" means
    min_vw: int  # the widest enclosing @media (min-width), 0 outside one


class _Scan(NamedTuple):
    """What one file holds for the design checks: its CSS declarations, its markup string literals, the
    comment-blanked text and an offset-to-line map."""
    decls: list[_Decl]  # every CSS-value context in the file
    strings: list[tuple[str, int]]  # markup only: each string literal and its offset
    code: str  # the text with comments blanked
    line_of: Callable[[int], int]


def changed_lines(diff_text: str) -> dict[str, set[int]]:
    """`git diff -U0` output -> {path: new-side line numbers}. A deletion-only hunk keeps its file with
    no line; deleted files and C-quoted paths are left out. Pure."""
    out: dict[str, set[int]] = {}
    current: set[int] | None = None
    in_header = False
    for raw in diff_text.split("\n"):  # never splitlines(): a \f or \r in an added line is not a line break
        if raw.startswith("diff --git "):
            in_header, current = True, None
        elif in_header and raw.startswith("+++ "):
            target = raw[4:].removesuffix("\t")
            current = out.setdefault(target[2:], set()) if target.startswith("b/") else None
        elif hunk := _HUNK_RE.match(raw):
            in_header = False
            if current is not None:
                start = int(hunk.group(1))
                current.update(range(start, start + int(hunk.group(2) or "1")))
    return out


def _blank(match: re.Match[str]) -> str:
    """The matched text with every character except newlines replaced by a space, so line numbers survive."""
    return re.sub(r"[^\n]", " ", match.group())


def _closing(text: str, start: int, opener: str = "{", closer: str = "}") -> int:
    """The index just past the closer matching the opener at `start`; the end of `text` when unbalanced."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if not depth:
                return i + 1
    return len(text)


def _mask_css(text: str, *, line_comments: bool) -> str:
    """Same offsets and newlines, with comments, strings, url()s and #{}/@{}/${} interpolations blank."""
    masked = (_MASK_LINE_COMMENTS_RE if line_comments else _MASK_RE).sub(_blank, text)
    parts: list[str] = []
    pos = 0
    while match := _INTERPOLATION_RE.search(masked, pos):
        end = _closing(masked, match.end() - 1)
        parts += [masked[pos:match.start()], re.sub(r"[^\n]", " ", masked[match.start():end])]
        pos = end
    return "".join(parts) + masked[pos:]


def _braced_sass(masked: str) -> str:
    """Indented .sass rewritten with braces and semicolons, line for line. Offsets move, lines don't."""
    lines = masked.split("\n")
    indents = [len(line) - len(line.lstrip()) if line.strip() else None for line in lines]
    open_blocks: list[int] = []
    out: list[str] = []
    for i, line in enumerate(lines):
        indent = indents[i]
        if indent is None:
            out.append(line)
            continue
        closers = ""
        while open_blocks and indent <= open_blocks[-1]:
            open_blocks.pop()
            closers += "}"
        following = next((indents[j] for j in range(i + 1, len(lines)) if indents[j] is not None), 0)
        if following > indent:
            open_blocks.append(indent)
        out.append(f"{closers}{line}{'{' if following > indent else ';'}")
    return "\n".join(out) + "}" * len(open_blocks)


def _px(value: str) -> float | None:
    """The px of a value that is one plain px/rem/em length; anything else (a percentage, min(),
    clamp(), calc(), a variable) is None."""
    match = _LENGTH_RE.fullmatch(value)
    if not match:
        return None
    return float(match.group(1)) * (1 if match.group(2).lower() == "px" else REM_PX)


def _css_decls(masked: str, first_line: int = 1, base: int = 0) -> list[_Decl]:
    """Every declaration in masked CSS. `base` is the region's offset, so block ids never collide."""
    decls: list[_Decl] = []
    stack = [(base - 1, 0)]  # (block id, min-width in force)
    pos, line = 0, first_line
    for separator in _SEPARATOR_RE.finditer(masked):
        chunk = masked[pos:separator.start()]
        pos = separator.end()
        block, min_vw = stack[-1]
        if separator.group() == "{":
            media = _MEDIA_MIN_RE.search(chunk)
            if media:
                min_vw = max(min_vw, int(_px(media.group(1) + media.group(2)) or 0))
            stack.append((base + separator.start(), min_vw))
        else:
            decl = _PROP_RE.match(chunk)
            if decl:
                value_line = line + chunk.count("\n", 0, decl.end())
                decls.append(_Decl(decl.group(1).lower(), chunk[decl.end():], value_line, block, min_vw))
            if separator.group() == "}" and len(stack) > 1:
                stack.pop()
        line += chunk.count("\n")
    return decls


def _object_decls(code: str, open_brace: int, end: int, line_of: Callable[[int], int]) -> list[_Decl]:
    """The literal `key: value` pairs of a JSX style/sx object, nested keys included."""
    decls: list[_Decl] = []
    for pair in _OBJECT_PAIR_RE.finditer(code, open_brace, end):
        prop = re.sub(r"[A-Z]", lambda m: f"-{m.group().lower()}", pair.group("key"))
        if pair.group("num") is not None:
            value = f"{pair.group('num')}px" if prop in _PX_NUMBER_PROPS else pair.group("num")
            at = pair.start("num")
        else:
            value = _mask_css(pair.group("str")[1:-1], line_comments=False)
            at = pair.start("str")
        decls.append(_Decl(prop, value, line_of(at), open_brace, 0))
    return decls


def _scan(path: str, text: str) -> _Scan:
    """The file's CSS-value contexts and string literals, by its suffix. Pure."""
    starts = [match.end() for match in re.finditer("\n", text)]

    def line_of(offset: int) -> int:
        """The 1-based line number of a character offset."""
        return bisect.bisect_right(starts, offset) + 1

    lower = path.lower()
    if lower.endswith(CSS_SUFFIXES):
        masked = _mask_css(text, line_comments=not lower.endswith(".css"))
        if lower.endswith(".sass"):
            masked = _braced_sass(masked)
        return _Scan(_css_decls(masked), [], masked, line_of)
    if not lower.endswith(MARKUP_SUFFIXES):
        return _Scan([], [], "", line_of)

    spans: list[tuple[int, int]] = []

    def keep_strings(match: re.Match[str]) -> str:
        """Keeps a string literal (recording its span) and blanks any other match."""
        if match.group("string") is None:
            return _blank(match)
        spans.append(match.span())
        return match.group()

    code = _MARKUP_LEX_RE.sub(keep_strings, text)
    decls: list[_Decl] = []
    if lower.endswith(_STYLE_BLOCK_SUFFIXES):
        for block in _STYLE_BLOCK_RE.finditer(code):  # `code`: its comments, and a commented-out block, are gone
            masked = _mask_css(block.group("css"), line_comments=False)
            if _SASS_LANG_RE.search(block.group("attrs")):
                masked = _braced_sass(masked)
            decls += _css_decls(masked, line_of(block.start("css")), block.start("css"))
    for start, end in spans:
        before = code[max(0, start - _WINDOW):start]
        if _STYLE_ATTR_END_RE.search(before):
            decls += _css_decls(_mask_css(text[start + 1:end - 1], line_comments=False), line_of(start), start + 1)
        elif text[start] == "`" and _CSS_TAG_END_RE.search(before):
            decls += _css_decls(_mask_css(text[start + 1:end - 1], line_comments=True), line_of(start), start + 1)
    pos = 0
    while match := _JSX_STYLE_RE.search(code, pos):
        pos = _closing(code, match.end() - 1)
        decls += _object_decls(code, match.end() - 1, pos, line_of)
    return _Scan(decls, [(text[start:end], start) for start, end in spans], code, line_of)


def _top_level_args(args: str) -> list[str]:
    """`args` split on the commas outside any parentheses."""
    parts: list[str] = []
    depth = start = 0
    for i, char in enumerate(args):
        depth += (char == "(") - (char == ")")
        if char == "," and not depth:
            parts.append(args[start:i])
            start = i + 1
    return [*parts, args[start:]]


def _literal_color_fn(name: str, args: str) -> bool:
    """True when a color function holds literal color data: color-mix() or a relative color whose color
    arguments are anything but tokens and the neutral keywords; any other function with a number and
    no var()/$scss/@less component. A blank argument was an interpolation, which is not a literal."""
    if name == "color-mix":
        colors = [_PERCENT_RE.sub("", part).strip() for part in _top_level_args(args)[1:]]
        return any(c and not _LEGAL_MIX_ARG_RE.fullmatch(c) for c in colors)
    relative = _RELATIVE_COLOR_RE.match(args)
    if relative:
        return not _LEGAL_MIX_ARG_RE.fullmatch(relative.group(1))
    return bool(re.search(r"\d", args)) and not re.search(r"var\(|[$@]", args)


def _color_literals(prop: str, value: str) -> list[tuple[str, int]]:
    """(literal, offset) for every color literal in a masked CSS value. A function is judged whole, then
    blanked, so color-mix()'s black is not read again as a named color."""
    found: list[tuple[str, int]] = []
    kept: list[str] = []
    pos = 0
    while match := _COLOR_FN_RE.search(value, pos):
        kept.append(value[pos:match.start()])
        pos = _closing(value, match.end() - 1, "(", ")")
        if _literal_color_fn(match.group(1).lower(), value[match.end():pos - 1]):
            found.append((value[match.start():pos], match.start()))
        kept.append(" " * (pos - match.start()))
    rest = _VAR_RE.sub(_blank, "".join(kept) + value[pos:])
    found += [(m.group(), m.start()) for m in _HEX_RE.finditer(rest)]
    if not prop.startswith(_IDENT_PROPS):
        found += [(m.group(), m.start()) for m in _WORD_RE.finditer(rest) if m.group().lower() in NAMED_COLORS]
    return found


def _findings(
    path: str, text: str, changed: set[int] | None, hits: set[tuple[int, str]], rule: str,
) -> list[dict[str, Any]]:
    """`hits` is {(line, fix)}; a line outside `changed` (None = every line) is left out."""
    lines = text.split("\n")
    return [
        {"path": path, "line": line, "text": lines[line - 1].strip()[:_TEXT_MAX], "rule": rule, "fix": fix}
        for line, fix in sorted(hits)
        if changed is None or line in changed
    ]


def color_violations(
    path: str, text: str, changed: set[int] | None, tokens_css: str | None = None,
) -> list[dict[str, Any]]:
    """Color literals in `text`'s CSS-value contexts, and Tailwind's default palette in its class
    strings (`bg-blue-500` paints a color the tokens never declared, unless `blue-500` is one of theirs).
    design/tokens.css and any file equal to `tokens_css` are exempt: the tokens' own definitions, or a
    served copy of them. Pure."""
    if path == TOKENS_CSS_PATH or text == tokens_css:
        return []
    scan = _scan(path, text)

    def fix(literal: str) -> str:
        """The fix advice for a raw color literal: use a color token from the tokens file, or color-mix() of
        tokens."""
        return f"Replace {literal} with a design token: var(--color-*) from {TOKENS_CSS_PATH}, or color-mix() of tokens."

    hits = {
        (decl.line + decl.value.count("\n", 0, at), fix(literal))
        for decl in scan.decls
        for literal, at in _color_literals(decl.prop, decl.value)
    }
    declared = set(_COLOR_SLUG_RE.findall(tokens_css or ""))
    for literal_text, start in scan.strings:
        for token in _TW_COLOR_RE.finditer(literal_text):
            value = _mask_css(token.group(1).replace("_", " "), line_comments=False)
            hits |= {(scan.line_of(start + token.start()), fix(literal)) for literal, _ in _color_literals("", value)}
        for token in _TW_PALETTE_RE.finditer(literal_text):
            if token.group("slug") not in declared:
                hits.add((scan.line_of(start + token.start()), fix(token.group("util"))))
    return _findings(path, text, changed, hits, RULE_COLORS)


def _tracks_px(value: str) -> float:
    """The summed fixed tracks of a grid-template-columns value: plain lengths, `repeat(N, ...)` and the
    floor of minmax(). An auto-fit/auto-fill repeat and an fr, min() or clamp() track count 0."""
    total = 0.0
    for track in _TRACK_RE.finditer(value):
        if track.group(1):
            total += (int(track.group(1)) if track.group(1).isdigit() else 0) * _tracks_px(track.group(2))
        else:
            total += _px(track.group(3) or track.group()) or 0
    return total


def _too_wide(prop: str, px: float | None, min_vw: float, *, capped: bool, scrolls: bool, unshrinkable: bool) -> bool:
    """The responsive rule for one fixed length. `capped`: the same rule or class string has a fluid
    max-width. `scrolls`: the file declares overflow-x. `unshrinkable`: flex-shrink:0 or flex:none."""
    if px is None or px <= MIN_VIEWPORT_PX or px <= min_vw:
        return False
    if prop == "width":
        return not capped
    if prop == "min-width":
        return not scrolls
    return unshrinkable if prop == "flex-basis" else True


def _css_width_hits(scan: Any, scrolls: bool, flag: Any) -> None:
    """responsive_width_violations over CSS declarations, one rule block at a time. Pure."""
    rules: dict[int, list[_Decl]] = {}
    for decl in scan.decls:
        rules.setdefault(decl.block, []).append(decl)
    for decls in rules.values():
        capped = any(d.prop == "max-width" and _FLUID_MAX_VALUE_RE.fullmatch(d.value) for d in decls)
        unshrinkable = any(
            (d.prop == "flex-shrink" and d.value.strip() == "0") or (d.prop == "flex" and d.value.strip() == "none")
            for d in decls
        )
        for d in decls:
            if d.prop == "grid-template-columns":
                px: float | None = _tracks_px(d.value)
            else:
                px = _px(d.value) if d.prop in _LENGTH_PROPS else None
            if _too_wide(d.prop, px, d.min_vw, capped=capped, scrolls=scrolls, unshrinkable=unshrinkable):
                flag(d.line, d.prop, px)


def _tailwind_width_hits(scan: Any, scrolls: bool, flag: Any) -> None:
    """responsive_width_violations over Tailwind width utilities, one class string at a time. Pure."""
    for literal, start in scan.strings:
        capped = bool(_TW_FLUID_MAX_RE.search(literal))
        unshrinkable = bool(_TW_NO_SHRINK_RE.search(literal))
        for token in _TW_WIDTH_RE.finditer(literal):
            prop = _TW_WIDTH_PROPS[token.group("util")]
            arbitrary = token.group("arb")
            if prop == "grid-template-columns":
                px = _tracks_px(arbitrary.replace("_", " ")) if arbitrary else None
            else:
                px = _px(arbitrary) if arbitrary else float(token.group("num")) * _TW_STEP_PX
            min_vw = max(_TW_BREAKPOINTS.get(v, 0) for v in token.group("variants").split(":"))
            if _too_wide(prop, px, min_vw, capped=capped, scrolls=scrolls, unshrinkable=unshrinkable):
                flag(scan.line_of(start + token.start()), prop, px)


def responsive_width_violations(path: str, text: str, changed: set[int] | None) -> list[dict[str, Any]]:
    """Fixed lengths wider than the narrowest viewport, outside a breakpoint that covers them. Pure."""
    scan = _scan(path, text)
    scrolls = bool(_SCROLL_X_RE.search(scan.code))
    hits: set[tuple[int, str]] = set()

    def flag(line: int, prop: str, px: float | None) -> None:
        """Records a too-wide fixed length on a line with its fix advice."""
        hits.add((line, (
            f"{prop} of {px:g}px is wider than the {MIN_VIEWPORT_PX}px phone viewport: use a fluid value "
            "(100%, max-width, min(), clamp()) or apply it only from a min-width breakpoint at least that wide."
        )))

    _css_width_hits(scan, scrolls, flag)
    _tailwind_width_hits(scan, scrolls, flag)

    for tag in _WIDTH_TAG_RE.finditer(scan.code):
        attr = _WIDTH_ATTR_RE.search(tag.group())
        capped = bool(_TAG_FLUID_MAX_RE.search(tag.group()) or _TW_FLUID_MAX_RE.search(tag.group()))
        if attr and _too_wide("width", float(attr.group(1)), 0, capped=capped, scrolls=scrolls, unshrinkable=False):
            flag(scan.line_of(tag.start() + attr.start()), "width", float(attr.group(1)))

    for binding in _NG_WIDTH_RE.finditer(scan.code):
        px = float(binding.group(2))
        if _too_wide(binding.group(1), px, 0, capped=False, scrolls=scrolls, unshrinkable=False):
            flag(scan.line_of(binding.start()), binding.group(1), px)
    return _findings(path, text, changed, hits, RULE_WIDTHS)


def run_check_hook(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Both rules over `payload["files"]`, per this module's header. The color rule runs only when
    `tokens_css` declares a color token: with none, a color literal has no legal replacement."""
    changed = payload.get("changed")
    tokens_css = payload.get("tokens_css")
    findings: list[dict[str, Any]] = []
    for path, text in (payload.get("files") or {}).items():
        lines = changed.get(path, ()) if changed is not None else None
        scope = None if lines is None else set(lines)
        if tokens_css and "--color-" in tokens_css:
            findings += color_violations(path, text, scope, tokens_css)
        findings += responsive_width_violations(path, text, scope)
    return findings


# Not the app's own source, at any depth. A generic name (vendor, build, out, bin, dist, coverage) is
# output only at a repo or app root: src/vendor/Card.tsx is a feature folder.
_ALWAYS_SKIPPED_RE = re.compile(r"(?:^|/)(?:node_modules|\.next|\.nuxt|\.angular|\.venv|obj|__tests__|wwwroot/lib)/")
_APP_ROOT_RE = re.compile(r"^(?:apps|packages|services)/[^/]+/")
_TEST_ROOT_RE = re.compile(r"(?:tests?|e2e|cypress|test-results)/")
# repo_scan._NON_APPLICATION_DIR_NAMES and its bypass-test globs (this module imports nothing
# project-local; design_tokens_gate's demo pins both).
_NON_APPLICATION_DIRS = (
    "agent-work", ".ai-dev-workflow", "node_modules", ".playwright-browsers",
    "bin", "obj", "dist", "build", "out", ".next", ".nuxt", ".angular",
    ".venv", "venv", "vendor", "TestResults", "coverage",
)
_TEST_DIR_GLOBS = ("*.*Tests", "*.*Test")
_TEST_FILE_GLOBS = ("*.test.*", "*.spec.*", "test_*.py", "*_test.py", "conftest.py")


def skipped_path(path: str) -> bool:
    """Not the app's own source: an always-skipped directory, pipeline or build output at a repo or app
    root, a test directory there, or a file a test runner collects. Never decided by a folder or file
    name deeper in the app, so src/app/test/page.tsx and src/components/babel.tsx are scanned. Pure."""
    from_root = _APP_ROOT_RE.sub("", path, count=1)
    parts = [p for p in from_root.split("/") if p not in ("", ".")]
    *dirs, base = path.split("/")
    return bool(
        _ALWAYS_SKIPPED_RE.search(path)
        or (len(parts) > 1 and parts[0] in _NON_APPLICATION_DIRS)
        or _TEST_ROOT_RE.match(from_root)
        or any(fnmatchcase(d, g) for d in dirs for g in _TEST_DIR_GLOBS)
        or any(fnmatchcase(base, g) for g in _TEST_FILE_GLOBS)
        or (any(d in ("tests", "e2e") for d in dirs) and fnmatchcase(base, "*.setup.*"))
    )


def _git_paths(root: str) -> list[str]:
    """Every tracked or untracked, not-ignored file under the root, as decoded repo-relative paths, sorted."""
    out = subprocess.run(
        ["git", "-c", "core.quotePath=false", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root, capture_output=True, check=True,
    ).stdout
    return sorted({os.fsdecode(p) for p in out.split(b"\0") if p})


def scan_tree(root: str, diff: str | None, untracked: list[str] | None, rule: str | None = None) -> list[dict[str, Any]]:
    """The findings in `root`'s style-bearing source: with `diff` (`git diff -U0` text) only the lines it
    adds, plus whole `untracked` files; with `diff` None every file, whole. design/tokens.css, when
    present, switches the color rule on. A file over FILE_SKIP_BYTES, unreadable or a symlink is left out."""
    if diff is None:
        changed = None
        paths = _git_paths(root)
    else:
        changed = {**changed_lines(diff), **dict.fromkeys(untracked or [])}
        paths = list(changed)
    files: dict[str, str] = {}
    for path in paths:
        if not path.lower().endswith(STYLE_SUFFIXES) or skipped_path(path):
            continue
        full = os.path.join(root, path)
        try:
            if os.path.islink(full) or os.path.getsize(full) > FILE_SKIP_BYTES:
                continue
            with open(full, encoding="utf-8") as handle:
                files[path] = handle.read()
        except (OSError, UnicodeDecodeError):
            continue
    try:
        with open(os.path.join(root, TOKENS_CSS_PATH), encoding="utf-8") as handle:
            tokens_css: str | None = handle.read()
    except (OSError, UnicodeDecodeError):
        tokens_css = None
    found = run_check_hook({"files": files, "changed": changed, "tokens_css": tokens_css})
    return [f for f in found if rule in (None, f["rule"])]


_CRAFTED_SECONDS_MAX = 60  # the demo's own bound: quadratic scans of these inputs take many minutes


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.gates.design_static_checks`."""
    import time

    assert MIN_VIEWPORT_PX == 320 and len(NAMED_COLORS) == 148 and "transparent" not in NAMED_COLORS

    def colors(path: str, text: str, changed: set[int] | None = None, tokens_css: str | None = None) -> list[int]:
        """The lines color_violations flags for a file."""
        return [f["line"] for f in color_violations(path, text, changed, tokens_css)]

    def widths(path: str, text: str, changed: set[int] | None = None) -> list[int]:
        """The lines responsive_width_violations flags for a file."""
        return [f["line"] for f in responsive_width_violations(path, text, changed)]

    diff: Any
    tokens: Any
    two: Any

    def _s01_colors() -> None:
        """Self-check of the color rule: what is never flagged and what is."""
        # --- colors: never flagged ----------------------------------------------------------------------
        assert colors("a.css", "/* closes #123 */\n.a { margin: 0; }") == []
        assert colors("a.scss", "// closes #123\n.a { margin: 0 } // and #456") == []
        assert colors("a.less", "// color: red;\n.a { margin: 0 }") == []
        assert colors("a.tsx", "{/* #123 */}\n// style={{ color: 'red' }}\n<div />") == []
        assert colors("a.html", '<!-- <p style="color: red"> -->') == []
        assert colors("a.razor", '@* <p style="color: red"> *@') == []
        assert colors("a.ts", "document.querySelector('#feed');\nconst url = 'https://x.test/#abc';") == []
        assert colors("a.tsx", '<a href="#faded" src="#abc">#123 red</a>') == []
        assert colors("a.css", "#faded, a.red > #abc:hover { margin: 0; }") == [], "selectors"
        assert colors("a.css", ".a { background: url(#abc); mask: url('x#123.svg'); }") == [], "urls"
        assert colors("a.css", ".a { background: url(data:image/svg+xml;base64,AB==); }") == [], "a ; inside a url"
        assert colors("a.css", """.a { font-family: "Tomato", 'Gold'; content: "#123"; }""") == [], "quoted strings"
        assert colors("a.css", ".a { font-family: Tomato; animation: tan 1s; grid-area: navy; }") == [], "identifiers"
        assert colors("a.css", ".a { color: transparent; fill: currentColor; color: inherit; border: none; "
                               "outline: unset; color: initial; }") == []
        assert colors("a.css", ".a { color: var(--color-primary); border: 1px solid var(--brand); }") == []
        assert colors("a.css", ".a { color: color-mix(in oklch, var(--color-primary) 80%, black); }") == []
        assert colors("a.css", ".a { color: color-mix(in srgb, 40% var(--color-a), transparent); }") == []
        assert colors("a.css", ".a { color: oklch(from var(--color-primary) l c h / 50%); }") == []
        assert colors("a.css", ".a { color: hsl(var(--primary) / 0.5); color: rgb(var(--r), var(--g), var(--b)); }") == []
        assert colors("a.scss", ".a { color: rgba($primary, .5); background: $red; margin: #{$x}; }") == []
        assert colors("a.ts", "const a = styled.div`color: ${p => p.color}; background: rgb(${r}, ${g}, ${b});`;") == []
        assert colors("a.tsx", "<div style={{ color: red, background: theme.bg }} />") == [], "an identifier, not a literal"
        assert colors("a.tsx", "<div className='bg-primary text-[13px] bg-[var(--color-x)]' />") == []
        assert colors("a.tsx", '<div className="bg-[url(/a#123.png)]" />') == []
        assert colors("a.tsx", "<p>don't use red</p><div className='a'></div><p>won't</p>") == []
        assert colors("a.md", "color: red") == [] and colors("a.cs", 'var c = "#fff";') == []

        # --- colors: flagged ----------------------------------------------------------------------------
        assert colors("a.css", ".a { color: red; }") == [1]
        assert colors("a.css", ".a {\n  color: RED;\n  border: 1px solid #fff;\n  background: #12345678;\n}") == [2, 3, 4]
        assert colors("a.css", ":root { --brand: #b8422e; }") == [1], "a custom property"
        assert colors("a.scss", "$brand: #123456;") == [1] and colors("a.less", "@brand: #123456;") == [1]
        assert colors("a.css", ".a { color: rgb(1, 2, 3); fill: oklch(0.5 0.2 40); }") == [1, 1]
        assert colors("a.css", ".a { background: linear-gradient(red, #fff); }") == [1, 1]
        assert colors("a.css", ".a { color: var(--color-a, #fff); }") == [1], "a literal fallback"
        assert colors("a.css", ".a { color: color-mix(in srgb, #fff 50%, var(--color-a)); }") == [1]
        assert colors("a.css", ".a { color: color-mix(in srgb, var(--brand), white); }") == [1], "only --color-*"
        assert colors("a.css", ".a { color: rgb(from #fff r g b); }") == [1]
        assert colors("a.css", "@media print {\n  .a {\n    color: red\n  }\n}") == [3]
        assert colors("a.sass", ".a\n  color: red\n  margin: 0\n.b\n  fill: #fff\n") == [2, 5]
        assert colors("a.html", '<p style="color: red; margin: 0">') == [1]
        assert colors("a.vue", "<p\n  style='background: #fff'>") == [2]
        assert colors("a.cshtml", '<p style="color: rgb(1,2,3)">') == [1]
        assert colors("a.tsx", "<div style={{ color: '#fff' }} />") == [1]
        assert colors("a.tsx", "<Box\n  sx={{\n    bgcolor: 'red',\n    '&:hover': { color: `#123` },\n  }}\n/>") == [3, 4]
        assert colors("a.tsx", '<div className="bg-[#123abc] text-primary" />') == [1]
        assert colors("a.tsx", "<div className={cn('p-1', on && 'hover:text-[rgb(1,2,3)]')} />") == [1]
        assert colors("a.ts", "const v = { primary: 'shadow-[0_0_10px_#000]' };") == [1], "a hoisted class string"
        assert colors("a.ts", "const A = styled.div`\n  color: red; /* #123 */\n`;") == [2]
        assert colors("a.tsx", "const A = styled(Button)<{ on: boolean }>`\n  // color: red;\n  fill: #fff;\n`;") == [3]
        assert colors("a.ts", "const a = css`color: #fff;`; const b = other`color: #fff;`;") == [1]

    def _s02_tailwind_palette() -> None:
        """Self-check: Tailwind default-palette utilities are flagged unless the slug is a declared token."""
        # --- Tailwind's default palette: a whole utility token, unless the slug is a declared token --------
        declared = ":root {\n  --color-primary: #000;\n  --color-blue-500: #123456;\n}\n"
        assert colors("a.tsx", '<div className="bg-blue-500 text-gray-700 border-red-600" />') == [1, 1, 1]
        assert colors("a.tsx", '<div className="bg-red-500 text-primary" />', None, declared) == [1]
        assert colors("a.tsx", '<div className="bg-blue-500 hover:text-blue-500/50" />', None, declared) == [], "a declared slug"
        assert colors("a.tsx", "<div className={cn('p-1', on && 'dark:hover:bg-zinc-900')} />") == [1]
        for token in ("!bg-red-50", "bg-red-950!", "bg-red-500/50", "md:ring-offset-sky-400", "from-rose-100", "divide-stone-200",
                      "border-t-slate-300", "placeholder-pink-600", "[&>li]:text-teal-700"):
            assert colors("a.tsx", f"<div className='{token}' />") == [1], token
        assert colors("a.html", '<p\n  class="m-1 text-amber-600">') == [2]
        assert colors("a.vue", '<p :class="{ \'bg-lime-200\': on }" />') == [1]
        assert colors("a.ts", "const v = { primary: 'bg-indigo-600 text-white' };") == [1], "a hoisted class string"
        two_lines = "const a = 'bg-red-500';\nconst b = 'text-red-500';\n"
        assert colors("a.ts", two_lines, {2}) == [2], "only the changed line"
        for clean in ("bg-primary", "text-gray", "bg-blue-555", "bg-blue-5000", "bg-primary-500", "mybg-blue-500", "size-blue-500",
                      "bg-blue-500.png", "https://x.test/bg-blue-500", "/img/text-red-500.svg", "w-96"):
            assert colors("a.tsx", f"<img className='{clean}' />") == [], clean
        assert colors("a.tsx", "<p>bg-blue-500 is what we replaced</p>") == [], "prose outside a string"
        assert colors("a.css", ".bg-blue-500 { margin: 0; }") == [], "a selector"
        assert "Replace bg-blue-500 with a design token" in color_violations("a.tsx", "<p className='hover:bg-blue-500/50' />", None)[0]["fix"]
        assert [f["rule"] for f in run_check_hook({"files": {"a.tsx": "<p className='bg-red-500' />"}, "changed": None, "tokens_css": declared})] == [RULE_COLORS]
        assert run_check_hook({"files": {"a.tsx": "<p className='bg-red-500' />"}, "changed": None, "tokens_css": None}) == [], "colors off"
        assert run_check_hook({"files": {"a.tsx": "<p className='bg-red-500' />"}, "changed": None, "tokens_css": ":root {\n}\n"}) == [], "no color tokens"

    def _s03_style_blocks_and_tokens() -> None:
        """Self-check: style blocks in component files at their real lines for both rules, and the tokens file
        exemption."""
        nonlocal tokens, two
        # --- <style> blocks: CSS at their real source lines, for both rules ------------------------------
        sfc = ("<template>\n  <div />\n</template>\n<style scoped>\n.a {\n  color: red;\n  width: 600px;\n"
               "  background: #fff;\n}\n</style>\n")
        assert colors("a.vue", sfc) == [6, 8] and widths("a.vue", sfc) == [7]
        assert colors("a.vue", sfc, {8}) == [8] and widths("a.vue", sfc, {8}) == [], "an unchanged line in the block"
        assert widths("a.vue", sfc, {7}) == [7] and colors("a.vue", sfc, {7}) == []
        for suffix in ("svelte", "html", "razor", "cshtml"):
            assert colors(f"a.{suffix}", sfc) == [6, 8] and widths(f"a.{suffix}", sfc) == [7], suffix
        assert colors("a.tsx", sfc) == [] and widths("a.tsx", sfc) == [], "only the listed suffixes"
        assert colors("a.vue", "<!-- <style>.a { color: red; }</style> -->") == [], "a commented-out block"
        assert colors("a.vue", "<style>.a { color: var(--color-a); }</style><p>color: red</p>") == [], "outside the block"
        assert colors("a.vue", "<style>.a { background: url(//x.test/a.png); color: red; }</style>") == [1], "// in a url"
        assert colors("a.vue", "<style>/* #123 */ #faded { margin: 0; }</style>") == []
        assert colors("a.razor", "<style>@* color: red; *@ .a { margin: 0; }</style>") == []
        assert colors("a.vue", '<style lang="scss">\n// color: red;\n.a { .b { fill: #fff; } }\n</style>') == [3]
        assert colors("a.vue", '<style lang="sass">\n.a\n  color: red\n</style>') == [3]
        assert colors("a.vue", "<style>.a { color: red; }</style>\n<style>\n.b { fill: #fff; }\n</style>") == [1, 3]
        assert widths("a.vue", "<style>@media (min-width: 768px) { .a { width: 700px; } }</style>") == []
        assert widths("a.cshtml", "<style>@@media (min-width: 768px) { .a { width: 700px; } }</style>") == [], "Razor's escape"
        assert widths("a.vue", "<style>.a { width: 600px; max-width: 100%; }</style>") == []
        assert widths("a.vue", '<table class="min-w-[600px]"></table><style>.w { overflow-x: auto; }</style>') == []
        assert [f["line"] for f in run_check_hook({"files": {"a.vue": sfc}, "changed": {"a.vue": [7]},
                                                   "tokens_css": "--color-a: #000;"})] == [7]

        # --- tokens.css and the changed-lines filter ----------------------------------------------------
        tokens = ":root {\n  --color-primary: #b8422e;\n}\n"
        assert colors("design/tokens.css", tokens) == []
        assert colors("public/tokens.css", tokens, None, tokens) == [], "a byte-identical copy"
        assert colors("public/tokens.css", tokens + " ", None, tokens) == [2], "only an identical one"
        two = ".a {\n  color: red;\n  color: blue;\n}\n"
        assert colors("a.css", two, {3}) == [3] and colors("a.css", two, set()) == [] and colors("a.css", two) == [2, 3]
        finding = color_violations("a.css", two, {2})[0]
        assert finding == {"path": "a.css", "line": 2, "text": "color: red;", "rule": RULE_COLORS,
                           "fix": finding["fix"]} and "red" in finding["fix"], finding

    def _s04_widths() -> None:
        """Self-check of the width rule: what is flagged and what fluid or breakpoint-guarded values are not."""
        nonlocal two
        # --- widths: flagged ----------------------------------------------------------------------------
        assert widths("a.tsx", '<div className="w-96" />') == [1], "96 * 4 = 384"
        assert widths("a.tsx", '<div className="w-80 w-full w-1/2 w-px min-w-0" />') == [], "320 is not over 320"
        assert widths("a.tsx", "<div className={cn('p-1', 'min-w-96')} />") == [1]
        assert widths("a.css", ".a { width: 37.5rem; }") == [1]
        assert widths("a.css", ".a { width: 21em; }") == [1], "336px"
        assert widths("a.css", ".a { min-width: 321px !important; }") == [1]
        assert widths("a.css", ".a { width: 320px; width: 100%; width: 20rem; }") == []
        assert widths("a.tsx", "<div style={{width: 600}} />") == [1]
        assert widths("a.tsx", "<div style={{ minWidth: '600px' }} />") == [1]
        assert widths("a.tsx", "<Box sx={{ width: 600 }} />") == [1]
        assert widths("a.tsx", "<div style={{ width: 300, height: 900 }} />") == []
        assert widths("a.html", '<p style="width: 600px">') == [1]
        assert widths("a.html", '<p [style.width.px]="600"></p><p [style.min-width.px]="500"></p>') == [1, 1]
        assert widths("a.html", '<p [style.width.px]="300"></p>') == []
        assert widths("a.ts", "const A = styled.div`\n  width: 600px;\n`;") == [2]
        assert widths("a.sass", ".a\n  width: 600px\n") == [2]
        assert widths("a.tsx", '<div className="md:w-[1000px]" />') == [1], "1000 > 768"
        assert widths("a.tsx", '<div className="w-[600px] min-w-[37.5rem]" />') == [1, 1]
        assert widths("a.tsx", '<div className="dark:hover:w-[600px]" />') == [1], "not a breakpoint"
        assert widths("a.tsx", '<div className="sm:w-[700px]" />') == [1], "700 > 640"
        assert widths("a.html", '<img src="a.png" width="800">') == [1]
        assert widths("a.tsx", "<iframe\n  title='x'\n  width={800}\n/>") == [3]
        for tag in ("svg", "video", "canvas", "table"):
            assert widths("a.html", f'<{tag} width="800px"></{tag}>') == [1], tag
        assert widths("a.html", '<img width="100%"><img width="300"><td width="800"><img data-width="800">') == []
        assert widths("a.tsx", '<Image width={800} />') == [], "a component, not <img>"
        assert widths("a.css", ".a { grid-template-columns: 200px 200px; }") == [1]
        assert widths("a.css", ".a { grid-template-columns: repeat(3, 200px); }") == [1]
        assert widths("a.css", ".a { grid-template-columns: repeat(3, minmax(200px, 1fr)); }") == [1]
        assert widths("a.css", ".a { grid-template-columns: 200px 1fr; }") == []
        assert widths("a.css", ".a { grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); }") == []
        assert widths("a.css", ".a { grid-template-columns: minmax(0, 1fr) 1fr min(100%, 900px); }") == []
        assert widths("a.tsx", '<div className="grid-cols-[200px_200px] grid-cols-3" />') == [1]
        assert widths("a.tsx", '<div className="lg:grid-cols-[200px_200px]" />') == []

        # --- widths: exempt -----------------------------------------------------------------------------
        assert widths("a.tsx", '<div className="md:w-[700px]" />') == []
        assert widths("a.tsx", '<div className="xl:min-w-[1280px] 2xl:w-[1536px] lg:w-96" />') == []
        assert widths("a.css", "@media (min-width: 768px) { .a { width: 700px; } }") == []
        assert widths("a.css", "@media screen and (min-width: 48rem) { .a { width: 700px; } }") == []
        assert widths("a.css", "@media (min-width: 768px) { .a { width: 1000px; } }") == [1]
        assert widths("a.css", "@media (max-width: 768px) { .a { width: 700px; } }") == [1]
        assert widths("a.scss", ".a { @media (min-width: 768px) { .b { width: 700px; } } width: 700px; }") == [1], "after it"
        assert widths("a.sass", "@media (min-width: 768px)\n  .a\n    width: 700px\n.b\n  width: 700px\n") == [5]
        assert widths("a.css", ".a { min-width:600px; max-width:100%; }") == [1], "max-width never excuses min-width"
        assert widths("a.css", ".a { width:600px; max-width:100%; }") == []
        assert widths("a.css", ".a { max-width: 90vw; width: 600px; }") == [], "<n>vw, either order"
        assert widths("a.css", ".a { width: 600px; max-width: 800px; }") == [1], "a fixed cap is no cap"
        assert widths("a.css", ".a { width: 600px; } .b { max-width: 100%; }") == [1], "another rule"
        assert widths("a.html", '<p style="width: 600px; max-width: 100%">') == []
        assert widths("a.tsx", "<div style={{ width: 600, maxWidth: '100%' }} />") == []
        assert widths("a.tsx", '<div className="w-[600px] max-w-full" />') == []
        assert widths("a.tsx", '<div className="min-w-[600px] max-w-full" />') == [1]
        assert widths("a.tsx", '<div className="w-[600px] md:max-w-full" />') == [1], "only at md and up"
        assert widths("a.html", '<img width="800" class="max-w-full"><img width="800" style="max-width: 100%">') == []
        assert widths("a.css", ".a { width: min(100%, 600px); min-width: clamp(200px, 50%, 600px); }") == []
        assert widths("a.tsx", '<div className="w-[min(100%,600px)] w-[clamp(1px,2px,900px)]" />') == []
        assert widths("a.css", ".a { flex-basis: 600px; }") == []
        assert widths("a.css", ".a { flex-basis: 600px; flex-shrink: 0; }") == [1]
        assert widths("a.css", ".a { flex: none; flex-basis: 600px; }") == [1]
        assert widths("a.tsx", "<div style={{ flexBasis: 600, flexShrink: 0 }} />") == [1]
        assert widths("a.tsx", '<div className="basis-[600px] shrink-0" />') == [1]
        assert widths("a.tsx", '<div className="basis-[600px]" />') == []
        table = '<div className="overflow-x-auto"><table className="min-w-[600px]"></table></div>'
        assert widths("a.tsx", table) == []
        assert widths("a.tsx", table.replace("overflow-x-auto", "overflow-hidden")) == [1]
        assert widths("a.css", ".w { overflow-x: auto; }\ntable { min-width: 600px; }") == []
        assert widths("a.css", ".w { overflow-x: scroll; }\ntable { width: 600px; }") == [2], "min-width only"
        assert widths("a.tsx", "<div style={{ overflowX: 'auto' }}><table style={{ minWidth: 600 }} /></div>") == []

        # --- never flagged ------------------------------------------------------------------------------
        assert widths("a.css", "/* width: 900px; */\n.a { height: 900px; }") == []
        assert widths("a.ts", "const u = 'https://x.test/i?tr=w-800,h-600'; const v = '/img/w-960.png';") == []
        assert widths("a.css", "h1.w-96 { margin: 0; }") == [], "a selector"
        two = ".a {\n  width: 600px;\n}\n.b {\n  width: 700px;\n}\n"
        assert widths("a.css", two, {5}) == [5] and widths("a.css", two) == [2, 5]
        assert "600px" in responsive_width_violations("a.css", two, {2})[0]["fix"]

    def _s05_changed_lines_and_crafted() -> None:
        """Self-check: changed_lines parses a -U0 diff, and crafted inputs stay fast."""
        nonlocal diff
        # --- changed_lines ------------------------------------------------------------------------------
        diff = "\n".join([
            "diff --git a/a.css b/a.css", "index 1..2 100644", "--- a/a.css", "+++ b/a.css",
            "@@ -10,0 +11,2 @@ .a {", "+  color: red;", "+++ b/decoy.css", "@@ -40 +42 @@", "-old", "+new",
            "diff --git a/gone.css b/gone.css", "deleted file mode 100644", "--- a/gone.css", "+++ /dev/null",
            "@@ -1,2 +0,0 @@", "-a", "-b",
            "diff --git a/trim.css b/trim.css", "--- a/trim.css", "+++ b/trim.css", "@@ -5,2 +4,0 @@", "-x", "-y",
            'diff --git "a/t\\tb.css" "b/t\\tb.css"', "new file mode 100644", "--- /dev/null", '+++ "b/t\\tb.css"',
            "@@ -0,0 +1 @@", "+++ b/decoy2.css", "@@ -0,0 +9 @@",
        ])
        assert changed_lines(diff) == {"a.css": {11, 12, 42}, "trim.css": set()}, changed_lines(diff)
        assert changed_lines("") == {}
        spaced = "diff --git a/my page.css b/my page.css\n--- a/my page.css\t\n+++ b/my page.css\t\n@@ -1 +1 @@\n-a\n+b\n"
        assert changed_lines(spaced) == {"my page.css": {1}}

        # --- crafted input: a run of openers stays linear, and an unterminated one reads to the end -------
        assert colors("a.css", "/* never closed\n.a { color: red; }") == [], "still a comment"
        assert colors("a.html", "<!-- never closed\n<p style='color: red'>") == []
        assert colors("a.vue", "<style>\n.a { color: red; }\n") == [2], "an unterminated block is still CSS"
        assert widths("a.html", '<img width="800"') == [1]
        assert _top_level_args("in srgb, var(--a, #fff) 5%, black") == ["in srgb", " var(--a, #fff) 5%", " black"]
        started = time.monotonic()
        for path, opener in (("a.tsx", "style={{"), ("a.tsx", "/*"), ("a.html", "<!--"), ("a.vue", "<style>"),
                             ("a.html", "<img "), ("a.css", "url("), ("a.css", "@media "), ("a.tsx", "'bg-["),
                             ("a.tsx", "'bg-blue-500:"), ("a.tsx", "'a:"),
                             ("a.css", ".a { color: color-mix(in srgb" + ("," * 1000)), ("a.css", ".a { color: rgb(1,2,3) ")):
            crafted = opener * (FILE_SKIP_BYTES // len(opener))
            color_violations(path, crafted, None)
            responsive_width_violations(path, crafted, None)
        assert time.monotonic() - started < _CRAFTED_SECONDS_MAX, time.monotonic() - started

    def _s06_hook_and_paths() -> None:
        """Self-check: run_check_hook over files, and the hook's and the scan tools' file selection."""
        # --- run_check_hook -----------------------------------------------------------------------------
        files = {"a.css": ".a {\n  color: red;\n  width: 600px;\n}\n", "b.css": ".b { width: 600px; }", "c.md": "x"}
        rules = [(f["path"], f["line"], f["rule"]) for f in run_check_hook({"files": files, "changed": None, "tokens_css": tokens})]
        assert rules == [("a.css", 2, RULE_COLORS), ("a.css", 3, RULE_WIDTHS), ("b.css", 1, RULE_WIDTHS)], rules
        no_tokens = run_check_hook({"files": files, "changed": None, "tokens_css": None})
        assert {f["rule"] for f in no_tokens} == {RULE_WIDTHS}, "no tokens.css: colors off, widths on"
        assert {f["rule"] for f in run_check_hook({"files": files, "changed": None, "tokens_css": ":root {\n}\n"})} == {RULE_WIDTHS}, (
            "a DESIGN.md with no colors leaves a literal nothing to become"
        )
        scoped = run_check_hook({"files": files, "changed": {"a.css": [3], "b.css": None}, "tokens_css": tokens})
        assert [(f["path"], f["line"]) for f in scoped] == [("a.css", 3), ("b.css", 1)], scoped
        assert run_check_hook({"files": files, "changed": {}, "tokens_css": tokens}) == [], "a file with no changed line"
        assert run_check_hook({}) == []

        # --- skipped_path, scan_tree: the hook's and the repo-scan tools' file selection ----------------------
        assert not skipped_path("src/vendor/Card.tsx") and not skipped_path("src/app/test/page.tsx")
        assert skipped_path("apps/web/node_modules/x.css") and skipped_path("tests/a.html") and skipped_path("src/a.spec.ts")
        assert skipped_path("vendor/x.js") and skipped_path("Api.Tests/View.razor") and skipped_path("e2e/login.setup.ts")

    def _s07_scan_tree_in_git() -> None:
        """Self-check: scan_tree over a real git repo (whole tree, one rule, a diff's changed lines, no
        tokens.css) and the --check-hook / --scan command lines."""
        nonlocal diff
        import shutil
        import tempfile
        if shutil.which("git"):
            def git(*args: str) -> str:
                """Runs git in the temp repo with a fixed identity and returns its stdout."""
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=root, capture_output=True,
                                      text=True, check=True).stdout

            with tempfile.TemporaryDirectory() as root:
                git("init", "-q")
                for rel, text in {"design/tokens.css": tokens, "old.css": ".o { color: red; }\n.p { width: 600px; }\n",
                                  "a.test.css": ".t { width: 600px; }\n", "notes.md": "color: red\n"}.items():
                    os.makedirs(os.path.dirname(os.path.join(root, rel)) or root, exist_ok=True)
                    with open(os.path.join(root, rel), "w", encoding="utf-8") as handle:
                        handle.write(text)
                git("add", "-A")
                git("commit", "-qm", "base")
                with open(os.path.join(root, "old.css"), "a", encoding="utf-8") as handle:
                    handle.write(".n { color: blue; }\n")
                with open(os.path.join(root, "new.css"), "w", encoding="utf-8") as handle:
                    handle.write(".w { width: 600px; }\n")
                whole = [(f["path"], f["line"], f["rule"]) for f in scan_tree(root, None, None)]
                assert whole == [("new.css", 1, RULE_WIDTHS), ("old.css", 1, RULE_COLORS), ("old.css", 3, RULE_COLORS), ("old.css", 2, RULE_WIDTHS)], whole
                assert {f["rule"] for f in scan_tree(root, None, None, RULE_WIDTHS)} == {RULE_WIDTHS}
                diff = git("diff", "-U0", "--no-color", "HEAD", "--")
                delta = sorted((f["path"], f["line"]) for f in scan_tree(root, diff, ["new.css"]))
                assert delta == [("new.css", 1), ("old.css", 3)], delta  # old.css:1 and :2 predate the change
                os.remove(os.path.join(root, "design", "tokens.css"))
                assert {f["rule"] for f in scan_tree(root, None, None)} == {RULE_WIDTHS}, "no tokens.css: colors off"
                piped = subprocess.run([sys.executable, __file__, "--check-hook"], input=json.dumps({"root": root, "diff": None}),
                                       capture_output=True, text=True, check=True).stdout
                assert len(json.loads(piped)) == 2, piped
                scanned = subprocess.run([sys.executable, __file__, "--scan", root, "--rule", RULE_WIDTHS], capture_output=True,
                                         text=True, check=True).stdout
                assert [f["path"] for f in json.loads(scanned)] == ["new.css", "old.css"], scanned

    _s01_colors()
    _s02_tailwind_palette()
    _s03_style_blocks_and_tokens()
    _s04_widths()
    _s05_changed_lines_and_crafted()
    _s06_hook_and_paths()
    _s07_scan_tree_in_git()

    print("design_static_checks self-check: all assertions passed")


if __name__ == "__main__":
    if "--check-hook" in sys.argv:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        if "root" in payload:
            result = scan_tree(payload["root"], payload.get("diff"), payload.get("untracked"))
        else:
            result = run_check_hook(payload)
        sys.stdout.write(json.dumps(result))
    elif "--scan" in sys.argv:
        args = sys.argv[sys.argv.index("--scan") + 1:]
        rule = args[args.index("--rule") + 1] if "--rule" in args else None
        sys.stdout.write(json.dumps(scan_tree(args[0], None, None, rule)))
    else:
        _demo()
