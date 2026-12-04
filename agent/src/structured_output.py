"""Provider-agnostic structured JSON output via schema validation and retry.

Extracted from copilot_chat_model.py -- ainvoke_structured drives structured output through
explicit JSON-schema prompting + validate-and-retry, since neither Copilot CLI nor the
JSON-schema-prompt-and-validate-and-retry pattern are provider-specific. The model parameter
is a BaseChatModel (both ClaudeChatModel and CopilotChatModel satisfy this interface), and the
invocation path (model.ainvoke) is standard across both.
"""

from __future__ import annotations

import json
import logging
import re
import textwrap
from typing import Any, TypeVar

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage, HumanMessage
from pydantic import BaseModel, ValidationError

logger = logging.getLogger(__name__)

_STRUCTURED_OUTPUT_INSTRUCTION = (
    "If completing this task requires using your tools (e.g. writing files), do that FIRST, "
    "using as many turns as you need -- only once that work is actually done, respond with ONLY "
    "a single JSON object matching this JSON Schema as your final message. "
    "No markdown code fences, no commentary before or after the JSON.\n\n"
    "JSON Schema:\n{schema}"
)

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)

# A `{` that opens a line: where a final JSON object can start after a prose lead-in.
_LINE_START_BRACE_RE = re.compile(r"^\{", re.MULTILINE)


# Only whitespace and stray closing brackets may follow the final object. Run cbeaf19f's
# ac-to-tests audit wrote one `}` too many after a complete reply -- a typo, not commentary -- and
# lost a retry turn to it; anything else after the object still rejects.
_STRAY_TAIL_RE = re.compile(r"[\s}\]]*")


def _final_object_span(raw: str) -> tuple[int, int] | None:
    """(start, end) of the JSON object that ends the reply, else None. Pure.

    Models sometimes lead their final message with a sentence ("All files are written. Final
    response below.") despite the instruction -- 3a follow-up acceptance run 68ae67ef's plan draft
    lost a whole retry turn to exactly that. A reply opening with `{` is that object; otherwise it
    is the earliest line-opening `{` that decodes to the end of the reply (the outermost one), so a
    stray `{...}` inside the prose, or commentary AFTER the JSON, never counts. After the object
    only whitespace may follow -- plus stray `}`/`]`, but only when nothing before the object
    opens a bracket: otherwise those closers belong to an enclosing array or object (a truncated
    or broken outer reply), and a nested line-opening object inside it is never the answer.
    """
    decoder = json.JSONDecoder()
    starts = [len(raw) - len(raw.lstrip())] if raw.lstrip().startswith("{") else [
        match.start() for match in _LINE_START_BRACE_RE.finditer(raw)
    ]
    for start in starts:
        try:
            _, end = decoder.raw_decode(raw, start)
        except (ValueError, RecursionError):  # RecursionError: pathologically deep nesting
            continue
        tail_re = _STRAY_TAIL_RE if not re.search(r"[{\[]", raw[:start]) else re.compile(r"\s*")
        if tail_re.fullmatch(raw, end):
            return start, end
    return None


def _parse_reply(schema: type[SchemaT], raw: str) -> SchemaT:
    """Validates a reply against `schema`; when the whole reply does not parse, retries on the reply's final
    complete JSON object, re-raising the original error when there is nothing else to try."""
    try:
        return schema.model_validate_json(raw)
    except ValidationError:
        span = _final_object_span(raw)
        if span is None or raw[span[0]:span[1]] == raw.strip():
            raise  # nothing to rescue, or the rescue is the reply the plain parse already judged
        return schema.model_validate_json(raw[span[0]:span[1]])


def _earlier_reply(schema: type[SchemaT], response: BaseMessage, raw: str) -> SchemaT | None:
    """The newest of the turn's earlier assistant texts that parses as `schema`, else None.

    Run fcc2431f's remediation draft sent its full JSON report, then background-task chatter (a
    wait loop that timed out afterwards) made one prose line the turn's final text -- and a whole
    retry turn was spent on a reply that already existed. The chat models attach the turn's
    assistant texts as `additional_kwargs["assistant_texts"]` -- only those after the turn's last
    tool call, so a reply that later work may have made stale is never a candidate; the one equal
    to the rejected final text is skipped (it already failed).
    """
    for text in reversed(response.additional_kwargs.get("assistant_texts") or []):
        candidate = _CODE_FENCE_RE.sub("", str(text)).strip()
        if candidate == raw:
            continue
        try:
            return _parse_reply(schema, candidate)
        except Exception:  # noqa: BLE001 - same breadth as the retry loop: any reject means "not this one"
            continue
    return None


SchemaT = TypeVar("SchemaT", bound=BaseModel)


def _ref_name(ref: str) -> str:
    """`"#/$defs/PresenceList"` -> `"PresenceList"`."""
    return ref.rsplit("/", 1)[-1]


def _resolve_ref(prop: dict, defs: dict) -> dict | None:
    """The definition a JSON-schema property's $ref points at, or None when it has no $ref."""
    ref = prop.get("$ref")
    return defs.get(_ref_name(ref)) if ref else None


def _first_enum_field(model_def: dict, defs: dict) -> tuple[str, list] | None:
    """One level into an ordinary object $defs entry's OWN properties: the first one that is
    itself enum-shaped (a direct Literal, or a $ref to a named Enum) -- e.g. PresenceList's
    `status`, DotnetStatus's `status`, EcosystemRoot's `status` (schemas.py). Not hardcoded to the
    name "status": whichever field is enum-shaped first wins. Deliberately not recursive beyond
    this one level -- this codebase's wrapper types are all exactly one level deep."""
    for field_name, field_prop in model_def.get("properties", {}).items():
        if "enum" in field_prop:
            return field_name, field_prop["enum"]
        ref_target = _resolve_ref(field_prop, defs)
        if ref_target and "enum" in ref_target:
            return field_name, ref_target["enum"]
    return None


def _type_label(prop: dict, defs: dict) -> str:
    """Compact type label for one schema property -- resolves `$ref`/`anyOf`/`array` one level
    deep so a reader sees e.g. `TechStack | null` or `array[ClarifyingQuestion]` instead of a bare
    "object"/"array".

    A `$ref` to an ordinary nested BaseModel (not itself a named Enum -- that case is `_enum_values`'s
    job, via its own `[allowed: ...]` suffix) additionally surfaces THAT model's own wrapper enum,
    e.g. `PresenceList — status: present|absent` -- without this, build_schema_contract's "cannot
    drift from the schema by construction" claim would be hollow for PresenceList/DotnetStatus/
    EcosystemRoot, whose entire reason for existing is exactly that one status-shaped field."""
    if "$ref" in prop:
        ref_name = _ref_name(prop["$ref"])
        target = defs.get(ref_name)
        if target is not None and "enum" not in target:
            nested = _first_enum_field(target, defs)
            if nested:
                field_name, values = nested
                return f"{ref_name} — {field_name}: {'|'.join(str(v) for v in values)}"
        return ref_name
    prop_type = prop.get("type")
    if prop_type == "array":
        item_label = _type_label(prop["items"], defs) if "items" in prop else "any"
        return f"array[{item_label}]"
    if prop_type:
        return prop_type
    if "anyOf" in prop:
        labels = [_type_label(member, defs) for member in prop["anyOf"]]
        return " | ".join(dict.fromkeys(labels))  # dedupe, preserve order
    return "any"


def _enum_values(prop: dict, defs: dict) -> list | None:
    """The allowed values for one schema property ITSELF, or None if the property isn't
    enum-shaped.

    Checked directly on the property (how Pydantic renders a `Literal[...]` field -- inline
    `"enum": [...]` with no `$ref`, confirmed against this codebase's own `auth_kind` field) and,
    one level deep, on a `$ref` target (how a named Enum type alias would render: the enum lives
    on the $defs entry itself, not the property). A `$ref` to an ordinary nested BaseModel (e.g.
    `PresenceList`) has no top-level `enum` on its own $defs entry, so it correctly yields nothing
    here -- that model's own enum-shaped sub-field (`PresenceList.status`) is a DIFFERENT case,
    surfaced by `_type_label` instead (see its docstring), not duplicated into this `[allowed: ...]`
    suffix."""
    if "enum" in prop:
        return prop["enum"]
    target = _resolve_ref(prop, defs)
    if target and "enum" in target:
        return target["enum"]
    for key in ("anyOf", "allOf"):
        for member in prop.get(key, []):
            values = _enum_values(member, defs)
            if values:
                return values
    return None


def build_schema_contract(schema_json: dict, *, example: BaseModel | None = None, rules: str | None = None) -> str:
    """Compact schema summary + optional worked example + optional gate-rule text.

    Spliced into ainvoke_structured's tail message AFTER the raw JSON Schema dump it already
    sends (augments, never replaces -- the raw dump stays the source of truth a validator can
    check against; this is just a compact, easier-to-scan walk on top of it). The field/enum
    summary is walked purely from schema_json["properties"]'s own `description`/`enum` keys, so it
    cannot drift from the schema by construction -- there is nothing here for a future schema
    change to leave stale.
    """
    defs = schema_json.get("$defs", {})
    lines = ["Field summary:"]
    for name, prop in schema_json.get("properties", {}).items():
        line = f"- {name} ({_type_label(prop, defs)})"
        description = prop.get("description")
        if description:
            line += f": {description}"
        enum_values = _enum_values(prop, defs)
        if enum_values:
            line += f" [allowed: {', '.join(str(v) for v in enum_values)}]"
        lines.append(line)

    sections = ["\n".join(lines)]
    if example is not None:
        sections.append("Worked example:\n" + example.model_dump_json(indent=2))
    if rules:
        sections.append(rules)
    return "\n\n".join(sections)


# Width of one log line's error head -- a log-readability constant, not an operator knob.
_ERROR_HEAD_CHARS = 200


def _error_head(exc: Exception) -> str:
    """A rejected response's first error, for one log line. Never the input: that is model output,
    and may carry a secret -- so a validation error gives only its location and the schema's own
    message, and anything else only its type."""
    if not isinstance(exc, ValidationError):
        return type(exc).__name__
    errors = exc.errors(include_input=False, include_url=False)
    loc = ".".join(str(part) for part in errors[0]["loc"])
    more = f" (+{len(errors) - 1} more)" if len(errors) > 1 else ""
    return textwrap.shorten(f"{loc}: {errors[0]['msg']}" if loc else errors[0]["msg"], _ERROR_HEAD_CHARS) + more


async def ainvoke_structured(
    model: BaseChatModel,
    messages: list[BaseMessage],
    schema: type[SchemaT],
    *,
    max_attempts: int = 3,
    example: BaseModel | None = None,
    rules: str | None = None,
) -> SchemaT:
    """Invoke the model and parse its response as the given Pydantic schema.

    Provider-agnostic structured-output mechanism: works with any BaseChatModel (Claude or
    Copilot). Drives structured output via explicit JSON-schema prompting plus a validate-and-
    retry loop, since neither provider's CLI has a native structured-output/tool-calling contract
    that both satisfy.

    The retry loop itself needs a live model, but the regex/formatting is pure and testable (see
    _demo below).

    `example`/`rules` (both default None -- zero behavior change for every existing call site) add
    a compact schema summary + worked example + gate-rule text (build_schema_contract) to the
    FIRST attempt's instruction message only. Token-cost note: the naive version of this feature
    would re-append that full block on every retry, since request_messages only ever grows -- with
    a real worked example (diagrams/wireframes for `plan`) and a stage with a high max_attempts,
    that's a lot of resent tokens for no benefit, since the block is already earlier in the same
    conversation the model can see. So it is built into attempt 1's message once and never
    repeated; a retry only gets a one-line pointer back to it (see below), never a re-paste.
    """
    schema_dict = schema.model_json_schema()
    instruction = _STRUCTURED_OUTPUT_INSTRUCTION.format(schema=json.dumps(schema_dict))
    if example is not None or rules:
        instruction += "\n\n" + build_schema_contract(schema_dict, example=example, rules=rules)
    request_messages = [*messages, HumanMessage(content=instruction)]

    last_error: Exception | None = None
    for attempt in range(max_attempts):
        # emit-messages=False (ag_ui_langgraph's convention, agent.py:993) keeps this raw
        # JSON-schema-constrained output out of the AG-UI text-message stream -- with the
        # CopilotSidebar now showing a real chat transcript (unlike the old top-banner-only
        # UI), an unsuppressed stream would render this structured output as if it were
        # assistant chat prose, which it was never meant to be.
        response = await model.ainvoke(request_messages, config={"metadata": {"emit-messages": False}})
        raw = _CODE_FENCE_RE.sub("", str(response.content)).strip()
        try:
            return _parse_reply(schema, raw)
        except Exception as exc:  # noqa: BLE001 - retry loop deliberately broad
            # Only when the final text holds no JSON attempt at all (chatter after the reply). A
            # final JSON that fails validation is the model's NEWEST answer (e.g. readiness=false
            # with a question, after an earlier readiness=true) -- it gets the retry, never an older
            # reply it replaced.
            earlier = None if _LINE_START_BRACE_RE.search(raw) else _earlier_reply(schema, response, raw)
            if earlier is not None:
                logger.info(
                    "%s/%s structured output taken from an earlier message of the same turn",
                    getattr(model, "stage", "?"), getattr(model, "role", "?"),
                )
                return earlier
            last_error = exc
            logger.warning(
                "%s/%s structured output attempt %d/%d rejected: %s",
                getattr(model, "stage", "?"), getattr(model, "role", "?"), attempt + 1, max_attempts, _error_head(exc),
            )
            request_messages.append(response)
            retry_content = (
                f"That response was rejected (error: {exc}).\n"
                # Not every rejection is a syntax problem. A schema may also enforce a
                # WORK rule -- e.g. ac-to-tests refuses readiness=true with no test files
                # -- and the old wording ("reply again with ONLY the corrected JSON, no
                # other text") told the model to re-answer without touching its tools,
                # which is exactly the wrong move when the rejection means the work is
                # missing. Read the error and act on what it actually says.
                "If the error is about the JSON itself (syntax, a wrong or missing "
                "field), reply again with ONLY the corrected JSON object.\n"
                "If the error says required WORK is missing, do that work first with "
                "your tools -- write the files, run the command -- and only then reply "
                "with the JSON describing what you actually did."
            )
            if example is not None:
                # A one-line pointer back to attempt 1's message, not a re-paste of the worked
                # example itself -- see this function's own docstring for why.
                retry_content += "\n\nRe-check against the worked example above for this field's exact shape."
            request_messages.append(HumanMessage(content=retry_content))
    assert last_error is not None
    raise last_error


def assert_example_matches_schema(example: BaseModel, schema: type[BaseModel]) -> None:
    """Generic, reusable self-check for one worked example: it must both validate against
    `schema` and round-trip through JSON to the exact same canonical instance.

    "Validates" alone isn't proof an example uses today's canonical shape -- a model with its own
    coercing validators (e.g. PresenceList's legacy bare-list acceptance, schemas.py) can silently
    accept a stale-shaped example and coerce it, masking staleness. Round-tripping through
    model_dump_json/model_validate_json and comparing equality is the same technique schemas.py's
    own self-check already uses for TECH_STACK_DRAFT_EXAMPLE/TECH_STACK_EXTRACT_EXAMPLE; this is
    the generic version of it, callable by later tasks (7/8/13) as they add their own per-stage
    draft_example/audit_example content -- this task wires no example content of its own.
    """
    assert isinstance(example, schema), f"{example!r} is not an instance of {schema.__name__}"
    reloaded = schema.model_validate_json(example.model_dump_json())
    assert reloaded == example, f"{example!r} did not round-trip through model_validate_json"


def _demo() -> None:
    """Self-check for regex/formatting assertions only (the retry loop itself needs a live model).

    Verifies that _CODE_FENCE_RE correctly strips markdown code fences from JSON responses.
    """
    # Bare JSON: no fences, should pass through unchanged
    AIMessage: Any
    TechStack: Any
    _Answer: Any
    _FakeModel: Any
    asyncio: Any
    capture: Any
    records: Any
    def _s01_json_with_triple_backtick_fe() -> None:
        """Cases: code fences stripped around JSON, the schema description and enum hints built for the prompt,
        and the retry loop on invalid replies."""
        nonlocal AIMessage, TechStack, _Answer, _FakeModel, asyncio, capture, records
        raw_json = '{"key": "value", "number": 42}'
        stripped = _CODE_FENCE_RE.sub("", raw_json).strip()
        assert stripped == raw_json, f"bare JSON was modified: {stripped!r}"

        # JSON with triple-backtick fences (common case)
        fenced = '```json\n{"key": "value"}\n```'
        stripped = _CODE_FENCE_RE.sub("", fenced).strip()
        assert stripped == '{"key": "value"}', f"triple-backtick fences not stripped: {stripped!r}"

        # JSON with plain backticks (no 'json' language marker)
        plain_fences = '```\n{"key": "value"}\n```'
        stripped = _CODE_FENCE_RE.sub("", plain_fences).strip()
        assert stripped == '{"key": "value"}', f"plain backticks not stripped: {stripped!r}"

        # Mixed content: fences with surrounding text (before the regex, not typical but verify idempotence)
        mixed = '```\n{"a": 1}\n```'
        stripped = _CODE_FENCE_RE.sub("", mixed).strip()
        assert stripped == '{"a": 1}', f"mixed content not handled: {stripped!r}"

        # Multiline JSON
        multiline = '```json\n{\n  "key": "value",\n  "nested": {"a": 1}\n}\n```'
        stripped = _CODE_FENCE_RE.sub("", multiline).strip()
        expected = '{\n  "key": "value",\n  "nested": {"a": 1}\n}'
        assert stripped == expected, f"multiline JSON mangled: {stripped!r}"

        # build_schema_contract: field/enum summary, covering every shape _type_label/_enum_values/
        # _first_enum_field need to tell apart -- a direct Literal (inline enum, confirmed against this
        # codebase's real `auth_kind` field), a named Enum type ($ref to a $defs entry that itself
        # carries the enum), a plain nested object with NO enum of its own (must NOT show "[allowed:"),
        # a nested object whose OWN sub-field is enum-shaped under a name OTHER than "status" (proves
        # _first_enum_field isn't hardcoded to that one field name), an Optional nested object (anyOf +
        # null), and an array of nested objects.
        from enum import Enum
        from typing import Literal as _Literal

        from pydantic import Field

        class _DemoEnum(str, Enum):
            """A named enum field for the schema-description cases."""
            A = "a"
            B = "b"

        class _DemoNested(BaseModel):
            """A nested object for the schema-description cases."""
            x: int = 0

        class _DemoWrapper(BaseModel):
            """A nested object whose enum-shaped field has an arbitrary name."""
            # Deliberately NOT named "status" -- _first_enum_field must find whichever field is
            # enum-shaped, not just one hardcoded name.
            mode: _Literal["alpha", "beta"] = "alpha"

        class _DemoSchema(BaseModel):
            """A schema mixing literals, enums, nested, optional and list fields for the description cases."""
            name: str = Field(description="a name")
            kind: _Literal["one", "two"] = Field(description="a literal kind")
            tag: _DemoEnum = Field(description="a named enum")
            nested: _DemoNested = Field(description="a nested object")
            wrapped: _DemoWrapper = Field(description="a nested object with its own enum field")
            maybe_nested: _DemoNested | None = Field(default=None, description="optional nested")
            items: list[_DemoNested] = Field(default_factory=list, description="a list")

        demo_example = _DemoSchema(
            name="n", kind="one", tag=_DemoEnum.A, nested=_DemoNested(x=1),
            wrapped=_DemoWrapper(), items=[_DemoNested(x=2)],
        )
        contract = build_schema_contract(
            _DemoSchema.model_json_schema(), example=demo_example, rules="Rule: always do X."
        )
        lines = contract.splitlines()
        assert any(line.startswith("- name (string): a name") for line in lines), contract
        assert any(
            line.startswith("- kind (string): a literal kind") and "[allowed: one, two]" in line for line in lines
        ), contract
        assert any(
            line.startswith("- tag (") and "a named enum" in line and "[allowed: a, b]" in line for line in lines
        ), contract
        assert any(
            line.startswith("- nested (") and "a nested object" in line and "[allowed:" not in line and "—" not in line
            for line in lines
        ), "a plain nested object with no enum of its own must show neither [allowed:] nor a — hint"
        def _s01_contract_labels_and_token_cost() -> None:
            """The synthetic contract's nested-wrapper, optional and list labels, worked example and rules; TechStack's real schema; no example or rules; assert_example_matches_schema both ways; the token-cost design and the one warning per rejected attempt."""
            nonlocal AIMessage, TechStack, _Answer, _FakeModel, asyncio, capture, records
            assert any(
                line.startswith("- wrapped (_DemoWrapper — mode: alpha|beta)") for line in lines
            ), "a nested object's OWN non-'status'-named enum field must surface in the type label"
            assert any(line.startswith("- maybe_nested (") and " | null" in line for line in lines), contract
            assert any(line.startswith("- items (array[") for line in lines), contract
            assert "Worked example:" in contract and '"name": "n"' in contract, contract
            assert contract.endswith("Rule: always do X."), contract

            # Same nested-wrapper-enum case, against a REAL schema from this codebase (not just the
            # synthetic one above) -- TechStack's `languages` field is a PresenceList (schemas.py), whose
            # own `status` field is the enum a model most needs to see right the first time.
            from .schemas import TechStack

            real_contract = build_schema_contract(TechStack.model_json_schema())
            assert (
                "- languages (PresenceList — status: present|absent): Programming languages found evidence for."
                in real_contract
            ), real_contract

            # No example/rules given -> build_schema_contract renders no worked example/rules section
            # (still just the field summary) -- exercised directly since ainvoke_structured only calls it
            # at all when at least one of example/rules is truthy.
            bare_contract = build_schema_contract(_DemoSchema.model_json_schema())
            assert "Worked example:" not in bare_contract and "Rule: always do X." not in bare_contract

            # assert_example_matches_schema: proves the CHECKING LOGIC itself, both ways --
            # a genuine Task 2 example passes (reusing what schemas.py's own self-check already trusts,
            # not duplicating its field-specific assertions), and a mismatched type is actually rejected
            # rather than silently accepted.
            from .schemas import TECH_STACK_DRAFT_EXAMPLE, TechStackDraftResponse

            assert_example_matches_schema(TECH_STACK_DRAFT_EXAMPLE, TechStackDraftResponse)
            rejected = False
            wrong_type_example = _DemoSchema(
                kind="one", tag=_DemoEnum.A, nested=_DemoNested(), wrapped=_DemoWrapper(), name="n"
            )
            try:
                assert_example_matches_schema(wrong_type_example, TechStackDraftResponse)  # type: ignore[arg-type]
            except AssertionError:
                rejected = True
            assert rejected, "assert_example_matches_schema must reject an example of the wrong type"

            # Token-cost design (the trickiest part of Task 6): the full contract block must be sent on
            # attempt 1 only. A naive version would re-append build_schema_contract's full text into every
            # retry message too -- this drives ainvoke_structured's real retry loop against a fake model
            # (attempt 1 rejected, attempt 2 accepted) and inspects exactly what was sent each time.
            import asyncio

            from langchain_core.messages import AIMessage

            class _FakeModel:
                """Stand-in chat model that answers each call with the next canned reply and records the messages it
            got."""
                def __init__(self, replies: list[str | AIMessage]) -> None:
                    """Queues the replies and starts an empty call log."""
                    self._replies = list(replies)
                    self.calls: list[list[BaseMessage]] = []

                async def ainvoke(self, messages: list[BaseMessage], config: dict | None = None) -> AIMessage:  # noqa: ARG002
                    """Records the messages and returns the next reply as an AIMessage."""
                    self.calls.append(list(messages))
                    reply = self._replies.pop(0)
                    return reply if isinstance(reply, AIMessage) else AIMessage(content=reply)

            class _Answer(BaseModel):
                """The minimal schema the retry cases parse into."""
                value: int

            fake_model = _FakeModel(replies=["not json", '{"value": 1}'])
            result = asyncio.run(
                ainvoke_structured(
                    fake_model,  # type: ignore[arg-type]
                    [],
                    _Answer,
                    max_attempts=3,
                    example=_Answer(value=42),
                    rules="Rule: be terse.",
                )
            )
            assert result.value == 1
            assert len(fake_model.calls) == 2, "should succeed on the 2nd attempt, not exhaust all 3"

            first_call_text = "\n".join(str(m.content) for m in fake_model.calls[0])
            assert first_call_text.count("Field summary:") == 1, "attempt 1 must carry the full contract block"
            assert first_call_text.count("Worked example:") == 1

            second_call_text = "\n".join(str(m.content) for m in fake_model.calls[1])
            # The full block is still present in the CONVERSATION HISTORY (it was never removed), but it
            # must appear exactly once -- the retry must not have appended a second copy alongside it.
            assert second_call_text.count("Field summary:") == 1, "retry re-sent the full contract block -- token-cost bug"
            assert second_call_text.count("Worked example:") == 1, "retry re-sent the worked example -- token-cost bug"
            assert "Re-check against the worked example above" in second_call_text

            # One rejected attempt logs exactly one WARNING -- stage/role and n/m, for counting retries
            # (3a follow-up T5) -- and never the rejected response itself: it is model output.
            records = []
            capture = logging.Handler()
            capture.emit = records.append  # type: ignore[method-assign]
            logger.addHandler(capture)
            try:
                logged_model = _FakeModel(replies=["not json sk-PLANTED-SECRET", '{"value": 1}'])
                logged_model.stage, logged_model.role = "ac-to-tests", "draft"  # type: ignore[attr-defined]
                asyncio.run(ainvoke_structured(logged_model, [], _Answer, max_attempts=3))  # type: ignore[arg-type]
            finally:
                logger.removeHandler(capture)
        return _s01_contract_labels_and_token_cost()
    _s01_json_with_triple_backtick_fe()
    def _s02_run_fcc2431f_the_json_reply() -> None:
        """Cases: an attempt's rejection is logged without its content, and a JSON reply that came earlier in
        the turn than trailing chatter is still found."""
        warned = [r.getMessage() for r in records if r.levelno == logging.WARNING]
        assert len(warned) == 1, warned
        assert warned[0].startswith("ac-to-tests/draft structured output attempt 1/3 rejected: Invalid JSON"), warned
        assert "PLANTED" not in warned[0], warned
        assert _error_head(RuntimeError("PLANTED")) == "RuntimeError"

        # Run fcc2431f: the JSON reply came earlier in the turn and background-task chatter became the
        # final text. The newest earlier text that validates is the answer: attempt 1, no WARNING, one
        # INFO. With no valid earlier text the retry still happens with the ORIGINAL error; a valid
        # final text always wins over earlier ones.
        chatter = "The background wait loop hit its time limit. The report I sent stands."

        def _turn(content: str, *texts: str) -> AIMessage:
            """An AIMessage whose turn also carried the given assistant texts."""
            return AIMessage(content=content, additional_kwargs={"assistant_texts": list(texts)})

        def _logged(replies: list[str | AIMessage]) -> tuple[_Answer, _FakeModel, list[logging.LogRecord]]:
            """Runs structured output over the replies with logging captured at INFO; returns the answer, the
            fake model and the records."""
            records.clear()
            prior_level = logger.level
            logger.addHandler(capture)
            logger.setLevel(logging.INFO)  # production runs at INFO (main.py, run_headless.py)
            try:
                fake = _FakeModel(replies=replies)
                fake.stage, fake.role = "remediation", "draft"  # type: ignore[attr-defined]
                return asyncio.run(ainvoke_structured(fake, [], _Answer, max_attempts=3)), fake, list(records)  # type: ignore[arg-type]
            finally:
                logger.removeHandler(capture)
                logger.setLevel(prior_level)

        answer, fake, logged = _logged([_turn(chatter, "Reading files.", '```json\n{"value": 1}\n```', '{"value": 5}', chatter)])
        assert answer.value == 5 and len(fake.calls) == 1, "the newest valid earlier text, on attempt 1"
        assert [r.levelno for r in logged] == [logging.INFO], [r.getMessage() for r in logged]
        assert logged[0].getMessage() == "remediation/draft structured output taken from an earlier message of the same turn"
        assert _logged([_turn(chatter, '```json\n{"value": 1}\n```', chatter)])[0].value == 1, "a fenced earlier text"

        answer, fake, logged = _logged([_turn(chatter, '{"value": "x"}', "Done.", chatter), '{"value": 2}'])
        assert answer.value == 2 and len(fake.calls) == 2, "no valid earlier text -> today's retry"
        assert [r.levelno for r in logged] == [logging.WARNING], [r.getMessage() for r in logged]
        assert logged[0].getMessage().endswith("rejected: Invalid JSON: expected value at line 1 column 1"), "the ORIGINAL error"

        answer, fake, logged = _logged([_turn('{"value": 3}', '{"value": 99}', '{"value": 3}')])
        assert answer.value == 3 and not logged, "a valid final text never yields to an earlier one"
        assert _logged(["not json", '{"value": 4}'])[0].value == 4, "a message with no assistant_texts still retries"
        def _s02_failed_final_and_prose_leads() -> None:
            """A final JSON attempt that fails validation retries; a prose lead-in is accepted, a stray closer only when nothing before the object opens a bracket, no prose lead is never rescued, a deep reply is skipped, and the real retry-exhaustion path."""
            nonlocal answer, fake, logged
            # A final JSON attempt that fails validation is the NEWEST answer: it retries, never yielding
            # to an older reply it replaced (final review I1: a withdrawn readiness=true must not win).
            newest_bad = '{"value": "not an int"}'
            answer, fake, logged = _logged([_turn(newest_bad, '{"value": 6}', newest_bad), '{"value": 7}'])
            assert answer.value == 7 and len(fake.calls) == 2, "a failed final JSON retries; the older reply never wins"

            # A prose lead-in before the final JSON object is accepted on attempt 1 (run 68ae67ef's plan
            # draft spent a retry on exactly this); prose AFTER the JSON, or no object at all, still rejects.
            prose_led = _FakeModel(replies=['All files are written. Final response below.\n\n{"value": 7}\n'])
            assert asyncio.run(ainvoke_structured(prose_led, [], _Answer, max_attempts=1)).value == 7  # type: ignore[arg-type]
            assert len(prose_led.calls) == 1
            assert _final_object_span('I saw {"value": 1} once.\n{"value": 2}') == (len('I saw {"value": 1} once.\n'), 37)
            assert _parse_reply(_Answer, 'Note:\n{"other": 1}\n{"value": 3}').value == 3  # earlier line-start object ends early
            assert _final_object_span('{"value": 1}\nand some trailing commentary') is None
            assert _final_object_span('Done.\n{"value": 1} trailing') is None
            # A stray closing bracket after a complete final object is a typo, not commentary (run
            # cbeaf19f): forgiven with or without a prose lead; any other trailing text still rejects.
            assert _parse_reply(_Answer, 'Audit done.\n\n{"value": 8}}').value == 8
            assert _parse_reply(_Answer, '{"value": 9}}\n]').value == 9
            # ...but only when nothing before the object opens a bracket: there the closers are an
            # enclosing reply's, and the nested line-opening object inside it is not the answer.
            for bad in (
                '{"value": 9}x', '{"value": 9}\n{"value": 10}', 'Done.\n{"value": 1} trailing',
                'Done.\n{"items": [\n{"value": 1}\n]', 'Done.\n{"note": "a "b" c", "items": [\n{"value": 2}\n]}',
                '[\n{"value": 1},\n{"value": 2}\n]',
            ):
                try:
                    _parse_reply(_Answer, bad)
                    raise AssertionError(f"must still reject: {bad!r}")
                except ValidationError:
                    pass
            # No prose lead: never rescued. A second object after the first is not the answer, and a
            # truncated object keeps its real error rather than yielding a nested line-opening object.
            assert _final_object_span('{"value": 5}\n{"note": "fyi"}') is None
            assert _final_object_span('  {"items": [\n{"value": 1}\n') is None
            try:
                _parse_reply(_Answer, '{"items": [\n{"value": 1}\n')
                raise AssertionError("a truncated object must not be rescued by its nested line-start object")
            except ValidationError as exc:
                assert "EOF while parsing" in str(exc), exc
            # A pathologically deep prose-led reply is skipped by the scan, never a crash.
            assert _final_object_span('Done.\n{"a": ' + "[" * 100_000) is None
            try:
                _parse_reply(_Answer, 'Done.\n{"value": "not an int"}')
                raise AssertionError("a prose-led object that fails the schema must still reject")
            except ValidationError as exc:
                assert "value" in str(exc), exc

            # Task 14 item 3(c): the REAL retry-exhaustion failure path, against the real TechStack schema
            # -- a model that NEVER produces valid JSON must genuinely burn every attempt and raise the
            # last real ValidationError, not the degenerate max_attempts=0 case (which skips the loop body
            # entirely and hits this function's own `assert last_error is not None` guard, raising a bare
            # AssertionError instead of ever exercising a real parse failure). This is the failure shape
            # preflight_nodes._extract_tech_stack's caller (resolve_tech_stack_submission) actually catches
            # in production when extraction never converges.
            always_malformed = _FakeModel(replies=["not json at all"] * 3)
            raised: Exception | None = None
            try:
                asyncio.run(ainvoke_structured(always_malformed, [], TechStack, max_attempts=3))  # type: ignore[arg-type]
            except Exception as exc:  # noqa: BLE001 -- capturing whatever the loop actually raised
                raised = exc
            assert raised is not None, "expected the exhausted retry loop to raise"
            assert not isinstance(raised, AssertionError), (
                f"got the degenerate max_attempts=0-shaped AssertionError, not a real parse failure: {raised!r}"
            )
            assert len(always_malformed.calls) == 3, "must burn every attempt, not short-circuit"

            print("structured_output self-check: all assertions passed")
        return _s02_failed_final_and_prose_leads()
    _s02_run_fcc2431f_the_json_reply()


if __name__ == "__main__":
    # Re-dispatch through the PACKAGE name on purpose (same pattern as all other modules).
    from src.structured_output import _demo as _packaged_demo

    _packaged_demo()
