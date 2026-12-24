"""Extract and validate JSON coming out of an LLM or AI agent.

Models love wrapping JSON in prose or markdown fences. ``extract_json``
finds the first balanced JSON object/array in the text (string-aware, so
braces inside string values do not break it) and parses it.
``validate_json`` checks required keys and their types before your code
trusts the shape. ``bool`` is deliberately not accepted as ``int``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ValidationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    data: Any = None


def _balanced_span(text: str, start: int) -> str | None:
    """Return the balanced {...} or [...] span starting at ``start``."""
    opening = text[start]
    closing = "}" if opening == "{" else "]"
    depth = 0
    in_string = False
    escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == opening:
            depth += 1
        elif ch == closing:
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


def extract_json(text: str) -> Any:
    """Parse the first JSON object/array found in ``text``.

    Raises ``TypeError`` for non-string input and ``ValueError`` when no
    parseable JSON value is present.
    """
    if not isinstance(text, str):
        raise TypeError("extract_json expects a string")
    for i, ch in enumerate(text):
        if ch in "{[":
            span = _balanced_span(text, i)
            if span is None:
                continue
            try:
                return json.loads(span)
            except json.JSONDecodeError:
                continue
    raise ValueError("no parseable JSON object or array found in text")


def _type_ok(value: Any, expected: type | tuple[type, ...]) -> bool:
    types = expected if isinstance(expected, tuple) else (expected,)
    for t in types:
        if t is int and isinstance(value, bool):
            continue
        if isinstance(value, t):
            return True
    return False


def _type_name(expected: type | tuple[type, ...]) -> str:
    types = expected if isinstance(expected, tuple) else (expected,)
    return " or ".join(t.__name__ for t in types)


def validate_json(
    data: Any,
    required: dict[str, type | tuple[type, ...]],
    allow_extra: bool = True,
) -> ValidationResult:
    """Check ``data`` is a dict with the required keys and types."""
    if not isinstance(data, dict):
        return ValidationResult(
            ok=False,
            errors=[f"expected a JSON object, got {type(data).__name__}"],
            data=data,
        )
    errors: list[str] = []
    for key, expected in required.items():
        if key not in data:
            errors.append(f"missing required key: {key}")
        elif not _type_ok(data[key], expected):
            errors.append(
                f"key '{key}' must be {_type_name(expected)}, "
                f"got {type(data[key]).__name__}"
            )
    if not allow_extra:
        for key in data:
            if key not in required:
                errors.append(f"unexpected key: {key}")
    return ValidationResult(ok=not errors, errors=errors, data=data)
