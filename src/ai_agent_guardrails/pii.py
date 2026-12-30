"""Redact personal data and secrets from text before it reaches a model,
a log file, or another user.

Detection is pattern-based with checksums where they exist (credit cards
must pass the Luhn check, so order numbers are left alone). Findings
report only the kind and count — matched values are never echoed back.

Honest limit: names, addresses, and free-text identifiers need a model;
regexes do not cover them and this module does not pretend to.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class RedactionResult:
    text: str
    findings: list[tuple[str, int]] = field(default_factory=list)


_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # Order matters: specific secret shapes before generic numbers.
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")),
    (
        "api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|"
            r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    # Credit-card candidates; Luhn check applied before redacting.
    ("credit_card", re.compile(r"\b(?:\d[ -]?){12,18}\d\b")),
    # International phone: leading +, country code, 7-14 more digits.
    ("phone", re.compile(r"\+\d{1,3}(?:[ -]?\d){7,14}\b")),
]


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def find_pii_matches(text: str) -> list[tuple[str, int]]:
    """Return (kind, character offset) for every PII/secret match.

    Same patterns and order as :func:`redact_pii`; a span claimed by an
    earlier, more specific pattern is not reported again. Offsets only —
    matched values are never returned.
    """
    if not isinstance(text, str):
        raise TypeError("find_pii_matches expects a string")
    claimed: list[tuple[int, int]] = []
    matches: list[tuple[str, int]] = []
    for kind, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            if kind == "credit_card":
                digits = re.sub(r"\D", "", match.group(0))
                if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                    continue
            start, end = match.span()
            if any(start < c_end and c_start < end
                   for c_start, c_end in claimed):
                continue
            claimed.append((start, end))
            matches.append((kind, start))
    matches.sort(key=lambda item: item[1])
    return matches


def redact_pii(text: str) -> RedactionResult:
    """Replace detected PII/secrets with ``[REDACTED:<kind>]``."""
    if not isinstance(text, str):
        raise TypeError("redact_pii expects a string")
    counts: dict[str, int] = {}
    out = text
    for kind, pattern in _PATTERNS:
        def _sub(match: re.Match[str], kind: str = kind) -> str:
            if kind == "credit_card":
                digits = re.sub(r"\D", "", match.group(0))
                if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                    return match.group(0)
            counts[kind] = counts.get(kind, 0) + 1
            return f"[REDACTED:{kind}]"

        out = pattern.sub(_sub, out)
    # Preserve pattern order in findings for stable output.
    findings = [(kind, counts[kind]) for kind, _ in _PATTERNS if kind in counts]
    return RedactionResult(text=out, findings=findings)
