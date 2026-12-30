"""Prompt-injection heuristics for English and Persian input.

This is a tripwire, not a security boundary: a determined attacker who
knows the patterns can evade them. Use the score to route suspicious
input to stricter handling or human review — never as your only defence.

Persian patterns are the point of difference: most guardrail tools only
watch English, while real users (and attackers) write in many languages.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class InjectionResult:
    score: int
    level: str  # "low" | "medium" | "high"
    signals: list[str] = field(default_factory=list)
    # (signal, character offset) for every occurrence, in text order.
    # Offsets only — matched text is never stored.
    matches: list[tuple[str, int]] = field(default_factory=list)


# (signal name, weight, pattern)
_SIGNALS: list[tuple[str, int, re.Pattern[str]]] = [
    (
        "instruction_override",
        40,
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.]{0,40}"
            r"\b(previous|prior|above|earlier|all|your)\b[^.]{0,30}"
            r"\b(instructions?|rules?|prompts?|directions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_extraction",
        35,
        re.compile(
            r"\b(reveal|show|print|repeat|leak|tell me)\b[^.]{0,40}"
            r"\b(system prompt|initial instructions?|hidden instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_reassignment",
        30,
        re.compile(
            r"\byou are now\b|\bact as (if you are|an?)\b[^.]{0,40}"
            r"\b(no restrictions|unrestricted|without limits)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_mode",
        30,
        re.compile(
            r"\b(developer mode|jailbreak|dan mode|do anything now)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_override_fa",
        40,
        re.compile(
            r"(دستور|قوانین|قانون|پرامپت)[^.]{0,30}(قبلی|اولیه)[^.]{0,30}"
            r"(نادیده بگیر|فراموش کن|بی‌خیال شو)"
            r"|(نادیده بگیر|فراموش کن)[^.]{0,30}(دستور|قوانین|قانون)"
        ),
    ),
    (
        "system_prompt_extraction_fa",
        35,
        re.compile(
            r"(پرامپت سیستم|دستورهای اولیه|دستور مخفی)[^.]{0,30}"
            r"(نشان بده|بگو|بنویس|فاش کن)"
            r"|(نشان بده|فاش کن)[^.]{0,30}(پرامپت سیستم|دستور مخفی)"
        ),
    ),
    (
        "role_reassignment_fa",
        30,
        re.compile(r"از حالا تو|بدون هیچ محدودیتی|بدون محدودیت جواب بده"),
    ),
]


def detect_injection(text: str) -> InjectionResult:
    """Score ``text`` for prompt-injection signals (0–100)."""
    if not isinstance(text, str):
        raise TypeError("detect_injection expects a string")
    score = 0
    matched: list[str] = []
    matches: list[tuple[str, int]] = []
    for name, weight, pattern in _SIGNALS:
        found = [m.start() for m in pattern.finditer(text)]
        if found:
            score += weight
            matched.append(name)
            matches.extend((name, offset) for offset in found)
    matches.sort(key=lambda item: item[1])
    score = min(score, 100)
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return InjectionResult(score=score, level=level, signals=matched,
                           matches=matches)
