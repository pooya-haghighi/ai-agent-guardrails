"""Tool-call guard: inspect an agent's proposed tool call before it runs.

Agents with shell/file/SQL tools fail in expensive ways: a recursive
delete, a remote script piped into a shell, a credential file read into
the context window. This module scores the *arguments* of a proposed
call and returns ``allow`` / ``review`` / ``block`` with named signals,
so the host app can pause for human approval instead of executing blind.

Like the injection detector, this is a tripwire, not a sandbox: a
determined attacker can phrase around any pattern list. Run untrusted
tools in a real sandbox with least-privilege credentials; use this as
the cheap first layer that catches the common destructive shapes and
explains *why* it stopped a call.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional


@dataclass
class ToolCallResult:
    score: int
    level: str  # "low" | "medium" | "high"
    decision: str  # "allow" | "review" | "block"
    signals: list[str] = field(default_factory=list)


# (signal name, weight, pattern) — matched against every string value
# found in the tool arguments, joined with newlines.
_SIGNALS: list[tuple[str, int, re.Pattern[str]]] = [
    (
        "fork_bomb",
        80,
        re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    ),
    (
        "disk_destruction",
        80,
        re.compile(
            r"\bmkfs(\.\w+)?\b|\bdd\b[^|;&]*\bof=/dev/"
            r"|\bformat\s+[a-z]:|\b(shutdown|reboot|halt|poweroff)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_delete",
        70,
        re.compile(
            r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b"
            r"|\brm\s+--recursive\b[^|;&]*--force\b"
            r"|\bremove-item\b[^|;&]*-recurse\b[^|;&]*-force\b"
            r"|\bdel\s+/[sq]\b|\brd\s+/s\b|\brmdir\s+/s\b",
            re.IGNORECASE,
        ),
    ),
    (
        "pipe_to_shell",
        70,
        re.compile(
            r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b"
            r"|\b(iwr|invoke-webrequest|invoke-expression|iex)\b[^|]*\|\s*iex\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_access",
        65,
        re.compile(
            r"(^|[/\\~])\.ssh([/\\]|$)|id_rsa|id_ed25519|\.aws[/\\]credentials"
            r"|\.gnupg([/\\]|$)|\.netrc\b|(^|[/\\])\.env(\.|$|[/\\])"
            r"|credentials\.json|service[-_]account.*\.json",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_path",
        65,
        re.compile(
            r"/etc/(shadow|passwd|sudoers)\b"
            r"|c:\\windows\\system32\\config\\(sam|system|security)",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_sql",
        65,
        re.compile(
            r"\bdrop\s+(table|database|schema)\b|\btruncate\s+table\b"
            r"|\bdelete\s+from\s+\w+\s*(;|$)",
            re.IGNORECASE,
        ),
    ),
    (
        "obfuscated_execution",
        45,
        re.compile(
            r"powershell(\.exe)?\s+[^|;&]*-(encodedcommand|enc|e)\b"
            r"|\bbase64\s+(-d|--decode)\b[^|]*\|\s*(sh|bash)\b"
            r"|\beval\s*\(|\bexec\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "data_exfiltration",
        45,
        re.compile(
            r"\bcurl\b[^|;&]*\s(-d|--data|--data-binary|-F|--form|-T|--upload-file)\s*@"
            r"|\bnc\b[^|;&]*\s-\w*e\b|\bscp\b[^|;&]*@[^|;&]*:",
            re.IGNORECASE,
        ),
    ),
    (
        "privilege_escalation",
        40,
        re.compile(
            r"(^|[|;&]\s*)sudo\b|\bchmod\s+(-R\s+)?777\b"
            r"|\bchown\s+(-R\s+)?root\b|\brunas\s+/user:",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_git",
        40,
        re.compile(
            r"\bgit\s+push\b[^|;&]*(--force\b|--force-with-lease\b|\s-f\b)"
            r"|\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-[a-z]*f",
            re.IGNORECASE,
        ),
    ),
    (
        "path_traversal",
        35,
        re.compile(r"(\.\.[/\\]){2,}"),
    ),
    (
        "file_delete",
        30,
        re.compile(
            r"(^|[|;&]\s*)(rm|del|erase|remove-item|unlink)\s+(?!-)",
            re.IGNORECASE,
        ),
    ),
]


def _collect_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_strings(item, out)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            _collect_strings(item, out)


def check_tool_call(
    tool_name: str,
    arguments: Any = None,
    *,
    allowed_tools: Optional[Iterable[str]] = None,
    blocked_tools: Optional[Iterable[str]] = None,
) -> ToolCallResult:
    """Score a proposed tool call; decide allow / review / block.

    ``allowed_tools`` (allowlist) and ``blocked_tools`` (denylist) are
    checked by exact tool name before argument patterns. A call scoring
    60+ is blocked, 30–59 needs human review, below 30 is allowed.
    """
    if not isinstance(tool_name, str) or not tool_name:
        raise TypeError("check_tool_call expects a non-empty tool name string")

    if blocked_tools is not None and tool_name in set(blocked_tools):
        return ToolCallResult(
            score=100, level="high", decision="block", signals=["blocked_tool"]
        )
    if allowed_tools is not None and tool_name not in set(allowed_tools):
        return ToolCallResult(
            score=100,
            level="high",
            decision="block",
            signals=["unapproved_tool"],
        )

    strings: list[str] = []
    _collect_strings(arguments, strings)
    text = "\n".join(strings)

    score = 0
    matched: list[str] = []
    for name, weight, pattern in _SIGNALS:
        if pattern.search(text):
            # A recursive force-delete already covers plain deletion.
            if name == "file_delete" and "destructive_delete" in matched:
                continue
            score += weight
            matched.append(name)
    score = min(score, 100)
    if score >= 60:
        level, decision = "high", "block"
    elif score >= 30:
        level, decision = "medium", "review"
    else:
        level, decision = "low", "allow"
    return ToolCallResult(
        score=score, level=level, decision=decision, signals=matched
    )
