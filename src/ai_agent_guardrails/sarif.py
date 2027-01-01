"""Experimental SARIF 2.1.0 output for directory scans.

``to_sarif(scan_directory(path))`` turns the flagged files into a SARIF
log that CI can upload with ``github/codeql-action/upload-sarif`` or
open in any SARIF viewer. One rule per distinct injection signal
(``prompt-injection/<signal>``) and PII kind (``pii/<kind>``); one
result per occurrence, at its real line and column.

Secret/PII values are never included — messages name only the signal
or kind, the count, the score and the relative path, and no snippet
or line hash is emitted (a hash of a line holding a secret would
still leak information about it). A secret-shaped file name is
redacted in the artifact URI. This output has not yet been verified
in a real GitHub Security tab; treat the GitHub integration as
experimental until that upload test is done.
"""

from __future__ import annotations

import hashlib
from urllib.parse import quote

from .pii import redact_pii

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_INFORMATION_URI = "https://github.com/pooya-haghighi/ai-agent-guardrails"
_LEVELS = {"high": "error", "medium": "warning", "low": "note"}
_SECRET_KINDS = {"api_key", "jwt"}
# GitHub code scanning reads security-severity (0.0-10.0) and precision
# from rule properties; keep them honest for a heuristic tripwire.
_SEVERITY = {"error": "7.0", "warning": "4.0", "note": "2.0"}


def _safe_uri(path: str) -> str:
    """Percent-encode a relative path for use as a SARIF artifact URI.

    A secret/PII-shaped file name is redacted first so the report
    never echoes it; spaces and non-ASCII (e.g. Persian) names are
    percent-encoded per segment.
    """
    redacted = redact_pii(path).text
    return "/".join(quote(segment, safe="")
                    for segment in redacted.split("/"))


def _fingerprint(rule_id: str, path: str, occurrence: int) -> str:
    # Occurrence index (not line number) keeps the fingerprint stable
    # when lines are inserted above a finding, while distinct
    # occurrences of the same rule in one file stay distinct. The
    # digest covers only rule, the REDACTED path and index — never
    # file content and never a secret-shaped file name, so the hash
    # cannot be used to guess one.
    digest = hashlib.sha256(
        f"{rule_id}\n{redact_pii(path).text}\n{occurrence}"
        .encode("utf-8"))
    return digest.hexdigest()[:32]


def _result(rule_id, level, message, path, line, column, occurrence,
            properties):
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _safe_uri(path)},
                "region": {"startLine": line, "startColumn": column},
            },
        }],
        "partialFingerprints": {
            "aiAgentGuardrails/v2": _fingerprint(rule_id, path,
                                                 occurrence),
        },
        "properties": properties,
    }


MAX_RESULTS = 10_000


def to_sarif(result, *, tool_version: str | None = None,
             max_results: int = MAX_RESULTS) -> dict:
    """Convert a ``DirScanResult`` into a SARIF 2.1.0 log (a dict).

    The run is labelled with its own completeness: ``complete`` is
    false when files were skipped (oversized, unreadable, symlink,
    file limit, …) or results were capped, and
    ``invocations[0].executionSuccessful`` mirrors it. A partial
    report must never be uploaded as if it were a full scan —
    uploading one would close code-scanning alerts for files that
    were not actually scanned.
    """
    rules: dict[str, dict] = {}
    results: list[dict] = []
    occurrences: dict[tuple[str, str], int] = {}

    def next_occurrence(rule_id: str, path: str) -> int:
        key = (rule_id, path)
        occurrences[key] = occurrences.get(key, 0) + 1
        return occurrences[key]

    def add_rule(rule_id, short, full, help_text, level, tags):
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("/", "_").replace("-", "_"),
                "shortDescription": {"text": short},
                "fullDescription": {"text": full},
                "help": {"text": help_text},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "security-severity": _SEVERITY[level],
                    "precision": "medium",
                    "tags": ["security", *tags],
                },
            }

    def signal_result(flagged, signal, line, column):
        level = _LEVELS.get(flagged.level, "warning")
        rule_id = f"prompt-injection/{signal}"
        add_rule(
            rule_id,
            f"Prompt-injection signal: {signal}",
            "Heuristic prompt-injection signal (English/Persian) "
            "matched in this file. A tripwire, not proof of an "
            "attack — review before trusting the content.",
            "Review the flagged line. If the content is untrusted, "
            "do not pass it to a model as instructions; treat it "
            "as data, or remove the instruction-like text.",
            level, ["prompt-injection"],
        )
        results.append(_result(
            rule_id, level,
            f"Prompt-injection signal '{signal}' "
            f"(score {flagged.score}, level {flagged.level}).",
            flagged.path, line, column,
            next_occurrence(rule_id, flagged.path),
            {"score": flagged.score, "level": flagged.level},
        ))

    def pii_result(flagged, kind, count, line, column):
        level = "error" if kind in _SECRET_KINDS else "warning"
        rule_id = f"pii/{kind}"
        add_rule(
            rule_id,
            f"Possible {kind} in text",
            "Pattern-matched personal data or secret shape. The "
            "value itself is never included in this report.",
            "Remove the value from the file. If it is a real "
            "secret, rotate it — deleting the line does not "
            "un-expose it. Use redact_pii() before logging or "
            "sending text to a model.",
            level,
            ["pii", "secret"] if kind in _SECRET_KINDS else ["pii"],
        )
        results.append(_result(
            rule_id, level,
            f"Possible {kind} found ({count} occurrence(s) in file); "
            "value not included.",
            flagged.path, line, column,
            next_occurrence(rule_id, flagged.path),
            {"kind": kind, "count": count},
        ))

    for flagged in result.flagged:
        signal_locations = getattr(flagged, "signal_locations", [])
        located = {signal for signal, _, _ in signal_locations}
        for signal, line, column in signal_locations:
            signal_result(flagged, signal, line, column)
        # Fallback for results built without locations (older callers).
        for signal in flagged.signals:
            if signal not in located:
                signal_result(flagged, signal, 1, 1)

        counts = dict(flagged.pii_findings)
        pii_locations = getattr(flagged, "pii_locations", [])
        located_kinds = {kind for kind, _, _ in pii_locations}
        for kind, line, column in pii_locations:
            pii_result(flagged, kind, counts.get(kind, 1), line, column)
        for kind, count in flagged.pii_findings:
            if kind not in located_kinds:
                pii_result(flagged, kind, count, 1, 1)

    total_results = len(results)
    truncated = total_results > max_results
    if truncated:
        results = results[:max_results]
    skipped_reasons: dict[str, int] = {}
    for _path, reason in getattr(result, "skipped", []):
        skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1
    complete = not skipped_reasons and not truncated

    driver: dict = {
        "name": "ai-agent-guardrails",
        "informationUri": _INFORMATION_URI,
        "rules": [rules[rule_id] for rule_id in sorted(rules)],
    }
    if tool_version:
        driver["version"] = tool_version
    return {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": driver},
            "invocations": [{"executionSuccessful": complete}],
            "results": results,
            "properties": {
                "complete": complete,
                "filesScanned": getattr(result, "files_scanned", 0),
                "filesSkipped": len(getattr(result, "skipped", [])),
                "skippedReasons": skipped_reasons,
                "resultsTruncated": truncated,
                "totalResults": total_results,
            },
        }],
    }
