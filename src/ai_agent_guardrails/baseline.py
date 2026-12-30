"""Baseline of reviewed directory-scan findings for CI adoption.

``make_baseline(scan_directory(path))`` records the findings a team
has already reviewed — relative path, rule name and count only,
never file content or secret values. ``apply_baseline`` then removes
exactly those occurrences from a later scan, so CI fails only on new
or extra findings instead of failing forever on known ones.

A baseline is a review record, not a security boundary: anyone who
can edit it can hide findings, so keep it in code review like any
other config. Secret-shaped file names are redacted in the baseline,
same as in SARIF reports.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace

from .dir_scan import DirScanResult, FileScan
from .injection import _SIGNALS
from .pii import redact_pii

BASELINE_VERSION = 1
_WEIGHTS = {name: weight for name, weight, _ in _SIGNALS}


def _safe_path(path: str) -> str:
    return redact_pii(path).text


def _finding_counts(flagged: FileScan) -> Counter:
    counts: Counter = Counter()
    if flagged.signal_locations:
        for signal, _, _ in flagged.signal_locations:
            counts[f"prompt-injection/{signal}"] += 1
    else:
        for signal in flagged.signals:
            counts[f"prompt-injection/{signal}"] += 1
    for kind, count in flagged.pii_findings:
        counts[f"pii/{kind}"] += count
    return counts


def make_baseline(result: DirScanResult) -> dict:
    """Record ``result``'s flagged findings as a baseline dict."""
    entries = []
    for flagged in sorted(result.flagged, key=lambda f: f.path):
        counts = _finding_counts(flagged)
        entries.append({
            "path": _safe_path(flagged.path),
            "findings": [{"rule": rule, "count": counts[rule]}
                         for rule in sorted(counts)],
        })
    return {"version": BASELINE_VERSION, "entries": entries}


def _validate(baseline) -> dict[str, Counter]:
    if not isinstance(baseline, dict):
        raise ValueError("baseline must be a JSON object")
    if baseline.get("version") != BASELINE_VERSION:
        raise ValueError(
            f"unsupported baseline version: {baseline.get('version')!r}")
    entries = baseline.get("entries")
    if not isinstance(entries, list):
        raise ValueError("baseline entries must be a list")
    allowed: dict[str, Counter] = {}
    for entry in entries:
        if not isinstance(entry, dict) \
                or not isinstance(entry.get("path"), str) \
                or not isinstance(entry.get("findings"), list):
            raise ValueError("baseline entry must have path and findings")
        counts = allowed.setdefault(entry["path"], Counter())
        for finding in entry["findings"]:
            if not isinstance(finding, dict) \
                    or not isinstance(finding.get("rule"), str) \
                    or not isinstance(finding.get("count"), int) \
                    or isinstance(finding.get("count"), bool) \
                    or finding["count"] < 1:
                raise ValueError(
                    "baseline finding must have rule and positive count")
            counts[finding["rule"]] += finding["count"]
    return allowed


def _filter_file(flagged: FileScan, allowed: Counter) -> FileScan | None:
    remaining = Counter(allowed)

    def take(rule: str) -> bool:
        if remaining[rule] > 0:
            remaining[rule] -= 1
            return True
        return False

    signal_locations = [
        loc for loc in flagged.signal_locations
        if not take(f"prompt-injection/{loc[0]}")
    ]
    if flagged.signal_locations:
        signals = []
        for signal, _, _ in signal_locations:
            if signal not in signals:
                signals.append(signal)
    else:
        signals = [s for s in flagged.signals
                   if not take(f"prompt-injection/{s}")]

    pii_locations = [
        loc for loc in flagged.pii_locations
        if not take(f"pii/{loc[0]}")
    ]
    if flagged.pii_locations:
        pii_counts = Counter(kind for kind, _, _ in pii_locations)
        pii_findings = [(kind, pii_counts[kind])
                        for kind, _ in flagged.pii_findings
                        if pii_counts[kind] > 0]
    else:
        pii_findings = []
        for kind, count in flagged.pii_findings:
            left = count - min(count, remaining[f"pii/{kind}"])
            if left > 0:
                pii_findings.append((kind, left))

    if not signals and not pii_findings:
        return None
    score = min(100, sum(_WEIGHTS.get(s, 0) for s in signals))
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return replace(flagged, score=score, level=level, signals=signals,
                   pii_findings=pii_findings,
                   signal_locations=signal_locations,
                   pii_locations=pii_locations)


def apply_baseline(result: DirScanResult, baseline) -> DirScanResult:
    """Return ``result`` with baselined finding occurrences removed.

    Extra occurrences of a baselined rule in the same file, and any
    finding in a file the baseline does not name, stay flagged.
    Raises ``ValueError`` if ``baseline`` is not a valid baseline.
    """
    allowed = _validate(baseline)
    flagged = []
    for item in result.flagged:
        kept = _filter_file(item, allowed.get(_safe_path(item.path),
                                              Counter()))
        if kept is not None:
            flagged.append(kept)
    return replace(result, flagged=flagged)
