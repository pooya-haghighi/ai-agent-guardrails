"""Scan a whole directory of prompt/log files with a summary report.

Recursive and deterministic (sorted order, relative POSIX paths).
Hidden directories (``.git``, ``.venv``, …), ``__pycache__`` and
``node_modules`` are pruned, symlinks are never followed, and files
that are oversized, non-UTF-8 or unreadable are skipped with a named
reason instead of crashing the scan. File contents and secret values
are never stored in the result — only paths, levels, signal names and
PII kinds/counts.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .injection import detect_injection
from .pii import find_pii_matches, redact_pii

DEFAULT_EXTENSIONS = frozenset({
    ".txt", ".md", ".log", ".json", ".jsonl", ".csv",
    ".yaml", ".yml", ".toml", ".ini", ".cfg",
})
_PRUNED_DIRS = {"__pycache__", "node_modules"}


@dataclass
class FileScan:
    path: str  # relative to the scanned root, POSIX separators
    score: int
    level: str  # "low" | "medium" | "high"
    signals: list[str] = field(default_factory=list)
    pii_findings: list[tuple[str, int]] = field(default_factory=list)
    # (signal, line, column) / (kind, line, column), 1-based, per
    # occurrence. Locations only — matched text is never stored.
    signal_locations: list[tuple[str, int, int]] = field(
        default_factory=list)
    pii_locations: list[tuple[str, int, int]] = field(default_factory=list)


@dataclass
class DirScanResult:
    root: str
    files_scanned: int = 0
    flagged: list[FileScan] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)


def _line_column(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    column = offset - text.rfind("\n", 0, offset)
    return line, column


def _normalise_extensions(extensions) -> frozenset[str]:
    if extensions is None:
        return DEFAULT_EXTENSIONS
    normalised = set()
    for ext in extensions:
        ext = str(ext).strip().lower()
        if ext:
            normalised.add(ext if ext.startswith(".") else f".{ext}")
    return frozenset(normalised)


def scan_directory(root, *, extensions=None, max_files: int = 1000,
                   max_bytes: int = 1_000_000) -> DirScanResult:
    """Scan text files under ``root`` for injection signals and PII.

    Only flagged files (injection signals or PII findings) are listed;
    clean files are counted. Raises ``ValueError`` if ``root`` is not
    an existing directory or the limits are not positive.
    """
    root_path = Path(root)
    if not root_path.is_dir():
        raise ValueError(f"not a directory: {root}")
    if max_files < 1 or max_bytes < 1:
        raise ValueError("max_files and max_bytes must be positive")
    wanted = _normalise_extensions(extensions)
    result = DirScanResult(root=str(root_path))

    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(
            d for d in dirnames
            if not d.startswith(".") and d not in _PRUNED_DIRS
            and not os.path.islink(os.path.join(dirpath, d))
        )
        for name in sorted(filenames):
            if Path(name).suffix.lower() in wanted:
                candidates.append(Path(dirpath) / name)
    candidates.sort(key=lambda p: p.relative_to(root_path).as_posix())

    examined = 0
    for path in candidates:
        rel = path.relative_to(root_path).as_posix()
        if examined >= max_files:
            result.skipped.append((rel, "file_limit"))
            continue
        examined += 1
        if path.is_symlink():
            result.skipped.append((rel, "symlink"))
            continue
        try:
            if path.stat().st_size > max_bytes:
                result.skipped.append((rel, "oversized"))
                continue
            raw = path.read_bytes()
        except OSError:
            result.skipped.append((rel, "unreadable"))
            continue
        if len(raw) > max_bytes:
            result.skipped.append((rel, "oversized"))
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            result.skipped.append((rel, "not_utf8"))
            continue
        result.files_scanned += 1
        risk = detect_injection(text)
        findings = redact_pii(text).findings
        if risk.signals or findings:
            result.flagged.append(FileScan(
                path=rel, score=risk.score, level=risk.level,
                signals=risk.signals, pii_findings=findings,
                signal_locations=[
                    (signal, *_line_column(text, offset))
                    for signal, offset in risk.matches
                ],
                pii_locations=[
                    (kind, *_line_column(text, offset))
                    for kind, offset in find_pii_matches(text)
                ],
            ))
    return result
