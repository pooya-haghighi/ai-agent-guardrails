"""Command-line scanner: run the guards from scripts and CI.

    python -m ai_agent_guardrails scan "text to check"
    python -m ai_agent_guardrails scan --file prompt.txt --json
    echo "text" | python -m ai_agent_guardrails scan
    python -m ai_agent_guardrails scan-dir ./prompts --json
    python -m ai_agent_guardrails scan-dir ./prompts --sarif > report.sarif
    python -m ai_agent_guardrails redact "mail sara@example.com"
    python -m ai_agent_guardrails tool-call --tool shell \
        --args '{"command": "ls -la"}'

Exit codes: 0 = clean / allow, 1 = findings at or above the threshold
(or a review/block tool-call decision), 2 = usage or input error.

Reports never echo secrets: ``scan`` prints only the redacted text and
``tool-call`` never prints the arguments.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import TextIO

from . import __version__
from .baseline import apply_baseline, make_baseline
from .dir_scan import scan_directory
from .injection import detect_injection
from .pii import redact_pii
from .sarif import to_sarif
from .tool_guard import check_tool_call

MAX_INPUT_BYTES = 1_000_000
_LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2}


class _InputError(Exception):
    """User-facing input problem; reported without a traceback."""


def _read_input(text_parts: list[str], file_path: str | None,
                stdin: TextIO) -> str:
    if file_path:
        try:
            with open(file_path, "rb") as fh:
                raw = fh.read(MAX_INPUT_BYTES + 1)
        except OSError as exc:
            raise _InputError(f"cannot read file: {exc.strerror or exc}")
        if len(raw) > MAX_INPUT_BYTES:
            raise _InputError(
                f"file too large (limit {MAX_INPUT_BYTES} bytes)"
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _InputError("file is not valid UTF-8 text")
    elif text_parts:
        text = " ".join(text_parts)
    else:
        text = stdin.read()
    if not text.strip():
        raise _InputError("empty input: pass text, --file, or pipe stdin")
    return text


def _cmd_scan(args: argparse.Namespace, stdin: TextIO,
              stdout: TextIO) -> int:
    text = _read_input(args.text, args.file, stdin)
    risk = detect_injection(text)
    safe = redact_pii(text)
    findings = [{"kind": kind, "count": count}
                for kind, count in safe.findings]
    if args.json:
        print(json.dumps({
            "injection": {"score": risk.score, "level": risk.level,
                          "signals": risk.signals},
            "pii_findings": findings,
            "redacted_text": safe.text,
        }, ensure_ascii=False, indent=2), file=stdout)
    else:
        print(f"injection: {risk.level} (score {risk.score}) "
              f"signals={risk.signals}", file=stdout)
        print(f"pii findings: {findings if findings else 'none'}",
              file=stdout)
        print(f"redacted: {safe.text}", file=stdout)
    if args.fail_on == "never":
        return 0
    if _LEVEL_ORDER[risk.level] >= _LEVEL_ORDER[args.fail_on]:
        return 1
    if findings:
        return 1
    return 0


def _load_baseline(path: str):
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise _InputError(
            f"cannot read baseline file: {exc.strerror or exc}")
    if len(raw) > MAX_INPUT_BYTES:
        raise _InputError(
            f"baseline file too large (limit {MAX_INPUT_BYTES} bytes)")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise _InputError("baseline file is not valid JSON")


def _cmd_scan_dir(args: argparse.Namespace, stdout: TextIO) -> int:
    if args.write_baseline and (args.baseline or args.json or args.sarif):
        raise _InputError(
            "--write-baseline cannot combine with --baseline, "
            "--json or --sarif")
    extensions = None
    if args.ext:
        extensions = [p.strip() for p in args.ext.split(",") if p.strip()]
    try:
        result = scan_directory(args.path, extensions=extensions,
                                max_files=args.max_files,
                                max_bytes=args.max_bytes)
    except ValueError as exc:
        raise _InputError(str(exc))
    if args.write_baseline:
        baseline = make_baseline(result)
        try:
            with open(args.write_baseline, "w", encoding="utf-8") as fh:
                json.dump(baseline, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
        except OSError as exc:
            raise _InputError(
                f"cannot write baseline file: {exc.strerror or exc}")
        print(f"baseline written: {len(baseline['entries'])} file(s) "
              f"with reviewed findings", file=stdout)
        return 0
    if args.baseline:
        try:
            result = apply_baseline(result,
                                    _load_baseline(args.baseline))
        except ValueError as exc:
            raise _InputError(f"invalid baseline: {exc}")
    summary = {
        "files_scanned": result.files_scanned,
        "files_flagged": len(result.flagged),
        "files_skipped": len(result.skipped),
    }
    if args.sarif:
        print(json.dumps(to_sarif(result, tool_version=__version__),
                         ensure_ascii=False, indent=2), file=stdout)
    elif args.json:
        print(json.dumps({
            "root": result.root,
            "summary": summary,
            "flagged": [{
                "path": f.path, "score": f.score, "level": f.level,
                "signals": f.signals,
                "pii_findings": [{"kind": k, "count": c}
                                 for k, c in f.pii_findings],
            } for f in result.flagged],
            "skipped": [{"path": p, "reason": r}
                        for p, r in result.skipped],
        }, ensure_ascii=False, indent=2), file=stdout)
    else:
        print(f"scanned {summary['files_scanned']} file(s), "
              f"flagged {summary['files_flagged']}, "
              f"skipped {summary['files_skipped']}", file=stdout)
        for f in result.flagged:
            findings = [{"kind": k, "count": c} for k, c in f.pii_findings]
            print(f"  {f.path}: injection {f.level} (score {f.score}) "
                  f"signals={f.signals} pii={findings if findings else 'none'}",
                  file=stdout)
        for path, reason in result.skipped:
            print(f"  skipped {path}: {reason}", file=stdout)
    if args.fail_on == "never":
        return 0
    for f in result.flagged:
        if _LEVEL_ORDER[f.level] >= _LEVEL_ORDER[args.fail_on]:
            return 1
        if f.pii_findings:
            return 1
    return 0


def _cmd_redact(args: argparse.Namespace, stdin: TextIO,
                stdout: TextIO) -> int:
    text = _read_input(args.text, args.file, stdin)
    safe = redact_pii(text)
    if args.json:
        print(json.dumps({
            "redacted_text": safe.text,
            "pii_findings": [{"kind": k, "count": c}
                             for k, c in safe.findings],
        }, ensure_ascii=False, indent=2), file=stdout)
    else:
        print(safe.text, file=stdout)
    return 0


def _split_tools(value: str | None) -> set[str] | None:
    if not value:
        return None
    return {part.strip() for part in value.split(",") if part.strip()}


def _cmd_tool_call(args: argparse.Namespace, stdout: TextIO) -> int:
    try:
        arguments = json.loads(args.args) if args.args else {}
    except json.JSONDecodeError:
        raise _InputError("--args must be valid JSON")
    result = check_tool_call(
        args.tool, arguments,
        allowed_tools=_split_tools(args.allow),
        blocked_tools=_split_tools(args.block),
    )
    if args.json:
        print(json.dumps({
            "tool": args.tool,
            "decision": result.decision,
            "level": result.level,
            "score": result.score,
            "signals": result.signals,
        }, ensure_ascii=False, indent=2), file=stdout)
    else:
        print(f"{result.decision}: {args.tool} (level {result.level}, "
              f"score {result.score}) signals={result.signals}",
              file=stdout)
    return 0 if result.decision == "allow" else 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-agent-guardrails",
        description="Zero-dependency guardrails scanner for AI agents "
                    "(English + Persian). Exit 0 clean, 1 findings, "
                    "2 input error.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan", help="check text for prompt injection and PII/secrets")
    scan.add_argument("text", nargs="*", help="text to scan "
                      "(or use --file / stdin)")
    scan.add_argument("--file", help="read text from this UTF-8 file")
    scan.add_argument("--json", action="store_true",
                      help="print a JSON report")
    scan.add_argument("--fail-on", choices=["low", "medium", "high",
                                            "never"], default="medium",
                      help="injection level that fails (default medium; "
                           "PII findings always fail unless never)")

    scan_dir = sub.add_parser(
        "scan-dir", help="scan a directory of prompt/log files "
        "with a summary report")
    scan_dir.add_argument("path", help="directory to scan recursively")
    scan_dir.add_argument("--ext", help="comma-separated extensions "
                          "(default: txt,md,log,json,jsonl,csv,yaml,"
                          "yml,toml,ini,cfg)")
    scan_dir.add_argument("--max-files", type=int, default=1000,
                          help="stop after this many files (default 1000)")
    scan_dir.add_argument("--max-bytes", type=int, default=1_000_000,
                          help="skip files larger than this many bytes "
                               "(default 1000000); skipped files make "
                               "the SARIF run incomplete")
    report = scan_dir.add_mutually_exclusive_group()
    report.add_argument("--json", action="store_true",
                        help="print a JSON report")
    report.add_argument("--sarif", action="store_true",
                        help="print a SARIF 2.1.0 report for GitHub "
                             "code scanning")
    scan_dir.add_argument("--fail-on", choices=["low", "medium", "high",
                                                "never"], default="medium",
                          help="injection level that fails (default "
                               "medium; PII findings always fail "
                               "unless never)")
    scan_dir.add_argument("--baseline", metavar="FILE",
                          help="suppress findings recorded in this "
                               "baseline JSON file")
    scan_dir.add_argument("--write-baseline", metavar="FILE",
                          help="write current findings as a baseline "
                               "JSON file and exit 0")

    redact = sub.add_parser("redact", help="print text with PII/secrets "
                            "redacted")
    redact.add_argument("text", nargs="*")
    redact.add_argument("--file", help="read text from this UTF-8 file")
    redact.add_argument("--json", action="store_true")

    tool = sub.add_parser("tool-call", help="check a proposed tool call "
                          "before the agent runs it")
    tool.add_argument("--tool", required=True, help="tool name")
    tool.add_argument("--args", help="tool arguments as JSON")
    tool.add_argument("--allow", help="comma-separated allowed tools")
    tool.add_argument("--block", help="comma-separated blocked tools")
    tool.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None, *, stdin: TextIO | None = None,
         stdout: TextIO | None = None,
         stderr: TextIO | None = None) -> int:
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage error / --help
        return int(exc.code or 0)
    try:
        if args.command == "scan":
            return _cmd_scan(args, stdin, stdout)
        if args.command == "scan-dir":
            return _cmd_scan_dir(args, stdout)
        if args.command == "redact":
            return _cmd_redact(args, stdin, stdout)
        return _cmd_tool_call(args, stdout)
    except _InputError as exc:
        print(f"error: {exc}", file=stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
