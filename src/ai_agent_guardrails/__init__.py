"""ai-agent-guardrails: zero-dependency guardrails for AI agents.

JSON output validation, PII/secret redaction, English+Persian
prompt-injection heuristics, a tool-call guard, a CLI + directory scanner
with SARIF output. No API key, no network, no model.
"""

from .dir_scan import DirScanResult, FileScan, scan_directory
from .injection import InjectionResult, detect_injection
from .json_guard import ValidationResult, extract_json, validate_json
from .pii import RedactionResult, redact_pii
from .sarif import to_sarif
from .tool_guard import ToolCallResult, check_tool_call

__version__ = "0.5.0"

__all__ = [
    "DirScanResult",
    "FileScan",
    "InjectionResult",
    "RedactionResult",
    "ToolCallResult",
    "ValidationResult",
    "__version__",
    "check_tool_call",
    "detect_injection",
    "extract_json",
    "redact_pii",
    "scan_directory",
    "to_sarif",
    "validate_json",
]
