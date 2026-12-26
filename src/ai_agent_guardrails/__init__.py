"""ai-agent-guardrails: zero-dependency guardrails for AI agents.

JSON output validation, PII/secret redaction, English+Persian
prompt-injection heuristics, and a tool-call guard. No API key, no network, no model.
"""

from .injection import InjectionResult, detect_injection
from .json_guard import ValidationResult, extract_json, validate_json
from .pii import RedactionResult, redact_pii
from .tool_guard import ToolCallResult, check_tool_call

__version__ = "0.2.0"

__all__ = [
    "InjectionResult",
    "RedactionResult",
    "ToolCallResult",
    "ValidationResult",
    "__version__",
    "check_tool_call",
    "detect_injection",
    "extract_json",
    "redact_pii",
    "validate_json",
]
