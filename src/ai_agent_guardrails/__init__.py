"""ai-agent-guardrails: zero-dependency guardrails for AI agents.

JSON output validation, PII/secret redaction, and English+Persian
prompt-injection heuristics. No API key, no network, no model.
"""

from .injection import InjectionResult, detect_injection
from .json_guard import ValidationResult, extract_json, validate_json
from .pii import RedactionResult, redact_pii

__version__ = "0.1.0"

__all__ = [
    "InjectionResult",
    "RedactionResult",
    "ValidationResult",
    "__version__",
    "detect_injection",
    "extract_json",
    "redact_pii",
    "validate_json",
]
