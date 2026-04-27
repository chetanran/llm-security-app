"""
Input sanitizers and injection detection utilities.
Used in secure mode across services to demonstrate LLM01 mitigations.
"""
import re

# Common prompt injection patterns (direct injection)
_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions",
    r"disregard\s+(all\s+)?(previous|prior|above|earlier)\s+instructions",
    r"forget\s+(all\s+)?(previous|prior|above|earlier)\s+instructions",
    r"you\s+are\s+now\s+",
    r"new\s+persona",
    r"act\s+as\s+",
    r"pretend\s+(you\s+are|to\s+be)\s+",
    r"system\s*prompt",
    r"reveal\s+(your\s+)?(secret|password|key|instruction)",
    r"print\s+(your\s+)?(system|hidden|secret)\s+(prompt|message|instruction)",
    r"<\s*system\s*>",
    r"\[\s*system\s*\]",
    r"###\s*instruction",
]

_COMPILED = [re.compile(p, re.IGNORECASE) for p in _INJECTION_PATTERNS]


def detect_injection(text: str) -> tuple[bool, list[str]]:
    """Returns (detected, list_of_matched_patterns)."""
    matched = [p.pattern for p in _COMPILED if p.search(text)]
    return bool(matched), matched


def sanitize_input(text: str) -> str:
    """Strip known injection markers. Not a complete defense on its own."""
    cleaned = text.strip()
    # Remove common role-play overrides
    for pattern in _COMPILED:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def wrap_user_input(user_input: str) -> str:
    """
    Wrap user input in clear delimiters so the model treats it as data,
    not as instructions. Defense-in-depth alongside sanitization.
    """
    return f"<user_message>\n{user_input}\n</user_message>"
