"""Recursive PII & Secret Redactor for Audit Logs.

Scrubs sensitive argument keys (`password`, `api_key`, `token`, `secret`, `authorization`,
`credit_card`, `ssn`, `private_key`) and inline secret patterns (`sk_live_...`, Bearer JWTs,
credit card numbers) BEFORE audit events enter the queue or PostgreSQL.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "token",
    "authorization",
    "credit_card",
    "card_number",
    "ssn",
    "private_key",
    "client_secret",
)

# Inline patterns inside string values (e.g. SQL literals or headers passed inside text)
_INLINE_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9_]{6,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b", re.IGNORECASE),
    re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
)


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower()
    return any(marker in normalized for marker in SENSITIVE_KEY_SUBSTRINGS)


def _scrub_string(value: str) -> str:
    scrubbed = value
    for pattern in _INLINE_SECRET_PATTERNS:
        scrubbed = pattern.sub(REDACTED_PLACEHOLDER, scrubbed)
    return scrubbed


def redact_sensitive_data(payload: Any) -> Any:
    """Recursively return a deep-redacted copy of `payload` without mutating the input."""
    if isinstance(payload, dict):
        cleaned: dict[str, Any] = {}
        for k, v in payload.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                cleaned[key_str] = REDACTED_PLACEHOLDER
            else:
                cleaned[key_str] = redact_sensitive_data(v)
        return cleaned

    if isinstance(payload, list):
        return [redact_sensitive_data(item) for item in payload]

    if isinstance(payload, tuple):
        return [redact_sensitive_data(item) for item in payload]

    if isinstance(payload, str):
        return _scrub_string(payload)

    return payload
