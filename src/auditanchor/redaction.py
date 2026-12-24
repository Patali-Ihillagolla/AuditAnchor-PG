"""Keeping secrets out of reprs, tracebacks and logs.

Two layers of defence:

1. ``Secret`` wraps credential values so that accidentally printing a config
   object (``print(cfg)``, an f-string, a debugger, a dataclass repr) shows
   ``***`` instead of the value. Code must call ``reveal()`` deliberately.
2. ``RedactingFilter`` scrubs log records for known secret values and for
   common ``password=...`` / ``scheme://user:password@host`` patterns.

This is defence in depth, not a guarantee: a secret that is transformed
(for example base64-encoded) before logging will not be recognised.
"""

from __future__ import annotations

import hmac
import logging
import re
from collections.abc import Iterable

REDACTED = "***"


class Secret:
    """An opaque string whose text form is always masked."""

    __slots__ = ("_value",)
    __hash__ = None  # type: ignore[assignment]  # unhashable on purpose

    def __init__(self, value: str = "") -> None:
        object.__setattr__(self, "_value", value)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Secret is immutable")

    def reveal(self) -> str:
        """Return the real value. Call only where the credential is used."""
        return self._value  # type: ignore[no-any-return]

    def __bool__(self) -> bool:
        return bool(self._value)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Secret):
            return NotImplemented
        return hmac.compare_digest(self._value.encode(), other._value.encode())

    def __repr__(self) -> str:
        return f"Secret('{REDACTED}')" if self._value else "Secret('')"

    def __str__(self) -> str:
        return REDACTED

    def __reduce__(self) -> tuple[object, ...]:
        raise TypeError("Secret objects must not be pickled")


_KEY_VALUE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[=:]\s*)"
    r"(\"[^\"]*\"|'[^']*'|\S+)"
)
_URL_CREDENTIALS = re.compile(r"(?i)(\b[a-z][a-z0-9+.\-]*://[^:/\s@]+:)([^@\s]+)(@)")
_MIN_SECRET_LENGTH = 4


def redact_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Mask known secret values and common credential patterns in ``text``."""
    # Longest first so a secret that contains another one is fully masked.
    for value in sorted(
        {s for s in secrets if len(s) >= _MIN_SECRET_LENGTH}, key=len, reverse=True
    ):
        text = text.replace(value, REDACTED)
    text = _URL_CREDENTIALS.sub(rf"\1{REDACTED}\3", text)
    return _KEY_VALUE.sub(rf"\1\2{REDACTED}", text)


class RedactingFilter(logging.Filter):
    """Logging filter that masks secrets in messages and exception text."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets = tuple(secrets)

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_text(record.getMessage(), self._secrets)
        record.args = ()
        if record.exc_info and not record.exc_text:
            record.exc_text = redact_text(
                logging.Formatter().formatException(record.exc_info), self._secrets
            )
        elif record.exc_text:
            record.exc_text = redact_text(record.exc_text, self._secrets)
        return True
