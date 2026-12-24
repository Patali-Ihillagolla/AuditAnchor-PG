"""Exception hierarchy. Messages must never contain secret values."""

from __future__ import annotations

from collections.abc import Iterable


class AuditAnchorError(Exception):
    """Base class for all expected, user-facing errors."""


class ConfigError(AuditAnchorError):
    """The configuration is missing, malformed or violates a security rule.

    All problems found are collected so the operator can fix them in one pass.
    """

    def __init__(self, problems: Iterable[str] | str) -> None:
        self.problems: list[str] = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("invalid configuration: " + "; ".join(self.problems))


class DatabaseError(AuditAnchorError):
    """A database operation failed."""


class DatabaseConnectionError(DatabaseError):
    """The server could not be reached or refused the connection."""


class BootstrapError(AuditAnchorError):
    """Provisioning of roles, databases or schemas failed or was refused."""
