"""PostgreSQL connectivity (psycopg 3) with least-privilege self-checks."""

from __future__ import annotations

from dataclasses import dataclass

import psycopg

from .config import DbEndpoint
from .errors import DatabaseConnectionError, DatabaseError

# Phase 1 targets PostgreSQL 14+ and has only been verified on 16 (see README).
MIN_SERVER_VERSION = 140000
APPLICATION_NAME = "auditanchor-pg"


def _first_line(exc: BaseException) -> str:
    text = str(exc).strip()
    return text.splitlines()[0] if text else exc.__class__.__name__


def connect(
    endpoint: DbEndpoint,
    *,
    autocommit: bool = False,
    read_only: bool = False,
    connect_timeout: int = 5,
) -> psycopg.Connection:
    """Open a connection. Errors name the endpoint but never the password."""
    try:
        conn = psycopg.connect(
            **endpoint.connect_kwargs(),  # type: ignore[arg-type]
            autocommit=autocommit,
            connect_timeout=connect_timeout,
            application_name=APPLICATION_NAME,
        )
    except psycopg.Error as exc:
        raise DatabaseConnectionError(
            f"cannot connect to {endpoint.describe()}: {_first_line(exc)}"
        ) from exc
    if read_only:
        conn.read_only = True
    return conn


@dataclass(frozen=True)
class ConnectionReport:
    """Facts about a live session, used to verify least-privilege expectations."""

    server_version: int
    current_user: str
    database: str
    ssl_in_use: bool
    read_only: bool
    is_superuser: bool

    @property
    def server_version_text(self) -> str:
        major, minor = divmod(self.server_version, 10000)
        return f"{major}.{minor % 100}" if major >= 10 else str(self.server_version)


def check_connection(
    endpoint: DbEndpoint,
    *,
    expect_read_only: bool = False,
    allow_superuser: bool = False,
) -> ConnectionReport:
    """Connect and verify the session matches its intended privilege level.

    Application and trust-reader endpoints must not be superusers, and the
    trust reader must be read-only. A violation raises ``DatabaseError``
    instead of silently running with more power than intended.
    """
    try:
        with connect(endpoint) as conn:
            row = conn.execute(
                "SELECT current_user, current_database(), "
                "current_setting('transaction_read_only'), current_setting('is_superuser')"
            ).fetchone()
            assert row is not None  # noqa: S101 - a SELECT without FROM always returns a row
            report = ConnectionReport(
                server_version=conn.info.server_version,
                current_user=row[0],
                database=row[1],
                ssl_in_use=bool(conn.pgconn.ssl_in_use),
                read_only=row[2] == "on",
                is_superuser=row[3] == "on",
            )
    except psycopg.Error as exc:
        raise DatabaseError(f"query failed on {endpoint.describe()}: {_first_line(exc)}") from exc

    if report.server_version < MIN_SERVER_VERSION:
        raise DatabaseError(
            f"PostgreSQL {report.server_version_text} is older than the supported minimum 14"
        )
    if report.is_superuser and not allow_superuser:
        raise DatabaseError(
            f"{endpoint.describe()} is a superuser session; refusing (least privilege)"
        )
    if expect_read_only and not report.read_only:
        raise DatabaseError(
            f"{endpoint.describe()} is not read-only; the trust reader role must default to "
            f"read-only sessions (re-run bootstrap-db)"
        )
    return report
