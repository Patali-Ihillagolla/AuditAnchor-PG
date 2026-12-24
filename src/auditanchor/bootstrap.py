"""Provision least-privilege roles, databases and schemas.

Security notes:

* Passwords are hashed *client-side* (SCRAM-SHA-256 via libpq) and only the
  verifier is sent, so plaintext passwords never appear in server logs,
  ``pg_stat_activity`` or statement logging.
* SQL templates only receive identifiers validated by ``quote_ident``;
  password and role handling uses ``psycopg.sql`` composition.
* The bootstrap account must be a superuser (the only configuration tested in
  Phase 1). Everything is idempotent; re-running re-asserts role attributes,
  which also rotates passwords.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

import psycopg
from psycopg import sql

from .config import DbHostBootstrapSettings, TrustStoreBootstrapSettings
from .db import connect
from .errors import BootstrapError, DatabaseError
from .redaction import Secret

log = logging.getLogger(__name__)

_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\s*\}\}")
_SQL_FILE = re.compile(r"^\d{3}_[a-z0-9_]+\.sql$")
_REPO_ROOT = Path(__file__).resolve().parents[2]
SQL_DIR = _REPO_ROOT / "db" / "sql"

_BASE_ROLE_ATTRIBUTES = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"


# ------------------------------------------------------------ SQL templating
def quote_ident(name: str) -> str:
    """Validate and double-quote a PostgreSQL identifier."""
    if not _IDENTIFIER.fullmatch(name):
        raise BootstrapError(f"refusing unsafe identifier: {name!r}")
    return f'"{name}"'


def render_sql(template: str, values: Mapping[str, str]) -> str:
    """Substitute ``{{name}}`` placeholders with validated, quoted identifiers."""

    def substitute(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in values:
            raise BootstrapError(f"unknown SQL placeholder: {key}")
        return quote_ident(values[key])

    return _PLACEHOLDER.sub(substitute, template)


def discover_sql_files(sql_dir: Path = SQL_DIR) -> list[Path]:
    """Return numbered ``NNN_name.sql`` scripts in execution order."""
    if not sql_dir.is_dir():
        raise BootstrapError(
            f"SQL directory not found: {sql_dir}. bootstrap-db must run from a source "
            f"checkout (pip install -e .)"
        )
    files = sorted(p for p in sql_dir.iterdir() if p.suffix == ".sql")
    bad = [p.name for p in files if not _SQL_FILE.fullmatch(p.name)]
    if bad:
        raise BootstrapError(f"SQL files must be named NNN_name.sql: {', '.join(bad)}")
    if not files:
        raise BootstrapError(f"no SQL files in {sql_dir}")
    return files


# ------------------------------------------------------------ server helpers
def _scram_verifier(conn: psycopg.Connection, user: str, password: Secret) -> str:
    """Hash a password client-side so the plaintext never reaches the server."""
    raw = conn.pgconn.encrypt_password(password.reveal().encode(), user.encode(), b"scram-sha-256")
    return raw.decode()


def _require_superuser(conn: psycopg.Connection) -> None:
    row = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()
    if not row or not row[0]:
        raise BootstrapError(
            "the bootstrap account must be a PostgreSQL superuser "
            "(the only configuration verified in Phase 1)"
        )


def _role_exists(conn: psycopg.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (name,)).fetchone() is not None


def _ensure_login_role(
    conn: psycopg.Connection, name: str, password: Secret, *, read_only: bool = False
) -> str:
    verb = "updated" if _role_exists(conn, name) else "created"
    statement = "ALTER ROLE" if verb == "updated" else "CREATE ROLE"
    conn.execute(
        sql.SQL("{stmt} {role} WITH LOGIN {attrs} PASSWORD {verifier}").format(
            stmt=sql.SQL(statement),
            role=sql.Identifier(name),
            attrs=sql.SQL(_BASE_ROLE_ATTRIBUTES),
            verifier=sql.Literal(_scram_verifier(conn, name, password)),
        )
    )
    if read_only:
        conn.execute(
            sql.SQL("ALTER ROLE {role} SET default_transaction_read_only = on").format(
                role=sql.Identifier(name)
            )
        )
    return f"role {name}: {verb} (login)" + (", read-only sessions" if read_only else "")


def _ensure_owner_role(conn: psycopg.Connection, name: str) -> str:
    verb = "updated" if _role_exists(conn, name) else "created"
    statement = "ALTER ROLE" if verb == "updated" else "CREATE ROLE"
    conn.execute(
        sql.SQL("{stmt} {role} WITH NOLOGIN {attrs} PASSWORD NULL").format(
            stmt=sql.SQL(statement),
            role=sql.Identifier(name),
            attrs=sql.SQL(_BASE_ROLE_ATTRIBUTES),
        )
    )
    return f"role {name}: {verb} (nologin, owns schemas)"


def _ensure_database(conn: psycopg.Connection, db_name: str, owner: str) -> str:
    exists = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db_name,)).fetchone()
    if exists:
        conn.execute(
            sql.SQL("ALTER DATABASE {db} OWNER TO {owner}").format(
                db=sql.Identifier(db_name), owner=sql.Identifier(owner)
            )
        )
        return f"database {db_name}: exists, owner set to {owner}"
    conn.execute(
        sql.SQL("CREATE DATABASE {db} OWNER {owner}").format(
            db=sql.Identifier(db_name), owner=sql.Identifier(owner)
        )
    )
    return f"database {db_name}: created, owner {owner}"


def _wrap(exc: psycopg.Error, what: str) -> BootstrapError:
    text = str(exc).strip()
    return BootstrapError(f"{what} failed: {text.splitlines()[0] if text else type(exc).__name__}")


# ----------------------------------------------------------------- public API
def bootstrap_db_host(settings: DbHostBootstrapSettings) -> list[str]:
    """Create roles, the audited database, schemas and grants. Returns action log lines."""
    actions: list[str] = []
    values = {
        "db_name": settings.db_name,
        "owner_role": settings.owner_role,
        "app_role": settings.app_user,
        "trust_reader_role": settings.reader_user,
    }
    for value in values.values():
        quote_ident(value)  # fail before touching the server
    scripts = [
        (p.name, render_sql(p.read_text(encoding="utf-8"), values)) for p in discover_sql_files()
    ]

    try:
        with connect(settings.admin, autocommit=True) as conn:
            _require_superuser(conn)
            actions.append(_ensure_owner_role(conn, settings.owner_role))
            actions.append(_ensure_login_role(conn, settings.app_user, settings.app_password))
            actions.append(
                _ensure_login_role(
                    conn, settings.reader_user, settings.reader_password, read_only=True
                )
            )
            actions.append(_ensure_database(conn, settings.db_name, settings.owner_role))

        target = replace(settings.admin, dbname=settings.db_name)
        with connect(target) as conn, conn.transaction():
            for name, script in scripts:
                conn.execute(script)
                actions.append(f"applied {name}")
    except psycopg.Error as exc:
        raise _wrap(exc, "database host bootstrap") from exc
    except DatabaseError as exc:
        raise BootstrapError(str(exc)) from exc
    for line in actions:
        log.debug(line)
    return actions


def bootstrap_trust_store(settings: TrustStoreBootstrapSettings) -> list[str]:
    """Create the trust host's own login role and empty database (schema comes in Phase 3)."""
    quote_ident(settings.db_name)
    quote_ident(settings.user)
    actions: list[str] = []
    try:
        with connect(settings.admin, autocommit=True) as conn:
            _require_superuser(conn)
            actions.append(_ensure_login_role(conn, settings.user, settings.password))
            actions.append(_ensure_database(conn, settings.db_name, settings.user))
            conn.execute(
                sql.SQL("REVOKE ALL ON DATABASE {db} FROM PUBLIC").format(
                    db=sql.Identifier(settings.db_name)
                )
            )
            actions.append(f"database {settings.db_name}: PUBLIC access revoked")
    except psycopg.Error as exc:
        raise _wrap(exc, "trust store bootstrap") from exc
    except DatabaseError as exc:
        raise BootstrapError(str(exc)) from exc
    for line in actions:
        log.debug(line)
    return actions
