"""Configuration loading and validation.

Design rules (see docs/decision-log.md, D-003 to D-006):

* Credentials come only from environment variables (optionally pre-loaded
  from a git-ignored ``.env`` file; real environment variables win).
* There is one loader per deployment role so a host only needs - and only
  parses - its own secrets: database host, trust host, bootstrap/admin.
* Loaders take a plain mapping and keep no global state, so they are easy to
  test and never touch ``os.environ`` implicitly.
* Every problem is collected and reported together; no message contains a
  secret value.
* Two profiles, ``dev`` (``AA_`` prefix) and ``test`` (``AA_TEST_`` prefix),
  are kept apart by prefix, default role names and a database-name guard.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values

from .errors import ConfigError
from .redaction import Secret

PROFILES = ("dev", "test")
_PREFIX = {"dev": "AA_", "test": "AA_TEST_"}
_DEFAULT_ROLES = {
    "dev": {"owner": "aa_owner", "app": "aa_app", "trust_reader": "aa_trust_reader"},
    "test": {
        "owner": "aa_test_owner",
        "app": "aa_test_app",
        "trust_reader": "aa_test_trust_reader",
    },
}

SSL_MODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")
_WEAK_SSL_MODES = ("disable", "allow", "prefer")
_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_MIN_PASSWORD_LENGTH = 12
_PLACEHOLDER_MARKERS = ("replace_me", "replace-me", "changeme", "change-me", "change_me")

# Secrets that must NOT be present on the other host when separation is enforced.
_DB_HOST_FORBIDDEN = (
    "SIGNING_KEY_PATH",
    "TRUST_READER_PASSWORD",
    "TRUST_STORE_PASSWORD",
    "ADMIN_PASSWORD",
    "TRUST_STORE_ADMIN_PASSWORD",
)
_TRUST_HOST_FORBIDDEN = ("APP_PASSWORD", "ADMIN_PASSWORD", "TRUST_STORE_ADMIN_PASSWORD")


# --------------------------------------------------------------------- models
@dataclass(frozen=True)
class DbEndpoint:
    """Everything needed to open one PostgreSQL connection."""

    host: str
    port: int
    dbname: str
    user: str
    password: Secret
    sslmode: str
    sslrootcert: str | None = None

    def connect_kwargs(self) -> dict[str, object]:
        """Keyword arguments for ``psycopg.connect`` (contains the real password)."""
        kwargs: dict[str, object] = {
            "host": self.host,
            "port": self.port,
            "dbname": self.dbname,
            "user": self.user,
            "sslmode": self.sslmode,
        }
        if self.password:
            kwargs["password"] = self.password.reveal()
        if self.sslrootcert:
            kwargs["sslrootcert"] = self.sslrootcert
        return kwargs

    def describe(self) -> str:
        """Human-readable, secret-free description for messages and logs."""
        return f"{self.user}@{self.host}:{self.port}/{self.dbname}"


@dataclass(frozen=True)
class DatabaseHostConfig:
    """Settings used by software running next to the audited database."""

    profile: str
    owner_role: str
    app: DbEndpoint


@dataclass(frozen=True)
class TrustHostConfig:
    """Settings used by the separate trust host. Holds the only signing-key path."""

    profile: str
    db_reader: DbEndpoint
    trust_store: DbEndpoint
    signing_key_path: Path
    witness_dir: Path


@dataclass(frozen=True)
class DbHostBootstrapSettings:
    """Inputs for provisioning roles, database and schemas on the database host."""

    profile: str
    admin: DbEndpoint  # points at the maintenance database
    db_name: str
    owner_role: str
    app_user: str
    app_password: Secret
    reader_user: str
    reader_password: Secret


@dataclass(frozen=True)
class TrustStoreBootstrapSettings:
    """Inputs for provisioning the trust host's own store."""

    profile: str
    admin: DbEndpoint  # points at the maintenance database
    db_name: str
    user: str
    password: Secret


def secret_values(*endpoints: DbEndpoint) -> list[str]:
    """Plain secret strings of the given endpoints, for the log redactor."""
    return [e.password.reveal() for e in endpoints if e.password]


# ------------------------------------------------------------- environment IO
def default_env_file(profile: str) -> Path:
    return Path.cwd() / (".env" if profile == "dev" else ".env.test")


def _check_secret_file_permissions(path: Path) -> None:
    """Refuse files holding secrets that other local users can read (POSIX)."""
    if os.name != "posix":
        return
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(
            f"{path} is accessible to group/others (mode {mode & 0o777:03o}); run: chmod 600 {path}"
        )


def load_environment(
    profile: str,
    env_file: Path | None = None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Merge an optional env file with the process environment (environment wins).

    A missing default file is fine (CI and production inject variables
    directly); a missing *explicitly requested* file is an error. Values are
    read literally: ``${VAR}`` expansion is disabled so passwords containing
    ``$`` are not silently altered.
    """
    if profile not in PROFILES:
        raise ConfigError(f"profile must be one of {', '.join(PROFILES)}")
    path = env_file or default_env_file(profile)
    values: dict[str, str] = {}
    if path.is_file():
        _check_secret_file_permissions(path)
        parsed = dotenv_values(path, interpolate=False)
        values.update({k: v for k, v in parsed.items() if v is not None})
    elif env_file is not None:
        raise ConfigError(f"env file not found: {path}")
    values.update(os.environ if base_env is None else base_env)
    return values


def load_log_level(env: Mapping[str, str], profile: str) -> str:
    return env.get(_PREFIX[profile] + "LOG_LEVEL", "INFO").strip().upper() or "INFO"


# ---------------------------------------------------------------- the loader
def _is_loopback(host: str) -> bool:
    return host in _LOOPBACK_HOSTS or host.startswith("/")  # unix socket directory


@dataclass(frozen=True)
class _Coords:
    host: str
    port: int
    dbname: str
    sslmode: str
    sslrootcert: str | None


class _Loader:
    """Reads one profile's variables and accumulates validation problems."""

    def __init__(self, env: Mapping[str, str], profile: str) -> None:
        if profile not in PROFILES:
            raise ConfigError(f"profile must be one of {', '.join(PROFILES)}")
        self.env = env
        self.profile = profile
        self.prefix = _PREFIX[profile]
        self.problems: list[str] = []
        self._role_names: list[tuple[str, str]] = []  # (label, name)

    # -- primitives ---------------------------------------------------------
    def var(self, key: str) -> str:
        return self.prefix + key

    def text(self, key: str, default: str | None = None) -> str:
        raw = self.env.get(self.var(key))
        if raw is None or not raw.strip():
            if default is None:
                self.problems.append(f"{self.var(key)} is required")
                return ""
            return default
        return raw.strip()

    def identifier(self, key: str, default: str | None = None) -> str:
        value = self.text(key, default)
        if value and not _IDENTIFIER.fullmatch(value):
            self.problems.append(
                f"{self.var(key)} must be 1-63 characters of lowercase letters, digits "
                f"or underscore, not starting with a digit"
            )
            return ""
        return value

    def port(self, key: str, default: int) -> int:
        raw = self.text(key, str(default))
        try:
            value = int(raw)
        except ValueError:
            value = 0
        if not 1 <= value <= 65535:
            self.problems.append(f"{self.var(key)} must be an integer between 1 and 65535")
            return default
        return value

    def password(self, key: str, *, required: bool = True) -> Secret:
        raw = self.env.get(self.var(key))
        if raw is None or raw == "":
            if required:
                self.problems.append(f"{self.var(key)} is required")
            return Secret("")
        if any(marker in raw.lower() for marker in _PLACEHOLDER_MARKERS):
            self.problems.append(f"{self.var(key)} still contains a template placeholder")
        elif len(raw) < _MIN_PASSWORD_LENGTH:
            self.problems.append(
                f"{self.var(key)} must be at least {_MIN_PASSWORD_LENGTH} characters"
            )
        return Secret(raw)

    def absolute_path(self, key: str) -> Path:
        value = self.text(key)
        path = Path(value) if value else Path()
        if value and not path.is_absolute():
            self.problems.append(f"{self.var(key)} must be an absolute path")
        return path

    # -- composite values ---------------------------------------------------
    def coords(self, group: str) -> _Coords:
        """Host/port/database/TLS settings for group ``DB`` or ``TRUST_STORE``."""
        host = self.text(f"{group}_HOST", "127.0.0.1")
        port = self.port(f"{group}_PORT", 5432)
        dbname = self.identifier(f"{group}_NAME")
        self._check_database_name(f"{group}_NAME", dbname)

        remote = not _is_loopback(host)
        sslmode = self.text(f"{group}_SSLMODE", "verify-full" if remote else "prefer")
        if sslmode not in SSL_MODES:
            self.problems.append(f"{self.var(f'{group}_SSLMODE')} must be one of {SSL_MODES}")
        elif remote and sslmode in _WEAK_SSL_MODES:
            self.problems.append(
                f"{self.var(f'{group}_SSLMODE')}={sslmode} is not allowed for non-loopback "
                f"host {host!r}; use require, verify-ca or verify-full"
            )
        rootcert = self.env.get(self.var(f"{group}_SSLROOTCERT"), "").strip() or None
        if rootcert and rootcert != "system" and not Path(rootcert).is_file():
            self.problems.append(f"{self.var(f'{group}_SSLROOTCERT')}: file not found")
        return _Coords(host, port, dbname, sslmode, rootcert)

    def _check_database_name(self, key: str, dbname: str) -> None:
        """Keep dev and test data apart: test databases must be named *_test."""
        if not dbname:
            return
        if self.profile == "test" and not dbname.endswith("_test"):
            self.problems.append(f"{self.var(key)} must end with '_test' in the test profile")
        if self.profile == "dev" and dbname.endswith("_test"):
            self.problems.append(f"{self.var(key)} must not end with '_test' in the dev profile")

    def role(self, label: str, key: str, default: str | None = None) -> str:
        name = self.identifier(key, default)
        if name:
            self._role_names.append((label, name))
        return name

    def endpoint(self, coords: _Coords, user: str, password: Secret) -> DbEndpoint:
        return DbEndpoint(
            coords.host,
            coords.port,
            coords.dbname,
            user,
            password,
            coords.sslmode,
            coords.sslrootcert,
        )

    # -- cross-field checks -------------------------------------------------
    def require_distinct_roles(self) -> None:
        seen: dict[str, str] = {}
        for label, name in self._role_names:
            if name in seen:
                self.problems.append(
                    f"role/user names must be distinct (least privilege): "
                    f"'{name}' is used for both {seen[name]} and {label}"
                )
            seen[name] = label

    def forbid_foreign_variables(self, env: Mapping[str, str], forbidden: Iterable[str]) -> None:
        for key in forbidden:
            if env.get(self.var(key)):
                self.problems.append(
                    f"{self.var(key)} must not be set on this host (separation of duties)"
                )

    def finish(self) -> None:
        self.require_distinct_roles()
        if self.problems:
            raise ConfigError(self.problems)


def _validate_key_file(loader: _Loader, key: str, path: Path) -> None:
    """Check a signing-key path without ever reading the key."""
    if not str(path) or not path.is_absolute() or not path.exists():
        return  # absent keys are fine in Phase 1; key generation arrives in Phase 3
    if not path.is_file():
        loader.problems.append(f"{loader.var(key)} exists but is not a regular file")
    elif os.name == "posix" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        loader.problems.append(
            f"{loader.var(key)}: key file is accessible to group/others; run chmod 600"
        )


# ------------------------------------------------------------ public loaders
def load_database_host_config(
    env: Mapping[str, str], profile: str, *, strict_separation: bool = False
) -> DatabaseHostConfig:
    """Settings for the database host. Contains no signing key and no trust-store credentials."""
    ld = _Loader(env, profile)
    defaults = _DEFAULT_ROLES[profile]
    coords = ld.coords("DB")
    owner = ld.role("owner role", "OWNER_ROLE", defaults["owner"])
    app_user = ld.role("application role", "APP_USER", defaults["app"])
    app_password = ld.password("APP_PASSWORD")
    if strict_separation:
        ld.forbid_foreign_variables(env, _DB_HOST_FORBIDDEN)
    ld.finish()
    return DatabaseHostConfig(profile, owner, ld.endpoint(coords, app_user, app_password))


def load_trust_host_config(
    env: Mapping[str, str], profile: str, *, strict_separation: bool = False
) -> TrustHostConfig:
    """Settings for the trust host: read-only access to the database host plus its own store."""
    ld = _Loader(env, profile)
    defaults = _DEFAULT_ROLES[profile]
    db_coords = ld.coords("DB")
    reader_user = ld.role("trust reader role", "TRUST_READER_USER", defaults["trust_reader"])
    reader_password = ld.password("TRUST_READER_PASSWORD")
    store_coords = ld.coords("TRUST_STORE")
    store_user = ld.role("trust store role", "TRUST_STORE_USER")
    store_password = ld.password("TRUST_STORE_PASSWORD")
    key_path = ld.absolute_path("SIGNING_KEY_PATH")
    witness_dir = ld.absolute_path("WITNESS_DIR")
    _validate_key_file(ld, "SIGNING_KEY_PATH", key_path)

    if (db_coords.host, db_coords.port, db_coords.dbname) == (
        store_coords.host,
        store_coords.port,
        store_coords.dbname,
    ) and db_coords.dbname:
        ld.problems.append("the trust store must be a different database from the audited one")
    if strict_separation:
        ld.forbid_foreign_variables(env, _TRUST_HOST_FORBIDDEN)
    ld.finish()
    return TrustHostConfig(
        profile,
        ld.endpoint(db_coords, reader_user, reader_password),
        ld.endpoint(store_coords, store_user, store_password),
        key_path,
        witness_dir,
    )


def _admin_endpoint(ld: _Loader, coords: _Coords, *, trust_store: bool = False) -> DbEndpoint:
    """Bootstrap superuser endpoint.

    The trust store may have its own administrator (``TRUST_STORE_ADMIN_USER`` /
    ``TRUST_STORE_ADMIN_PASSWORD``), mirroring the proposal's "separate machine and admin".
    When those are unset the shared ``ADMIN_USER`` / ``ADMIN_PASSWORD`` are used.
    """
    own_user = trust_store and bool(ld.env.get(ld.var("TRUST_STORE_ADMIN_USER"), "").strip())
    own_password = trust_store and bool(ld.env.get(ld.var("TRUST_STORE_ADMIN_PASSWORD")))
    user_key = "TRUST_STORE_ADMIN_USER" if own_user else "ADMIN_USER"
    password_key = "TRUST_STORE_ADMIN_PASSWORD" if own_password else "ADMIN_PASSWORD"
    admin_user = ld.role("admin role", user_key)
    admin_password = ld.password(password_key, required=False)  # peer/trust auth allowed
    maintenance_db = ld.identifier("ADMIN_MAINTENANCE_DB", "postgres")
    return DbEndpoint(
        coords.host,
        coords.port,
        maintenance_db,
        admin_user,
        admin_password,
        coords.sslmode,
        coords.sslrootcert,
    )


def load_db_host_bootstrap_settings(
    env: Mapping[str, str], profile: str
) -> DbHostBootstrapSettings:
    """Settings for ``bootstrap-db --component db-host`` (needs both role passwords)."""
    ld = _Loader(env, profile)
    defaults = _DEFAULT_ROLES[profile]
    coords = ld.coords("DB")
    owner = ld.role("owner role", "OWNER_ROLE", defaults["owner"])
    app_user = ld.role("application role", "APP_USER", defaults["app"])
    app_password = ld.password("APP_PASSWORD")
    reader_user = ld.role("trust reader role", "TRUST_READER_USER", defaults["trust_reader"])
    reader_password = ld.password("TRUST_READER_PASSWORD")
    admin = _admin_endpoint(ld, coords)
    ld.finish()
    return DbHostBootstrapSettings(
        profile,
        admin,
        coords.dbname,
        owner,
        app_user,
        app_password,
        reader_user,
        reader_password,
    )


def load_trust_store_bootstrap_settings(
    env: Mapping[str, str], profile: str
) -> TrustStoreBootstrapSettings:
    """Settings for ``bootstrap-db --component trust-store``."""
    ld = _Loader(env, profile)
    coords = ld.coords("TRUST_STORE")
    user = ld.role("trust store role", "TRUST_STORE_USER")
    password = ld.password("TRUST_STORE_PASSWORD")
    admin = _admin_endpoint(ld, coords, trust_store=True)
    ld.finish()
    return TrustStoreBootstrapSettings(profile, admin, coords.dbname, user, password)
