"""Command-line entry point: ``python -m auditanchor <command>``.

Exit codes: 0 success, 1 runtime failure (database, bootstrap), 2 configuration error.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from . import __version__
from .bootstrap import bootstrap_db_host, bootstrap_trust_store
from .config import (
    PROFILES,
    DbEndpoint,
    load_database_host_config,
    load_db_host_bootstrap_settings,
    load_environment,
    load_log_level,
    load_trust_host_config,
    load_trust_store_bootstrap_settings,
)
from .db import check_connection
from .errors import AuditAnchorError, ConfigError
from .logging_setup import configure_logging

EXIT_OK, EXIT_FAILURE, EXIT_CONFIG = 0, 1, 2
DB_TARGETS = ("app", "trust-reader", "trust-store")


# ------------------------------------------------------------------- commands
def _cmd_version(_args: argparse.Namespace, _env: Mapping[str, str]) -> int:
    print(f"auditanchor-pg {__version__}")
    return EXIT_OK


def _cmd_check_config(args: argparse.Namespace, env: Mapping[str, str]) -> int:
    roles = ("db-host", "trust-host", "admin") if args.role == "all" else (args.role,)
    problems: list[str] = []
    strict = args.strict_separation
    print(f"profile: {args.profile}")
    for role in roles:
        try:
            if role == "db-host":
                cfg = load_database_host_config(env, args.profile, strict_separation=strict)
                print(f"[db-host]    application : {_describe(cfg.app)}")
            elif role == "trust-host":
                tcfg = load_trust_host_config(env, args.profile, strict_separation=strict)
                print(f"[trust-host] db reader   : {_describe(tcfg.db_reader)}")
                print(f"             trust store : {_describe(tcfg.trust_store)}")
                print(f"             signing key : {tcfg.signing_key_path} (path only, not read)")
                print(f"             witness dir : {tcfg.witness_dir}")
            else:
                db_settings = load_db_host_bootstrap_settings(env, args.profile)
                ts_settings = load_trust_store_bootstrap_settings(env, args.profile)
                print(f"[admin]      db host     : {_describe(db_settings.admin)}")
                print(f"             trust store : {_describe(ts_settings.admin)}")
        except ConfigError as exc:
            problems.extend(f"[{role}] {p}" for p in exc.problems)
    if problems:
        raise ConfigError(problems)
    print("configuration OK")
    return EXIT_OK


def _describe(endpoint: DbEndpoint) -> str:
    return f"{endpoint.describe()} (sslmode={endpoint.sslmode})"


def _cmd_check_db(args: argparse.Namespace, env: Mapping[str, str]) -> int:
    targets = DB_TARGETS if args.target == "all" else (args.target,)
    endpoints: dict[str, tuple[DbEndpoint, bool]] = {}
    if "app" in targets:
        endpoints["app"] = (load_database_host_config(env, args.profile).app, False)
    if "trust-reader" in targets or "trust-store" in targets:
        trust = load_trust_host_config(env, args.profile)
        if "trust-reader" in targets:
            endpoints["trust-reader"] = (trust.db_reader, True)
        if "trust-store" in targets:
            endpoints["trust-store"] = (trust.trust_store, False)

    failed = False
    for name in targets:
        endpoint, expect_read_only = endpoints[name]
        try:
            report = check_connection(endpoint, expect_read_only=expect_read_only)
        except AuditAnchorError as exc:
            failed = True
            print(f"[{name}] FAILED: {exc}")
            continue
        print(
            f"[{name}] OK: PostgreSQL {report.server_version_text}, user={report.current_user}, "
            f"db={report.database}, tls={'yes' if report.ssl_in_use else 'no'}, "
            f"read_only={'yes' if report.read_only else 'no'}"
        )
    return EXIT_FAILURE if failed else EXIT_OK


def _cmd_bootstrap_db(args: argparse.Namespace, env: Mapping[str, str]) -> int:
    if args.component == "db-host":
        actions = bootstrap_db_host(load_db_host_bootstrap_settings(env, args.profile))
    else:
        actions = bootstrap_trust_store(load_trust_store_bootstrap_settings(env, args.profile))
    for line in actions:
        print(line)
    print(f"bootstrap of {args.component} complete")
    return EXIT_OK


# --------------------------------------------------------------------- wiring
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditanchor", description="AuditAnchor-PG Phase 1 foundation tooling"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, func: Callable[..., int], help_text: str, *, needs_env: bool = True):
        p = sub.add_parser(name, help=help_text)
        p.set_defaults(func=func, needs_env=needs_env)
        if needs_env:
            p.add_argument("--profile", choices=PROFILES, default="dev")
            p.add_argument("--env-file", type=Path, help="override .env / .env.test location")
            p.add_argument("--log-level", help="DEBUG, INFO, WARNING, ERROR (default INFO)")
        return p

    add("version", _cmd_version, "print the version", needs_env=False)

    p = add("check-config", _cmd_check_config, "validate configuration without connecting")
    p.add_argument("--role", choices=("db-host", "trust-host", "admin", "all"), default="all")
    p.add_argument(
        "--strict-separation",
        action="store_true",
        help="fail if variables belonging to the other host are present",
    )

    p = add("check-db", _cmd_check_db, "connect and verify privilege expectations")
    p.add_argument("--target", choices=(*DB_TARGETS, "all"), default="all")

    p = add("bootstrap-db", _cmd_bootstrap_db, "create roles, databases and schemas (superuser)")
    p.add_argument("--component", choices=("db-host", "trust-store"), required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        env: Mapping[str, str] = {}
        if args.needs_env:
            env = load_environment(args.profile, args.env_file)
            configure_logging(
                args.log_level or load_log_level(env, args.profile), _all_secrets(env)
            )
        return args.func(args, env)
    except ConfigError as exc:
        print("Configuration error:", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return EXIT_CONFIG
    except AuditAnchorError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_FAILURE


def _all_secrets(env: Mapping[str, str]) -> list[str]:
    """Collect every configured password so the log filter can mask it."""
    return [v for k, v in env.items() if k.startswith("AA_") and k.endswith("_PASSWORD") and v]
