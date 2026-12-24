"""Integration fixtures: a real PostgreSQL server configured through ``.env.test``.

Behaviour (deliberately explicit, so a skipped test is never mistaken for a pass):

* No ``AA_TEST_*`` variables at all   -> tests are SKIPPED (reason shown by ``-ra``).
* Variables present but invalid       -> tests FAIL (a broken setup must be noticed).
* Server unreachable                  -> SKIPPED, or FAILED when AA_REQUIRE_INTEGRATION=1.

The tests only ever touch databases whose names end in ``_test`` (enforced by
the config loader) and wrap every probe in a transaction that is rolled back.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace

import psycopg
import pytest

from auditanchor.bootstrap import bootstrap_db_host, bootstrap_trust_store
from auditanchor.config import (
    DatabaseHostConfig,
    DbEndpoint,
    DbHostBootstrapSettings,
    TrustHostConfig,
    load_database_host_config,
    load_db_host_bootstrap_settings,
    load_environment,
    load_trust_host_config,
    load_trust_store_bootstrap_settings,
)
from auditanchor.db import connect
from auditanchor.errors import ConfigError, DatabaseConnectionError


def skip_or_fail(reason: str) -> None:
    if os.environ.get("AA_REQUIRE_INTEGRATION") == "1":
        pytest.fail(reason, pytrace=False)
    pytest.skip(reason)


@dataclass(frozen=True)
class Cluster:
    db_host: DatabaseHostConfig
    trust_host: TrustHostConfig
    bootstrap: DbHostBootstrapSettings

    @property
    def admin_on_target(self) -> DbEndpoint:
        return replace(self.bootstrap.admin, dbname=self.bootstrap.db_name)


@pytest.fixture(scope="session")
def cluster() -> Cluster:
    env = load_environment("test")
    if not any(key.startswith("AA_TEST_") for key in env):
        skip_or_fail("no AA_TEST_* configuration found (copy .env.test.example to .env.test)")
    try:
        db_host = load_database_host_config(env, "test")
        trust_host = load_trust_host_config(env, "test")
        db_boot = load_db_host_bootstrap_settings(env, "test")
        ts_boot = load_trust_store_bootstrap_settings(env, "test")
    except ConfigError as exc:
        pytest.fail(f"AA_TEST_* configuration is present but invalid: {exc}", pytrace=False)
    try:
        # AA_TEST_SKIP_BOOTSTRAP=1 audits a cluster as it currently is, without first
        # re-asserting the expected state (otherwise bootstrap would "heal" drift).
        if os.environ.get("AA_TEST_SKIP_BOOTSTRAP") != "1":
            bootstrap_db_host(db_boot)
            bootstrap_trust_store(ts_boot)
        else:
            connect(db_boot.admin).close()  # still verifies the server is reachable
    except DatabaseConnectionError as exc:
        skip_or_fail(f"PostgreSQL test server unreachable: {exc}")
    except Exception as exc:  # BootstrapError and friends: a real failure
        pytest.fail(f"bootstrap of the test cluster failed: {exc}", pytrace=False)
    return Cluster(db_host, trust_host, db_boot)


@pytest.fixture
def admin_conn(cluster: Cluster):
    """Superuser session on the test database; everything is rolled back afterwards."""
    conn = connect(cluster.admin_on_target)
    try:
        yield conn
    finally:
        conn.rollback()
        conn.close()


def expect_denied(conn: psycopg.Connection, statement: str) -> None:
    """Assert a statement fails with insufficient_privilege, keeping the transaction usable."""
    with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
        conn.execute(statement)  # type: ignore[arg-type]
