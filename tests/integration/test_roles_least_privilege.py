"""Verifies the least-privilege posture that bootstrap-db establishes.

Phase 1 has no audit tables yet, so privileges are verified on the schemas and
on throw-away probe tables created inside transactions that are rolled back.
"""

import psycopg
import pytest

from auditanchor.bootstrap import bootstrap_db_host, bootstrap_trust_store
from auditanchor.config import load_environment, load_trust_store_bootstrap_settings
from auditanchor.db import connect
from tests.integration.conftest import expect_denied

pytestmark = pytest.mark.integration


def role_row(conn, name):
    return conn.execute(
        "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolcanlogin, "
        "rolinherit FROM pg_roles WHERE rolname = %s",
        (name,),
    ).fetchone()


def test_roles_have_no_dangerous_attributes(cluster, admin_conn):
    b = cluster.bootstrap
    for name, can_login in ((b.app_user, True), (b.reader_user, True), (b.owner_role, False)):
        row = role_row(admin_conn, name)
        assert row is not None, name
        superuser, createdb, createrole, replication, bypassrls, canlogin, _inherit = row
        assert not (superuser or createdb or createrole or replication or bypassrls), name
        assert canlogin is can_login, name


def test_owner_role_has_no_password(cluster, admin_conn):
    row = admin_conn.execute(
        "SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = %s",
        (cluster.bootstrap.owner_role,),
    ).fetchone()
    assert row[0] is True


def test_passwords_are_stored_as_scram_verifiers_never_plaintext(cluster, admin_conn):
    b = cluster.bootstrap
    for name, secret in ((b.app_user, b.app_password), (b.reader_user, b.reader_password)):
        stored = admin_conn.execute(
            "SELECT rolpassword FROM pg_authid WHERE rolname = %s", (name,)
        ).fetchone()[0]
        assert stored.startswith("SCRAM-SHA-256$")
        assert secret.reveal() not in stored


def test_trust_reader_default_is_read_only(cluster, admin_conn):
    configs = admin_conn.execute(
        "SELECT unnest(setconfig) FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole "
        "WHERE r.rolname = %s AND s.setdatabase = 0",
        (cluster.bootstrap.reader_user,),
    ).fetchall()
    assert ("default_transaction_read_only=on",) in configs


def test_public_cannot_use_or_create_in_public_schema(cluster, admin_conn):
    row = admin_conn.execute(
        "SELECT has_schema_privilege(%s, 'public', 'CREATE'), "
        "has_schema_privilege(%s, 'public', 'USAGE')",
        (cluster.bootstrap.app_user, cluster.bootstrap.app_user),
    ).fetchone()
    assert row == (False, False)


def test_application_has_no_access_to_audit_schema(cluster, admin_conn):
    app = cluster.bootstrap.app_user
    for privilege in ("USAGE", "CREATE"):
        assert admin_conn.execute(
            "SELECT has_schema_privilege(%s, 'audit', %s)", (app, privilege)
        ).fetchone() == (False,)


def test_no_default_privileges_for_application_in_audit_schema(cluster, admin_conn):
    """Defence in depth: even without schema USAGE, new audit tables must not auto-grant to app."""
    app = cluster.bootstrap.app_user
    acls = admin_conn.execute(
        "SELECT unnest(d.defaclacl)::text FROM pg_default_acl d "
        "JOIN pg_namespace n ON n.oid = d.defaclnamespace WHERE n.nspname = 'audit'"
    ).fetchall()
    assert not [a for (a,) in acls if a.startswith(f"{app}=")]


def test_application_is_blocked_from_future_audit_tables(cluster, admin_conn):
    owner, app = cluster.bootstrap.owner_role, cluster.bootstrap.app_user
    admin_conn.execute(f'SET LOCAL ROLE "{owner}"')
    admin_conn.execute("CREATE TABLE audit.probe_entries (id int PRIMARY KEY, payload text)")
    admin_conn.execute("INSERT INTO audit.probe_entries VALUES (1, 'x')")
    admin_conn.execute("RESET ROLE")

    admin_conn.execute(f'SET LOCAL ROLE "{app}"')
    for statement in (
        "SELECT * FROM audit.probe_entries",
        "INSERT INTO audit.probe_entries VALUES (2, 'y')",
        "UPDATE audit.probe_entries SET payload = 'z'",
        "DELETE FROM audit.probe_entries",
        "TRUNCATE audit.probe_entries",
        "DROP TABLE audit.probe_entries",
    ):
        expect_denied(admin_conn, statement)


def test_application_can_use_app_schema_with_dml_only(cluster, admin_conn):
    owner, app = cluster.bootstrap.owner_role, cluster.bootstrap.app_user
    admin_conn.execute(f'SET LOCAL ROLE "{owner}"')
    admin_conn.execute("CREATE TABLE app.probe_rows (id int PRIMARY KEY, v text)")
    admin_conn.execute("RESET ROLE")

    admin_conn.execute(f'SET LOCAL ROLE "{app}"')
    admin_conn.execute("INSERT INTO app.probe_rows VALUES (1, 'a')")
    admin_conn.execute("UPDATE app.probe_rows SET v = 'b' WHERE id = 1")
    assert admin_conn.execute("SELECT v FROM app.probe_rows").fetchone() == ("b",)
    admin_conn.execute("DELETE FROM app.probe_rows")
    expect_denied(admin_conn, "ALTER TABLE app.probe_rows DISABLE TRIGGER ALL")  # not the owner
    expect_denied(admin_conn, "DROP TABLE app.probe_rows")
    expect_denied(admin_conn, "CREATE TABLE app.rogue (id int)")


def test_trust_reader_can_select_audit_but_not_write_or_read_app(cluster, admin_conn):
    owner, reader = cluster.bootstrap.owner_role, cluster.bootstrap.reader_user
    admin_conn.execute(f'SET LOCAL ROLE "{owner}"')
    admin_conn.execute("CREATE TABLE audit.probe_entries (id int PRIMARY KEY, payload text)")
    admin_conn.execute("INSERT INTO audit.probe_entries VALUES (1, 'x')")
    admin_conn.execute("CREATE TABLE app.probe_rows (id int PRIMARY KEY)")
    admin_conn.execute("RESET ROLE")

    admin_conn.execute(f'SET LOCAL ROLE "{reader}"')
    assert admin_conn.execute("SELECT count(*) FROM audit.probe_entries").fetchone() == (1,)
    expect_denied(admin_conn, "INSERT INTO audit.probe_entries VALUES (2, 'y')")
    expect_denied(admin_conn, "DELETE FROM audit.probe_entries")
    expect_denied(admin_conn, "SELECT * FROM app.probe_rows")  # open decision D-010
    expect_denied(admin_conn, "CREATE TABLE audit.rogue (id int)")


def test_real_trust_reader_session_rejects_writes(cluster):
    """Uses a genuine login as the reader, so the role-level read-only default applies."""
    with (
        connect(cluster.trust_host.db_reader) as conn,
        pytest.raises(psycopg.errors.ReadOnlySqlTransaction),
    ):
        conn.execute("CREATE TEMP TABLE should_fail (id int)")


def test_unprivileged_roles_cannot_change_session_replication_role(cluster):
    for endpoint in (cluster.db_host.app, cluster.trust_host.db_reader):
        with connect(endpoint) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SET session_replication_role = replica")


def _same_server(a, b) -> bool:
    return (a.host, a.port) == (b.host, b.port)


def test_roles_cannot_connect_to_each_others_databases(cluster, admin_conn):
    """Database-host roles and trust-store roles must not reach each other's databases.

    On one shared server this is enforced by CONNECT privileges; on two separate servers
    (the Docker layout) the roles must not even exist on the other server.
    """
    store = cluster.trust_host.trust_store
    host_roles = (cluster.bootstrap.app_user, cluster.bootstrap.reader_user)
    if _same_server(store, cluster.bootstrap.admin):
        assert admin_conn.execute(
            "SELECT has_database_privilege(%s, current_database(), 'CONNECT')", (store.user,)
        ).fetchone() == (False,)
        for role in host_roles:
            assert admin_conn.execute(
                "SELECT has_database_privilege(%s, %s, 'CONNECT')", (role, store.dbname)
            ).fetchone() == (False,)
        return
    assert admin_conn.execute(
        "SELECT count(*) FROM pg_roles WHERE rolname = %s", (store.user,)
    ).fetchone() == (0,)
    store_admin = load_trust_store_bootstrap_settings(load_environment("test"), "test").admin
    with connect(store_admin) as conn:
        for role in host_roles:
            assert conn.execute(
                "SELECT count(*) FROM pg_roles WHERE rolname = %s", (role,)
            ).fetchone() == (0,)


def test_bootstrap_is_idempotent(cluster):
    first = bootstrap_db_host(cluster.bootstrap)
    second = bootstrap_db_host(cluster.bootstrap)
    assert any("updated" in line for line in second)
    assert [line for line in first if line.startswith("applied")] == [
        line for line in second if line.startswith("applied")
    ]
    settings = load_trust_store_bootstrap_settings(load_environment("test"), "test")
    assert bootstrap_trust_store(settings)
