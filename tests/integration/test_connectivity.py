from dataclasses import replace

import pytest

from auditanchor.db import check_connection, connect
from auditanchor.errors import DatabaseConnectionError, DatabaseError
from auditanchor.redaction import Secret

pytestmark = pytest.mark.integration


def test_application_role_connects_and_is_not_superuser(cluster):
    report = check_connection(cluster.db_host.app)
    assert report.current_user == cluster.db_host.app.user
    assert report.database == cluster.db_host.app.dbname
    assert not report.is_superuser
    assert report.server_version >= 140000


def test_trust_reader_connects_with_read_only_sessions(cluster):
    report = check_connection(cluster.trust_host.db_reader, expect_read_only=True)
    assert report.read_only
    assert not report.is_superuser


def test_trust_store_connects(cluster):
    report = check_connection(cluster.trust_host.trust_store)
    assert report.database == cluster.trust_host.trust_store.dbname


def test_application_role_is_not_read_only_so_the_reader_check_is_meaningful(cluster):
    with pytest.raises(DatabaseError, match="not read-only"):
        check_connection(cluster.db_host.app, expect_read_only=True)


def test_superuser_session_is_refused_unless_explicitly_allowed(cluster):
    with pytest.raises(DatabaseError, match="superuser"):
        check_connection(cluster.admin_on_target)
    assert check_connection(cluster.admin_on_target, allow_superuser=True).is_superuser


def test_wrong_password_fails_without_leaking_it(cluster):
    wrong = "definitely-not-the-password-123"
    endpoint = replace(cluster.db_host.app, password=Secret(wrong))
    with pytest.raises(DatabaseConnectionError) as info:
        connect(endpoint)
    assert wrong not in str(info.value)
    assert cluster.db_host.app.password.reveal() not in str(info.value)


def test_unreachable_server_raises_connection_error(cluster):
    endpoint = replace(cluster.db_host.app, port=1)
    with pytest.raises(DatabaseConnectionError):
        connect(endpoint, connect_timeout=2)
