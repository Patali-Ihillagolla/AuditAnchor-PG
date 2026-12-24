"""Executable checks of PostgreSQL behaviour that the proposal's design relies on.

The proposal (section 1.1, problem 2) says that a superuser can set
``session_replication_role = 'replica'`` so that "all normal triggers" stop
firing and changes go unlogged. These tests verify that claim on a real server
and record the nuance that drives the Phase 2 design (decision-log D-009):

* ordinary (ENABLE) triggers are suppressed in replica mode;
* triggers marked ENABLE ALWAYS still fire in replica mode;
* a superuser can nevertheless DISABLE even an ENABLE ALWAYS trigger, which is
  why the metadata reconciler (Phase 4) is still necessary.

Everything runs in a rolled-back transaction on the throw-away test database.
"""

import pytest

pytestmark = pytest.mark.integration

SETUP = """
CREATE SCHEMA probe;
CREATE TABLE probe.subject (id serial PRIMARY KEY, v text);
CREATE TABLE probe.log (id serial PRIMARY KEY, note text);
CREATE FUNCTION probe.capture() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO probe.log (note) VALUES (TG_OP);
    RETURN NEW;
END $$;
CREATE TRIGGER capture_trg AFTER INSERT ON probe.subject
    FOR EACH ROW EXECUTE FUNCTION probe.capture();
"""


def logged(conn) -> int:
    return conn.execute("SELECT count(*) FROM probe.log").fetchone()[0]


@pytest.fixture
def probe(admin_conn):
    admin_conn.execute(SETUP)
    return admin_conn


def test_baseline_trigger_logs_normal_inserts(probe):
    probe.execute("INSERT INTO probe.subject (v) VALUES ('a')")
    assert logged(probe) == 1


def test_replica_mode_suppresses_ordinary_triggers(probe):
    """Confirms the proposal's claim for default (origin-enabled) triggers."""
    probe.execute("SET LOCAL session_replication_role = replica")
    probe.execute("INSERT INTO probe.subject (v) VALUES ('hidden change')")
    assert logged(probe) == 0, "an ordinary trigger was expected to be skipped in replica mode"


def test_enable_always_trigger_still_fires_in_replica_mode(probe):
    """Refines the claim: ENABLE ALWAYS closes the replica-mode bypass (not all bypasses)."""
    probe.execute("ALTER TABLE probe.subject ENABLE ALWAYS TRIGGER capture_trg")
    probe.execute("SET LOCAL session_replication_role = replica")
    probe.execute("INSERT INTO probe.subject (v) VALUES ('still captured')")
    assert logged(probe) == 1


def test_superuser_can_still_disable_an_always_trigger(probe):
    """Why detection (reconciler) is needed even with ENABLE ALWAYS: prevention is impossible."""
    probe.execute("ALTER TABLE probe.subject ENABLE ALWAYS TRIGGER capture_trg")
    probe.execute("ALTER TABLE probe.subject DISABLE TRIGGER capture_trg")
    probe.execute("INSERT INTO probe.subject (v) VALUES ('unlogged')")
    assert logged(probe) == 0
    state = probe.execute(
        "SELECT tgenabled FROM pg_trigger WHERE tgname = 'capture_trg'"
    ).fetchone()[0]
    assert state == "D", "the catalog does record the disabled state (reconciler can compare it)"


def test_trigger_state_is_visible_in_the_catalog(probe):
    probe.execute("ALTER TABLE probe.subject ENABLE ALWAYS TRIGGER capture_trg")
    state = probe.execute(
        "SELECT tgenabled FROM pg_trigger WHERE tgname = 'capture_trg'"
    ).fetchone()[0]
    assert state == "A"
