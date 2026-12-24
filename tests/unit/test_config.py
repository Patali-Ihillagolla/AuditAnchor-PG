import os
import stat
from pathlib import Path

import pytest

from auditanchor.config import (
    load_database_host_config,
    load_db_host_bootstrap_settings,
    load_environment,
    load_trust_host_config,
    load_trust_store_bootstrap_settings,
)
from auditanchor.errors import ConfigError
from tests.conftest import PASSWORDS, build_env

pytestmark = pytest.mark.unit
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permission semantics")


def problems_of(call, *args, **kwargs) -> list[str]:
    with pytest.raises(ConfigError) as info:
        call(*args, **kwargs)
    return info.value.problems


# ------------------------------------------------------------------ happy path
@pytest.mark.parametrize("profile", ["dev", "test"])
def test_valid_configuration_loads_for_every_role(profile):
    env = build_env(profile)
    db = load_database_host_config(env, profile)
    trust = load_trust_host_config(env, profile)
    boot = load_db_host_bootstrap_settings(env, profile)
    store = load_trust_store_bootstrap_settings(env, profile)

    assert db.app.dbname.endswith("_test") == (profile == "test")
    assert db.app.password.reveal() == PASSWORDS["APP_PASSWORD"]
    assert trust.db_reader.user.endswith("trust_reader")
    assert trust.trust_store.dbname != trust.db_reader.dbname
    assert boot.admin.dbname == "postgres"
    assert store.admin.user == "aa_dev_admin"


def test_default_role_names_differ_between_profiles():
    dev = load_database_host_config(build_env("dev", APP_USER=None), "dev")
    test = load_database_host_config(build_env("test", APP_USER=None), "test")
    assert dev.owner_role == "aa_owner" and test.owner_role == "aa_test_owner"
    assert dev.app.user == "aa_app" and test.app.user == "aa_test_app"


def test_database_host_config_has_no_trust_host_material():
    cfg = load_database_host_config(build_env(), "dev")
    text = repr(cfg)
    assert "signing" not in text.lower()
    assert not any(secret in text for secret in PASSWORDS.values())


# ---------------------------------------------------------------- required values
def test_all_missing_values_are_reported_together():
    problems = problems_of(load_trust_host_config, {}, "dev")
    for expected in (
        "AA_DB_NAME",
        "AA_TRUST_READER_PASSWORD",
        "AA_TRUST_STORE_NAME",
        "AA_TRUST_STORE_USER",
        "AA_SIGNING_KEY_PATH",
        "AA_WITNESS_DIR",
    ):
        assert any(expected in p for p in problems), expected


def test_unknown_profile_is_rejected():
    assert problems_of(load_database_host_config, {}, "prod")


@pytest.mark.parametrize("port", ["0", "70000", "abc", "-1"])
def test_invalid_ports(port):
    problems = problems_of(load_database_host_config, build_env(DB_PORT=port), "dev")
    assert any("AA_DB_PORT" in p for p in problems)


@pytest.mark.parametrize("name", ["Audit-DB", "1db", "a;drop table x", "x" * 64, "UPPER"])
def test_invalid_identifiers_are_rejected(name):
    problems = problems_of(load_database_host_config, build_env(DB_NAME=name), "dev")
    assert any("AA_DB_NAME" in p for p in problems)


# ---------------------------------------------------------------------- secrets
@pytest.mark.parametrize("value", ["REPLACE_ME", "please-change-me-now", "ChangeMe123456789"])
def test_placeholder_passwords_are_rejected(value):
    problems = problems_of(load_database_host_config, build_env(APP_PASSWORD=value), "dev")
    assert any("placeholder" in p for p in problems)


def test_short_password_is_rejected_and_never_echoed():
    problems = problems_of(load_database_host_config, build_env(APP_PASSWORD="short"), "dev")
    assert any("at least 12" in p for p in problems)
    assert not any("short" in p.replace("AA_APP_PASSWORD", "") for p in problems)


def test_missing_password_is_required_except_for_admin():
    assert problems_of(load_database_host_config, build_env(APP_PASSWORD=None), "dev")
    settings = load_db_host_bootstrap_settings(build_env(ADMIN_PASSWORD=None), "dev")
    assert not settings.admin.password  # peer/trust authentication for local admin


def test_error_messages_never_contain_secret_values():
    env = build_env(APP_PASSWORD="tiny", TRUST_READER_USER="aa_app")
    problems = problems_of(load_db_host_bootstrap_settings, env, "dev")
    joined = " ".join(problems)
    assert "tiny" not in joined
    assert not any(secret in joined for secret in PASSWORDS.values())


# --------------------------------------------------------------- least privilege
def test_roles_must_be_distinct():
    problems = problems_of(
        load_db_host_bootstrap_settings, build_env(TRUST_READER_USER="aa_app"), "dev"
    )
    assert any("distinct" in p for p in problems)


def test_admin_role_must_differ_from_application_roles():
    problems = problems_of(load_db_host_bootstrap_settings, build_env(ADMIN_USER="aa_app"), "dev")
    assert any("distinct" in p for p in problems)


def test_trust_store_must_be_a_different_database():
    env = build_env(TRUST_STORE_NAME="auditanchor_dev")
    problems = problems_of(load_trust_host_config, env, "dev")
    assert any("different database" in p for p in problems)


# ------------------------------------------------------------- dev/test isolation
def test_test_profile_requires_test_database_names():
    problems = problems_of(
        load_database_host_config, build_env("test", DB_NAME="auditanchor_dev"), "test"
    )
    assert any("_test" in p for p in problems)


def test_dev_profile_refuses_test_database_names():
    problems = problems_of(load_database_host_config, build_env("dev", DB_NAME="x_test"), "dev")
    assert any("must not end with '_test'" in p for p in problems)


def test_profiles_do_not_read_each_others_variables():
    only_test = build_env("test")
    assert problems_of(load_database_host_config, only_test, "dev")  # AA_* absent


# ------------------------------------------------------------------- TLS policy
@pytest.mark.parametrize("mode", ["disable", "allow", "prefer"])
def test_remote_hosts_reject_weak_ssl_modes(mode):
    env = build_env(DB_HOST="db.example.org", DB_SSLMODE=mode)
    assert any(
        "not allowed for non-loopback" in p
        for p in problems_of(load_database_host_config, env, "dev")
    )


def test_remote_host_defaults_to_verify_full():
    cfg = load_database_host_config(build_env(DB_HOST="db.example.org"), "dev")
    assert cfg.app.sslmode == "verify-full"


@pytest.mark.parametrize("mode", ["require", "verify-ca", "verify-full"])
def test_remote_hosts_accept_strong_ssl_modes(mode):
    cfg = load_database_host_config(build_env(DB_HOST="db.example.org", DB_SSLMODE=mode), "dev")
    assert cfg.app.sslmode == mode


def test_unknown_ssl_mode_and_missing_root_cert_are_rejected():
    env = build_env(DB_SSLMODE="sometimes", DB_SSLROOTCERT="/no/such/ca.crt")
    problems = problems_of(load_database_host_config, env, "dev")
    assert any("SSLMODE" in p for p in problems)
    assert any("SSLROOTCERT" in p for p in problems)


# ----------------------------------------------------------------- signing keys
def test_signing_key_path_must_be_absolute():
    problems = problems_of(load_trust_host_config, build_env(SIGNING_KEY_PATH="keys/k.pem"), "dev")
    assert any("absolute" in p for p in problems)


@posix_only
def test_existing_key_file_with_loose_permissions_is_rejected(tmp_path: Path):
    key = tmp_path / "signing_key.pem"
    key.write_text("not a real key")
    key.chmod(0o644)
    problems = problems_of(load_trust_host_config, build_env(key_path=str(key)), "dev")
    assert any("chmod 600" in p for p in problems)
    key.chmod(0o600)
    cfg = load_trust_host_config(build_env(key_path=str(key)), "dev")
    assert cfg.signing_key_path == key
    assert key.read_text() == "not a real key"  # the loader never modifies the file


def test_signing_key_content_is_never_read(tmp_path: Path, monkeypatch):
    key = tmp_path / "k.pem"
    key.write_text("x")
    key.chmod(0o600)
    original_open = Path.open
    original_read_text = Path.read_text

    def guard(self, *a, **k):
        assert self != key, "loader must not open the signing key"
        return original_open(self, *a, **k)

    def guard_text(self, *a, **k):
        assert self != key, "loader must not read the signing key"
        return original_read_text(self, *a, **k)

    monkeypatch.setattr(Path, "open", guard)
    monkeypatch.setattr(Path, "read_text", guard_text)
    load_trust_host_config(build_env(key_path=str(key)), "dev")


# ------------------------------------------------------------ host separation
def test_strict_separation_on_database_host():
    problems = problems_of(load_database_host_config, build_env(), "dev", strict_separation=True)
    joined = " ".join(problems)
    assert "AA_SIGNING_KEY_PATH" in joined
    assert "AA_TRUST_READER_PASSWORD" in joined
    assert "AA_ADMIN_PASSWORD" in joined


def test_strict_separation_passes_with_only_own_variables():
    env = build_env(
        SIGNING_KEY_PATH=None,
        TRUST_READER_PASSWORD=None,
        TRUST_STORE_PASSWORD=None,
        ADMIN_PASSWORD=None,
    )
    assert load_database_host_config(env, "dev", strict_separation=True)


def test_strict_separation_on_trust_host():
    problems = problems_of(load_trust_host_config, build_env(), "dev", strict_separation=True)
    assert any("AA_APP_PASSWORD" in p for p in problems)


# --------------------------------------------------------------- env file loading
def write_env(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text)
    path.chmod(mode)
    return path


def test_environment_overrides_file(tmp_path: Path):
    f = write_env(tmp_path / ".env", "AA_DB_NAME=from_file\nAA_DB_PORT=1111\n")
    env = load_environment("dev", f, base_env={"AA_DB_NAME": "from_env"})
    assert env["AA_DB_NAME"] == "from_env"
    assert env["AA_DB_PORT"] == "1111"


def test_env_file_values_are_literal_no_interpolation(tmp_path: Path):
    f = write_env(tmp_path / ".env", "AA_APP_PASSWORD=pa$$word${HOME}x\n")
    env = load_environment("dev", f, base_env={"HOME": "/home/x"})
    assert env["AA_APP_PASSWORD"] == "pa$$word${HOME}x"


def test_missing_explicit_env_file_is_an_error(tmp_path: Path):
    with pytest.raises(ConfigError):
        load_environment("dev", tmp_path / "nope.env", base_env={})


def test_missing_default_env_file_is_fine(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert load_environment("dev", base_env={"AA_X": "1"}) == {"AA_X": "1"}


@posix_only
def test_world_readable_env_file_is_rejected(tmp_path: Path):
    f = write_env(tmp_path / ".env", "AA_DB_NAME=x\n", mode=0o644)
    with pytest.raises(ConfigError) as info:
        load_environment("dev", f, base_env={})
    assert "chmod 600" in str(info.value)
    assert stat.S_IMODE(f.stat().st_mode) == 0o644  # we report, never silently change


def test_default_env_file_differs_per_profile(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write_env(tmp_path / ".env", "AA_DB_NAME=dev_db\n")
    write_env(tmp_path / ".env.test", "AA_TEST_DB_NAME=x_test\n")
    assert "AA_DB_NAME" in load_environment("dev", base_env={})
    assert "AA_TEST_DB_NAME" in load_environment("test", base_env={})


# ------------------------------------------------- separate trust-host administrator
def test_trust_store_admin_falls_back_to_shared_admin():
    store = load_trust_store_bootstrap_settings(build_env(), "dev")
    assert store.admin.user == "aa_dev_admin"
    assert store.admin.password.reveal() == PASSWORDS["ADMIN_PASSWORD"]


def test_trust_store_can_have_its_own_administrator():
    env = build_env(
        TRUST_STORE_ADMIN_USER="aa_trust_admin",
        TRUST_STORE_ADMIN_PASSWORD="Wq4nB8vC2xZ6mK0tY5",
    )
    store = load_trust_store_bootstrap_settings(env, "dev")
    db = load_db_host_bootstrap_settings(env, "dev")
    assert store.admin.user == "aa_trust_admin"
    assert store.admin.password.reveal() == "Wq4nB8vC2xZ6mK0tY5"
    assert db.admin.user == "aa_dev_admin"  # the database host keeps its own administrator


def test_trust_store_admin_password_is_validated():
    env = build_env(TRUST_STORE_ADMIN_USER="aa_trust_admin", TRUST_STORE_ADMIN_PASSWORD="short")
    problems = problems_of(load_trust_store_bootstrap_settings, env, "dev")
    assert any("AA_TRUST_STORE_ADMIN_PASSWORD" in p and "at least 12" in p for p in problems)


@pytest.mark.parametrize("loader", [load_database_host_config, load_trust_host_config])
def test_strict_separation_rejects_trust_store_admin_password(loader):
    env = build_env(TRUST_STORE_ADMIN_PASSWORD="Wq4nB8vC2xZ6mK0tY5")
    with pytest.raises(ConfigError) as info:
        loader(env, "dev", strict_separation=True)
    assert any("TRUST_STORE_ADMIN_PASSWORD" in p for p in info.value.problems)
