"""Smoke tests: the packaged tool starts, parses config and fails safely.

They run the real CLI in a subprocess with a temporary working directory and an
environment that is isolated from the developer's application configuration:
every inherited ``AA_*`` / ``AA_TEST_*`` variable is removed, and only the
variables a test passes explicitly are applied. Operating-system variables are
deliberately KEPT: on Windows, Winsock (used by libpq through psycopg) needs
``SYSTEMROOT`` to load its service providers, and Python itself needs it for
random-number initialisation, so a stripped environment fails there with
``WinError 10106`` / ``ImportError: no pq wrapper available``.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

from tests.conftest import PASSWORDS, build_env

pytestmark = pytest.mark.smoke
SRC = str(Path(__file__).resolve().parents[2] / "src")
# "AA_" already covers "AA_TEST_"; both are listed so the intent is explicit.
_APP_CONFIG_PREFIXES = ("AA_TEST_", "AA_")


def subprocess_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Environment for a test subprocess: OS variables kept, app configuration isolated.

    1. start from the real environment (keeps SYSTEMROOT, PATH, TEMP, ... on every OS);
    2. drop every inherited ``AA_`` / ``AA_TEST_`` variable;
    3. apply the explicitly supplied test variables;
    4. point PYTHONPATH at the project sources (last, so nothing can override it).
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith(_APP_CONFIG_PREFIXES)}
    env.update(extra or {})
    env["PYTHONPATH"] = SRC
    return env


def run_cli(args: list[str], env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "auditanchor", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        env=subprocess_env(env),
        timeout=60,
        check=False,
    )


def test_subprocess_env_keeps_os_variables_and_isolates_app_configuration(monkeypatch):
    monkeypatch.setenv("SYSTEMROOT", r"C:\Windows")  # stands in for any OS-level variable
    monkeypatch.setenv("AA_DB_NAME", "leaked_dev")
    monkeypatch.setenv("AA_TEST_DB_NAME", "leaked_test")
    monkeypatch.setenv("PYTHONPATH", "/somewhere/else")
    env = subprocess_env({"AA_APP_USER": "explicit_user"})
    assert env["SYSTEMROOT"] == r"C:\Windows"
    assert env["PATH"] == os.environ["PATH"]
    assert "AA_DB_NAME" not in env
    assert "AA_TEST_DB_NAME" not in env
    assert env["AA_APP_USER"] == "explicit_user"  # explicitly supplied values survive
    assert env["PYTHONPATH"] == SRC


def test_inherited_application_configuration_never_reaches_the_cli(tmp_path, monkeypatch):
    for key, value in build_env().items():  # a complete, VALID configuration in the parent
        monkeypatch.setenv(key, value)
    result = run_cli(["check-config"], {}, tmp_path)
    assert result.returncode == 2, "the child must not see the parent's AA_* variables"
    assert "AA_DB_NAME is required" in result.stderr


def test_package_imports_and_reports_version(tmp_path):
    result = subprocess.run(
        [sys.executable, "-c", "import auditanchor; print(auditanchor.__version__)"],
        capture_output=True,
        text=True,
        env=subprocess_env(),
        cwd=tmp_path,
        check=True,
    )
    assert result.stdout.strip() == "0.1.0"


def test_cli_version(tmp_path):
    result = run_cli(["version"], {}, tmp_path)
    assert result.returncode == 0
    assert "auditanchor-pg 0.1.0" in result.stdout


def test_check_config_succeeds_and_does_not_print_secrets(tmp_path):
    result = run_cli(["check-config"], build_env(), tmp_path)
    assert result.returncode == 0, result.stderr
    assert "configuration OK" in result.stdout
    for secret in PASSWORDS.values():
        assert secret not in result.stdout + result.stderr


def test_check_config_fails_with_exit_code_2_when_empty(tmp_path):
    result = run_cli(["check-config"], {}, tmp_path)
    assert result.returncode == 2
    assert "AA_DB_NAME is required" in result.stderr


def test_check_config_reports_problems_without_leaking_the_bad_value(tmp_path):
    result = run_cli(["check-config"], build_env(APP_PASSWORD="hunter2"), tmp_path)
    assert result.returncode == 2
    assert "AA_APP_PASSWORD" in result.stderr
    assert "hunter2" not in result.stdout + result.stderr


def test_test_profile_reads_only_test_variables(tmp_path):
    ok = run_cli(["check-config", "--profile", "test"], build_env("test"), tmp_path)
    assert ok.returncode == 0, ok.stderr
    wrong = run_cli(["check-config", "--profile", "test"], build_env("dev"), tmp_path)
    assert wrong.returncode == 2


def test_check_db_reports_unreachable_server_cleanly(tmp_path):
    env = build_env(DB_PORT="1", TRUST_STORE_PORT="1")
    result = run_cli(["check-db", "--target", "app"], env, tmp_path)
    assert result.returncode == 1
    assert "FAILED" in result.stdout
    assert "Traceback" not in result.stdout + result.stderr
    for secret in PASSWORDS.values():
        assert secret not in result.stdout + result.stderr
