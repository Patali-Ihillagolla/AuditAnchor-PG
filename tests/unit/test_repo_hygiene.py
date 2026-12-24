"""Static checks on repository files: no secrets, safe Docker defaults, templates stay templates.

These run without Docker or PostgreSQL, so a regression in the shipped configuration
(for example a port published on all interfaces) is caught on every test run.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
from dotenv import dotenv_values

from auditanchor.config import load_database_host_config, load_trust_host_config
from auditanchor.errors import ConfigError

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILES = [ROOT / "docker" / "compose.dev.yml", ROOT / "docker" / "compose.test.yml"]
POWERSHELL = sorted((ROOT / "scripts" / "windows").glob("*.ps1"))
TEMPLATES = {".env.example": "dev", ".env.test.example": "test"}


@pytest.mark.parametrize("template", TEMPLATES)
def test_templates_contain_only_placeholder_passwords(template):
    values = dotenv_values(ROOT / template, interpolate=False)
    passwords = {k: v for k, v in values.items() if k.endswith("_PASSWORD")}
    assert passwords, "template should declare password variables"
    assert all(v == "REPLACE_ME" for v in passwords.values())


@pytest.mark.parametrize("template, profile", TEMPLATES.items())
def test_unedited_templates_are_rejected_by_the_loader(template, profile):
    env = {k: v for k, v in dotenv_values(ROOT / template, interpolate=False).items() if v}
    for loader in (load_database_host_config, load_trust_host_config):
        with pytest.raises(ConfigError) as info:
            loader(env, profile)
        assert any("placeholder" in p for p in info.value.problems)


@pytest.mark.parametrize("template, profile", TEMPLATES.items())
def test_dev_and_test_templates_use_separate_ports_and_roles(template, profile):
    values = dotenv_values(ROOT / template, interpolate=False)
    prefix = "AA_" if profile == "dev" else "AA_TEST_"
    assert values[prefix + "DB_PORT"] != values[prefix + "TRUST_STORE_PORT"]
    assert values[prefix + "DB_NAME"].endswith("_test") == (profile == "test")


def test_dev_and_test_stacks_do_not_collide():
    dev = dotenv_values(ROOT / ".env.example", interpolate=False)
    test = dotenv_values(ROOT / ".env.test.example", interpolate=False)
    dev_ports = {dev["AA_DB_PORT"], dev["AA_TRUST_STORE_PORT"]}
    test_ports = {test["AA_TEST_DB_PORT"], test["AA_TEST_TRUST_STORE_PORT"]}
    assert not dev_ports & test_ports


@pytest.mark.parametrize("compose", COMPOSE_FILES, ids=lambda p: p.name)
def test_compose_publishes_ports_on_loopback_only(compose):
    text = compose.read_text(encoding="utf-8")
    mappings = re.findall(r'^\s*-\s*"([^"]*:5432)"', text, flags=re.MULTILINE)
    assert len(mappings) == 2, "expected one published port per PostgreSQL server"
    assert all(m.startswith("127.0.0.1:") for m in mappings)


@pytest.mark.parametrize("compose", COMPOSE_FILES, ids=lambda p: p.name)
def test_compose_has_no_literal_credentials(compose):
    for line in compose.read_text(encoding="utf-8").splitlines():
        if re.match(r"\s*POSTGRES_(USER|PASSWORD):", line):
            assert "${" in line and ":?" in line, f"credential must be required from env: {line}"
        assert "POSTGRES_HOST_AUTH_METHOD" not in line, "never enable trust authentication"
    assert "scram-sha-256" in compose.read_text(encoding="utf-8")


def test_compose_dev_data_is_persistent_and_test_data_is_disposable():
    dev = COMPOSE_FILES[0].read_text(encoding="utf-8")
    test = COMPOSE_FILES[1].read_text(encoding="utf-8")
    assert "tmpfs:" not in dev and "db-host-data" in dev
    assert "tmpfs:" in test and "volumes:" not in test


@pytest.mark.parametrize("script", POWERSHELL, ids=lambda p: p.name)
def test_powershell_scripts_contain_no_hardcoded_secrets(script):
    text = script.read_text(encoding="utf-8")
    assert not re.search(r"(?i)password\s*=\s*['\"][^'\"$]{4,}['\"]", text)


def test_expected_windows_scripts_exist():
    names = {p.name for p in POWERSHELL}
    assert {"setup.ps1", "dev-env.ps1", "run-tests.ps1", "_common.ps1"} <= names


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="not a git checkout")
def test_gitignore_excludes_secrets_and_keeps_templates():
    def ignored(path: str) -> bool:
        return (
            subprocess.run(  # noqa: S603
                ["git", "check-ignore", "-q", path],  # noqa: S607
                cwd=ROOT,
                check=False,
            ).returncode
            == 0
        )

    for secret in (".env", ".env.test", "signing_key.pem", "x.key", "witness/a"):
        assert ignored(secret), secret
    for template in (".env.example", ".env.test.example"):
        assert not ignored(template), template


def test_gitignore_file_lists_secret_patterns():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for pattern in (".env", ".env.*", "!.env.example", "!.env.test.example", "*.pem", "*.key"):
        assert pattern in lines
