"""Shared fixtures. Unit tests never read the developer's real .env files."""

from __future__ import annotations

import tempfile
from collections.abc import Callable
from pathlib import Path

import pytest

# Default key/witness locations for tests. They must be ABSOLUTE on every OS (a leading "/" is not
# absolute on Windows, which the loader correctly rejects) and must NOT exist, so the loader's
# "key file not created yet" branch is the one exercised. Derived from the OS temp directory;
# the folder is never created by the tests.
_ABSENT_TRUST_DIR = Path(tempfile.gettempdir()).resolve() / "auditanchor-pg-tests-absent" / "trust"
DEFAULT_KEY_PATH = str(_ABSENT_TRUST_DIR / "signing_key.pem")
DEFAULT_WITNESS_DIR = str(_ABSENT_TRUST_DIR / "witness")

# Strong, non-placeholder values that exist only inside the test process.
PASSWORDS = {
    "APP_PASSWORD": "Zq8vK2mP9xL4nT7wB3",
    "TRUST_READER_PASSWORD": "Hd5rY1cE6uJ0aS8fQ2",
    "TRUST_STORE_PASSWORD": "Mn3bV7kX9zC1pW4gR6",
    "ADMIN_PASSWORD": "Lt2yU8oI5eA3dF7hG1",
}


def build_env(profile: str = "dev", key_path: str = DEFAULT_KEY_PATH, **over):
    """Return a valid environment mapping for ``profile``; ``over`` replaces/removes keys."""
    prefix = "AA_" if profile == "dev" else "AA_TEST_"
    suffix = "dev" if profile == "dev" else "test"
    role = "aa_" if profile == "dev" else "aa_test_"
    base = {
        "DB_HOST": "127.0.0.1",
        "DB_PORT": "54329",
        "DB_NAME": f"auditanchor_{suffix}",
        "APP_USER": f"{role}app",
        "TRUST_READER_USER": f"{role}trust_reader",
        "TRUST_STORE_HOST": "127.0.0.1",
        "TRUST_STORE_PORT": "54329",
        "TRUST_STORE_NAME": f"auditanchor_trust_{suffix}",
        "TRUST_STORE_USER": f"{role}trust_store",
        "SIGNING_KEY_PATH": key_path,
        "WITNESS_DIR": DEFAULT_WITNESS_DIR,
        "ADMIN_USER": "aa_dev_admin",
        **PASSWORDS,
    }
    for key, value in over.items():
        if value is None:
            base.pop(key, None)
        else:
            base[key] = value
    return {prefix + k: v for k, v in base.items()}


@pytest.fixture
def make_env() -> Callable[..., dict[str, str]]:
    return build_env
