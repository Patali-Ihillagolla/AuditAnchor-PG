import re

import pytest

from auditanchor.bootstrap import (
    SQL_DIR,
    discover_sql_files,
    quote_ident,
    render_sql,
)
from auditanchor.errors import BootstrapError

pytestmark = pytest.mark.unit

VALUES = {
    "db_name": "auditanchor_dev",
    "owner_role": "aa_owner",
    "app_role": "aa_app",
    "trust_reader_role": "aa_trust_reader",
}


def test_quote_ident_accepts_safe_names():
    assert quote_ident("aa_app") == '"aa_app"'


@pytest.mark.parametrize(
    "bad", ["", "Aa", "1abc", 'a"b', "a b", "a;b", "a--b", "x" * 64, "ünï", "a'b"]
)
def test_quote_ident_rejects_unsafe_names(bad):
    with pytest.raises(BootstrapError):
        quote_ident(bad)


def test_render_sql_substitutes_quoted_identifiers():
    out = render_sql("GRANT CONNECT ON DATABASE {{db_name}} TO {{ app_role }};", VALUES)
    assert out == 'GRANT CONNECT ON DATABASE "auditanchor_dev" TO "aa_app";'


def test_render_sql_rejects_unknown_placeholders_and_unsafe_values():
    with pytest.raises(BootstrapError):
        render_sql("{{nope}}", VALUES)
    with pytest.raises(BootstrapError):
        render_sql("{{db_name}}", {**VALUES, "db_name": 'x"; DROP DATABASE y; --'})


def test_shipped_sql_files_render_completely():
    files = discover_sql_files()
    assert [f.name for f in files] == sorted(f.name for f in files)
    assert len(files) >= 2
    for path in files:
        rendered = render_sql(path.read_text(encoding="utf-8"), VALUES)
        assert "{{" not in rendered and "}}" not in rendered, path.name


def test_shipped_sql_never_grants_to_public_or_application_on_audit():
    text = "\n".join(
        render_sql(f.read_text(encoding="utf-8"), VALUES) for f in discover_sql_files()
    )
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("--"))
    assert not re.search(r"(?i)\bGRANT\b[^;]*\bTO\s+PUBLIC\b", code)
    assert not re.search(r"(?i)\bGRANT\b[^;]*\bON\s+SCHEMA\s+audit\b[^;]*\"aa_app\"", code)
    assert not re.search(r"(?i)\bPASSWORD\b", code), "SQL scripts must never carry passwords"


def test_discover_rejects_badly_named_files(tmp_path):
    (tmp_path / "010_ok.sql").write_text("select 1;")
    (tmp_path / "oops.sql").write_text("select 1;")
    with pytest.raises(BootstrapError):
        discover_sql_files(tmp_path)


def test_discover_requires_directory(tmp_path):
    with pytest.raises(BootstrapError):
        discover_sql_files(tmp_path / "missing")
    assert SQL_DIR.is_dir()
