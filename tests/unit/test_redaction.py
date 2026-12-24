import logging
import pickle

import pytest

from auditanchor.config import DbEndpoint
from auditanchor.logging_setup import configure_logging
from auditanchor.redaction import REDACTED, RedactingFilter, Secret, redact_text

pytestmark = pytest.mark.unit

SECRET = "Zq8vK2mP9xL4nT7wB3"


def test_secret_masks_every_text_form():
    s = Secret(SECRET)
    assert SECRET not in repr(s)
    assert SECRET not in str(s)
    assert SECRET not in f"{s}"
    assert SECRET not in "%s %r" % (s, s)  # noqa: UP031 - exercising %-formatting on purpose
    assert s.reveal() == SECRET


def test_secret_is_immutable_unhashable_and_unpicklable():
    s = Secret(SECRET)
    with pytest.raises(AttributeError):
        s._value = "x"
    with pytest.raises(TypeError):
        hash(s)
    with pytest.raises(TypeError):
        pickle.dumps(s)


def test_secret_equality_and_truthiness():
    assert Secret("a-long-secret") == Secret("a-long-secret")
    assert Secret("a-long-secret") != Secret("different-secret")
    assert not Secret("")
    assert Secret("x")


def test_endpoint_repr_and_describe_do_not_leak_password():
    ep = DbEndpoint("127.0.0.1", 5432, "db", "user", Secret(SECRET), "prefer")
    assert SECRET not in repr(ep)
    assert SECRET not in ep.describe()
    assert ep.connect_kwargs()["password"] == SECRET  # only the explicit kwargs expose it


def test_endpoint_without_password_omits_the_key():
    ep = DbEndpoint("127.0.0.1", 5432, "db", "user", Secret(""), "prefer")
    assert "password" not in ep.connect_kwargs()


@pytest.mark.parametrize(
    "text",
    [
        "connecting with password=hunter2hunter2",
        'password: "hunter2 hunter2"',
        "postgresql://alice:hunter2hunter2@db.example:5432/x",
        "PASSWD = hunter2hunter2",
    ],
)
def test_redact_text_patterns(text):
    assert "hunter2" not in redact_text(text)
    assert REDACTED in redact_text(text)


def test_redact_text_known_values_longest_first():
    out = redact_text("a=abcdefgh b=abcdefghijkl", ["abcdefgh", "abcdefghijkl"])
    assert "abcdefgh" not in out
    assert out.count(REDACTED) == 2


def test_redact_text_ignores_very_short_secrets():
    assert redact_text("the cat sat", ["cat"]) == "the cat sat"


def test_filter_redacts_message_args_and_exception_text():
    flt = RedactingFilter([SECRET])
    try:
        raise RuntimeError(f"failed with {SECRET}")
    except RuntimeError:
        import sys

        record = logging.LogRecord(
            "t", logging.ERROR, __file__, 1, "value=%s", (SECRET,), sys.exc_info()
        )
    flt.filter(record)
    formatted = logging.Formatter().format(record)
    assert SECRET not in formatted
    assert REDACTED in formatted


def test_configure_logging_end_to_end(capsys):
    configure_logging("INFO", [SECRET])
    logging.getLogger("auditanchor.test").info("connecting using %s", SECRET)
    assert SECRET not in capsys.readouterr().err


def test_configure_logging_is_idempotent_and_validates_level():
    configure_logging("INFO")
    configure_logging("DEBUG")
    ours = [h for h in logging.getLogger().handlers if getattr(h, "_auditanchor_handler", False)]
    assert len(ours) == 1
    from auditanchor.errors import ConfigError

    with pytest.raises(ConfigError):
        configure_logging("LOUD")
