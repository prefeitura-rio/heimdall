"""Slow-query logs never carry the literal values of a sensitive statement (DEV-984).

``DatabaseMonitor._sanitize_query`` runs on every slow query before its text
goes to ``extra_fields.query_statement`` of the ``slow_query`` log. When the
statement mentions a sensitive pattern (password, token, secret, key) it used to
replace each single quote with ``'***'``, so ``password = 'hunter2'`` was logged
as ``password = '***'hunter2'***'`` with the value still in clear. These tests
assert that every quoted literal of such a statement is replaced by one marker,
that the rest of the SQL stays readable for diagnosis, and that the real log
line written by the ``StructuredFormatter`` holds none of the values.
"""

import json
import logging
import time

import pytest

from app.logging_config import StructuredFormatter
from app.services.database_monitor import DatabaseMonitor

SECRET = "hunter2"  # synthetic
TOKEN = "tok_9f8e7d6c5b4a"  # synthetic
MARKER = "'***'"
COMMENT_MARKER = "/* *** */"


@pytest.fixture
def monitor() -> DatabaseMonitor:
    return DatabaseMonitor()


def test_issue_example_drops_the_password(monitor):
    sanitized = monitor._sanitize_query(
        f"UPDATE users SET password = '{SECRET}' WHERE id = 5"
    )

    assert SECRET not in sanitized
    assert sanitized == f"UPDATE users SET password = {MARKER} WHERE id = 5"


def test_every_literal_is_masked(monitor):
    sanitized = monitor._sanitize_query(
        f"INSERT INTO api_keys (name, token) VALUES ('{SECRET}', '{TOKEN}')"
    )

    assert SECRET not in sanitized
    assert TOKEN not in sanitized
    assert sanitized == (
        f"INSERT INTO api_keys (name, token) VALUES ({MARKER}, {MARKER})"
    )


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        # Doubled quote inside the literal (standard SQL escape).
        (
            f"SELECT * FROM t WHERE secret = 'it''s {SECRET}'",
            f"SELECT * FROM t WHERE secret = {MARKER}",
        ),
        # Backslash-escaped quote of an E'' string.
        (
            f"SELECT * FROM t WHERE secret = E'x\\' {SECRET}'",
            f"SELECT * FROM t WHERE secret = {MARKER}",
        ),
        # A backslash is a plain character of a standard string: it does not
        # swallow the closing quote and expose the next literal.
        (
            f"INSERT INTO t (path, secret) VALUES ('C:\\', '{SECRET}')",
            f"INSERT INTO t (path, secret) VALUES ({MARKER}, {MARKER})",
        ),
        # A tagged dollar quote ends only at its own tag.
        (
            f"SELECT * FROM t WHERE token = $q$a$${SECRET}$q$",
            f"SELECT * FROM t WHERE token = {MARKER}",
        ),
        # Dollar-quoted literals, anonymous and tagged.
        (
            f"SELECT * FROM t WHERE token = $${SECRET}$$",
            f"SELECT * FROM t WHERE token = {MARKER}",
        ),
        (
            f"SELECT * FROM t WHERE token = $q$'{SECRET}'$q$ AND id = 1",
            f"SELECT * FROM t WHERE token = {MARKER} AND id = 1",
        ),
        # A quote inside a quoted identifier does not shift the literals.
        (
            f"""UPDATE "it's" SET token = '{SECRET}' WHERE id = 1""",
            f"""UPDATE "it's" SET token = {MARKER} WHERE id = 1""",
        ),
        # A quoted identifier never closed does not hide the literals after it.
        (
            f"""UPDATE "t SET token = '{SECRET}'""",
            f"""UPDATE "t SET token = {MARKER}""",
        ),
        # Comments are masked, and a quote inside one does not shift the
        # literals.
        (
            f"SELECT 1 -- don't\nFROM t WHERE token = '{SECRET}'",
            f"SELECT 1 {COMMENT_MARKER}\nFROM t WHERE token = {MARKER}",
        ),
        (
            f"SELECT 1 /* it's */ FROM t WHERE token = '{SECRET}'",
            f"SELECT 1 {COMMENT_MARKER} FROM t WHERE token = {MARKER}",
        ),
        (
            f"SELECT 1 FROM t WHERE token = x /* password {SECRET} */",
            f"SELECT 1 FROM t WHERE token = x {COMMENT_MARKER}",
        ),
        # Block comments nest: the comment ends at its own closing delimiter.
        (
            f"SELECT 1 /* a /* b */ it's */ FROM t WHERE token = '{SECRET}'",
            f"SELECT 1 {COMMENT_MARKER} FROM t WHERE token = {MARKER}",
        ),
        (
            f"SELECT 1 FROM t WHERE token = x /* a /* b */ {SECRET}",
            f"SELECT 1 FROM t WHERE token = x {COMMENT_MARKER}",
        ),
        # A tag of a dollar quote takes any non-ASCII character, as in
        # PostgreSQL.
        (
            f"SELECT * FROM t WHERE password = $é$ {SECRET}$é$",
            f"SELECT * FROM t WHERE password = {MARKER}",
        ),
        # A $ inside an identifier does not open a dollar quote that would end
        # inside the next literal.
        (
            f"UPDATE t SET ab$c$ = 'x$c$ {SECRET}' WHERE token = 1",
            f"UPDATE t SET ab$c$ = {MARKER} WHERE token = 1",
        ),
        # An E right after an identifier (with a non-ASCII letter) is part of it.
        (
            f"UPDATE t SET token = 'a' WHERE çE'{SECRET}' = 1",
            f"UPDATE t SET token = {MARKER} WHERE çE{MARKER} = 1",
        ),
        (
            f"SELECT * FROM t WHERE password = $€$ {SECRET}$€$",
            f"SELECT * FROM t WHERE password = {MARKER}",
        ),
        (
            f"UPDATE t SET €$c$ = 'x$c$ {SECRET}' WHERE token = 1",
            f"UPDATE t SET €$c$ = {MARKER} WHERE token = 1",
        ),
        (
            f"SELECT * FROM t WHERE €E'a\\', token = '{SECRET}'",
            f"SELECT * FROM t WHERE €E{MARKER}, token = {MARKER}",
        ),
        # Literal cut short (never closed): masked up to the end.
        (
            f"SELECT * FROM t WHERE password = '{SECRET}",
            f"SELECT * FROM t WHERE password = {MARKER}",
        ),
        # The pattern check ignores case.
        (
            f"UPDATE users SET PASSWORD = '{SECRET}'",
            f"UPDATE users SET PASSWORD = {MARKER}",
        ),
        # Multi-line literal.
        (
            f"UPDATE t SET secret = 'a\n{SECRET}\nb' WHERE id = 2",
            f"UPDATE t SET secret = {MARKER} WHERE id = 2",
        ),
    ],
)
def test_hostile_literals_are_masked(monitor, statement, expected):
    sanitized = monitor._sanitize_query(statement)

    assert SECRET not in sanitized
    assert sanitized == expected


def test_bound_parameter_placeholders_stay(monitor):
    statement = (
        "SELECT users.id FROM users WHERE users.token = %(token_1)s AND users.id = $1"
    )

    assert monitor._sanitize_query(statement) == statement


def test_long_hostile_statement_is_masked_in_linear_time(monitor):
    statement = "SELECT * FROM t WHERE password = " + "'$$\"/*" * 50_000

    started = time.perf_counter()
    sanitized = monitor._sanitize_query(statement)

    assert time.perf_counter() - started < 2.0
    assert sanitized.startswith("SELECT * FROM t WHERE password = ")


def test_statement_without_sensitive_pattern_is_unchanged(monitor):
    statement = "SELECT * FROM groups WHERE name = 'admins'"

    assert monitor._sanitize_query(statement) == statement


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.setFormatter(StructuredFormatter())
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


@pytest.fixture
def captured():
    handler = _Capture()
    target = logging.getLogger("app")
    previous = target.level
    target.addHandler(handler)
    target.setLevel(logging.DEBUG)
    try:
        yield handler
    finally:
        target.removeHandler(handler)
        target.setLevel(previous)


def test_slow_query_log_line_holds_no_value(monitor, captured):
    monitor._log_query_performance(
        f"UPDATE users SET password = '{SECRET}', token = '{TOKEN}' WHERE id = 5",
        monitor.slow_query_threshold + 1,
    )

    assert captured.lines, "expected the slow query to be logged"
    for line in captured.lines:
        assert SECRET not in line, f"value leaked into log line: {line}"
        assert TOKEN not in line, f"value leaked into log line: {line}"

    slow = [
        entry
        for entry in map(json.loads, captured.lines)
        if entry.get("operation") == "slow_query"
    ]
    assert len(slow) == 1
    assert slow[0]["query_statement"] == (
        f"UPDATE users SET password = {MARKER}, token = {MARKER} WHERE id = 5"
    )
