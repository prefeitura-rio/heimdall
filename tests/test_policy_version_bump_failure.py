"""A failed policy version bump is logged and reported, never swallowed (DEV-1130).

``invalidate_policy_version`` runs after a role, group, action or membership change
is committed. If the UPSERT of the version in ``app_settings`` then fails, the Cerbos
policy stays behind the database until the next bump or the next start of the
heimdall-background. The failure used to vanish: ``except Exception: pass``,
``_set_version`` returning ``False`` without a trace and ``increment_version``
returning a UUID that was never stored. These tests run the real tracker against a
real in-memory SQLAlchemy session and assert what the structured log writes to
stdout (synthetic accounts only).
"""

import json
import logging
from unittest.mock import patch

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.trace import StatusCode
from sqlalchemy import JSON, create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.logging_config import StructuredFormatter
from app.models import Base, Role, User, UserRole
from app.services.policy_invalidator import invalidate_policy_version
from app.services.policy_version_tracker import PolicyVersionTracker
from app.services.user import UserService

SUBJECT = "00000000191"  # synthetic CPF-shaped subject, not a real person
CLIENT_ID = "heimdall-admin"
ADMIN_ROLE = "heimdall-admin"
# Message of the driver error: it must never reach the log (it can quote a key value).
DRIVER_DETAIL = f"DETAIL:  Key (subject)=({SUBJECT}) already exists."


@compiles(JSONB, "sqlite")
def _jsonb_as_json(element, compiler, **kw):  # noqa: ARG001
    return compiler.visit_JSON(JSON(), **kw)


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.setFormatter(StructuredFormatter())
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))

    @property
    def entries(self) -> list[dict]:
        return [json.loads(line) for line in self.lines]

    def operations(self) -> list[str]:
        return [entry.get("operation", "") for entry in self.entries]


@pytest.fixture
def captured():
    handler = _Capture()
    loggers = [
        logging.getLogger("app.services.policy_version_tracker"),
        logging.getLogger("app.services.policy_invalidator"),
        logging.getLogger("app.services.user"),
    ]
    previous = [lg.level for lg in loggers]
    for lg in loggers:
        lg.addHandler(handler)
        lg.setLevel(logging.DEBUG)
    try:
        yield handler
    finally:
        for lg, level in zip(loggers, previous, strict=True):
            lg.removeHandler(handler)
            lg.setLevel(level)


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    PolicyVersionTracker().create_settings_table_if_not_exists(session)
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture
def db_without_settings_table():
    """``app_settings`` absent: the UPSERT fails for real, no mock involved."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture
def service():
    with patch("app.services.user.CacheService"):
        svc = UserService()
    svc.keycloak_client_id = CLIENT_ID
    svc.admin_role_name = ADMIN_ROLE
    return svc


def _stored_version(db) -> str | None:
    return PolicyVersionTracker().get_current_version(db)


def _jwt(admin: bool) -> dict:
    roles = [ADMIN_ROLE] if admin else ["viewer"]
    return {
        "subject": SUBJECT,
        "name": "Fulana de Tal",
        "resource_access": {CLIENT_ID: {"roles": roles}},
    }


def _direct_roles(db) -> list[str]:
    return sorted(
        name
        for (name,) in db.query(Role.name)
        .join(UserRole, UserRole.role_id == Role.id)
        .join(User, User.id == UserRole.user_id)
        .filter(User.subject == SUBJECT)
        .all()
    )


# --- _set_version / increment_version ------------------------------------------


def test_failed_upsert_is_logged_with_the_exception_type_only(
    db_without_settings_table, captured
):
    stored = PolicyVersionTracker()._set_version(db_without_settings_table, "v1")

    assert stored is False
    failures = [
        e for e in captured.entries if e.get("operation") == "policy_version_set_failed"
    ]
    assert len(failures) == 1
    assert failures[0]["level"] == "ERROR"
    assert failures[0]["exception_type"] == "OperationalError"
    # Neither the driver message (no such table: app_settings) nor the version.
    assert "app_settings" not in captured.lines[0]
    assert "v1" not in failures[0]["message"]


def test_failed_upsert_never_logs_the_driver_message(db, captured):
    with patch.object(db, "execute", side_effect=RuntimeError(DRIVER_DETAIL)):
        PolicyVersionTracker()._set_version(db, "v1")

    assert captured.lines
    assert SUBJECT not in "".join(captured.lines)
    assert "already exists" not in "".join(captured.lines)


def test_failed_upsert_is_rolled_back_and_the_session_stays_usable(db):
    with patch.object(db, "execute", side_effect=RuntimeError("db gone")):
        assert PolicyVersionTracker()._set_version(db, "v1") is False

    assert PolicyVersionTracker()._set_version(db, "v2") is True
    assert _stored_version(db) == "v2"


def test_successful_upsert_logs_no_failure(db, captured):
    assert PolicyVersionTracker()._set_version(db, "v1") is True

    assert "policy_version_set_failed" not in captured.operations()


def test_increment_version_returns_the_stored_version(db):
    version = PolicyVersionTracker().increment_version(db)

    assert version is not None
    assert _stored_version(db) == version


def test_increment_version_returns_none_when_nothing_was_stored(
    db_without_settings_table, captured
):
    version = PolicyVersionTracker().increment_version(db_without_settings_table)

    assert version is None
    assert "policy_version_set_failed" in captured.operations()


def _tracker_with_exporter() -> tuple[PolicyVersionTracker, InMemorySpanExporter]:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracker = PolicyVersionTracker()
    tracker.tracer = provider.get_tracer("test")
    return tracker, exporter


def test_failed_bump_is_visible_in_the_span(db_without_settings_table):
    tracker, exporter = _tracker_with_exporter()

    assert tracker.increment_version(db_without_settings_table) is None

    (span,) = exporter.get_finished_spans()
    assert span.name.endswith("increment_version")
    assert span.attributes["increment_successful"] is False
    assert "new_version" not in span.attributes
    assert span.status.status_code == StatusCode.ERROR


def test_stored_bump_is_visible_in_the_span(db):
    tracker, exporter = _tracker_with_exporter()

    version = tracker.increment_version(db)

    (span,) = exporter.get_finished_spans()
    assert span.attributes["increment_successful"] is True
    assert span.attributes["new_version"] == version[:8]
    assert span.status.status_code != StatusCode.ERROR


def test_increment_version_survives_a_failing_rollback(db, captured):
    """The connection is gone: the rollback fails too. Still no exception, still None."""
    with (
        patch.object(db, "execute", side_effect=RuntimeError("connection lost")),
        patch.object(db, "rollback", side_effect=RuntimeError("rollback failed")),
    ):
        version = PolicyVersionTracker().increment_version(db)

    assert version is None
    assert "policy_version_set_failed" in captured.operations()
    assert "policy_version_increment_failed" in captured.operations()


# --- invalidate_policy_version ---------------------------------------------------


def test_invalidate_policy_version_reports_the_stored_bump(db, captured):
    before = _stored_version(db)

    assert invalidate_policy_version(db) is True

    assert _stored_version(db) != before
    assert "policy_version_invalidation_failed" not in captured.operations()


def test_invalidate_policy_version_logs_and_reports_a_failed_bump(
    db_without_settings_table, captured
):
    assert invalidate_policy_version(db_without_settings_table) is False

    failed = [
        e
        for e in captured.entries
        if e.get("operation") == "policy_version_invalidation_failed"
    ]
    assert len(failed) == 1
    assert failed[0]["level"] == "ERROR"
    # The consequence is in the message, for whoever reads the log.
    assert "Cerbos" in failed[0]["message"]


def test_invalidate_policy_version_contains_an_unexpected_error(db, captured):
    with patch.object(
        PolicyVersionTracker,
        "increment_version",
        side_effect=RuntimeError(DRIVER_DETAIL),
    ):
        assert invalidate_policy_version(db) is False

    failed = [
        e
        for e in captured.entries
        if e.get("operation") == "policy_version_invalidation_error"
    ]
    assert len(failed) == 1
    assert failed[0]["exception_type"] == "RuntimeError"
    assert SUBJECT not in "".join(captured.lines)


def test_invalidate_policy_version_contains_a_failing_constructor(db, captured):
    with patch(
        "app.services.policy_invalidator.PolicyVersionTracker",
        side_effect=RuntimeError("no tracer"),
    ):
        assert invalidate_policy_version(db) is False

    assert "policy_version_invalidation_error" in captured.operations()


# --- the caller marks the span with what really happened ---------------------------


class _AttributeSpy:
    """Replaces the span of ``UserService`` operations to read the attributes set."""

    def __init__(self):
        self.attributes: dict = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def set_attribute(self, key, value):
        self.attributes[key] = value

    def record_exception(self, exc):  # pragma: no cover - not expected here
        self.attributes["recorded_exception"] = type(exc).__name__


@pytest.fixture
def user_span(service):
    spy = _AttributeSpy()
    with patch.object(service, "trace_operation", return_value=spy):
        yield spy


def test_granting_superadmin_marks_the_span_when_the_bump_was_stored(
    db, service, user_span
):
    service.get_or_create_user(db, _jwt(admin=True))

    assert user_span.attributes["user.assigned_superadmin"] is True
    assert user_span.attributes["user.policy_version_invalidated"] is True


def test_granting_superadmin_does_not_claim_a_bump_that_failed(db, service, user_span):
    with patch(
        "app.services.user.invalidate_policy_version", return_value=False
    ) as invalidate:
        service.get_or_create_user(db, _jwt(admin=True))

    assert invalidate.call_count == 1
    assert _direct_roles(db) == ["superadmin"]  # the role change is kept
    assert user_span.attributes["user.assigned_superadmin"] is True
    assert user_span.attributes["user.policy_version_invalidated"] is False


def test_revoking_superadmin_does_not_claim_a_bump_that_failed(db, service, captured):
    """The revoked role is gone from ``user_roles``: no later request repeats the
    bump, so this log line is the only trace that the principal policy is stale."""
    service.get_or_create_user(db, _jwt(admin=True))
    spy = _AttributeSpy()

    with (
        patch.object(service, "trace_operation", return_value=spy),
        patch.object(
            PolicyVersionTracker, "_set_version", autospec=True, return_value=False
        ),
    ):
        service.get_or_create_user(db, _jwt(admin=False))

    assert _direct_roles(db) == []
    assert spy.attributes["user.removed_superadmin"] is True
    assert spy.attributes["user.policy_version_invalidated"] is False
    assert "policy_version_invalidation_failed" in captured.operations()
    assert SUBJECT not in "".join(captured.lines)
