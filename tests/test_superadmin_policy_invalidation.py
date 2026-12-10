"""Granting or revoking the ``superadmin`` role bumps the policy version (DEV-1127).

``UserService.get_or_create_user`` derives the direct ``superadmin`` role from the
Keycloak client role ``heimdall-admin`` on every authenticated request. The Cerbos
principal policy of the person (``resource "*"`` / ``action "*"`` ALLOW for a
superadmin) is only reconciled when the policy version changes, so taking the
client role away must bump the version, or the wildcard policy outlives the role.

These tests run the real service against a real in-memory SQLAlchemy session and
the real ``app_settings`` version table. The accounts are synthetic.
"""

from unittest.mock import patch

import pytest
from sqlalchemy import JSON, create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models import Base, Role, User, UserRole
from app.services.policy_version_tracker import PolicyVersionTracker
from app.services.user import UserService

SUBJECT = "00000000191"  # synthetic CPF-shaped subject, not a real person
CLIENT_ID = "heimdall-admin"
ADMIN_ROLE = "heimdall-admin"


@compiles(JSONB, "sqlite")
def _jsonb_as_json(element, compiler, **kw):  # noqa: ARG001
    return compiler.visit_JSON(JSON(), **kw)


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
def service():
    with patch("app.services.user.CacheService"):
        svc = UserService()
    svc.keycloak_client_id = CLIENT_ID
    svc.admin_role_name = ADMIN_ROLE
    return svc


@pytest.fixture
def increment():
    """Spy on the real ``increment_version``: calls go through to the database."""
    real = PolicyVersionTracker.increment_version
    with patch.object(
        PolicyVersionTracker, "increment_version", autospec=True, side_effect=real
    ) as spy:
        yield spy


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


def test_granting_superadmin_bumps_the_policy_version(db, service, increment):
    service.get_or_create_user(db, _jwt(admin=True))

    assert _direct_roles(db) == ["superadmin"]
    assert increment.call_count == 1


def test_revoking_superadmin_bumps_the_policy_version(db, service, increment):
    """Passo 2 do defeito: sem o papel de cliente, o superadmin sai e a versão muda."""
    service.get_or_create_user(db, _jwt(admin=True))
    increment.reset_mock()

    service.get_or_create_user(db, _jwt(admin=False))

    assert _direct_roles(db) == []
    assert increment.call_count == 1


def test_request_that_changes_no_role_leaves_the_version_alone(db, service, increment):
    """O caminho roda em toda requisição: só a mudança real de papel invalida."""
    service.get_or_create_user(db, _jwt(admin=True))
    increment.reset_mock()

    service.get_or_create_user(db, _jwt(admin=True))  # still admin: nothing to do
    assert increment.call_count == 0

    service.get_or_create_user(db, _jwt(admin=False))  # revoked: one bump
    assert increment.call_count == 1
    increment.reset_mock()

    service.get_or_create_user(db, _jwt(admin=False))  # still revoked: nothing to do
    assert increment.call_count == 0


def test_new_user_without_the_admin_role_leaves_the_version_alone(
    db, service, increment
):
    service.get_or_create_user(db, _jwt(admin=False))

    assert _direct_roles(db) == []
    assert increment.call_count == 0


def test_reconciliation_sees_the_revocation(db, service):
    """What the reconciler checks: the version differs from the one it last synced."""
    tracker = PolicyVersionTracker()
    service.get_or_create_user(db, _jwt(admin=True))
    synced = tracker.get_current_version(db)
    assert not tracker.has_version_changed(db, synced)

    service.get_or_create_user(db, _jwt(admin=True))
    assert not tracker.has_version_changed(db, synced)

    service.get_or_create_user(db, _jwt(admin=False))
    assert tracker.has_version_changed(db, synced)


@pytest.mark.parametrize("admin_after", [True, False])
def test_version_is_bumped_after_the_role_change_is_committed(
    db, service, increment, admin_after
):
    """Bumping before the commit would let the reconciler read the old roles."""
    if not admin_after:
        service.get_or_create_user(db, _jwt(admin=True))
    seen: dict[str, bool] = {}

    def _spy(self, session):  # noqa: ARG001
        seen["committed"] = not (
            session.new or session.dirty or session.deleted or session.in_transaction()
        )
        seen["roles_in_db"] = _direct_roles(session) == (
            ["superadmin"] if admin_after else []
        )
        return "new-version"

    increment.side_effect = _spy

    service.get_or_create_user(db, _jwt(admin=admin_after))

    assert seen == {"committed": True, "roles_in_db": True}


def test_failing_version_bump_does_not_undo_the_role_change(db, service, increment):
    service.get_or_create_user(db, _jwt(admin=True))
    increment.side_effect = RuntimeError("version table unavailable")

    user = service.get_or_create_user(db, _jwt(admin=False))

    assert user.subject == SUBJECT
    assert _direct_roles(db) == []


def test_role_change_that_fails_to_commit_does_not_bump_the_version(
    db, service, increment
):
    service.get_or_create_user(db, _jwt(admin=True))
    increment.reset_mock()

    with patch.object(db, "commit", side_effect=RuntimeError("commit failed")):
        service.get_or_create_user(db, _jwt(admin=False))

    assert increment.call_count == 0
    assert _direct_roles(db) == ["superadmin"]
