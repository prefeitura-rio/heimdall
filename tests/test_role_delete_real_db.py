"""DELETE /roles/{name} against a real database, not a MagicMock session (DEV-1126).

The role must go away together with its role_actions (the route promises it: "Removes
all action permissions associated with the role"), a role still assigned directly to a
user is refused with 409, and none of that changes the 403/404/409 ordering of
DEV-274/DEV-617 or the groups safety check.
"""

import asyncio
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException
from sqlalchemy import JSON, create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.exceptions import RoleAssignedToUsersError
from app.models import (
    Action,
    AdminAudit,
    Base,
    Group,
    GroupRole,
    Role,
    RoleAction,
    User,
    UserRole,
)
from app.routers.roles import delete_role
from app.services.role import RoleService

ADMIN = "uuid-admin-sintetico"
ROLE = "x:y"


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
    session.add(User(subject=ADMIN))
    session.commit()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture
def service():
    with (
        patch("app.services.role.CerbosService"),
        patch("app.services.role.CacheService"),
    ):
        return RoleService()


def _admin(db) -> User:
    return db.query(User).filter(User.subject == ADMIN).one()


def _add_role(db, name=ROLE, actions=()):
    role = Role(name=name, description="Synthetic role")
    db.add(role)
    db.flush()
    for action_name in actions:
        action = db.query(Action).filter(Action.name == action_name).first()
        if action is None:
            action = Action(name=action_name, description="Synthetic action")
            db.add(action)
            db.flush()
        db.add(RoleAction(role_id=role.id, action_id=action.id))
    db.commit()
    return role


def _call(db, service, role_name=ROLE, allowed=True):
    user_service = MagicMock()
    user_service.get_user_roles.return_value = ["role-admin"]
    cerbos_service = MagicMock()
    cerbos_service.check_permission.return_value = allowed
    with patch(
        "app.services.policy_invalidator.invalidate_policy_version"
    ) as invalidate:
        try:
            result = asyncio.run(
                delete_role(
                    role_name=role_name,
                    current_user=_admin(db),
                    db=db,
                    role_service=service,
                    cerbos_service=cerbos_service,
                    user_service=user_service,
                )
            )
        except HTTPException as exc:
            return exc, invalidate
        assert result is None  # 204 has no body
        return None, invalidate


def _fresh(db):
    db.rollback()  # drop anything left only flushed: see what was committed
    db.expire_all()


def _role_exists(db, name=ROLE) -> bool:
    _fresh(db)
    return db.query(Role).filter(Role.name == name).count() == 1


def test_role_without_actions_is_deleted(db, service):
    _add_role(db)

    exc, invalidate = _call(db, service)

    assert exc is None
    assert not _role_exists(db)
    invalidate.assert_called_once()


def test_role_with_actions_is_deleted_with_its_role_actions(db, service):
    _add_role(db, actions=["health:read", "health:write"])

    exc, invalidate = _call(db, service)

    assert exc is None
    assert not _role_exists(db)
    assert db.query(RoleAction).count() == 0
    invalidate.assert_called_once()


def test_role_granted_an_action_through_the_service_is_deleted(db, service):
    _add_role(db)
    db.add(Action(name="health:read", description="Synthetic action"))
    db.commit()
    assert service.assign_action_to_role(db, ROLE, "health:read", _admin(db)) is True
    assert db.query(RoleAction).count() == 1

    exc, _ = _call(db, service)

    assert exc is None
    assert not _role_exists(db)
    assert db.query(RoleAction).count() == 0
    assert db.query(Action).count() == 1


def test_deleting_the_role_keeps_the_actions_and_the_other_roles_grants(db, service):
    _add_role(db, actions=["health:read"])
    _add_role(db, name="other:role", actions=["health:read"])

    exc, _ = _call(db, service)

    assert exc is None
    assert [a.name for a in db.query(Action).all()] == ["health:read"]
    other = db.query(Role).filter(Role.name == "other:role").one()
    assert [ra.action.name for ra in other.role_actions] == ["health:read"]
    assert db.query(RoleAction).count() == 1


def test_deletion_is_audited_with_the_admin_who_deleted_the_role(db, service):
    role = _add_role(db, actions=["health:read"])
    role_id = role.id

    exc, _ = _call(db, service)

    assert exc is None
    audits = db.query(AdminAudit).filter(AdminAudit.operation == "delete").all()
    assert len(audits) == 1
    assert audits[0].actor_subject == ADMIN
    assert audits[0].actor_user_id == _admin(db).id
    assert audits[0].target_id == f"role:{ROLE}"
    assert audits[0].success is True
    assert audits[0].result["role_id"] == role_id


def _delete_audits(db):
    return db.query(AdminAudit).filter(AdminAudit.operation == "delete").all()


def test_audit_keeps_the_permissions_that_leave_with_the_role(db, service):
    # DEV-1131: removing each action one by one is audited; deleting the role must not
    # hide what it granted. Granted in an order different from the sorted one.
    role = _add_role(db, actions=["health:write", "health:read", "audit:read"])
    role_id = role.id

    exc, _ = _call(db, service)

    assert exc is None
    (audit,) = _delete_audits(db)
    assert audit.result == {
        "role_id": role_id,
        "group_roles_removed": 0,
        "role_actions_removed": 3,
        "actions_removed": ["audit:read", "health:read", "health:write"],
    }
    assert audit.target_id == f"role:{ROLE}"
    assert audit.actor_subject == ADMIN
    assert audit.actor_user_id == _admin(db).id
    assert audit.success is True


def test_audit_of_a_role_without_actions_counts_zero(db, service):
    _add_role(db)

    exc, _ = _call(db, service)

    assert exc is None
    (audit,) = _delete_audits(db)
    assert audit.result["role_actions_removed"] == 0
    assert audit.result["actions_removed"] == []


def test_audit_lists_only_the_deleted_roles_actions(db, service):
    _add_role(db, actions=["health:read"])
    _add_role(db, name="other:role", actions=["health:read", "health:write"])

    exc, _ = _call(db, service)

    assert exc is None
    (audit,) = _delete_audits(db)
    assert audit.result["role_actions_removed"] == 1
    assert audit.result["actions_removed"] == ["health:read"]


def test_audit_carries_no_subject_of_who_was_granted_the_actions(db, service):
    # role_actions.granted_by points at a user: the audit lists action names only.
    role = _add_role(db)
    db.add(Action(name="health:read", description="Synthetic action"))
    db.commit()
    service.assign_action_to_role(db, ROLE, "health:read", _admin(db))
    assert db.query(RoleAction).filter(RoleAction.role_id == role.id).one().granted_by

    exc, _ = _call(db, service)

    assert exc is None
    (audit,) = _delete_audits(db)
    assert ADMIN not in str(audit.result)
    assert set(audit.result) == {
        "role_id",
        "group_roles_removed",
        "role_actions_removed",
        "actions_removed",
    }


def test_audit_counts_the_groups_and_the_actions_apart(db, service):
    # A role in a group is refused (409) by the router; the service still drops the
    # group link and reports both counts when called directly.
    role = _add_role(db, actions=["health:read", "health:write"])
    group = Group(name="eng:backend")
    db.add(group)
    db.flush()
    db.add(GroupRole(group_id=group.id, role_id=role.id))
    db.commit()

    assert service.delete_role(db, ROLE, deleted_by=_admin(db)) is True

    (audit,) = _delete_audits(db)
    assert audit.result["group_roles_removed"] == 1
    assert audit.result["role_actions_removed"] == 2
    assert audit.result["actions_removed"] == ["health:read", "health:write"]


def test_deleting_twice_answers_404_the_second_time(db, service):
    _add_role(db, actions=["health:read"])

    first, _ = _call(db, service)
    second, invalidate = _call(db, service)

    assert first is None
    assert second is not None
    assert second.status_code == 404
    assert second.detail == f"Role '{ROLE}' not found"
    invalidate.assert_not_called()


def test_denied_caller_gets_403_and_the_role_keeps_its_actions(db, service):
    _add_role(db, actions=["health:read"])

    exc, invalidate = _call(db, service, allowed=False)

    assert exc is not None
    assert exc.status_code == 403
    assert _role_exists(db)
    assert db.query(RoleAction).count() == 1
    invalidate.assert_not_called()


def test_superadmin_is_still_protected(db, service):
    _add_role(db, name="superadmin", actions=["health:read"])

    exc, invalidate = _call(db, service, role_name="superadmin")

    assert exc is not None
    assert exc.status_code == 403
    assert _role_exists(db, "superadmin")
    assert db.query(RoleAction).count() == 1
    invalidate.assert_not_called()


def test_role_still_in_a_group_is_refused_with_409_and_keeps_everything(db, service):
    role = _add_role(db, actions=["health:read"])
    group = Group(name="eng:backend")
    db.add(group)
    db.flush()
    db.add(GroupRole(group_id=group.id, role_id=role.id))
    db.commit()

    exc, invalidate = _call(db, service)

    assert exc is not None
    assert exc.status_code == 409
    assert "still assigned to groups: eng:backend" in exc.detail
    assert _role_exists(db)
    assert db.query(RoleAction).count() == 1
    assert db.query(GroupRole).count() == 1
    invalidate.assert_not_called()


def test_role_assigned_directly_to_a_user_is_refused_with_409_and_keeps_everything(
    db, service
):
    role = _add_role(db, actions=["health:read"])
    target = User(subject="uuid-target-sintetico")
    db.add(target)
    db.flush()
    db.add(UserRole(user_id=target.id, role_id=role.id, granted_by=_admin(db).id))
    db.commit()

    exc, invalidate = _call(db, service)

    assert exc is not None
    assert exc.status_code == 409
    assert (
        exc.detail
        == f"Cannot delete role '{ROLE}': still assigned directly to 1 user(s)"
    )
    assert "uuid-target-sintetico" not in exc.detail  # no subject in the response
    assert _role_exists(db)
    assert db.query(RoleAction).count() == 1
    assert db.query(UserRole).count() == 1
    assert db.query(AdminAudit).filter(AdminAudit.operation == "delete").count() == 0
    invalidate.assert_not_called()


def test_service_refuses_a_role_with_user_assignments_before_touching_any_row(
    db, service
):
    role = _add_role(db, actions=["health:read"])
    db.add(UserRole(user_id=_admin(db).id, role_id=role.id))
    group = Group(name="eng:backend")
    db.add(group)
    db.flush()
    db.add(GroupRole(group_id=group.id, role_id=role.id))
    db.commit()

    with pytest.raises(RoleAssignedToUsersError) as exc:
        service.delete_role(db, ROLE, deleted_by=_admin(db))

    assert exc.value.role_name == ROLE
    assert exc.value.user_count == 1
    assert _role_exists(db)
    assert db.query(RoleAction).count() == 1
    assert db.query(GroupRole).count() == 1  # the group link was not dropped either
    assert db.query(UserRole).count() == 1
