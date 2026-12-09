"""POST /roles/groups/{name}/roles never lets a non-superadmin hand out `superadmin` (DEV-1044).

A role held by a group is inherited by every member through ``get_user_roles``,
and ``superadmin`` turns the Cerbos principal policy into ``*``/``*`` ALLOW.
That role comes from the Keycloak client role ``heimdall-admin`` (SPEC §3.1);
a caller who merely holds ``heimdall:group:assign_role`` must not be able to
attach it to a group, as ``POST``/``DELETE /roles/{name}/actions`` and
``DELETE /roles/{name}`` already refuse to touch it. The refusal is a 403 written
to ``admin_audit`` before anything is stored. Synthetic data only.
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

from app.models import AdminAudit, Base, Group, GroupRole, Role, User
from app.routers.roles import RoleAssignRequest, assign_role_to_group
from app.services.audit import AuditService
from app.services.base import BaseService
from app.services.role import RoleService

CALLER = "uuid-caller-sintetico"
GROUP = "eng:backend"
DELEGATED_ROLES = [
    "delegated_admin"
]  # holds heimdall:group:assign_role, not superadmin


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
    session.add(User(subject=CALLER))
    session.add(Group(name=GROUP))
    session.add(Role(name="superadmin", description="Keycloak heimdall-admin"))
    session.add(Role(name="data_analyst:read", description="Sintetico"))
    session.add(Role(name="superadmin:read", description="Sintetico"))
    session.commit()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _role_service() -> RoleService:
    with patch.object(RoleService, "__init__", return_value=None):
        service = RoleService()
    BaseService.__init__(service, "role")
    service.cerbos_service = MagicMock()
    service.cerbos_service.push_user_policy.return_value = True
    service.cache_service = MagicMock()
    with patch.object(AuditService, "__init__", return_value=None):
        service.audit_service = AuditService()
    BaseService.__init__(service.audit_service, "audit")
    return service


def _call(db, role_name, caller_roles, can_assign=True, group_name=GROUP):
    current_user = db.query(User).filter(User.subject == CALLER).one()
    cerbos_service = MagicMock()
    cerbos_service.can_assign_role.return_value = can_assign
    user_service = MagicMock()
    user_service.get_user_roles.return_value = caller_roles
    role_service = _role_service()
    with patch(
        "app.services.policy_invalidator.invalidate_policy_version"
    ) as invalidate:
        try:
            response = asyncio.run(
                assign_role_to_group(
                    group_name=group_name,
                    assign_data=RoleAssignRequest(role_name=role_name),
                    current_user=current_user,
                    db=db,
                    role_service=role_service,
                    cerbos_service=cerbos_service,
                    user_service=user_service,
                )
            )
        except HTTPException as exc:
            return exc, invalidate, cerbos_service
    return response, invalidate, cerbos_service


def _group_roles(db) -> list[str]:
    db.rollback()  # discard anything left only flushed, see what was committed
    return sorted(
        row.role.name
        for row in db.query(GroupRole).join(Group).filter(Group.name == GROUP).all()
    )


def _audits(db) -> list[AdminAudit]:
    return (
        db.query(AdminAudit)
        .filter(AdminAudit.operation == "assign_role_to_group")
        .all()
    )


def test_delegated_admin_cannot_assign_superadmin_to_a_group(db):
    exc, invalidate, cerbos_service = _call(db, "superadmin", DELEGATED_ROLES)

    assert isinstance(exc, HTTPException)
    assert exc.status_code == 403
    assert exc.detail == (
        "Only a superadmin can assign the superadmin role to a group: "
        "it comes from the Keycloak admin client role"
    )
    cerbos_service.can_assign_role.assert_called_once()
    assert _group_roles(db) == []
    invalidate.assert_not_called()


def test_refusal_is_audited_as_a_denied_attempt(db):
    _call(db, "superadmin", DELEGATED_ROLES)

    audits = _audits(db)
    assert len(audits) == 1
    assert audits[0].success is False
    assert audits[0].actor_subject == CALLER
    assert audits[0].target_type == "role"
    assert audits[0].target_id == f"group:{GROUP}:role:superadmin"
    assert audits[0].request_payload == {"group_name": GROUP, "role_name": "superadmin"}
    assert audits[0].result["status_code"] == 403
    assert audits[0].result["authorization"] == "denied"


def test_caller_with_no_roles_cannot_assign_superadmin_either(db):
    exc, _, _ = _call(db, "superadmin", [])

    assert isinstance(exc, HTTPException)
    assert exc.status_code == 403
    assert _group_roles(db) == []


def test_refusal_does_not_reveal_whether_the_group_exists(db):
    existing, _, _ = _call(db, "superadmin", DELEGATED_ROLES)
    missing, _, _ = _call(db, "superadmin", DELEGATED_ROLES, group_name="nao:existe")

    assert (existing.status_code, existing.detail) == (
        missing.status_code,
        missing.detail,
    )


def test_caller_without_the_assign_permission_keeps_the_generic_denial(db):
    exc, _, _ = _call(db, "superadmin", DELEGATED_ROLES, can_assign=False)

    assert isinstance(exc, HTTPException)
    assert exc.status_code == 403
    assert exc.detail == f"Permission denied to assign roles to group '{GROUP}'"
    assert _group_roles(db) == []
    assert len(_audits(db)) == 1


def test_superadmin_keeps_the_ability_to_assign_superadmin(db):
    response, invalidate, _ = _call(db, "superadmin", ["superadmin"])

    assert response.status == "role_assigned"
    assert response.group == GROUP
    assert response.role == "superadmin"
    assert _group_roles(db) == ["superadmin"]
    invalidate.assert_called_once()
    audits = _audits(db)
    assert len(audits) == 1
    assert audits[0].success is True


@pytest.mark.parametrize("role_name", ["data_analyst:read", "superadmin:read"])
def test_delegated_admin_still_assigns_any_other_role(db, role_name):
    response, _, _ = _call(db, role_name, DELEGATED_ROLES)

    assert response.status == "role_assigned"
    assert response.role == role_name
    assert _group_roles(db) == [role_name]
    assert [audit.success for audit in _audits(db)] == [True]


def test_assigning_a_role_that_does_not_exist_is_still_a_404(db):
    exc, _, _ = _call(db, "ghost:role", DELEGATED_ROLES)

    assert isinstance(exc, HTTPException)
    assert exc.status_code == 404
    assert exc.detail == "Role 'ghost:role' not found"
