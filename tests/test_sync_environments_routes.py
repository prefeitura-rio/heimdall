"""scripts/sync_environments.py only calls routes the Heimdall API has (DEV-1128).

The script used to call PUT /roles/{id}, PUT /groups/{id} (routes the app does
not have) and DELETE /roles/{id} (the route takes the role name), so every
description change and every role deletion on the target ended as an ERROR and
the target never became identical to the source.

The tests below run the real HeimdallClient and EnvironmentSynchronizer against
an in-memory Heimdall that answers 404/405 to any request the routes of the
real app.main:app do not match, and that keeps the rules of the real routes
that matter to the sync (a role that is still assigned to a group or directly to
a user is not deleted: 409).
"""

import importlib
import importlib.util
import inspect
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import patch
from urllib.parse import urlsplit

import pytest
import requests

from app.settings import settings

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "sync_environments.py"

SOURCE_URL = "https://source.test"
TARGET_URL = "https://target.test"


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("sync_environments", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def main_app():
    """A fresh app.main (no lifespan, no I/O): the real routes of the API."""
    sys.modules.pop("app.main", None)
    with patch.object(settings, "validate"):
        module = importlib.import_module("app.main")
    sys.modules.pop("app.main", None)
    return module.app


class FakeSession:
    """requests.Session stand-in: an in-memory Heimdall bound to the real routes."""

    def __init__(
        self,
        app,
        *,
        roles: dict[str, str] | None = None,
        role_actions: dict[str, set[str]] | None = None,
        groups: dict[str, str] | None = None,
        group_roles: dict[str, set[str]] | None = None,
        user_roles: set[str] | None = None,
    ):
        self.routes = [r for r in app.routes if getattr(r, "methods", None)]
        self.roles = dict(roles or {})
        self.role_actions = {name: set() for name in self.roles}
        self.role_actions.update({k: set(v) for k, v in (role_actions or {}).items()})
        self.groups = dict(groups or {})
        self.group_roles = {name: set() for name in self.groups}
        self.group_roles.update({k: set(v) for k, v in (group_roles or {}).items()})
        self.user_roles = set(user_roles or ())
        self.actions: dict[str, int] = {}
        self.requests: list[tuple[str, str]] = []
        self.rejected: list[tuple[str, str]] = []
        self.unreachable: set[tuple[str, str]] = set()
        self._next_id = 100

    # -- requests.Session API -------------------------------------------------
    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        path = urlsplit(url).path
        self.requests.append((method, path))
        if (method, path) in self.unreachable:
            raise requests.exceptions.ConnectionError(f"{method} {path}: unreachable")

        route, params = self._match(method, path)
        if route is None:
            self.rejected.append((method, path))
            status = 405 if self._path_exists(path) else 404
            return self._response(status, {"detail": "Not Found"})
        return self._dispatch(route.path, method, params, kwargs.get("json") or {})

    # -- routing ----------------------------------------------------------------
    def _path_exists(self, path: str) -> bool:
        return any(r.path_regex.match(path) for r in self.routes)

    def _match(self, method: str, path: str):
        for route in self.routes:
            found = route.path_regex.match(path)
            if found and method in route.methods:
                return route, found.groupdict()
        return None, {}

    @staticmethod
    def _response(status: int, body: Any = None) -> requests.Response:
        response = requests.Response()
        response.status_code = status
        response._content = b"" if body is None else json.dumps(body).encode()
        response.url = "https://fake.test"
        return response

    def _new_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def _role_in_use(self, name: str) -> str | None:
        groups = sorted(g for g, roles in self.group_roles.items() if name in roles)
        if groups:
            return (
                f"Cannot delete role '{name}': still assigned to {len(groups)} groups"
            )
        if name in self.user_roles:
            return f"Cannot delete role '{name}': still assigned to users"
        return None

    # -- the routes the script uses ---------------------------------------------
    def _dispatch(
        self, template: str, method: str, params: dict[str, str], body: dict
    ) -> requests.Response:
        key = (method, template)
        role = params.get("role_name")
        group = params.get("group_name")

        if key == ("GET", "/api/v1/healthz"):
            return self._response(200, {"status": "ok"})
        if key == ("GET", "/api/v1/users/me"):
            return self._response(200, {"cpf": "00000000000", "roles": ["superadmin"]})

        if key == ("GET", "/api/v1/actions/"):
            items = [{"id": i, "name": n} for n, i in self.actions.items()]
            return self._response(200, {"actions": items, "total": len(items)})
        if key == ("POST", "/api/v1/actions/"):
            self.actions[body["name"]] = self._new_id()
            return self._response(201, {"id": self.actions[body["name"]], **body})
        if key == ("DELETE", "/api/v1/actions/{action_id}"):
            self.actions = {
                n: i for n, i in self.actions.items() if str(i) != params["action_id"]
            }
            return self._response(204)
        if key == ("GET", "/api/v1/mappings/list"):
            return self._response(200, [])

        if key == ("GET", "/api/v1/roles/"):
            items = [
                {"id": i, "name": n, "description": d}
                for i, (n, d) in enumerate(self.roles.items(), start=1)
            ]
            return self._response(200, {"items": items, "has_more": False})
        if key == ("POST", "/api/v1/roles/"):
            if body["name"] in self.roles:
                return self._response(409, {"detail": "Role already exists"})
            self.roles[body["name"]] = body.get("description", "")
            self.role_actions[body["name"]] = set()
            return self._response(201, {"id": self._new_id(), **body})
        if key == ("DELETE", "/api/v1/roles/{role_name}"):
            if role not in self.roles:
                return self._response(404, {"detail": f"Role '{role}' not found"})
            conflict = self._role_in_use(role)
            if conflict:
                return self._response(409, {"detail": conflict})
            del self.roles[role]
            self.role_actions.pop(role, None)
            return self._response(204)
        if key == ("GET", "/api/v1/roles/{role_name}/actions"):
            if role not in self.roles:
                return self._response(404, {"detail": f"Role '{role}' not found"})
            return self._response(
                200, [{"name": a} for a in sorted(self.role_actions[role])]
            )
        if key == ("POST", "/api/v1/roles/{role_name}/actions"):
            self.role_actions[role].add(body["action_name"])
            return self._response(201, {"status": "action_assigned"})
        if key == ("DELETE", "/api/v1/roles/{role_name}/actions/{action_name}"):
            self.role_actions[role].discard(params["action_name"])
            return self._response(204)

        if key == ("GET", "/api/v1/groups/"):
            items = [
                {"id": i, "name": n, "description": d}
                for i, (n, d) in enumerate(self.groups.items(), start=1)
            ]
            return self._response(200, items)
        if key == ("POST", "/api/v1/groups/"):
            if body["name"] in self.groups:
                return self._response(409, {"detail": "Group already exists"})
            self.groups[body["name"]] = body.get("description", "")
            self.group_roles[body["name"]] = set()
            return self._response(201, {"id": self._new_id(), **body})
        if key == ("DELETE", "/api/v1/groups/{group_name}"):
            if group not in self.groups:
                return self._response(404, {"detail": f"Group '{group}' not found"})
            del self.groups[group]
            self.group_roles.pop(group, None)
            return self._response(204)
        if key == ("GET", "/api/v1/roles/groups/{group_name}/roles"):
            if group not in self.groups:
                return self._response(404, {"detail": f"Group '{group}' not found"})
            return self._response(
                200, [{"name": r} for r in sorted(self.group_roles[group])]
            )
        if key == ("POST", "/api/v1/roles/groups/{group_name}/roles"):
            self.group_roles[group].add(body["role_name"])
            return self._response(201, {"status": "role_assigned"})
        if key == ("DELETE", "/api/v1/roles/groups/{group_name}/roles/{role_name}"):
            self.group_roles[group].discard(role)
            return self._response(204)

        return self._response(200, {})  # a real route the sync does not exercise

    # -- helpers for the assertions ----------------------------------------------
    def mutations(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p in self.requests if m != "GET"]

    def snapshot(self) -> dict[str, Any]:
        return {
            "roles": sorted(self.roles),
            "role_actions": {
                r: sorted(a) for r, a in sorted(self.role_actions.items())
            },
            "groups": sorted(self.groups),
            "group_roles": {g: sorted(r) for g, r in sorted(self.group_roles.items())},
        }


def _client(tool: ModuleType, base_url: str, session: FakeSession):
    client = tool.HeimdallClient(base_url, "token")
    client.session = session
    return client


def _syncer(tool, source: FakeSession, target: FakeSession, tmp_path, dry_run=False):
    return tool.EnvironmentSynchronizer(
        source=_client(tool, SOURCE_URL, source),
        target=_client(tool, TARGET_URL, target),
        dry_run=dry_run,
        checkpoint_file=tmp_path / "checkpoint.json",
    )


def _run(syncer, tool) -> None:
    with patch.object(tool.time, "sleep"):
        syncer.sync()


def _source(app) -> FakeSession:
    return FakeSession(
        app,
        roles={"keep": "same", "changed": "new description", "new_role": "brand new"},
        role_actions={"keep": {"a:read"}, "new_role": {"a:read", "a:write"}},
        groups={"g": "source g description", "new_group": "brand new group"},
        group_roles={"g": {"keep", "changed"}, "new_group": {"new_role"}},
    )


def _target(app, **kwargs) -> FakeSession:
    state: dict[str, Any] = {
        "roles": {"keep": "same", "changed": "old description", "extra": "only here"},
        "role_actions": {"keep": {"a:read", "a:old"}, "extra": {"a:read"}},
        "groups": {"g": "old g description", "gone": "only here"},
        "group_roles": {"g": {"keep", "extra"}, "gone": {"extra"}},
    }
    state.update(kwargs)
    return FakeSession(app, **state)


# ---------------------------------------------------------------------------------
# Every call of the client is a route of the real app
# ---------------------------------------------------------------------------------

CLIENT_CALLS: dict[str, tuple] = {
    "get_all_actions": (),
    "get_all_roles": (),
    "get_role_actions": ("keep",),
    "get_all_mappings": (),
    "get_all_groups": (),
    "get_group_roles": ("g",),
    "create_action": ("a:read", "desc"),
    "update_action": (7, "desc"),
    "delete_action": (7,),
    "create_role": ("new_role", "desc"),
    "delete_role": ("keep",),
    "assign_action_to_role": ("keep", "a:read"),
    "remove_action_from_role": ("keep", "a:read"),
    "get_action_by_name": ("a:read",),
    "create_mapping": ("/api/v1/x", "GET", "a:read"),
    "update_mapping": (7, "a:read"),
    "delete_mapping": (7,),
    "create_group": ("new_group", "desc"),
    "delete_group": ("g",),
    "assign_role_to_group": ("g", "keep"),
    "remove_role_from_group": ("g", "keep"),
    "healthcheck": (),
}


def test_the_sweep_covers_every_public_method_of_the_client(tool):
    public = {
        name
        for name, member in inspect.getmembers(tool.HeimdallClient, inspect.isfunction)
        if not name.startswith("_")
    }
    assert public == set(CLIENT_CALLS)


@pytest.mark.parametrize("method_name", sorted(CLIENT_CALLS))
def test_client_method_only_calls_routes_the_app_has(tool, main_app, method_name):
    session = FakeSession(main_app, roles={"keep": "d"}, groups={"g": "d"})
    session.actions["a:read"] = 1
    client = _client(tool, TARGET_URL, session)

    getattr(client, method_name)(*CLIENT_CALLS[method_name])

    assert session.requests, "the method made no request"
    assert session.rejected == []


def test_delete_role_sends_the_role_name_not_an_id(tool, main_app):
    session = FakeSession(main_app, roles={"data_analyst:read": "d"})
    client = _client(tool, TARGET_URL, session)

    client.delete_role("data_analyst:read")

    assert session.requests == [("DELETE", "/api/v1/roles/data_analyst:read")]
    assert session.roles == {}


@pytest.mark.parametrize("method_name", ["update_role", "update_group"])
def test_client_has_no_call_for_the_updates_the_api_does_not_offer(tool, method_name):
    assert not hasattr(tool.HeimdallClient, method_name)


# ---------------------------------------------------------------------------------
# The synchronization against the API
# ---------------------------------------------------------------------------------


def test_sync_makes_the_target_equal_to_the_source_without_errors(
    tool, main_app, tmp_path, capsys
):
    source, target = _source(main_app), _target(main_app)
    syncer = _syncer(tool, source, target, tmp_path)

    _run(syncer, tool)

    assert target.rejected == []
    assert syncer.stats.errors == 0
    assert target.snapshot() == source.snapshot()
    assert (syncer.stats.roles_created, syncer.stats.roles_deleted) == (1, 1)
    assert (syncer.stats.groups_created, syncer.stats.groups_deleted) == (1, 1)
    assert [m for m, p in target.requests if m == "PUT" and "/roles" in p] == []
    assert [m for m, p in target.requests if m == "PUT" and "/groups" in p] == []
    assert "ERROR" not in capsys.readouterr().out


def test_description_changes_of_roles_and_groups_are_warnings_not_errors(
    tool, main_app, tmp_path, capsys
):
    source, target = _source(main_app), _target(main_app)
    syncer = _syncer(tool, source, target, tmp_path)

    _run(syncer, tool)
    out = capsys.readouterr().out

    assert syncer.stats.errors == 0
    assert syncer.stats.unsupported == 2
    assert (syncer.stats.roles_updated, syncer.stats.groups_updated) == (0, 0)
    assert "[WARN] Role 'changed' description differs" in out
    assert "[WARN] Group 'g' description differs" in out
    # nothing was sent to the API for them: the descriptions stay as they were
    assert target.roles["changed"] == "old description"
    assert target.groups["g"] == "old g description"


def test_the_extra_role_is_deleted_by_name_after_the_groups_let_go_of_it(
    tool, main_app, tmp_path
):
    source, target = _source(main_app), _target(main_app)
    syncer = _syncer(tool, source, target, tmp_path)

    _run(syncer, tool)

    deleted = target.requests.index(("DELETE", "/api/v1/roles/extra"))
    released = target.requests.index(("DELETE", "/api/v1/roles/groups/g/roles/extra"))
    assert released < deleted
    assert "extra" not in target.roles


def test_role_still_assigned_to_a_user_is_reported_and_kept(
    tool, main_app, tmp_path, capsys
):
    source = _source(main_app)
    target = _target(main_app, user_roles={"extra"})
    syncer = _syncer(tool, source, target, tmp_path)

    _run(syncer, tool)
    out = capsys.readouterr().out

    assert syncer.stats.errors == 1
    assert syncer.stats.roles_deleted == 0
    assert "extra" in target.roles
    assert "still assigned to users" in out
    # the rest of the sync was not interrupted
    assert target.group_roles["g"] == {"keep", "changed"}
    assert "gone" not in target.groups


def test_a_second_run_changes_nothing(tool, main_app, tmp_path):
    source, target = _source(main_app), _target(main_app)
    _run(_syncer(tool, source, target, tmp_path), tool)
    first_state = target.snapshot()
    target.requests.clear()

    second = _syncer(tool, source, target, tmp_path)
    _run(second, tool)

    assert second.stats.errors == 0
    assert second.stats.total_changes() == 0
    assert target.snapshot() == first_state
    assert target.rejected == []
    # only the healthcheck's own temporary action is written
    writes = {(m, re.sub(r"/\d+$", "/<id>", p)) for m, p in target.mutations()}
    assert writes == {("POST", "/api/v1/actions/"), ("DELETE", "/api/v1/actions/<id>")}


def test_dry_run_deletes_nothing_and_still_reports_the_warnings(
    tool, main_app, tmp_path, capsys
):
    source, target = _source(main_app), _target(main_app)
    before = target.snapshot()
    syncer = _syncer(tool, source, target, tmp_path, dry_run=True)

    _run(syncer, tool)
    out = capsys.readouterr().out

    assert target.snapshot() == before
    assert syncer.stats.errors == 0
    assert syncer.stats.roles_deleted == 1
    assert syncer.stats.unsupported == 2
    assert "[DELETE] Role 'extra'" in out
    assert not [
        (m, p) for m, p in target.mutations() if not p.startswith("/api/v1/actions/")
    ]


def test_target_api_down_on_the_role_deletion_is_an_error_not_a_crash(
    tool, main_app, tmp_path, capsys
):
    source, target = _source(main_app), _target(main_app)
    target.unreachable.add(("DELETE", "/api/v1/roles/extra"))
    syncer = _syncer(tool, source, target, tmp_path)

    _run(syncer, tool)
    out = capsys.readouterr().out

    assert syncer.stats.errors == 1
    assert syncer.stats.roles_deleted == 0
    assert "unreachable" in out
    assert "extra" in target.roles


def test_summary_counts_the_descriptions_that_were_not_synced(tool, capsys):
    stats = tool.SyncStats(unsupported=2)

    stats.print_summary()

    out = capsys.readouterr().out
    assert "UNSUPPORTED" in out
    assert stats.total_changes() == 0
