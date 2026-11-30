"""``POST /groups/`` documents the same name rule the request enforces (DEV-849).

``GroupCreateRequest.name`` only accepts ``^[a-z0-9_:]+$`` (lowercase letters,
numbers, underscores and colons), but the endpoint description (the **Notes**
block of the Swagger page) promised "alphanumeric characters, hyphens, and
underscores": a reader trying ``Engineering-Team`` got a 422. The endpoint
description and the field description now share one rule. Synthetic data only.
"""

import re

import pytest
from fastapi import FastAPI
from pydantic import ValidationError

from app.routers import groups as groups_router
from app.routers.groups import GROUP_NAME_PATTERN, GROUP_NAME_RULE, GroupCreateRequest


def _create_group_operation() -> dict:
    app = FastAPI()
    app.include_router(groups_router.router, prefix="/api/v1/groups")
    return app.openapi()["paths"]["/api/v1/groups/"]["post"]


def _name_note(description: str) -> str:
    notes = [line for line in description.splitlines() if line.startswith("- Names can only contain")]
    assert len(notes) == 1, description
    return notes[0]


def test_endpoint_description_states_the_enforced_rule() -> None:
    note = _name_note(_create_group_operation()["description"])

    assert GROUP_NAME_RULE in note
    assert "hyphen" not in note.lower()
    assert "alphanumeric" not in note.lower()


def test_endpoint_description_matches_field_description() -> None:
    field_description = GroupCreateRequest.model_fields["name"].description

    assert field_description is not None
    assert GROUP_NAME_RULE in field_description
    assert GROUP_NAME_RULE in _create_group_operation()["description"]


def test_field_uses_the_shared_pattern() -> None:
    metadata = GroupCreateRequest.model_fields["name"].metadata
    patterns = [getattr(item, "pattern", None) for item in metadata]

    assert GROUP_NAME_PATTERN in patterns


@pytest.mark.parametrize("name", ["Engineering-Team", "engineering-team", "Engineering", "eng team"])
def test_names_the_old_note_promised_are_rejected(name: str) -> None:
    with pytest.raises(ValidationError):
        GroupCreateRequest(name=name, description="Grupo sintetico")


@pytest.mark.parametrize("name", ["engineering_team:backend", "eng", "team_2:ops"])
def test_names_the_rule_describes_are_accepted(name: str) -> None:
    assert re.fullmatch(GROUP_NAME_PATTERN, name)
    assert GroupCreateRequest(name=name, description="Grupo sintetico").name == name
