"""Workspace lifecycle on 8.0.3: projects, permission profiles, the invitation
that lands a member, and what a workspace delete refuses until they are gone."""

from __future__ import annotations

import uuid

import pytest

from pyfortiaigate import (
    AuthError,
    Conflict,
    FaigError,
    FortiAIGate,
    NotFound,
    ValidationError,
)

from .conftest import FakeFaig

WS = "/api/v1/workspaces/w1"
ADMIN_WS = "/api/v1/admin/workspaces/w1"
CONFLICT = (409, {"error": {"message": "workspace is referenced by projects"}})


# -- projects ------------------------------------------------------------------------
def test_projects_unwrap_items_and_bare_lists(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer(
        "GET",
        f"{WS}/projects",
        (200, {"items": [{"id": "p1", "name": "web"}]}),
        (200, [{"id": "p2", "name": "api"}]),
    )
    assert faig.projects("w1") == [{"id": "p1", "name": "web"}]
    assert faig.projects("w1") == [{"id": "p2", "name": "api"}]


def test_projects_denied_to_a_non_member(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer("GET", f"{WS}/projects", (403, {"error": {"message": "not a member"}}))
    with pytest.raises(AuthError):
        faig.projects("w1")


def test_delete_project_by_id_needs_no_lookup(faig: FortiAIGate, fake: FakeFaig) -> None:
    real = str(uuid.uuid4())
    for pid in ("p1", real):
        fake.answer("DELETE", f"{WS}/projects/{pid}", (204, None))
        faig.delete_project("w1", pid)
    assert [s.key for s in fake.app_calls()] == [
        ("DELETE", f"{WS}/projects/p1"),
        ("DELETE", f"{WS}/projects/{real}"),
    ]


def test_delete_project_by_name_and_by_record(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer("GET", f"{WS}/projects", (200, [{"id": "p1", "name": "web-proj"}, {"id": "p2"}]))
    faig.delete_project("w1", "web-proj")
    faig.delete_project("w1", {"id": "p2"})  # a record is not looked up again
    assert [s.key for s in fake.app_calls()[1:]] == [
        ("DELETE", f"{WS}/projects/p1"),
        ("DELETE", f"{WS}/projects/p2"),
    ]


def test_delete_project_name_errors(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer(
        "GET",
        f"{WS}/projects",
        (200, [{"id": "p1", "name": "web"}, {"id": "p2", "name": "web"}]),
    )
    with pytest.raises(ValueError, match="2 projects are named 'web'"):
        faig.delete_project("w1", "web")
    with pytest.raises(LookupError, match="no project named 'missing' in workspace 'w1'"):
        faig.delete_project("w1", "missing")


def test_delete_project_error_shapes(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer(
        "DELETE",
        f"{WS}/projects/p1",
        (404, {"error": {"message": "no such project"}}),
        (403, {"error": {"message": "denied"}}),
        (409, {"error": {"message": "in use"}}),
    )
    with pytest.raises(NotFound):
        faig.delete_project("w1", "p1")
    with pytest.raises(AuthError):
        faig.delete_project("w1", "p1")
    with pytest.raises(Conflict):
        faig.delete_project("w1", "p1")


# -- permission profiles ---------------------------------------------------------------
def test_permission_profiles(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer(
        "GET",
        f"{ADMIN_WS}/permission-profiles",
        (
            200,
            [
                {"id": "workspace-owner", "name": "Workspace Owner", "grants": {}},
                {"id": "workspace-contributor", "name": "Workspace Contributor"},
            ],
        ),
    )
    profiles = faig.permission_profiles("w1")
    assert [p["id"] for p in profiles] == ["workspace-owner", "workspace-contributor"]


def test_permission_profiles_items_envelope_and_denied(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer(
        "GET",
        f"{ADMIN_WS}/permission-profiles",
        (200, {"items": [{"id": "workspace-member"}]}),
        (403, {"error": {"message": "x"}}),
    )
    assert faig.permission_profiles("w1") == [{"id": "workspace-member"}]
    with pytest.raises(AuthError):
        faig.permission_profiles("w1")


# -- the 8.0.3 invitation ---------------------------------------------------------------
def test_invite_lands_the_member_in_its_workspace(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer("POST", "/api/v1/admin/user-invitations", (200, {"id": "i1"}))
    faig.invite("s@example.com", ws_id="w1", profile_id="workspace-contributor")
    assert fake.calls("POST", "/api/v1/admin/user-invitations")[0].body == {
        "emails": ["s@example.com"],
        "orgRole": "org_member",
        "workspaces": [{"workspaceId": "w1", "profileId": "workspace-contributor"}],
    }


def test_invite_workspace_by_name(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer("POST", "/api/v1/admin/user-invitations", (200, {"id": "i1"}))
    fake.answer(
        "GET", "/api/v1/admin/workspaces", (200, [{"id": "w1", "workspaceName": "student03"}])
    )
    faig.invite("s@example.com", ws_id="student03", profile_id="workspace-member")
    body = fake.calls("POST", "/api/v1/admin/user-invitations")[0].body
    assert body["workspaces"] == [{"workspaceId": "w1", "profileId": "workspace-member"}]


def test_plain_invite_sends_no_workspaces(faig: FortiAIGate, fake: FakeFaig) -> None:
    faig.invite("a@example.com", "org_admin")
    body = fake.calls("POST", "/api/v1/admin/user-invitations")[0].body
    assert body == {"emails": ["a@example.com"], "orgRole": "org_admin"}


def test_invite_refuses_half_a_membership(faig: FortiAIGate, fake: FakeFaig) -> None:
    with pytest.raises(ValueError, match="together"):
        faig.invite("a@example.com", ws_id="w1")
    with pytest.raises(ValueError, match="together"):
        faig.invite("a@example.com", profile_id="workspace-member")
    assert fake.app_calls() == []  # refused before anything was sent


def test_invite_error_shapes(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer(
        "POST",
        "/api/v1/admin/user-invitations",
        (422, {"error": {"message": "invitation pending"}}),
        (403, {"error": {"message": "x"}}),
    )
    with pytest.raises(ValidationError):
        faig.invite("a@example.com")
    with pytest.raises(AuthError):
        faig.invite("a@example.com")


# -- deleting a workspace ----------------------------------------------------------------
def test_delete_workspace_uses_the_admin_path(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer("DELETE", ADMIN_WS, (204, None))
    faig.delete_workspace("w1")
    assert [s.key for s in fake.app_calls()] == [("DELETE", ADMIN_WS)]
    assert "w1" not in faig._ws_ids  # the name cache forgets it


def test_delete_workspace_conflict_surfaces(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer("DELETE", ADMIN_WS, CONFLICT)
    with pytest.raises(Conflict, match="referenced by projects"):
        faig.delete_workspace("w1")
    assert [s.key for s in fake.app_calls()] == [("DELETE", ADMIN_WS)]
    assert "w1" in faig._ws_ids  # the workspace still exists


def test_delete_workspace_deletes_projects_first(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer("DELETE", ADMIN_WS, CONFLICT, (204, None))
    fake.answer(
        "GET", f"{WS}/projects", (200, [{"id": "p1", "name": "web"}, {"id": "p2", "name": "api"}])
    )
    fake.answer("DELETE", f"{WS}/projects/p1", (204, None))
    fake.answer("DELETE", f"{WS}/projects/p2", (204, None))
    faig.delete_workspace("w1", delete_projects=True)
    assert [s.key for s in fake.app_calls()] == [
        ("DELETE", ADMIN_WS),
        ("GET", f"{WS}/projects"),
        ("DELETE", f"{WS}/projects/p1"),
        ("DELETE", f"{WS}/projects/p2"),
        ("DELETE", ADMIN_WS),
    ]
    assert "w1" not in faig._ws_ids


def test_delete_workspace_conflict_again_after_the_projects(
    faig: FortiAIGate, fake: FakeFaig
) -> None:
    fake.answer("DELETE", ADMIN_WS, CONFLICT)  # repeats
    fake.answer("GET", f"{WS}/projects", (200, []))
    with pytest.raises(Conflict):
        faig.delete_workspace("w1", delete_projects=True)
    assert [s.key for s in fake.app_calls()] == [
        ("DELETE", ADMIN_WS),
        ("GET", f"{WS}/projects"),
        ("DELETE", ADMIN_WS),
    ]
    assert "w1" in faig._ws_ids


def test_delete_workspace_refused_by_role_and_method(faig: FortiAIGate, fake: FakeFaig) -> None:
    fake.answer(
        "DELETE",
        ADMIN_WS,
        (403, {"error": {"message": "org admin only"}}),
        (405, {"error": {"message": "method not allowed"}}),
    )
    with pytest.raises(AuthError):
        faig.delete_workspace("w1")
    with pytest.raises(FaigError) as err:
        faig.delete_workspace("w1")
    assert err.value.status == 405
