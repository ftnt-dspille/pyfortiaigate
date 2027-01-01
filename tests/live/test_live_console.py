"""Every console area against a real FortiAIGate: each read, then a create,
read, update and delete of each object kind. Opt-in like the other live tests,
and it needs an organization admin:

    FAIG_LIVE=1 FAIG_ADMIN_WRITES=1 FAIG_WRITE_WORKSPACE=<workspace name> pytest tests/live

Everything it creates is named ``pytest-`` and deleted again. It changes no
setting: settings are written back with the value they already hold. Features
a build does not have (404) are skipped."""

from __future__ import annotations

import contextlib
import inspect
import os
import secrets
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pyfortiaigate import (
    FaigError,
    FortiAIGate,
    NotFound,
    ValidationError,
    secret_from_response,
)

WORKSPACE = os.environ.get("FAIG_WRITE_WORKSPACE", "")
RUN = "pytest-c-" + uuid.uuid4().hex[:6]
PROVIDER = os.environ.get("FAIG_TEST_PROVIDER", "openai")

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not (os.environ.get("FAIG_LIVE") and WORKSPACE and os.environ.get("FAIG_ADMIN_WRITES")),
        reason="set FAIG_LIVE=1, FAIG_ADMIN_WRITES=1 and FAIG_WRITE_WORKSPACE=<name> to run",
    ),
]


@pytest.fixture(scope="module")
def faig() -> Iterator[FortiAIGate]:
    with FortiAIGate.from_env() as c:
        yield c


@pytest.fixture(scope="module")
def ws(faig: FortiAIGate) -> str:
    w = faig.workspace_by_name(WORKSPACE)
    assert w, f"no workspace named {WORKSPACE!r}"
    return str(w["id"])


def rows(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        value = value.get("items", [])
    return list(value or [])


def writable(record: dict[str, Any]) -> dict[str, Any]:
    """A stored record as an update body: without the fields only the appliance sets."""
    fixed = {"id", "uuid", "scope", "type", "createdAt", "updatedAt", "createdBy", "updatedBy"}
    fixed |= {"roleCount", "roles", "userCount", "createdInWorkspaceId", "basedOn"}
    return {k: v for k, v in record.items() if k not in fixed}


def made(value: Any, *keys: str) -> str:
    """The new object's id, whether or not the answer wraps it in a key."""
    candidates = [value, *[v for v in value.values() if isinstance(v, dict)]]
    for record in candidates:
        for key in (*keys, "id", "uuid"):
            if record.get(key):
                return str(record[key])
    raise AssertionError(f"no id in the answer: {sorted(value)}")


def names(value: Any) -> list[str]:
    keys = ("name", "keyName", "agentName", "pathPrefix")
    return [str(next((r[k] for k in keys if r.get(k)), "")) for r in rows(value)]


def roundtrip(
    create: Callable[[], Any],
    listing: Callable[[], Any],
    name: str,
    delete: Callable[[str], Any],
    update: Callable[[str], Any] | None = None,
    read: Callable[[str], Any] | None = None,
    keys: tuple[str, ...] = (),
) -> None:
    oid = made(create(), *keys)
    try:
        assert name in names(listing()), f"{name} is not listed after the create"
        if read:
            assert read(oid)
        if update:
            update(oid)
    finally:
        delete(oid)
    assert name not in names(listing()), f"{name} is still listed after the delete"


# -- reads ---------------------------------------------------------------------
def _reads() -> list[str]:
    out = []
    for name, fn in inspect.getmembers(FortiAIGate, inspect.isfunction):
        doc = inspect.getdoc(fn) or ""
        params = inspect.signature(fn).parameters.values()
        required = [p for p in params if p.default is p.empty and p.kind == p.POSITIONAL_OR_KEYWORD]
        if doc.startswith("``GET ") and [p.name for p in required] == ["self"]:
            out.append(name)
    return out


# Reads that need a query, and reads this account is not given.
QUERIES: dict[str, dict[str, Any]] = {
    "guardrail_scans": {"period": "last_24h"},
    "trajectory_activity": {"identities": str(uuid.uuid4())},
}
NOT_GIVEN = {"trajectory_activity", "system_settings"}


def needs_super_admin(faig: FortiAIGate) -> None:
    if faig.me().get("permissionProfileOverride") != "super_admin":
        pytest.skip("needs a super administrator")


@pytest.mark.parametrize("name", _reads())
def test_read(faig: FortiAIGate, ws: str, name: str) -> None:
    query = dict(QUERIES.get(name, {}))
    if name == "project_llm_policies":
        query["workspaceId"] = ws
    try:
        getattr(faig, name)(**query)
    except NotFound:
        pytest.skip("this build does not serve it")
    except FaigError as e:
        if name in NOT_GIVEN and e.status == 403:
            pytest.skip("not available to this account")
        raise


# -- create, update, delete ----------------------------------------------------
def test_access_token(faig: FortiAIGate) -> None:
    body = {"name": RUN, "allWorkspaces": True}
    token = faig.create_access_token(body)
    tid = made(token)
    try:
        assert RUN in names(faig.access_tokens())
        faig.update_access_token(tid, {"name": RUN + "-2"})
        assert faig.regenerate_access_token(tid)
        faig.revoke_access_token(tid)
    finally:
        with contextlib.suppress(NotFound):
            faig.delete_access_token(tid)
    assert RUN + "-2" not in names(faig.access_tokens())


def test_role_and_access_profile(faig: FortiAIGate, ws: str) -> None:
    profile = faig.create_access_profile({"name": RUN, "description": "pytest"})
    pid = made(profile)
    try:
        assert faig.access_profile(pid)["name"] == RUN
        current = faig.access_profile(pid)
        faig.update_access_profile(pid, {**writable(current), "description": "pytest edited"})
        assert faig.access_profile_impact(pid) is not None
        copy = made(faig.duplicate_access_profile(pid, {"name": RUN + "-copy"}))
        faig.delete_access_profile(copy)
        base = next(p for p in faig.org_permission_profiles() if p["name"] != "")
        role = {"name": RUN, "description": "pytest", "permissionProfileId": base["id"]}
        role["accessProfileIds"] = [pid]
        roundtrip(
            lambda: faig.create_role(role),
            faig.roles,
            RUN,
            faig.delete_role,
            update=lambda i: faig.update_role(i, {**role, "description": "edited"}),
            read=faig.org_role,
        )
    finally:
        faig.delete_access_profile(pid)


def test_workspace_permission_profile(faig: FortiAIGate, ws: str) -> None:
    base = faig.workspace_permission_profiles(ws)[0]
    body = {"name": RUN, "description": "pytest", "grants": base["grants"]}

    def revision(i: str) -> Any:
        return faig.workspace_permission_profile(ws, i)["revision"]

    roundtrip(
        lambda: faig.create_workspace_permission_profile(ws, body),
        lambda: faig.workspace_permission_profiles(ws),
        RUN,
        lambda i: faig.delete_workspace_permission_profile(ws, i, revision=revision(i)),
        update=lambda i: faig.update_workspace_permission_profile(
            ws, i, {**body, "description": "edited", "revision": revision(i)}
        ),
        read=lambda i: faig.workspace_permission_profile_holders(ws, i),
    )


def test_org_permission_profile(faig: FortiAIGate) -> None:
    base = next(p for p in faig.org_permission_profiles() if p.get("scope") == "organization")
    body = {"name": RUN, "description": "pytest", "scope": "organization", "grants": base["grants"]}
    roundtrip(
        lambda: faig.create_org_permission_profile(body),
        faig.org_permission_profiles,
        RUN,
        lambda i: faig.delete_org_permission_profile(
            i, revision=faig.org_permission_profile(i)["revision"]
        ),
        read=faig.org_permission_profile_holders,
    )


def test_workspace_project(faig: FortiAIGate, ws: str) -> None:
    roundtrip(
        lambda: faig.create_project(ws, {"name": RUN}),
        lambda: faig.projects(ws),
        RUN,
        lambda i: faig.delete_project(ws, i),
        update=lambda i: faig.update_project(ws, i, {"name": RUN, "description": "edited"}),
        read=lambda i: faig.project(ws, i),
    )


def test_org_project(faig: FortiAIGate, ws: str) -> None:
    body = {"name": RUN, "workspaceId": ws}
    roundtrip(
        lambda: faig.create_org_project(body),
        faig.org_projects,
        RUN,
        faig.delete_org_project,
        update=lambda i: faig.update_org_project(i, {"name": RUN, "description": "edited"}),
        read=faig.org_project,
    )


def test_model_group_and_fallback(faig: FortiAIGate) -> None:
    models = [m for m in faig.models() if m.get("enabled", True)]
    if len(models) < 2:
        pytest.skip("needs two models")
    members = [
        {"model": {k: m[k] for k in ("uuid", "providerId", "modelId", "publicName")}}
        for m in models[:2]
    ]
    body = {"name": RUN, "strategy": "random", "members": members}
    gid = made(faig.create_model_group(body))
    try:
        assert RUN in names(faig.model_groups())
        assert faig.model_group_impact(gid)
        faig.update_model_group(gid, {"strategy": "ordered", "members": members})
        assert faig.preview_model_group_impact(gid, {"members": members}) is not None
    finally:
        faig.delete_model_groups({"ids": [gid]})
    assert RUN not in names(faig.model_groups())
    before = rows(faig.model_fallbacks())
    first, second = members[0]["model"], members[1]["model"]
    if any((r.get("primaryModel") or {}).get("uuid") == first["uuid"] for r in before):
        pytest.skip("the first model already has a fallback rule")
    rule_body = {
        "primaryModel": {"uuid": first["uuid"]},
        "fallbacks": [{"kind": "model", "model": {"uuid": second["uuid"]}}],
    }
    rule = made(faig.create_model_fallback(rule_body))
    try:
        faig.update_model_fallback(rule, rule_body)
    finally:
        faig.delete_model_fallbacks({"ids": [rule]})
    assert len(rows(faig.model_fallbacks())) == len(before)


@pytest.mark.parametrize("scope", ["org", "workspace"])
def test_agent(faig: FortiAIGate, ws: str, scope: str) -> None:
    w = ws if scope == "workspace" else None
    name = f"{RUN}-{scope}"
    model = faig.agent_model_options(ws_id=w)
    if not model:
        pytest.skip("no model to give an agent")
    body = {"agentName": name, "agentType": "custom", "modelIds": [model[0]["publicName"]]}
    created = faig.create_agent(body, ws_id=w)
    aid = made(created.get("agent", created), "agentId")
    try:
        assert name in names(faig.agents(ws_id=w))
        current = faig.agent(aid, ws_id=w)
        assert current
        faig.update_agent(aid, {**body, "agentName": name}, ws_id=w)
    finally:
        faig.delete_agent(aid, ws_id=w)
    assert name not in names(faig.agents(ws_id=w))


def test_my_agent(faig: FortiAIGate) -> None:
    needs_super_admin(faig)  # others register agents in a workspace
    models = faig.my_agent_model_options()
    if not models:
        pytest.skip("this account has no model of its own")
    body = {"agentName": RUN, "agentType": "custom", "modelIds": [models[0]["publicName"]]}
    created = faig.create_my_agent(body)
    aid = made(created.get("agent", created), "agentId")
    try:
        assert faig.my_agent(aid)
        faig.update_my_agent(aid, body)
    finally:
        faig.delete_my_agent(aid)


@pytest.mark.parametrize("scope", ["org", "workspace"])
def test_agent_policy(faig: FortiAIGate, ws: str, scope: str) -> None:
    w = ws if scope == "workspace" else None
    name = f"{RUN}-{scope}"
    body = {"name": name, "inheritEndpoints": True, "endpoints": [], "guardrails": []}
    roundtrip(
        lambda: faig.create_agent_policy(body, ws_id=w),
        lambda: faig.agent_policies(ws_id=w),
        name,
        lambda i: faig.delete_agent_policy(i, ws_id=w),
        update=lambda i: faig.update_agent_policy(i, {**body, "description": "edited"}, ws_id=w),
        read=lambda i: faig.agent_policy(i, ws_id=w),
        keys=("policyId",),
    )


def test_mcp_server_and_endpoint(faig: FortiAIGate) -> None:
    # An address nothing answers on: the server is saved, never connected.
    server = {
        "name": RUN,
        "transport": "http",
        "connectionUrl": "http://pytest.invalid/mcp",
        "authType": "none",
    }
    sid = made(faig.create_mcp_server(server))
    try:
        assert faig.mcp_server(sid)["name"] == RUN
        faig.update_mcp_server(sid, {**server, "connectionUrl": "http://pytest.invalid/mcp2"})
        assert faig.mcp_scans(sid) == []
        endpoint = {"name": RUN, "applyToAllOrg": False, "sharedWorkspaceIds": []}
        eid = made(faig.create_mcp_endpoint(endpoint))
        try:
            faig.set_mcp_endpoint_servers(eid, {"serverIds": [sid]})
            assert faig.mcp_endpoint(eid)["attachedServerIds"] == [sid]
            # Endpoints that take virtual keys refuse an OAuth client (422).
            with contextlib.suppress(ValidationError):
                client = faig.create_mcp_oauth_client(
                    eid, {"appName": RUN, "callbackUrl": "https://pytest.invalid/cb"}
                )
                faig.delete_mcp_oauth_client(eid, str(client.get("client", client)["id"]))
            faig.update_mcp_endpoint(eid, endpoint)
        finally:
            faig.delete_mcp_endpoint(eid)
    finally:
        faig.delete_mcp_server(sid)
    assert RUN not in names(faig.mcp_servers())


def test_passthrough_route(faig: FortiAIGate) -> None:
    body = {"pathPrefix": f"/{RUN}", "targetUrl": "https://pytest.invalid"}
    roundtrip(
        lambda: faig.create_passthrough_route(body),
        faig.passthrough_routes,
        f"/{RUN}",
        faig.delete_passthrough_route,
        update=lambda i: faig.update_passthrough_route(i, body),
    )


def test_log_destination(faig: FortiAIGate) -> None:
    body = {"name": RUN, "host": "192.0.2.10", "port": 514, "protocol": "udp", "enabled": False}
    did = made(faig.create_log_destination(body))
    try:
        assert RUN in names(faig.log_destinations())
        faig.update_log_destination(did, body)
    finally:
        faig.delete_log_destinations({"destinationIds": [did]})
    assert RUN not in names(faig.log_destinations())


def test_pricing_margin_and_discount(faig: FortiAIGate) -> None:
    # Price rules are per provider platform (an own-hosted provider is "custom").
    provider = faig.ai_provider(PROVIDER)["platform"]
    margin = {"marginType": "percentage", "value": 1}
    for listing, setter, body, delete in (
        (faig.provider_margins, faig.set_provider_margin, margin, faig.delete_provider_margin),
        (
            faig.provider_discounts,
            faig.set_provider_discount,
            {"discountPct": 1},
            faig.delete_provider_discount,
        ),
    ):
        if any(r.get("providerId") == provider for r in rows(listing())):
            pytest.skip(f"{provider} already has a price rule")
        setter(provider, body)
        try:
            assert any(r.get("providerId") == provider for r in rows(listing()))
        finally:
            delete(provider)
        assert not any(r.get("providerId") == provider for r in rows(listing()))


def test_my_virtual_key(faig: FortiAIGate, ws: str) -> None:
    key = faig.create_my_virtual_key({"keyName": RUN, "workspaceId": ws})
    secret = secret_from_response(key)
    kid = made(key.get("key", key))
    try:
        assert secret
        assert faig.my_virtual_key(kid)
        assert faig.my_virtual_key_secret(kid)
        faig.update_my_virtual_key(kid, {"keyName": RUN, "rpm": 7})
        assert secret_from_response(faig.rotate_my_virtual_key(kid)) != secret
        faig.revoke_my_virtual_key(kid, {"reason": "pytest"})
    finally:
        faig.delete_my_virtual_key(kid)


def test_organization_keys_and_objects(faig: FortiAIGate, ws: str) -> None:
    """Organization-scope create, update and delete of a detector, guardrail,
    policy and key (the calls without ``ws_id``)."""
    from pyfortiaigate import regex_detector_body

    det = faig.create_detector(None, regex_detector_body(RUN, [("x", "QQ-1", "block")]))
    did = made(det, "uuid")
    try:
        faig.update_detector(None, did, regex_detector_body(RUN, [("x", "QQ-2", "block")]))
        assert faig.get_detector(did)
        assert faig.detector_versions(did)
        guard = faig.create_guardrail(None, RUN, [did])
        try:
            faig.update_guardrail(None, guard["id"], RUN, [did], "edited")
            policy = faig.create_policy(None, RUN, [guard["id"]], [], provider_ids=[PROVIDER])
            try:
                faig.update_policy(
                    None, policy["id"], RUN, [guard["id"]], [], provider_ids=[PROVIDER]
                )
            finally:
                faig.delete_policy(policy["id"])
        finally:
            faig.delete_guardrail(guard["id"])
    finally:
        faig.delete_detector(did)


def test_member_add_permissions_and_remove(faig: FortiAIGate, ws: str) -> None:
    email = f"{RUN}@example.com"
    invite = faig.invite(email)
    faig.accept_invite(invite["id"], email, secrets.token_urlsafe(18) + "aA1!", RUN)
    user = faig.user_by_email(email)
    assert user
    uid = user["id"]
    try:
        assert faig.user_resources(uid) is not None
        faig.add_workspace_member(ws, {"userIds": [uid]})
        member = next(m for m in faig.org_workspace_members(ws)["items"] if m["email"] == email)
        assert faig.member_resources(ws, uid) is not None
        options = faig.permission_profile_options(ws)
        faig.set_member_permission_profile(ws, uid, {"profileId": options[0]["id"]})
        faig.remove_workspace_member(ws, member["id"])
        assert email not in [m["email"] for m in faig.org_workspace_members(ws)["items"]]
    finally:
        faig.delete_user(uid)


# -- settings: written back unchanged -------------------------------------------
def test_settings_written_back_unchanged(faig: FortiAIGate, ws: str) -> None:
    security = faig.security_settings()
    faig.update_security_settings(security)
    assert faig.security_settings() == security
    general = faig.general_settings()
    faig.update_general_settings({"blockMessage": general["blockMessage"]})
    assert faig.general_settings() == general
    organization = faig.organization()
    faig.update_organization({"name": organization["name"]})
    assert faig.organization() == organization
    member = faig.member_permissions(ws)
    faig.update_member_permissions(ws, member)
    assert faig.member_permissions(ws)["capabilities"] == member["capabilities"]


# -- files ---------------------------------------------------------------------
def test_backup_and_restore_check(faig: FortiAIGate) -> None:
    needs_super_admin(faig)
    password = secrets.token_urlsafe(18) + "aA1!"
    data = faig.backup(password)
    assert len(data) > 1000
    summary = faig.restore(("pytest.backup", data), password, check=True)
    assert summary["version"]
    assert summary["objects"]


def test_avatar(faig: FortiAIGate) -> None:
    if faig.me().get("avatarUrl"):
        pytest.skip("this account already has a picture")
    png = bytes.fromhex(
        "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
        "1f15c4890000000d49444154789c6360000002000001e221bc330000000049454e44ae426082"
    )
    faig.set_avatar(("pytest.png", png))
    faig.delete_avatar()
