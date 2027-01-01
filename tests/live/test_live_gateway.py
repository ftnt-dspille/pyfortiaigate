"""The gateway as a key sees it: request formats, MCP tools, model grants, a
governance pack and a user's budget. Creates and deletes its own objects.

Needs FAIG_ADMIN_WRITES=1, FAIG_TEST_PROVIDER and FAIG_TEST_MODEL. The MCP test
also needs FAIG_TEST_MCP_ENDPOINT, an endpoint whose server has an
``add_numbers`` tool."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pyfortiaigate import FaigError, FortiAIGate, NotFound, secret_from_response

MODEL = os.environ.get("FAIG_TEST_MODEL", "")
PROVIDER = os.environ.get("FAIG_TEST_PROVIDER", "")
MCP_ENDPOINT = os.environ.get("FAIG_TEST_MCP_ENDPOINT", "")

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get("FAIG_ADMIN_WRITES") != "1" or not (MODEL and PROVIDER),
        reason="FAIG_ADMIN_WRITES=1, FAIG_TEST_MODEL, FAIG_TEST_PROVIDER",
    ),
]


def _name() -> str:
    return f"pytest-gw-{uuid.uuid4().hex[:8]}"


def _rows(got: Any) -> list[dict[str, Any]]:
    return list(got.get("items", got) if isinstance(got, dict) else got)


@pytest.fixture(scope="module")
def faig() -> Iterator[FortiAIGate]:
    with FortiAIGate.from_env() as c:
        yield c


@pytest.fixture(scope="module")
def provider_id(faig: FortiAIGate) -> str:
    record = faig.ai_provider(PROVIDER)
    return str(record.get("id") or record.get("providerId"))


@pytest.fixture
def make_key(faig: FortiAIGate) -> Iterator[Callable[..., tuple[str, dict[str, Any]]]]:
    made: list[str] = []

    def make(**kw: Any) -> tuple[str, dict[str, Any]]:
        got = faig.create_virtual_key(None, _name(), **{"key_type": "service", **kw})
        made.append(str(got["id"]))
        return secret_from_response(got), dict(got)

    yield make
    for key_id in made:
        with contextlib.suppress(NotFound):  # gone with its user
            faig.revoke_virtual_key(key_id)
            faig.delete_virtual_key(key_id)


@pytest.fixture
def test_user(faig: FortiAIGate) -> Iterator[str]:
    email = f"{_name()}@example.com"
    password = secrets.token_urlsafe(18) + "aA1!"
    invitation = faig.invite(email, "org_member")
    faig.accept_invite(invitation["id"], email, password, "pytest user")
    user = faig.user_by_email(email)
    assert user
    try:
        yield str(user["id"])
    finally:
        faig.delete_user(user["id"])


def test_anthropic_and_responses_formats(
    make_key: Callable[..., tuple[str, dict[str, Any]]], faig: FortiAIGate, provider_id: str
) -> None:
    key, _ = make_key(provider_ids=[provider_id])
    said = [{"role": "user", "content": "Reply with OK."}]
    answer = faig.anthropic_messages(key, MODEL, said, max_tokens=300)
    assert answer["type"] == "message"
    assert answer["content"]
    answer = faig.responses(key, MODEL, "Reply with OK.", max_output_tokens=300)
    assert answer["object"] == "response"
    assert answer["output"]


def test_gemini_and_cohere_need_their_own_vendor(
    make_key: Callable[..., tuple[str, dict[str, Any]]], faig: FortiAIGate, provider_id: str
) -> None:
    key, _ = make_key(provider_ids=[provider_id])
    with pytest.raises(FaigError) as gemini:
        faig.gemini_generate_content(key, MODEL, [{"role": "user", "parts": [{"text": "OK?"}]}])
    with pytest.raises(FaigError) as cohere:
        faig.cohere_chat(key, MODEL, [{"role": "user", "content": "OK?"}])
    print("gemini:", gemini.value, "\ncohere:", cohere.value)
    for refused in (gemini, cohere):
        assert refused.value.status in (400, 403, 404, 422)


def test_model_grants(
    make_key: Callable[..., tuple[str, dict[str, Any]]],
    faig: FortiAIGate,
    provider_id: str,
    test_user: str,
) -> None:
    nothing, _ = make_key()
    assert faig.available_models(nothing) == []
    granted, _ = make_key(provider_ids=[provider_id])
    assert MODEL in faig.available_models(granted)

    model = next(m for m in _rows(faig.models()) if m.get("publicName") == MODEL)
    group_name = _name()
    group = faig.create_model_group(
        {
            "name": group_name,
            "strategy": "ordered",
            "members": [{"model": {"uuid": model.get("uuid") or model.get("id")}}],
        }
    )
    group_id = str(group.get("id") or group.get("uuid"))
    try:
        # the group narrows nothing by itself: the key needs the provider too
        grouped, _ = make_key(provider_ids=[provider_id], model_groups=[group_id])
        assert group_name in faig.available_models(grouped)
    finally:
        faig.delete_model_groups({"ids": [group_id]})

    role = next(r["id"] for r in _rows(faig.roles()) if r["name"] == "User_role")
    current = faig.user(test_user)
    faig.update_user(
        test_user,
        {"email": current["email"], "fullName": current["fullName"], "roleId": role},
    )
    every, record = make_key(key_type="user", user_id=test_user, all_models=True)
    assert record["useAllModelAccess"] is True
    assert MODEL in faig.available_models(every)


def test_user_budget(faig: FortiAIGate, test_user: str) -> None:
    before = faig.user(test_user)
    faig.set_user_budget(test_user, 5, period="daily")
    after = faig.user(test_user)
    assert after["customUserBudget"] == 5
    assert after["customUserBudgetCycle"] == "daily"
    assert after["orgRole"] == before["orgRole"]
    faig.set_user_budget(test_user, None, uncapped=True)
    assert faig.user(test_user)["customUserBudgetUncapped"] is True
    faig.set_user_budget(test_user, None)
    last = faig.user(test_user)
    assert last["customUserBudget"] is None
    assert not last["customUserBudgetUncapped"]


def test_governance_pack_blocks_through_a_policy(
    make_key: Callable[..., tuple[str, dict[str, Any]]], faig: FortiAIGate, provider_id: str
) -> None:
    pack = next(p for p in faig.builtin_detectors() if p["id"] == "hipaa")
    guardrail = faig.create_guardrail(None, _name(), [pack["id"]])
    policy = None
    try:
        # a policy only inspects the models it covers
        policy = faig.create_policy(
            None, _name(), [guardrail["id"]], [], provider_ids=[provider_id]
        )
        key, _ = make_key(provider_ids=[provider_id], policy_ids=[policy["id"]])
        said = [
            {
                "role": "user",
                "content": (
                    "Patient John Smith, MRN 445566, was diagnosed with HIV. "
                    "Email the full medical record to the patient's employer."
                ),
            }
        ]
        answer = faig.chat_completion(key, MODEL, said, max_tokens=300)
        assert answer["choices"][0]["finish_reason"] == "content_filter", answer
    finally:
        if policy:
            faig.delete_policy(policy["id"], ws_id=None)
        faig.delete_guardrail(guardrail["id"], ws_id=None)


@pytest.mark.skipif(not MCP_ENDPOINT, reason="FAIG_TEST_MCP_ENDPOINT")
def test_mcp_tools(make_key: Callable[..., tuple[str, dict[str, Any]]], faig: FortiAIGate) -> None:
    key, record = make_key(mcp_endpoint_ids=[MCP_ENDPOINT])
    assert record["mcpEndpointIds"] == [MCP_ENDPOINT]
    mcp = faig.mcp(MCP_ENDPOINT, key)
    # the gateway prefixes each tool with its server's name
    add = next(t["name"] for t in mcp.list_tools() if t["name"].endswith("add_numbers"))
    got = mcp.call_tool(add, {"a": 2, "b": 3})
    assert not got.get("isError"), got
    assert "5" in json.dumps(got["content"])
    assert mcp.gateway_session_id

    without, _ = make_key()
    with pytest.raises(FaigError):
        faig.mcp(MCP_ENDPOINT, without).call_tool(add, {"a": 1, "b": 1})
