"""The gateway's other formats, the MCP session and the user budget, offline."""

from __future__ import annotations

from typing import Any

import pytest

from pyfortiaigate import FaigError, FortiAIGate

from .conftest import FakeFaig, Seen

SID = "01234567-89ab-cdef-0123-456789abcdef"
URL = "/mcp/gateways/ep1"


def test_each_format_uses_its_own_key_header(fake: FakeFaig) -> None:
    c = FortiAIGate(fake.url)
    said = [{"role": "user", "content": "hi"}]
    c.anthropic_messages("k", "m", said)
    c.responses("k", "m", "hi")
    c.gemini_generate_content("k", "m", [])
    c.cohere_chat("k", "m", said)
    a, r, g, co = fake.seen
    assert (a.headers["x-api-key"], a.headers["anthropic-version"]) == ("k", "2023-06-01")
    assert a.body["max_tokens"] == 1024
    assert r.headers["authorization"] == co.headers["authorization"] == "Bearer k"
    assert g.headers["x-goog-api-key"] == "k"
    assert g.path.endswith("/models/m:generateContent")


def test_a_refused_format_raises(fake: FakeFaig) -> None:
    fake.answer("POST", "/ai/cohere/v2/chat", (400, {"error": {"message": "no"}}))
    with pytest.raises(FaigError) as e:
        FortiAIGate(fake.url).cohere_chat("k", "m", [])
    assert e.value.status == 400


def _server(seen: Seen) -> tuple[Any, ...]:
    msg = seen.body
    if "id" not in msg:
        return 202, None
    method, params = msg["method"], msg.get("params", {})
    result: dict[str, Any] = {}
    if method == "tools/list":
        if params.get("cursor"):
            result = {"tools": [{"name": "faig__get_gtw_session_id"}]}
        else:
            schema = {"properties": {"a": {}, "faig_gtw_session_id": {}}}
            result = {"tools": [{"name": "add", "inputSchema": schema}], "nextCursor": "2"}
    if method == "tools/call":
        text = f"Your faig_gtw_session_id is: {SID}" if params["name"] != "add" else "5"
        result = {"content": [{"type": "text", "text": text}]}
    answer = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
    return 200, answer, {"Mcp-Session-Id": "s-1"}


def test_mcp_handshake_paging_and_gateway_session(fake: FakeFaig) -> None:
    fake.answer("POST", URL, _server)
    mcp = FortiAIGate(fake.url).mcp("ep1", "k")
    assert [t["name"] for t in mcp.list_tools()] == ["add", "faig__get_gtw_session_id"]
    assert mcp.call_tool("add", {"a": 2})["content"][0]["text"] == "5"
    assert [s.body["method"] for s in fake.seen] == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/list",
        "tools/call",
        "tools/call",
    ]
    assert fake.seen[-1].body["params"]["arguments"] == {"a": 2, "faig_gtw_session_id": SID}
    assert fake.seen[-1].headers["x-faig-virtual-key"] == "k"
    assert fake.seen[-1].headers["mcp-session-id"] == "s-1"


def test_mcp_reads_an_event_stream_and_raises_on_errors(fake: FakeFaig) -> None:
    def stream(seen: Seen) -> tuple[Any, ...]:
        if "id" not in seen.body:
            return 202, None
        if seen.body["method"] == "initialize":
            body = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n'
        else:
            body = b'data: {"jsonrpc":"2.0","id":2,"error":{"code":-1,"message":"no"}}\n\n'
        return 200, body, {"Content-Type": "text/event-stream"}

    fake.answer("POST", URL, stream)
    with pytest.raises(FaigError):
        FortiAIGate(fake.url).mcp("ep1", "k").list_tools()


def test_mcp_refuses_a_session_answer_without_an_id(fake: FakeFaig) -> None:
    fake.answer("POST", "/mcp/gateways/ep2", lambda s: (200, {"id": 1, "result": {}}))
    mcp = FortiAIGate(fake.url).mcp("ep2", "k")
    mcp._ready = True
    with pytest.raises(ValueError, match="no gateway session id"):
        mcp._gateway_session()


def test_mcp_call_to_a_hidden_tool_still_sends_the_session_id(fake: FakeFaig) -> None:
    fake.answer("POST", URL, _server)
    FortiAIGate(fake.url).mcp("ep1", "k").call_tool("hidden")
    assert fake.seen[-1].body["params"] == {
        "name": "hidden",
        "arguments": {"faig_gtw_session_id": SID},
    }


def test_mcp_http_refusal(fake: FakeFaig) -> None:
    fake.answer("POST", URL, (401, {"error": "bad key"}))
    with pytest.raises(FaigError) as e:
        FortiAIGate(fake.url).mcp("ep1", "k").list_tools()
    assert e.value.status == 401


def test_set_user_budget_keeps_the_account(fake: FakeFaig) -> None:
    c = FortiAIGate(fake.url)
    who = {"email": "a@example.com", "fullName": "A"}
    c.user = lambda user_id: who  # type: ignore[method-assign,return-value,assignment]
    c.set_user_budget("u1", 5, period="daily")
    c.set_user_budget("u1", None, uncapped=True)
    first, second = (s.body for s in fake.calls("PUT"))
    assert first == {
        **who,
        "customUserBudget": 5,
        "customUserBudgetCycle": "daily",
        "customUserBudgetUncapped": False,
    }
    assert second["customUserBudget"] is None
    assert second["customUserBudgetUncapped"] is True


def test_virtual_key_settings(fake: FakeFaig) -> None:
    FortiAIGate(fake.url).create_virtual_key(
        None,
        "n",
        key_type="service",
        model_groups=["g"],
        all_models=True,
        budgets={"daily": 1},
        project_id="p",
        user_id="u",
        mcp_policy_ids=["x"],
        mcp_endpoint_ids=["e"],
        all_mcp=True,
    )
    assert fake.seen[-1].body == {
        "keyName": "n",
        "keyType": "service",
        "scope": "global",
        "modelGroups": [{"id": "g"}],
        "useAllModelAccess": True,
        "budgetWindows": {"daily": 1},
        "projectId": "p",
        "assignedUserId": "u",
        "mcpPolicyIds": ["x"],
        "mcpEndpointIds": ["e"],
        "useAllMcpAccess": True,
    }
