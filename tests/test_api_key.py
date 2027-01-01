"""Signing in with an API key: the header, no session, and the log pull."""

from __future__ import annotations

from pyfortiaigate import FortiAIGate

from .conftest import FakeFaig


def test_api_key_sends_the_header_and_never_logs_in(fake: FakeFaig) -> None:
    with FortiAIGate(fake.url, "admin", "pw", api_key="key-1") as c:
        c.workspaces()
        c.create_workspace("a", [], [])
        assert c.org_scope
        assert c.role == "api_key"
        assert c.default_workspace() is None
    assert [s.headers.get("x-api-key") for s in fake.seen] == ["key-1", "key-1"]
    assert [s.method for s in fake.seen] == ["GET", "POST"]


def test_api_key_from_env() -> None:
    c = FortiAIGate.from_env({"FAIG_URL": "faig.example.com", "FAIG_API_KEY": "key-2"})
    assert c._api_key == "key-2"
