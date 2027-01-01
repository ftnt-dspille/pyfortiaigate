"""API keys against a real appliance: create, sign in, read, revoke, delete.

Needs FAIG_ADMIN_WRITES=1 and an account that may create API keys."""

from __future__ import annotations

import itertools
import os
import uuid
from collections.abc import Callable, Iterator

import pytest

from pyfortiaigate import FaigError, FortiAIGate

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("FAIG_ADMIN_WRITES") != "1", reason="FAIG_ADMIN_WRITES=1"),
]


def _client(key: str) -> FortiAIGate:
    return FortiAIGate.from_env({**os.environ, "FAIG_API_KEY": key, "FAIG_WORKSPACE": ""})


@pytest.fixture(scope="module")
def faig() -> Iterator[FortiAIGate]:
    with FortiAIGate.from_env() as c:
        yield c


@pytest.fixture
def make_key(faig: FortiAIGate) -> Iterator[Callable[..., str]]:
    made: list[str] = []

    def make(**body: object) -> str:
        got = faig.create_access_token({"name": f"pytest-{uuid.uuid4().hex[:8]}", **body})
        made.append(got["token"]["id"])
        return str(got["secret"])

    yield make
    for token_id in made:
        faig.revoke_access_token(token_id)
        faig.delete_access_token(token_id)


def test_full_access_key(make_key: Callable[..., str]) -> None:
    with _client(make_key(access="full", expiresInDays=1)) as c:
        assert isinstance(c.users(), list)
        assert isinstance(c.workspaces(), list)
        assert "items" in c.log_access("audit", limit=1)
        assert len(list(itertools.islice(c.iter_log_access("audit", limit=1), 3))) == 3
        with pytest.raises(FaigError, match="not available to API keys"):
            c.me()


def test_log_key(make_key: Callable[..., str]) -> None:
    key = make_key(sources=["gateway"], allWorkspaces=True, expiresInDays=1)
    with _client(key) as c:
        assert "items" in c.log_access("gateway", limit=2)
        with pytest.raises(FaigError, match="only pull logs"):
            c.users()
        with pytest.raises(FaigError, match="not granted"):
            c.log_access("audit")


def test_regenerated_key_replaces_the_old_secret(faig: FortiAIGate) -> None:
    got = faig.create_access_token(
        {"name": f"pytest-{uuid.uuid4().hex[:8]}", "sources": ["gateway"], "allWorkspaces": True}
    )
    token_id = got["token"]["id"]
    try:
        new = faig.regenerate_access_token(token_id)["secret"]
        with _client(new) as c:
            assert "items" in c.log_access("gateway", limit=1)
        with _client(got["secret"]) as c, pytest.raises(FaigError):
            c.log_access("gateway", limit=1)
    finally:
        faig.revoke_access_token(token_id)
        faig.delete_access_token(token_id)


def test_service_keys_and_budgets(faig: FortiAIGate) -> None:
    made = faig.create_virtual_key(
        None, f"pytest-{uuid.uuid4().hex[:8]}", key_type="service", budgets={"monthly": 5}
    )
    key_id = made["id"]
    try:
        key = next(k for k in faig.virtual_keys(None) if k["id"] == key_id)
        assert (key["keyType"], key["scope"]) == ("service", "global")
        assert key["budgetWindows"]["monthly"] == 5
    finally:
        faig.revoke_virtual_key(key_id)
        faig.delete_virtual_key(key_id)
