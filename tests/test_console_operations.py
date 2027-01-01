"""Every operation the 8.0.3 web console calls is reachable through a client method.

``data/console_operations.json`` is the console's own list (see
``scripts/console_operations.py``, which rebuilds it from a FortiAIGate). Each
method is called with dummy arguments, organization-wide and in a workspace,
and the requests the stand-in receives must cover the whole list."""

from __future__ import annotations

import contextlib
import inspect
import json
import re
from pathlib import Path
from typing import Any

from pyfortiaigate import FortiAIGate

from .conftest import FakeFaig

OPERATIONS = json.loads((Path(__file__).parent / "data" / "console_operations.json").read_text())
ID = "11111111-1111-1111-1111-111111111111"

# The console operations the client deliberately does not wrap.
NOT_WRAPPED = {
    "GET /api/user",  # legacy form of me()
    "POST /api/v1/logout",  # close() sends it
    "GET /api/v1/admin/trajectories/activity/stream",  # the console's live event feed
}
SKIP = {"close", "from_env", "request", "get", "post", "put", "patch", "delete"}


def _argument(name: str) -> Any:
    special = {
        "body": {},
        "by": "key",
        "text": "x",
        "detector_ids": [ID],
        "input_guardrail_ids": [ID],
        "output_guardrail_ids": [ID],
        "admin_ids": [ID],
        "provider_ids": ["p"],
        "messages": [],
        "email": "a@example.com",
        "range": "24h",
        "file": ("a.png", b"x"),
        "signature": ("a.sig", b"x"),
    }
    return special.get(name, ID)


def _call_everything(client: FortiAIGate, ws: str | None) -> None:
    for name, method in inspect.getmembers(client, inspect.ismethod):
        if name.startswith("_") or name in SKIP:
            continue
        params = inspect.signature(method).parameters
        args = {
            p.name: _argument(p.name)
            for p in params.values()
            if p.default is p.empty and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)
        }
        if "ws_id" in params:
            args["ws_id"] = ws
        if "detector_ids" in params:
            args["detector_ids"] = [ID]
        kinds = ("detectors", "guardrails", "policies") if "kind" in params else (None,)
        for kind in kinds:
            if kind:
                args["kind"] = kind
            # Later calls in a method need answers the stand-in does not give.
            with contextlib.suppress(Exception):
                result = method(**args)
                if inspect.isgenerator(result):
                    next(result, None)


def test_every_console_operation_has_a_method(fake: FakeFaig, faig: FortiAIGate) -> None:
    for ws in (None, ID):
        _call_everything(faig, ws)
    seen = [f"{s.method} {s.path.rstrip('/')}" for s in fake.seen]
    missing = [
        op
        for op in OPERATIONS
        if op not in NOT_WRAPPED
        and not any(re.fullmatch(re.escape(op).replace(r"\{\}", "[^/]+"), s) for s in seen)
    ]
    assert missing == [], f"{len(missing)} console operations have no method"
