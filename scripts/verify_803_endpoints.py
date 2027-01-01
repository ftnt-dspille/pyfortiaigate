"""Read-only endpoint verification against a live FortiAIGate 8.0.3 appliance.

Exercises every endpoint pyfortiaigate's client uses and prints a
pass/fail-per-endpoint report, so an 8.0.x -> 8.0.3 API drift shows up as a
concrete failing probe instead of a surprise.

Credentials come ONLY from environment variables; they are never printed:

    FAIG3_URL       management URL (https://host, bare host, or https://host/api)
    FAIG3_USER      login email (the built-in admin is "admin")
    FAIG3_PASS      login password (or set FAIG3_TOKEN instead)
    FAIG3_TOKEN     bearer token, alternative to user/password
    FAIG3_CA_BUNDLE CA file that signed the appliance certificate
    FAIG3_INSECURE  "1" skips TLS verification (isolated labs only)
    FAIG3_WS        workspace name or id for the workspace-scoped probes
    FAIG3_VKEY      virtual-key secret for the gateway probes (never printed;
                    the management API cannot show one, so it must be provided)
    FAIG3_CHAT      "1" adds one tiny chat completion after the models probe

    FAIG3_CREDS_FILE dotenv with FS_POD_HOST/FS_POD_USER/FS_POD_PASS (the lab's
                    staged device-creds file, ~/.fsh/.env.faig3 by default) is
                    read when the FAIG3_* variables are not already set

Every probe is read-only. Exit codes: 0 all probes passed, 1 failures,
2 configuration missing. Usage:

    FAIG3_URL=... FAIG3_USER=... FAIG3_PASS=... python scripts/verify_803_endpoints.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from pyfortiaigate import FaigError, FortiAIGate

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"


class Result:
    def __init__(self, name: str) -> None:
        self.name = name
        self.status = SKIP
        self.detail = "not run"

    def note(self, status: str, detail: str) -> Result:
        self.status, self.detail = status, detail
        return self


def _classify(exc: Exception) -> str:
    """One word for why a probe did not pass: CHANGED (404/405/410), PERM
    (401/403), or ERROR."""
    status = getattr(exc, "status", None)
    if status in (401, 403):
        return "PERM"
    if status in (404, 405, 410):
        return "CHANGED"
    return "ERROR"


def probe(results: list[Result], name: str, call, *, ok_404: str | None = None) -> None:
    result = Result(name)
    results.append(result)
    try:
        detail = call()
    except FaigError as exc:
        status = getattr(exc, "status", None)
        if ok_404 is not None and status == 404:
            result.note(SKIP, ok_404)
            return
        kind = _classify(exc)
        result.note(FAIL, f"{kind}: {type(exc).__name__} {exc}")
        return
    except Exception as exc:
        result.note(FAIL, f"ERROR: {type(exc).__name__}: {exc}")
        return
    result.note(PASS, "ok, shape ok" if detail else "ok")


def main() -> int:
    ws = os.environ.get("FAIG3_WS") or None
    vkey = os.environ.get("FAIG3_VKEY") or None

    def _creds_file() -> dict[str, str]:
        """FS_POD_* keys from a dotenv file (the lab's device-creds convention),
        mapped onto FAIG3_*; real environment variables win. The default is the
        lab's staged demo-device creds file; override with FAIG3_CREDS_FILE."""
        path = Path(os.environ.get("FAIG3_CREDS_FILE") or "~/.fsh/.env.faig3")
        path = path.expanduser()
        if not path.is_file():
            return {}
        out: dict[str, str] = {}
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            out[key.strip()] = value.strip().strip("'\"")
        _MAP = {
            "FS_POD_HOST": "FAIG3_URL",
            "FS_POD_USER": "FAIG3_USER",
            "FS_POD_PASS": "FAIG3_PASS",
        }
        for src, dst in _MAP.items():
            if out.get(src) and not os.environ.get(dst):
                os.environ[dst] = out[src]
        return out

    _creds_file()
    url = os.environ.get("FAIG3_URL") or os.environ.get("FAIG3_HOST") or ""
    if url and "://" not in url:
        url = f"https://{url}"
    user, password = os.environ.get("FAIG3_USER"), os.environ.get("FAIG3_PASS")
    token = os.environ.get("FAIG3_TOKEN") or None
    if not url or not (token or (user and password)):
        print(__doc__)
        return 2

    verify: bool | str = os.environ.get("FAIG3_CA_BUNDLE") or True
    if os.environ.get("FAIG3_INSECURE", "").strip().lower() in ("1", "true", "yes"):
        verify = False
    ws = os.environ.get("FAIG3_WS") or None
    vkey = os.environ.get("FAIG3_VKEY") or None

    faig = FortiAIGate(url, user, password, token=token, verify=verify, workspace=ws)
    results: list[Result] = []

    # -- auth / session ------------------------------------------------------
    try:
        probe(results, "POST /api/v1/login (session login)", lambda: faig.me() and "me ok")
        probe(
            results,
            "GET /api/csrf-token",
            lambda: bool(faig._auth_headers("POST")[2]) and "csrf header issued",
        )
        admin = faig.org_scope
    except Exception as exc:
        print(f"cannot reach {url}: {type(exc).__name__}: {exc}")
        print("for a self-signed appliance certificate set FAIG3_CA_BUNDLE or FAIG3_INSECURE=1")
        return 1

    # -- org-level reads (org admin only; a workspace login gets SKIP/PERM) --
    org_probes: list[tuple[str, object]] = [
        ("GET /api/v1/admin/users", faig.users),
        ("GET /api/v1/admin/user-invitations", faig.invitations),
        ("GET /api/v1/admin/workspaces", faig.workspaces),
        ("GET /api/v1/admin/ai-providers", faig.ai_providers),
        ("GET /api/v1/admin/models", faig.models),
        ("GET /api/v1/admin/grantable-providers", faig.grantable_providers),
        ("GET /api/v1/admin/dlp-labels", faig.dlp_labels),
        ("GET /api/v1/admin/review-queue", faig.review_queue),
        ("GET /api/v1/admin/audit-logs", lambda: faig.audit_logs_page()),
        ("GET /api/v1/admin/audit-logs/filter-options", faig.audit_log_filter_options),
        ("GET /api/v1/licenses", faig.licenses),
        ("GET /api/v1/admin/analytics", faig.analytics),
        ("GET /api/v1/admin/usage/summary", faig.usage_summary),
        ("GET /api/v1/admin/cost/summary", faig.cost_summary),
        ("GET /api/v1/admin/traffic-logs", lambda: faig.traffic_logs_page()),
    ]
    for name, call in org_probes:
        if admin:
            probe(results, name, call)
        else:
            results.append(Result(name).note(SKIP, "workspace login: admin paths need org admin"))
    if admin:
        probe(
            results,
            "GET /api/v1/admin/icap-logs",
            lambda: faig.icap_logs_page(),
            ok_404="ICAP logging not enabled on this appliance",
        )

    # -- workspace-scoped reads ----------------------------------------------
    # Pick the workspace: FAIG3_WS, else (org admin) the appliance's first
    # workspace, else (workspace login) the login's only membership. The
    # workspace probes take a name or id - the client resolves names itself.
    if ws is None and admin:
        try:
            first = faig.workspaces()
            if first:
                ws = first[0].get("workspaceName") or first[0].get("id")
        except FaigError:
            ws = None
    if ws is None and not admin:
        try:
            ws = faig.default_workspace()
        except FaigError:
            ws = None
    ws_id = ws

    def scoped(fn, *a, **kw):
        return lambda: fn(*a, ws_id=ws_id, **kw) if ws_id else fn(*a, **kw)

    ws_probes: list[tuple[str, object]] = [
        ("GET /api/v1/me/workspaces", faig.my_workspaces),
        ("GET .../workspaces/{id}", lambda: faig.workspace(ws_id)),
        ("GET .../workspaces/{id}/members", lambda: faig.workspace_members(ws_id)),
        ("GET .../workspaces/{id}/budget", lambda: faig.workspace_budget(ws_id)),
        ("GET .../workspaces/{id}/analytics", lambda: faig.workspace_analytics(ws_id=ws_id)),
        ("GET .../detectors", scoped(faig.detectors)),
        ("GET .../built-in-detectors", scoped(faig.builtin_detectors)),
        ("GET .../guardrails", scoped(faig.guardrails)),
        ("GET .../policies", scoped(faig.policies)),
        ("GET .../virtual-keys", scoped(faig.virtual_keys)),
        ("GET .../model-groups", scoped(faig.model_groups)),
        ("GET .../attachable-policies", lambda: faig.attachable_policies(ws_id)),
        ("GET .../usage/summary", scoped(faig.usage_summary)),
        ("GET .../cost/summary", scoped(faig.cost_summary)),
        ("GET .../traffic-logs", lambda: faig.traffic_logs_page(ws_id=ws_id)),
        ("GET .../audit-logs", lambda: faig.audit_logs_page(ws_id=ws_id)),
    ]
    if ws_id is not None:
        for name, call in ws_probes:
            probe(results, name, call)
        probe(
            results,
            "GET .../icap-logs",
            lambda: faig.icap_logs_page(ws_id=ws_id),
            ok_404="ICAP logging not enabled on this appliance",
        )
    else:
        for name, _ in ws_probes:
            results.append(Result(name).note(SKIP, "no workspace: set FAIG3_WS"))

    # -- gateway (needs a virtual-key secret) ---------------------------------
    if vkey:
        probe(results, "GET /ai/openai/v1/models", lambda: faig.available_models(vkey) or "models")
        if os.environ.get("FAIG3_CHAT", "").strip().lower() in ("1", "true", "yes"):
            model = os.environ.get("FAIG3_MODEL") or ""

            def chat():
                models = faig.available_models(vkey)
                name = model or (str(models[0]) if models else "")
                if not name:
                    raise RuntimeError("no model available: set FAIG3_MODEL")
                faig.chat_completion(
                    vkey,
                    name,
                    [{"role": "user", "content": "Reply with the single word: ok"}],
                    max_tokens=5,
                )
                return f"model {name} answered"

            probe(results, "POST /ai/openai/v1/chat/completions", chat)
    else:
        for name in ("GET /ai/openai/v1/models", "POST /ai/openai/v1/chat/completions"):
            results.append(Result(name).note(SKIP, "no virtual key: set FAIG3_VKEY"))

    faig.close()

    width = max(len(r.name) for r in results)
    print(f"\nFortiAIGate endpoint verification - {url}\n")
    for r in results:
        print(f"{r.status:<6} {r.name:<{width}}  {r.detail[:110]}")
    failed = [r for r in results if r.status == FAIL]
    skipped = [r for r in results if r.status == SKIP]
    print(
        f"\n{len(results) - len(failed) - len(skipped)} passed, "
        f"{len(failed)} failed, {len(skipped)} skipped"
    )
    if failed:
        print("failures marked CHANGED point at endpoints that no longer answer as 8.0.x did;")
        print("PERM means the login lacks the role, ERROR means look at the detail above.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
