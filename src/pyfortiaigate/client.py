"""FortiAIGate 8.x client: management API (/api/v1/...) and the OpenAI-compatible
gateway (/ai/openai/v1/...).

Standard library only, and self-contained: this one file can be copied onto a
host that cannot pip install (a lab VM, a student pod) and imported as-is.

There is no published OpenAPI document. The endpoints are the ones the console
(a Next.js app) calls; behaviour noted here was verified live on 8.0.2:

* Auth is a session (``POST /api/v1/login`` -> ``session_id`` cookie) or a
  bearer token. Every mutation on a session needs a fresh ``X-CSRF-Token`` from
  ``GET /api/csrf-token``. Virtual keys are for the gateway, never /api/v1/*.
* The session expires (~24 min on 8.0.2). A 401 means nothing was applied, so
  the client logs in again and resends.
* Workspace objects go ``draft`` -> ``submit`` -> ``pending`` -> org-admin
  ``approve`` -> ``active``. Editing an ACTIVE guardrail or detector applies at
  once, with no re-approval.
* A guardrail needs at least one detector.
* A regex detector matches on the flat ``rules`` list; ``regexRules`` is only the
  editor's grouping. ``rules: []`` stores fine and silently matches nothing.
* A DLP rule's field is ``disposition``, not ``action``.
* Users exist only via invitation; ``POST /api/v1/invitations/{id}/accept`` is
  unauthenticated and sets the password. FortiAIGate sends no email.
* A virtual key's secret is returned once, at create or rotate, and embeds the
  key's id: ``faig_<uuid without dashes>_...``.
* A guardrail block on the gateway is HTTP 200 with ``finish_reason``
  ``content_filter``, not an error status.
* Bodiless mutations are rejected ("request body is required"): POST/PUT/PATCH
  send ``{}`` when there is no body.
* A policy must grant at least one model (HTTP 422 otherwise): pass
  ``provider_ids`` to ``create_policy``.
* A virtual key's GET returns ``policyIds`` as ``{"id", "assignedByOrg"}``
  objects and many read-only fields; its PUT takes only the writable fields,
  with plain id strings (``key_update_body``). Revoking requires a ``reason``.
* The current user is ``GET /api/v1/user``; there is no ``/api/v1/me``.
* Traffic-log filters are ``<field>Filters`` holding JSON
  ``{"operator", "value": [...]}``; an unknown name or operator is IGNORED and
  every row returned. Time is ``range`` (24h | 7d | month | all | custom) with
  ``startTime``/``endTime`` in epoch ms; paging is ``cursor`` + ``direction``.
* A Natural Language detector (``detectorType: "ai"``) mirrors a regex one:
  ``aiRules`` for the editor, flat ``rules`` that the engine evaluates.
* A request for a model the key is not granted is HTTP 404.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import email.utils
import functools
import http.client
import http.cookiejar
import inspect
import io
import json
import logging
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any, NamedTuple, TypedDict, cast

log = logging.getLogger("pyfortiaigate")


_SECRET = re.compile(
    r"faig_[A-Za-z0-9_\-]{6,}|[Bb]earer\s+\S+|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-.]+"
    r"|(?i:(?:password|passwd|secret|token|api[_-]?key))[\\\"']*\s*[:=]\s*[\\\"']*[^\s\\\"',}]+"
)


def _snip(text: str, n: int = 240) -> str:
    """A response body squeezed onto one log line, with anything that looks like a key,
    bearer token, JWT or password value replaced by ``[redacted]``."""
    one = _SECRET.sub("[redacted]", " ".join(text.split()))
    return one if len(one) <= n else one[: n - 1] + "…"


def enable_logging(level: str | int = "DEBUG", file: str | None = None) -> logging.Handler:
    """Send the ``pyfortiaigate`` logger to stderr (or ``file``) with timestamps.

    DEBUG logs every HTTP attempt (method, URL, status, milliseconds); WARNING logs
    each retry and any 5xx with the start of its body. Never logs credentials, request
    bodies or headers. The same switch from the environment: ``PYFORTIAIGATE_LOG=debug``
    (and optionally ``PYFORTIAIGATE_LOG_FILE=/path``). Calling it again replaces the
    handler it added before. Returns the handler."""
    lg = logging.getLogger("pyfortiaigate")
    for h in [h for h in lg.handlers if getattr(h, "_pyfortiaigate_enabled", False)]:
        lg.removeHandler(h)
        h.close()
    handler: logging.Handler = logging.FileHandler(file) if file else logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler._pyfortiaigate_enabled = True  # type: ignore[attr-defined]
    lg.addHandler(handler)
    try:
        lg.setLevel(level.upper() if isinstance(level, str) else level)
    except ValueError:
        lg.setLevel(logging.DEBUG)
    return handler


JSON = Any

# Invitable org roles (8.0.2 rejects plain "member").
ROLE_MEMBER = "org_member"
ROLE_ADMIN = "org_admin"
# Roles whose calls without a workspace use the /api/v1/admin paths. "org_admin_viewer" is what a
# custom role with organization-wide view permissions reports: it reads them and changes nothing.
ORG_ROLES = ("org_admin", "super_admin", "org_admin_viewer")

# Review-queue ``type`` -> the approve/reject path segment.
QUEUE_KIND = {"guardrail": "guardrails", "detector": "detectors", "policy": "policies"}

# Where a create/rotate response may carry a virtual key's one-time secret.
SECRET_FIELDS = ("secretKey", "secret_key", "apiKey", "api_key", "newKey", "new_key", "key")

_BODY_METHODS = {"POST", "PUT", "PATCH"}
# HTTP answers worth resending: the gateway or a model provider hiccuped and no answer was produced.
_TRANSIENT = frozenset({500, 502, 503, 504})

# Usage/cost reporting: what the API accepts (it 422s on anything else).
INTERVALS = ("hourly", "daily", "weekly", "monthly")
RANK_BY = ("workspace", "user", "key", "model")
RANK_END = ("top", "bottom", "both")
USAGE_ORDER = ("tokens", "requests")
COST_ORDER = ("providerSpend", "chargebackSpend", "per1kTokens", "perRequest")

# Log time windows; "custom" takes start/end.
LOG_RANGES = ("24h", "7d", "month", "all", "custom")
# Filter operators. The API IGNORES an unknown operator or filter name and
# returns everything, so both are checked here.
FILTER_OPERATORS = ("is", "is not", "contains", "does not contain")
TRAFFIC_FILTERS = {
    "verdict": "verdictFilters",
    "user": "userFilters",
    "workspace": "workspaceFilters",
    "virtual_key": "virtualKeyFilters",
    "model": "modelFilters",
    "traffic_type": "trafficTypeFilters",
    "request_path": "requestPathFilters",
}
ICAP_FILTERS = {
    "verdict": "verdictFilters",
    "direction": "directionFilters",
    "user": "userFilters",
    "application": "applicationFilters",
    "fortigate": "fortigateFilters",
    "shadow_ai": "shadowAiFilters",
    "inspection": "inspectionFilters",
}
LOG_PAGE = 50  # the console's page size

# A workspace argument: its id, its (unique) name, or its record as returned by
# workspaces() / workspace_by_name().
WsRef = str | Mapping[str, Any]
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# A detector, guardrail, policy or virtual key argument: its id, its name, or
# its record. A key may also be given by its ``faig_...`` secret.
Ref = str | Mapping[str, Any]

AUDIT_FILTERS = {
    "user": "userFilters",
    "role": "roleFilters",
    "action": "actionFilters",
    "message": "messageFilters",
    "workspace": "workspaceFilters",
}


# -- response types ------------------------------------------------------------------
# What each call returns, as recorded from FortiAIGate 8.0.2. They are
# ``total=False`` TypedDicts: a field the appliance leaves out is simply absent,
# and at runtime every record is a plain dict. Times are ISO-8601 strings
# unless a field says epoch milliseconds; money is in the org's currency.


# ---- small shared shapes
class IdName(TypedDict, total=False):
    id: str
    name: str


class DisplayRef(TypedDict, total=False):
    """A reference to another object, as analytics and rankings give it."""

    id: str
    displayName: str


class ScopeRef(TypedDict, total=False):
    kind: str
    """``workspace`` (the only kind seen on 8.0.2)."""
    id: str
    displayName: str


class UserRef(TypedDict, total=False):
    id: str
    email: str
    fullName: str | None


# ``from`` is a Python keyword, so this one uses the functional form.
DateWindow = TypedDict("DateWindow", {"from": str, "to": str}, total=False)
DateWindow.__doc__ = """A report window: ``{"from": "YYYY-MM-DD", "to": "YYYY-MM-DD"}``."""


class Volume(TypedDict, total=False):
    requests: int
    tokens: int


class Spend(TypedDict, total=False):
    amount: float
    """Total spend in the window."""
    perRequest: float
    per1kTokens: float | None


class Span(TypedDict, total=False):
    """A matched character range in scanned text."""

    start: int
    end: int


# ---- models and providers
class ModelGrant(TypedDict, total=False):
    """One model inside a provider grant."""

    uuid: str
    modelId: str
    """The provider's model id (``gpt-4o-2024-08-06``)."""
    publicName: str
    """The name callers use on the gateway (``openai-gpt-4o-2024-08-06``)."""
    enabled: bool
    workspaceEnabled: bool
    """Workspace ``grantable_providers`` only, as are the fields below."""
    effectiveEnabled: bool
    """Usable: enabled for the org AND the workspace."""
    grantedViaGroups: list[Any]
    effectiveInputCost: float
    effectiveOutputCost: float | None
    effectiveCacheReadCost: float | None
    effectiveCacheWriteCost: float | None
    requestFee: float | None
    healthStatus: str
    healthSource: str | None
    lastCheckedAt: str | None
    healthExpiresAt: str | None
    lastActivityAt: str | None


class ProviderKey(TypedDict, total=False):
    """An upstream provider credential (its name, never its secret)."""

    id: str
    name: str
    description: str | None
    enabled: bool


class ProviderAccess(TypedDict, total=False):
    """Which of a provider's models (and upstream keys) are granted."""

    providerId: str
    name: str
    platform: str
    allModels: bool
    allKeys: bool
    workspaceDefaultKeys: bool
    blockedModelUuids: list[str]
    excludedKeyIds: list[str]
    keys: list[ProviderKey]
    models: list[ModelGrant]


class ModelGroupMember(TypedDict, total=False):
    model: dict[str, Any]
    """``{"uuid", "modelId", "providerId", "publicName"}``."""
    status: str
    usability: str
    """Workspace path only: ``usable`` when the workspace can route to it."""
    priority: int | None
    weight: int | None


class ModelGroup(TypedDict, total=False):
    """A named set of models with a routing ``strategy`` (``random``, ...)."""

    id: str
    name: str
    description: str | None
    strategy: str
    members: list[ModelGroupMember]
    memberCount: int
    """Workspace path only."""
    usableMemberCount: int
    """Workspace path only."""
    grantedTo: list[dict[str, Any]]
    """``[{"workspaceId", "workspaceName"}]`` (org path only)."""
    createdAt: str
    createdBy: str
    updatedAt: str
    updatedBy: str | None


class AiProvider(TypedDict, total=False):
    providerId: str
    label: str
    platform: str
    """``openai``, ``anthropic``, ``custom``, ..."""
    baseUrl: str
    description: str | None
    modelCount: int
    enabledModelCount: int
    keyCount: int


class Model(TypedDict, total=False):
    """A model the org knows. Costs are per million tokens."""

    uuid: str
    publicName: str
    modelId: str
    providerId: str
    platform: str
    label: str
    isCustom: bool
    customizedCost: bool
    healthStatus: str
    """``healthy``, ``unhealthy``, ``unknown``."""
    healthSource: str | None
    lastCheckedAt: str | None
    healthExpiresAt: str | None
    lastActivityAt: str | None
    baseInputCost: float
    baseOutputCost: float | None
    baseCacheReadCost: float | None
    baseCacheWriteCost: float | None
    effectiveInputCost: float
    effectiveOutputCost: float | None
    effectiveCacheReadCost: float | None
    effectiveCacheWriteCost: float | None
    requestFee: float | None


class GrantableProvider(TypedDict, total=False):
    """A provider whose models and keys can be granted."""

    providerId: str
    name: str
    platform: str
    autoSyncNewModels: bool
    keys: list[ProviderKey]
    models: list[ModelGrant]
    defaultKeyIds: list[str]
    """Workspace path only."""
    groupReachedModels: list[Any]
    """Workspace path only."""


class DlpLabel(TypedDict, total=False):
    category: str
    """The name ``dlp_detector_body`` takes (``Account number``, ...)."""
    defaultAction: str
    defaultReplacement: str
    defaultThreshold: float
    sample: str


class License(TypedDict, total=False):
    serialNumber: str
    status: str
    endDate: str
    nodeName: str


class Licenses(TypedDict, total=False):
    scanningEnabled: bool
    licenses: list[License]
    mapping: list[dict[str, Any]]
    """``[{"serialNumber", "gpu": {"id", "product"}}]``."""


# ---- users and workspaces
class Me(TypedDict, total=False):
    """The logged-in user."""

    id: str
    username: str
    email: str
    fullName: str
    role: str
    """Org role: ``org_admin``, ``org_member``, ``super_admin``."""
    orgId: str
    authType: str
    avatarUrl: str | None
    memberships: list[dict[str, Any]]
    """``[{"workspaceId", "role"}]``."""


class UserWorkspace(TypedDict, total=False):
    workspaceId: str
    workspaceName: str
    membershipRole: str
    """``workspace_admin`` or ``workspace_member``."""
    budget: float | None
    spend: float
    orgCycleSpend: float


class User(TypedDict, total=False):
    id: str
    email: str
    fullName: str
    orgRole: str
    """The EFFECTIVE role (``workspace_admin`` once they admin a workspace)."""
    orgRoleStored: str
    """The org role actually assigned."""
    authType: str
    isActive: bool
    isDefaultAccount: bool
    canQuickSignIn: bool
    createdAt: str
    lastLogin: str | None
    keyCount: int
    spend: float
    orgCycleSpend: float
    globalCycleSpend: float
    otherCycleSpend: float
    budget: float | None
    budgetCycle: str | None
    customUserBudget: float | None
    customUserBudgetCycle: str | None
    customUserBudgetUncapped: bool
    workspaces: list[UserWorkspace]
    keys: list[Any]
    """``user(id)`` only."""


class Workspace(TypedDict, total=False):
    """A workspace as the org-admin list gives it."""

    id: str
    workspaceName: str
    organizationId: str
    organization: str
    spend: float
    budget: float | None
    budgetCycle: str
    tpm: int | None
    rpm: int | None
    memberCount: int
    admins: list[dict[str, Any]]
    """``[{"id", "name", "email"}]``."""
    providerAccess: list[ProviderAccess]
    modelGroups: list[ModelGroup]
    createdAt: str
    createdBy: str
    grantedModelCount: int
    credentialGaps: list[Any]
    description: str
    """``create_workspace`` only, as are the fields below."""
    policyIds: list[str]
    defaultKeyBindings: list[Any]
    updatedAt: str


class InviteAddress(TypedDict, total=False):
    email: str
    status: str
    """``pending`` until accepted."""


class Invitation(TypedDict, total=False):
    """A pending invitation. FortiAIGate sends no email: hand the invitee the
    ``invitePath`` link, or accept it with ``accept_invite``."""

    id: str
    """What ``accept_invite`` and ``revoke_invitation`` take."""
    orgRole: str
    addresses: list[InviteAddress]
    invitedBy: str
    """The inviting user's id."""
    invitedByName: str
    invitePath: str
    """``/invite/<id>`` on the console."""
    createdAt: str
    expiresAt: str
    """Seven days after ``createdAt``."""


class AcceptedInvite(TypedDict, total=False):
    createdAccount: bool
    email: str
    role: str
    csrfToken: str
    """For the new user's own browser session; the client does not use it."""


class MyWorkspace(TypedDict, total=False):
    """A workspace the caller belongs to."""

    id: str
    workspaceName: str
    organization: str
    membershipRole: str
    myBudget: float | None
    myBudgetCycle: str | None
    myKeyCount: int


class WorkspaceSettings(TypedDict, total=False):
    id: str
    workspaceName: str
    allowedModels: list[str]
    """Public names of the models the workspace may use."""
    allowedPolicies: list[Any]
    allowedGuardrails: list[Any]
    budget: float | None
    budgetCycle: str
    defaultMemberBudget: float | None
    defaultMemberBudgetCycle: str | None
    defaultMemberRpmLimit: int | None
    defaultMemberTpmLimit: int | None
    memberKeyDurationDays: int | None
    fallbacksEnabled: bool
    updatedAt: str


class WorkspaceMember(TypedDict, total=False):
    id: str
    name: str
    email: str
    role: str
    joinedAt: str
    lastActiveAt: str | None
    keyCount: int
    currentSpend: float
    maxBudgetUncapped: bool


class WorkspaceMembers(TypedDict, total=False):
    items: list[WorkspaceMember]
    total: int


class WorkspaceBudget(TypedDict, total=False):
    budget: float | None
    budgetCycle: str
    spend: float


class PermissionProfile(TypedDict, total=False):
    """A workspace permission profile (8.0.3). The workspace-scope ones ship as
    built-in slugs (``workspace-owner``, ``workspace-contributor``,
    ``workspace-member``, ``workspace-viewer``); ``grants`` maps a resource
    (``detectors``, ``members``, ...) to the tier it allows."""

    id: str
    name: str
    grants: dict[str, dict[str, Any]]


class Project(TypedDict, total=False):
    """A project: a workspace's grouping of virtual keys (a key record's
    ``project`` field carries ``{id, name}``). Only ``id`` and ``name`` are
    typed; the list's remaining fields are not recorded yet."""

    id: str
    name: str


# ---- detectors, guardrails, policies
class DetectorRule(TypedDict, total=False):
    """One entry of a detector's flat ``rules`` list, the one the engine
    evaluates. Which fields are set depends on the detector type."""

    id: str
    pattern: str
    """Regex detectors."""
    description: str
    """Natural Language detectors: the plain-language condition."""
    category: str
    """DLP detectors: the DLP label."""
    disposition: str
    """``block``, ``redact``, ``log``, ..."""
    threshold: float
    replacement: str


class RuleGroup(TypedDict, total=False):
    """An entry of ``regexRules`` / ``aiRules`` (the editor's grouping), or a
    built-in detector's rule."""

    id: str
    name: str
    description: str
    enabled: bool
    conditions: list[DetectorRule]
    violateIf: list[str]
    exemptIf: list[str]


class _Reviewed(TypedDict, total=False):
    """Fields shared by objects that go through approval."""

    name: str
    description: str
    ownerWorkspaceId: str | None
    scope: str
    """``workspace`` or ``org``."""
    submittedBy: UserRef | None
    submittedAt: str | None
    rejectionReason: str | None
    createdAt: str
    updatedAt: str
    activatedAt: str | None
    contentUpdatedAt: str | None
    hasPendingChange: bool
    """An edit is waiting for approval; the active version still applies."""
    pendingDeletion: bool
    pendingChangeKind: str | None


class Detector(_Reviewed, total=False):
    uuid: str
    detectorType: str
    """``regex``, ``managed`` (DLP) or ``ai`` (Natural Language)."""
    approvalStatus: str
    """``draft``, ``pending``, ``active`` or ``rejected``."""
    inputGuards: list[str]
    outputGuards: list[str]
    ruleCount: int
    sensitivity: Any
    engine: str
    """``CPU`` or ``GPU``."""
    managedEngine: str | None
    action: str | None
    rules: list[DetectorRule]
    regexRules: list[RuleGroup] | None
    aiRules: list[RuleGroup] | None


class BuiltinDetector(TypedDict, total=False):
    id: str
    """A slug (``owasp-llm-top-10-2025``), usable wherever a detector id is."""
    name: str
    description: str
    category: str
    group: str
    engine: str
    action: str
    rules: list[RuleGroup]


class Guardrail(_Reviewed, total=False):
    id: str
    status: str
    """``draft``, ``pending``, ``active`` or ``rejected``."""
    detectorIds: list[str]
    denySuspiciousCharacters: bool
    usedByPolicyCount: int


class Policy(_Reviewed, total=False):
    id: str
    status: str
    """``draft``, ``pending``, ``active`` or ``rejected``."""
    inputGuardrailIds: list[str]
    outputGuardrailIds: list[str]
    responseScanMode: str
    """``post_stream`` or ``in_stream``."""
    providerAccess: list[ProviderAccess]
    assignedWorkspaceIds: list[str]
    applyToOrganization: bool


class ReviewItem(TypedDict, total=False):
    """An object waiting in the org admin's review queue."""

    id: str
    name: str
    type: str
    """``detector``, ``guardrail`` or ``policy`` (see ``QUEUE_KIND``)."""
    changeKind: str
    """``create``, ``update`` or ``delete``."""
    ownerWorkspaceId: str
    submittedBy: UserRef
    submittedAt: str
    updatedAt: str


class DetectorTest(TypedDict, total=False):
    """A detector scan result."""

    matched: bool
    finalDisposition: str | None
    """What would happen: ``block``, ``redact``, ... or None."""
    score: float
    details: str
    """Human-readable, e.g. ``Matched rules: ssn (block)``."""
    spans: list[Span]
    rewritten: str | None
    """The redacted text, for a redacting detector."""
    latencyMs: int
    scannedChars: int
    truncated: bool
    checkedLocally: bool
    """True when ``playground`` matched a regex body locally (no server endpoint)."""


class GuardrailTestResult(TypedDict, total=False):
    detectorId: str
    status: str
    """``untested`` for a built-in detector a build cannot test offline."""
    matched: bool
    finalDisposition: str | None
    score: float
    details: str
    spans: list[Span]


class GuardrailTest(TypedDict, total=False):
    """A guardrail scan result: the overall outcome and one row per detector."""

    finalDisposition: str | None
    results: list[GuardrailTestResult]
    suspiciousCharacters: Any
    decoding: Any
    rewritten: str | None
    latencyMs: int
    scannedChars: int
    truncated: bool


# ---- virtual keys
class PolicyAssignment(TypedDict, total=False):
    id: str
    assignedByOrg: bool
    """Forced onto the key by the org; cannot be removed from the key."""


class BudgetWindows(TypedDict, total=False):
    hourly: float | None
    daily: float | None
    weekly: float | None
    monthly: float | None


class VirtualKey(TypedDict, total=False):
    id: str
    keyName: str
    keyType: str
    """``user`` or ``service``."""
    scope: str
    keyPreview: str
    """``faig_…6b0b``: enough to recognise, never the secret."""
    status: str
    """``active``, ``revoked``, ..."""
    createdBy: UserRef
    owner: UserRef | None
    workspace: IdName
    project: IdName | None
    policyIds: list[PolicyAssignment]
    providerAccess: list[ProviderAccess]
    modelGroups: list[ModelGroup]
    budgetWindows: BudgetWindows
    """Spend caps per window (None = uncapped)."""
    windowSpend: BudgetWindows
    """Spend so far in each window."""
    workspaceSpend: float
    suspension: Any
    hiddenByProject: bool
    spend: float
    tpm: int | None
    rpm: int | None
    expiresAt: str | None
    lastUsedAt: str | None
    revokedAt: str | None
    revokeReason: str | None
    createdAt: str
    updatedAt: str
    updatedBy: UserRef


class NewVirtualKey(VirtualKey, total=False):
    """A key as create and rotate return it: the record plus its secret."""

    secretKey: str
    """The ``faig_...`` secret. Shown ONCE; store it now."""
    previousSecretValidUntil: str | None
    """After a rotate, until when the old secret still works (None: not at all)."""


class KeyCheck(TypedDict):
    valid: bool
    model_count: int
    http_status: int


# ---- reports
class UsageAdoption(TypedDict, total=False):
    activeUsers: int
    provisionedUsers: int
    activeKeys: int
    provisionedKeys: int


class UsageSummary(TypedDict, total=False):
    window: DateWindow
    previousWindow: DateWindow
    """The same-length window before, for comparison."""
    totals: Volume
    previousTotals: Volume | None
    """``totals`` for ``previousWindow``; None when nothing was used then."""
    adoption: UsageAdoption


class UsageTrendPoint(TypedDict, total=False):
    at: str
    requests: int
    tokens: int
    partial: bool
    """The bucket is still filling (it includes now)."""


class UsageTrend(TypedDict, total=False):
    interval: str
    points: list[UsageTrendPoint]


class CostTotals(TypedDict, total=False):
    chargebackSpend: Spend
    providerSpend: Spend


class CostSummary(TypedDict, total=False):
    window: DateWindow
    previousWindow: DateWindow
    measures: list[str]
    """The spend measures present, e.g. ``["chargebackSpend"]``."""
    totals: CostTotals
    previousTotals: CostTotals | None
    """``totals`` for ``previousWindow``; None when nothing was spent then."""
    volume: Volume


class CostTrendPoint(TypedDict, total=False):
    at: str
    chargebackSpend: float
    providerSpend: float
    partial: bool


class CostTrend(TypedDict, total=False):
    interval: str
    measures: list[str]
    points: list[CostTrendPoint]


class RankRow(TypedDict, total=False):
    """One ranked key, user, workspace or model. Usage rankings carry
    ``requests``/``tokens``; cost rankings ``chargebackSpend``, ``share``
    and ``volume``."""

    id: str
    name: str
    """For a deleted key, its id."""
    slot: int
    deleted: bool
    status: str
    keyType: str
    requests: int
    tokens: int
    previousRequests: int | None
    """``requests`` in the window before (usage rankings); None if none."""
    previousTokens: int | None
    chargebackSpend: Spend
    providerSpend: Spend
    share: float
    """Fraction (0-1) of the window's spend."""
    volume: Volume
    scope: ScopeRef
    scopes: list[ScopeRef]
    owner: UserRef
    user: UserRef
    role: str
    provider: IdName


class RankMeta(TypedDict, total=False):
    totalCount: int
    """How many items exist in the dimension, not how many were returned."""
    complete: bool
    windowRequests: int
    windowTokens: int
    dimensionRequests: int
    dimensionTokens: int
    windowTotals: CostTotals


class Rankings(TypedDict, total=False):
    """Read the rows with ``rank_items()``: ``items``, or ``top``/``bottom``
    for ``end="both"``, and only ``meta`` when nothing was used."""

    items: list[RankRow]
    top: list[RankRow]
    bottom: list[RankRow]
    measures: list[str]
    meta: RankMeta


class BreakdownRow(TypedDict, total=False):
    id: str
    name: str
    kind: str
    """For consumers/spenders: ``user``, ``service_key``, ..."""
    status: str
    requests: int
    tokens: int
    chargebackSpend: Spend
    provider: IdName


class BreakdownGroup(TypedDict, total=False):
    count: int
    items: list[BreakdownRow]
    attributed: Volume


class BreakdownTotal(TypedDict, total=False):
    requests: int
    tokens: int
    chargebackSpend: Spend


class Breakdown(TypedDict, total=False):
    """Read the rows with ``breakdown_items()``. A key, user or workspace
    splits into ``models`` (a user or workspace may add ``keys``); a model
    into ``consumers`` (usage) or ``spenders`` (cost)."""

    models: BreakdownGroup
    keys: BreakdownGroup
    consumers: BreakdownGroup
    spenders: BreakdownGroup
    total: BreakdownTotal
    measures: list[str]


class Outcomes(TypedDict, total=False):
    blocked: int
    redacted: int
    alerted: int
    logged: int


class AnalyticsSummary(TypedDict, total=False):
    totalScanned: int
    cleanRequests: int
    violatedRequests: int
    unscanned: int
    outcomes: Outcomes
    severity: dict[str, int]
    """``{"critical", "high", "medium", "low"}`` counts."""
    criticalByOutcome: Outcomes
    highByOutcome: Outcomes
    latency: dict[str, int]
    """``{"avgMs", "guardOverheadMs"}``."""
    deltas: dict[str, Any]
    """Change against the previous window, per measure: ``{"abs", "pct"}``."""
    unboundModels: list[Any]


class ViolationRow(TypedDict, total=False):
    entity: DisplayRef
    """The key, user or workspace."""
    requests: int
    violations: int
    previousViolations: int | None
    criticalUnhandled: int
    deleted: bool
    guardrails: list[dict[str, Any]]
    """``[{"guardrail": {"id", "displayName"}, "hits"}]``."""
    keyStatus: str | None
    keyType: str | None
    owner: Any
    workspace: DisplayRef | None


class Violations(TypedDict, total=False):
    limit: int
    byKey: list[ViolationRow]
    byUser: list[ViolationRow]
    byWorkspace: list[ViolationRow] | None
    """None on the workspace path."""


class DetectorTriggers(TypedDict, total=False):
    detector: DisplayRef
    triggers: int
    disposition: str
    criticalUnhandled: int
    owner: Any
    submittedBy: Any


class Analytics(TypedDict, total=False):
    """Guardrail analytics for a window."""

    window: DateWindow
    timeRange: str
    scope: dict[str, Any]
    """``{"workspace": DisplayRef | None}``."""
    summary: AnalyticsSummary
    violations: Violations
    detectors: dict[str, Any]
    """``{"items": [DetectorTriggers]}``."""
    governancePacks: dict[str, Any]
    """``{"catalogCount", "items": [{"pack": DisplayRef, "triggers"}]}``."""
    violationTrend: dict[str, Any]
    """``{"bucketUnit", "bucketMinutes", "buckets": [Outcomes + "startsAt"]}``."""
    scannerLatency: dict[str, Any]
    """``{"points": [{"at", "avgMs", "p50Ms", "p95Ms", "p99Ms"}], "summaries": [...]}``."""
    unhandled: dict[str, Any]
    """``{"cells": [{"severity", "handled", "total", "detectors"}]}``."""


# ---- logs
class TrafficLogRow(TypedDict, total=False):
    """A row of ``traffic_logs``."""

    uuid: str
    timeStamp: int
    """Epoch milliseconds."""
    verdict: bool
    """True when a guardrail acted (see ``verdictLabel``)."""
    verdictLabel: str
    """``Block`` or ``Log``."""
    action: str
    """``DENY`` for a block, else empty."""
    status: str
    """``success`` or ``failure`` (the request itself, e.g. a 429)."""
    user: str
    workspace: str
    isGlobalKey: bool
    keyAlias: str
    """The key's NAME (what the ``virtual_key`` filter matches)."""
    keyPrefix: str
    keyType: str
    model: str | None
    modelGroup: str | None
    requestPath: str
    trafficType: str
    """``Governed`` or ``Passthrough``."""


class PromptText(TypedDict, total=False):
    original: str
    modified: str | None
    """The text after redaction, when a detector rewrote it."""


class TrafficLog(TrafficLogRow, total=False):
    """The full record from ``traffic_log(uuid)``. On 8.0.2 ``detector``,
    ``guardrail`` and ``policy`` are empty: the detectors that matched are in
    ``violation`` (``detectorName``, ``details``)."""

    httpStatus: int
    errorCode: str | None
    """e.g. ``rate_limit_exceeded``."""
    upstreamMessage: str | None
    outcome: str | None
    costBasis: str
    cost: str
    duration: str | None
    latency: Any
    aiFlow: Any
    guardName: str | None
    guardType: str
    """``input`` or ``output``: which side was scanned (or blocked)."""
    detector: str | None
    guardrail: str | None
    policy: str | None
    ipaddress: list[str]
    prompt: PromptText
    response: PromptText
    systemPrompt: str
    tokens: dict[str, int]
    """``{"input", "output"}``."""
    toolCalls: list[Any]
    toolDefinitions: list[Any]
    toolResponses: list[Any]
    violation: dict[str, list[Any]]
    """``{"input": [...], "output": [...]}``: what each side matched."""
    userAgent: str | None
    requestId: str
    sessionId: str | None
    org: Any


class BlockedDetector(TypedDict, total=False):
    name: str
    type: str
    """``REGEX``, ``NL``, ``DLP``, a built-in's type, ..."""
    details: str
    """Why it fired, e.g. ``Matched rules: launch-code (block)``."""
    side: str
    """``input`` (the prompt) or ``output`` (the model's answer)."""
    id: str


class BlockedRequest(TypedDict, total=False):
    """One blocked request from ``blocked_requests()``: the traffic log joined
    with the virtual key that sent it, flat enough to map onto a SOAR alert."""

    uuid: str
    """The traffic log's id: stable, use it to de-duplicate."""
    time: str
    """ISO 8601, UTC."""
    timeStamp: int
    """Epoch milliseconds."""
    workspace: str
    user: str
    model: str
    requestPath: str
    action: str
    prompt: str
    response: str
    detectors: list[BlockedDetector]
    reason: str
    """The first detector's ``details``."""
    keyName: str
    keyPrefix: str
    keyId: str | None
    """None when the key is gone or its name is ambiguous."""
    keyStatus: str | None
    ownerName: str | None
    ownerEmail: str | None


class _LogPage(TypedDict, total=False):
    total: int
    """On the first page only."""
    offset: int
    hasNext: bool
    hasPrev: bool
    nextCursor: str | None
    """Pass back as ``cursor`` for the next page."""
    prevCursor: str | None


class TrafficLogPage(_LogPage, total=False):
    items: list[TrafficLogRow]


class TrafficFilterOptions(TypedDict, total=False):
    """The values seen in the window, per filter (``virtualKey`` = key names)."""

    verdict: list[str]
    user: list[str]
    workspace: list[str]
    virtualKey: list[str]
    model: list[str]
    trafficType: list[str]


class IcapLogPage(_LogPage, total=False):
    """Not verified live (ICAP was off on the test appliance); rows untyped."""

    items: list[dict[str, Any]]


class AuditLogRow(TypedDict, total=False):
    uuid: str
    timeStamp: int
    """Epoch milliseconds."""
    username: str
    sourceIp: str
    type: str
    """``Configuration``, ``Authentication``, ..."""
    action: str
    """Lowercase (``create``); filter values are capitalised (``Create``)."""
    actionLabel: str
    message: str
    role: str
    workspace: str | None


class AuditLogPage(_LogPage, total=False):
    items: list[AuditLogRow]


class AuditFilterOptions(TypedDict, total=False):
    user: list[str]
    role: list[str]
    action: list[str]
    workspace: list[str]


# ---- gateway
class ChatMessage(TypedDict, total=False):
    role: str
    content: str | None


class ChatChoice(TypedDict, total=False):
    index: int
    message: ChatMessage
    finish_reason: str | None
    """``content_filter`` when a guardrail blocked (see ``blocked``)."""
    logprobs: Any


class ChatUsage(TypedDict, total=False):
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    prompt_tokens_details: dict[str, Any]
    completion_tokens_details: dict[str, Any]


class ChatCompletion(TypedDict, total=False):
    """An OpenAI-compatible chat completion."""

    id: str
    object: str
    created: int
    model: str
    choices: list[ChatChoice]
    usage: ChatUsage
    service_tier: str
    system_fingerprint: str


class ChunkChoice(TypedDict, total=False):
    index: int
    delta: ChatMessage
    finish_reason: str | None
    logprobs: Any


class ChatCompletionChunk(TypedDict, total=False):
    """One streamed ``chat.completion.chunk``."""

    id: str
    object: str
    created: int
    model: str
    choices: list[ChunkChoice]
    usage: ChatUsage
    service_tier: str
    system_fingerprint: str


class Renewed(NamedTuple):
    """What ``renew_virtual_key`` did. The key keeps its id; ``secret`` is its new
    one-time secret. ``method`` is ``rotated`` (the key was active) or
    ``extended_and_rotated`` (it had expired, so its expiry was moved to
    ``expires_at`` first: 8.0.2 rotates only an active key)."""

    record: dict[str, Any]
    method: str
    secret: str | None
    key_id: str
    old_status: str
    expires_at: str | None = None

    @property
    def id(self) -> str:
        return self.key_id


class Ensured(NamedTuple):
    """What an ``ensure_*`` call did. ``action`` is ``created``, ``updated`` or
    ``unchanged``; ``record`` is the object as it now stands; ``secret`` is a
    new virtual key's one-time secret (None otherwise)."""

    record: dict[str, Any]
    action: str
    secret: str | None = None

    @property
    def id(self) -> str:
        return str(self.record.get("uuid") or self.record.get("id"))

    @property
    def changed(self) -> bool:
        return self.action != "unchanged"


class FaigError(RuntimeError):
    """An HTTP status >= 400 from FortiAIGate. ``body`` is the raw response text,
    ``data`` its decoded JSON (None if it is not JSON), ``code`` the gateway's
    OpenAI-style ``error.code`` and ``field`` the field a 409/422 names.

    Raised as the subclass for its status (``NotFound``, ``Conflict``, ...), so
    ``except FaigError`` still catches every one."""

    def __init__(self, method: str, path: str, status: int, body: str):
        super().__init__(f"{method} {path} -> HTTP {status}: {_message(body)}")
        self.method = method
        self.path = path
        self.status = status
        self.body = body
        self.data: Any = _json_or_none(body)
        err = self.data.get("error") if isinstance(self.data, dict) else None
        self.code: str | None = (
            str(err["code"]) if isinstance(err, dict) and err.get("code") else None
        )
        field = self.data.get("field") if isinstance(self.data, dict) else None
        self.field: str | None = str(field) if field else None


class AuthError(FaigError):
    """401 or 403: bad credentials, an expired session that would not renew, a
    rejected virtual key, or a call the account's role may not make."""


class NotFound(FaigError):
    """404: no such object (or path)."""


class ModelNotAvailable(NotFound):
    """The gateway's 404 for a model the virtual key is not granted
    (``code: model_not_found``). ``available_models(key)`` lists what it may call."""


class Conflict(FaigError):
    """409: a name already used in the workspace (``field`` names it), or an
    approval that lost a race."""


class ValidationError(FaigError):
    """400 or 422: the body was refused; the message usually lists what is allowed."""


class RateLimited(FaigError):
    """429: a key's rpm/tpm limit. 8.0.2 sends no ``Retry-After``; set
    ``rate_limit_wait`` on the client to wait and retry instead of raising."""


class ServerError(FaigError):
    """5xx from the appliance or an upstream provider."""


def error_for(method: str, path: str, status: int, body: str) -> FaigError:
    """The ``FaigError`` subclass for an HTTP status (and gateway error code)."""
    cls: type[FaigError] = FaigError
    if status in (401, 403):
        cls = AuthError
    elif status == 404:
        cls = NotFound
        data = _json_or_none(body)
        err = data.get("error") if isinstance(data, dict) else None
        if isinstance(err, dict) and err.get("code") == "model_not_found":
            cls = ModelNotAvailable
    elif status == 409:
        cls = Conflict
    elif status in (400, 422):
        cls = ValidationError
    elif status == 429:
        cls = RateLimited
    elif status >= 500:
        cls = ServerError
    return cls(method, path, status, body)


def _json_or_none(body: str) -> Any:
    try:
        return json.loads(body)
    except ValueError:
        return None


def _message(body: str) -> str:
    data = _json_or_none(body)
    if isinstance(data, dict):
        for key in ("error", "message", "detail"):
            value = data.get(key)
            if isinstance(value, dict) and value.get("message"):
                value = value["message"]
            if value:
                return str(value)[:400]
    return body[:400]


def origin(url: str) -> str:
    """``host``, ``https://host``, ``https://host/api`` -> ``https://host``. Any
    path, query or fragment is dropped, so the console address (``.../ui``) or the
    gateway's chat URL works as well as the bare host."""
    url = url.strip()
    if not url:
        raise ValueError("FortiAIGate URL is required")
    if "://" not in url:
        url = "https://" + url
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        raise ValueError(f"not a URL: {url!r}")
    return f"{parts.scheme}://{parts.netloc}"


def items(data: JSON) -> list[dict[str, Any]]:
    """A list endpoint's records, whether it answers a bare list or ``{"items": [...]}``."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("items", "data", "results"):
            if isinstance(data.get(key), list):
                return list(data[key])
    return []


def rank_items(data: JSON, end: str = "top") -> list[dict[str, Any]]:
    """The rows of a ``usage_rankings``/``cost_rankings`` result. The API answers
    ``items``, or ``top`` and ``bottom`` lists for ``end="both"``, or only
    ``meta`` when nothing was used in the window."""
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("items"), list):
        return list(data["items"])
    return list(data.get("bottom" if end == "bottom" else "top") or [])


def breakdown_items(data: JSON) -> list[dict[str, Any]]:
    """The rows of a ``usage_breakdown``/``cost_breakdown`` result. A key, user
    or workspace splits by ``models``; a model splits by ``consumers`` (usage)
    or ``spenders`` (cost), each ``{"count", "items"}``."""
    if not isinstance(data, dict):
        return []
    for part in ("models", "consumers", "spenders"):
        block = data.get(part)
        if isinstance(block, dict):
            return list(block.get("items") or [])
    return []


def key_id_from_secret(secret: str) -> str:
    """A virtual key secret embeds its record id: ``faig_<uuid-no-dashes>_...``.
    Anything else is a ``ValueError`` rather than a made-up id."""
    parts = str(secret).split("_")
    bare = parts[1] if len(parts) > 2 and parts[0] == "faig" else ""
    if not re.fullmatch(r"[0-9a-fA-F]{32}", bare):
        raise ValueError("not a FortiAIGate virtual key secret (expected faig_<32 hex>_...)")
    return "-".join((bare[:8], bare[8:12], bare[12:16], bare[16:20], bare[20:]))


def _parse_time(value: Any) -> dt.datetime | None:
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(
            dt.timezone.utc
        )
    except ValueError:
        return None


def secret_from_response(data: JSON) -> str | None:
    """The one-time ``faig_...`` secret in a create or rotate response, if any."""
    if not isinstance(data, dict):
        return None
    for record in (data, data.get("key") or {}):
        for name in SECRET_FIELDS:
            value = record.get(name) if isinstance(record, dict) else None
            if isinstance(value, str) and value.startswith("faig_"):
                return value
    return None


# -- transport -----------------------------------------------------------------
class _Resp(io.BytesIO):
    def __init__(self, status: int, body: bytes):
        super().__init__(body)
        self.status = status

    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _KeepAliveOpener:
    """urllib's ``opener.open(req, timeout)`` contract on ONE reused HTTPS connection.

    urllib opens a new connection per request. Through a tunnel a new connect
    can cost 1.5-2s while a request on an open connection is ~0.1s, and every
    mutation is two requests (CSRF token, then the call). Errors keep urllib's
    shape for the retry rules: a failed connect or send is a URLError (never
    answered), a drop while waiting for the response is raised as-is (it may
    have landed), and a status >= 400 is an HTTPError carrying the body."""

    IDLE = 30.0  # reopen rather than reuse a connection the server may have idled out

    def __init__(self, ctx: ssl.SSLContext, jar: http.cookiejar.CookieJar):
        self._ctx, self._jar = ctx, jar
        self._conn: http.client.HTTPConnection | None = None
        self._key: tuple[str, str, int] | None = None
        self._last = 0.0

    def close(self) -> None:
        if self._conn:
            self._conn.close()
        self._conn = None

    def open(self, req: urllib.request.Request, timeout: float = 60) -> _Resp:
        u = urllib.parse.urlsplit(req.full_url)
        key = (u.scheme, u.hostname or "", u.port or (443 if u.scheme == "https" else 80))
        if self._conn and (key != self._key or time.monotonic() - self._last > self.IDLE):
            self.close()
        try:
            if not self._conn:
                if u.scheme == "https":
                    self._conn = http.client.HTTPSConnection(
                        key[1], key[2], context=self._ctx, timeout=timeout
                    )
                else:
                    self._conn = http.client.HTTPConnection(key[1], key[2], timeout=timeout)
                self._key = key
                self._conn.connect()
            self._conn.timeout = timeout
            self._jar.add_cookie_header(req)
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            self._conn.request(
                req.get_method(), path, body=req.data, headers=dict(req.header_items())
            )
        except (OSError, http.client.HTTPException) as e:
            self.close()
            raise urllib.error.URLError(e) from e
        try:
            resp = self._conn.getresponse()
            body = resp.read()
        except BaseException:
            self.close()
            raise
        self._last = time.monotonic()
        self._jar.extract_cookies(resp, req)
        if resp.will_close:
            self.close()
        if resp.status >= 400:
            raise urllib.error.HTTPError(
                req.full_url, resp.status, resp.reason, resp.msg, io.BytesIO(body)
            )
        return _Resp(resp.status, body)


class FortiAIGate:
    """FortiAIGate 8.x client.

    ``FortiAIGate(url, username, password)`` logs in on the first call (the
    login name is the account's EMAIL, or ``admin`` for the built-in admin).
    ``FortiAIGate(url, token=...)`` uses a bearer token instead. ``verify`` is
    True (system trust store), a CA bundle path (trust a self-signed appliance
    certificate), or False (no verification; lab use only). ``gateway_url`` is
    the data plane's base when it differs from the management URL.
    ``rate_limit_wait`` is how many seconds in total to spend waiting out HTTP
    429s before raising ``RateLimited`` (0, the default, raises at once).

    Transport failures are retried with backoff (1, 2, 4, ... s): a request that
    was never answered is retried for every method; a connection dropped AFTER
    the request went out is retried only for GET, since a mutation may already
    have landed. HTTP errors are not retried, except one re-login on 401, one
    fresh CSRF token on a CSRF 403, and a 500/502/503/504 on a gateway call
    (chat, models) or a management GET: those are retried up to
    ``server_retries`` times (default 3) with backoff (1, 2, 4 s). Other
    management calls are never resent after a 5xx, since they may have landed."""

    def __init__(
        self,
        url: str,
        username: str | None = None,
        password: str | None = None,
        *,
        token: str | None = None,
        verify: bool | str = True,
        timeout: float = 60,
        retries: int = 5,
        server_retries: int = 3,
        gateway_url: str | None = None,
        rate_limit_wait: float = 0,
        workspace: str | None = None,
    ):
        self.url = origin(url)
        self.gateway_url = origin(gateway_url) if gateway_url else self.url
        self.timeout = timeout
        self.retries = retries
        self.server_retries = server_retries
        self.rate_limit_wait = rate_limit_wait
        self._token = token
        self._creds = (username, password or "") if username else None
        self._logged_in = False
        self._ctx = _ssl_context(verify)
        self._jar = http.cookiejar.CookieJar()
        self._opener = _KeepAliveOpener(self._ctx, self._jar)
        self._ws_ids: dict[str, str] = {}  # workspace name -> id
        self._builtin_cache: list[BuiltinDetector] | None = None
        # Set once the appliance answers 404/405: later builds dropped both testers.
        self._no_guardrail_tester = False
        self._no_server_playground = False
        # Default workspace for a call made without ``ws_id`` (see ``default_workspace``).
        self._workspace = workspace or None
        self._default_ws: str | None = None
        self._role: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, **kw: Any) -> FortiAIGate:
        """FAIG_URL plus FAIG_TOKEN or FAIG_USERNAME/FAIG_PASSWORD. FAIG_CA_BUNDLE
        trusts a CA file; FAIG_VERIFY_TLS=false turns verification off;
        FAIG_WORKSPACE sets the default workspace.

        Reads ``os.environ`` unless ``env`` is given, such as
        ``pyfortiaigate.settings.load_settings()`` (the environment plus your
        settings file)."""
        env = os.environ if env is None else env
        verify: bool | str = env.get("FAIG_CA_BUNDLE") or True
        if env.get("FAIG_VERIFY_TLS", "true").strip().lower() in ("0", "false", "no"):
            verify = False
        return cls(
            env["FAIG_URL"],
            env.get("FAIG_USERNAME"),
            env.get("FAIG_PASSWORD"),
            token=env.get("FAIG_TOKEN") or None,
            verify=verify,
            **{"workspace": env.get("FAIG_WORKSPACE") or None, **kw},
        )

    def __enter__(self) -> FortiAIGate:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        """Log out (best effort) and drop the connection."""
        if self._logged_in:
            with contextlib.suppress(FaigError, OSError, http.client.HTTPException):
                self.post("/api/v1/logout")
            self._logged_in = False
        self._opener.close()

    # -- raw transport ---------------------------------------------------------
    def _raw(
        self,
        method: str,
        url: str,
        body: JSON = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
        retry_server: bool = False,
    ) -> tuple[int, str]:
        """One request with transport retries. Returns (status, text) for every
        HTTP answer, error statuses included. ``retry_server`` also resends a
        500/502/503/504 (up to ``server_retries``): only for calls safe to repeat."""
        data = None if body is None else json.dumps(body).encode()
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        hdrs.update(headers or {})
        attempt = limited = server_tries = 0
        waited = 0.0
        while True:
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            t0 = time.monotonic()
            try:
                with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                    out = resp.read().decode(errors="replace")
                    log.debug(
                        "%s %s -> HTTP %d in %.0f ms",
                        method,
                        url,
                        resp.status,
                        (time.monotonic() - t0) * 1000,
                    )
                    return resp.status, out
            except urllib.error.HTTPError as e:
                text = e.read().decode(errors="replace")
                ms = (time.monotonic() - t0) * 1000
                if retry_server and e.code in _TRANSIENT and server_tries < self.server_retries:
                    wait = 2.0**server_tries
                    server_tries += 1
                    log.warning(
                        "%s %s: HTTP %d in %.0f ms; retry %d/%d in %ds: %s",
                        method,
                        url,
                        e.code,
                        ms,
                        server_tries,
                        self.server_retries,
                        wait,
                        _snip(text),
                    )
                    time.sleep(wait)
                    continue
                if e.code != 429 or waited >= self.rate_limit_wait:
                    log.log(
                        logging.WARNING if e.code >= 500 else logging.DEBUG,
                        "%s %s -> HTTP %d in %.0f ms: %s",
                        method,
                        url,
                        e.code,
                        ms,
                        _snip(text),
                    )
                    return e.code, text
                # Rate limited: nothing was processed, so any method may resend.
                wait = min(_retry_after(e.headers) or 2.0**limited, self.rate_limit_wait - waited)
                limited += 1
                waited += wait
                log.warning("%s %s: HTTP 429; waiting %.1fs", method, url, wait)
                time.sleep(wait)
                continue
            except urllib.error.URLError as e:
                err: Exception = e
            except (http.client.RemoteDisconnected, ConnectionResetError, TimeoutError) as e:
                if method != "GET":
                    raise
                err = e
            if attempt == self.retries:
                raise err
            wait = 2**attempt
            attempt += 1
            log.warning(
                "%s %s: %s; retry %d/%d in %ds", method, url, err, attempt, self.retries, wait
            )
            time.sleep(wait)

    def _path(self, path: str, params: Mapping[str, Any] | None = None) -> str:
        if not path.startswith("/"):
            path = "/" + path
        if path.startswith("/v1/"):  # tolerate paths written relative to /api
            path = "/api" + path
        if params:
            q = {k: v for k, v in params.items() if v is not None}
            if q:
                path += ("&" if "?" in path else "?") + urllib.parse.urlencode(q, doseq=True)
        return path

    # -- auth --------------------------------------------------------------------
    def login(self, username: str | None = None, password: str | None = None) -> None:
        """Log in now (the client otherwise logs in on its first call)."""
        if username:
            self._creds = (username, password or "")
        if not self._creds:
            raise ValueError("login needs a username and password")
        user, pw = self._creds
        body = {"username": user, "password": pw}
        st, txt = self._raw("POST", self.url + "/api/v1/login", body)
        if st != 200:
            # The legacy /api/login takes only the built-in admin by its bare name.
            st2, _ = self._raw("POST", self.url + "/api/login", body)
            if st2 != 200:
                raise error_for("POST", "/api/v1/login", st, txt)
        self._logged_in = True

    def _auth_headers(self, method: str) -> tuple[int, str, dict[str, str]]:
        """(status, text, headers): status != 200 means the CSRF fetch failed."""
        if self._token:
            return 200, "", {"Authorization": f"Bearer {self._token}"}
        if method == "GET":
            return 200, "", {}
        # CSRF tokens are short-lived: one per mutation rather than a cached one.
        st, txt = self._raw("GET", self.url + "/api/csrf-token")
        if st != 200:
            return st, txt, {}
        return 200, "", {"X-CSRF-Token": str(json.loads(txt).get("csrf_token", ""))}

    def _send(self, method: str, path: str, body: JSON) -> tuple[int, str]:
        st, txt, headers = self._auth_headers(method)
        if st != 200:
            return st, txt
        return self._raw(method, self.url + path, body, headers, retry_server=method == "GET")

    def request(
        self,
        method: str,
        path: str,
        body: JSON = None,
        params: Mapping[str, Any] | None = None,
    ) -> JSON:
        """Call the management API. ``path`` is ``/api/v1/...`` (or ``/v1/...``).
        Returns the decoded JSON, or None for an empty body."""
        method = method.upper()
        path = self._path(path, params)
        if body is None and method in _BODY_METHODS:
            body = {}
        if self._creds and not self._token and not self._logged_in:
            self.login()
        st, txt = self._send(method, path, body)
        if st == 401 and self._creds and not self._token:
            # Session expired: a 401 means nothing was applied, so log in and resend.
            self._logged_in = False
            self.login()
            st, txt = self._send(method, path, body)
        elif st == 403 and method != "GET" and "csrf" in txt.lower():
            st, txt = self._send(method, path, body)  # a token that went stale in flight
        if st >= 400:
            raise error_for(method, path, st, txt)
        return json.loads(txt) if txt.strip() else None

    def get(self, path: str, params: Mapping[str, Any] | None = None) -> JSON:
        return self.request("GET", path, params=params)

    def post(self, path: str, body: JSON = None) -> JSON:
        return self.request("POST", path, body)

    def put(self, path: str, body: JSON) -> JSON:
        return self.request("PUT", path, body)

    def patch(self, path: str, body: JSON) -> JSON:
        return self.request("PATCH", path, body)

    def delete(self, path: str) -> JSON:
        return self.request("DELETE", path)

    def _list(self, path: str, params: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        return items(self.get(path, params))

    def me(self) -> Me:
        """The logged-in user (``email``, ``role``, ``memberships``, ...)."""
        return cast(Me, self.get("/api/v1/user"))

    @property
    def role(self) -> str:
        """The login's org role, read once: ``org_admin``, ``super_admin``,
        ``org_member``, or the effective ``workspace_admin``/``workspace_member``."""
        if self._role is None:
            self._role = str(self.me().get("role") or "")
        return self._role

    @property
    def org_scope(self) -> bool:
        """True for an organization administrator, whose calls without ``ws_id``
        use the ``/api/v1/admin`` paths; False for a workspace login."""
        return self.role in ORG_ROLES

    def default_workspace(self) -> str | None:
        """The workspace a call without ``ws_id`` goes to: the ``workspace``
        given to the client (name or id), else, for a workspace login, its only
        membership. None for an org admin with no ``workspace`` (admin paths).
        A workspace login in several workspaces must name one."""
        # An unknown role (no ``role`` in the answer) keeps the admin paths.
        workspace_login = bool(self.role) and not self.org_scope
        if self._default_ws is None and (self._workspace or workspace_login):
            mine = [(str(w.get("id")), str(w.get("workspaceName"))) for w in self.my_workspaces()]
            if self._workspace:
                found = [wid for wid, name in mine if self._workspace in (wid, name)]
                if found:
                    self._default_ws = found[0]
                elif self.org_scope:  # an org admin may name any workspace
                    self._default_ws = self.resolve_workspace(self._workspace)
                else:
                    raise ValueError(
                        f"this login is not a member of workspace {self._workspace!r};"
                        f" its workspaces: {', '.join(n for _, n in mine) or 'none'}"
                    )
            elif len(mine) == 1:
                self._default_ws = mine[0][0]
            else:
                raise ValueError(
                    f"this login is a member of {len(mine)} workspaces"
                    f" ({', '.join(n for _, n in mine) or 'none'}): pass workspace= or ws_id"
                )
        return self._default_ws

    # -- users & invitations (org admin) -----------------------------------------
    def users(self) -> list[User]:
        return cast("list[User]", self._list("/api/v1/admin/users"))

    def user(self, user_id: str) -> User:
        return cast(User, self.get(f"/api/v1/admin/users/{_q(user_id)}"))

    def user_by_email(self, email: str) -> User | None:
        e = email.lower()
        return next((u for u in self.users() if str(u.get("email", "")).lower() == e), None)

    def invite(
        self,
        email: str,
        role: str = ROLE_MEMBER,
        *,
        ws_id: WsRef | None = None,
        profile_id: str | None = None,
    ) -> Invitation:
        """Invite a user. No email is sent: accept it with ``accept_invite``
        or hand over ``invitePath``. A second invite while one is pending is
        refused (``ValidationError``); revoke the first.

        On 8.0.3 pass ``ws_id`` AND ``profile_id`` to land the new account in
        that workspace with that permission profile in the same call (the
        body's ``workspaces: [{workspaceId, profileId}]``). A workspace-scope
        profile is its built-in slug (``workspace-owner``,
        ``workspace-contributor``, ``workspace-member``, ``workspace-viewer``);
        ``permission_profiles`` lists what a workspace offers. This is the only
        way to grant anything but the default workspace-member profile, and the
        only chance: no API changes a membership's profile afterwards. One
        argument without the other raises ``ValueError``."""
        if (ws_id is None) != (profile_id is None):
            raise ValueError("invite takes ws_id and profile_id together")
        body: dict[str, Any] = {"emails": [email], "orgRole": role}
        if ws_id is not None:
            body["workspaces"] = [
                {"workspaceId": self.resolve_workspace(ws_id), "profileId": profile_id}
            ]
        path = "/api/v1/admin/user-invitations"
        # pyfsr-gap: FortiAIGate appliance, not FortiSOAR
        return cast(Invitation, self.post(path, body))

    def invitations(self) -> list[Invitation]:
        """Pending invitations."""
        return cast("list[Invitation]", self._list("/api/v1/admin/user-invitations"))

    def invitation_by_email(self, email: str) -> Invitation | None:
        """The pending invitation for an address, if any (case-insensitive)."""
        e = email.lower()
        return next(
            (
                i
                for i in self.invitations()
                if any(str(a.get("email", "")).lower() == e for a in i.get("addresses") or [])
            ),
            None,
        )

    def revoke_invitation(self, invitation_id: str) -> None:
        self.delete(f"/api/v1/admin/user-invitations/{_q(invitation_id)}")

    def accept_invite(
        self, invitation_id: str, email: str, password: str, display_name: str = ""
    ) -> AcceptedInvite:
        """Accept an invitation, creating the account with this password.
        Unauthenticated in the product, so sent with no session cookie."""
        body: dict[str, Any] = {"email": email, "password": password}
        if display_name:
            body["displayName"] = display_name
        path = f"/api/v1/invitations/{_q(invitation_id)}/accept"
        anon = FortiAIGate(self.url, timeout=self.timeout, retries=self.retries)
        anon._ctx = self._ctx
        anon._opener = _KeepAliveOpener(self._ctx, anon._jar)
        try:
            st, txt = anon._raw("POST", self.url + path, body)
        finally:
            anon._opener.close()
        if st >= 400:
            raise error_for("POST", path, st, txt)
        return cast(AcceptedInvite, json.loads(txt) if txt.strip() else {})

    def delete_user(self, user_id: str) -> None:
        self.delete(f"/api/v1/admin/users/{_q(user_id)}")

    def make_workspace_admin(self, user_id: str, ws_id: WsRef) -> User:
        """The user update REPLACES the user's workspace list, so the existing
        memberships are kept and this one added. Returns the updated user."""
        ws_id = self.resolve_workspace(ws_id)
        u = self.user(user_id)
        keep = [
            {"workspaceId": w["workspaceId"], "role": w.get("membershipRole", "workspace_member")}
            for w in u.get("workspaces") or []
            if w["workspaceId"] != ws_id
        ]
        # A GET's `orgRole` is the EFFECTIVE role (workspace_admin once they admin
        # a workspace); `orgRoleStored` is the real org role -- send that back.
        updated = self.put(
            f"/api/v1/admin/users/{_q(user_id)}",
            {
                "email": u["email"],
                "fullName": u.get("fullName") or u["email"],
                "orgRole": u.get("orgRoleStored") or u["orgRole"],
                "workspaces": [*keep, {"workspaceId": ws_id, "role": "workspace_admin"}],
            },
        )
        return cast(User, updated)

    # -- workspaces ----
    def resolve_workspace(self, ws: WsRef) -> str:
        """A workspace's id from its id, its name, or its record. Every method
        that takes ``ws_id`` accepts all three, so ``faig.guardrails("team-a")``
        works. Names are looked up once and cached (refreshed on a miss); an
        org admin reads every workspace, anyone else the ones they belong to."""
        if isinstance(ws, Mapping):
            return str(ws["id"])
        if _UUID.match(ws):
            return ws
        if ws not in self._ws_ids:
            self._load_workspace_names()
        if ws not in self._ws_ids:
            raise LookupError(f"no workspace named {ws!r} visible to this account")
        return self._ws_ids[ws]

    def _load_workspace_names(self) -> None:
        records: Sequence[Mapping[str, Any]]
        try:
            records = self.workspaces()
        except FaigError as e:
            if e.status not in (401, 403):
                raise
            records = self.my_workspaces()
        names: dict[str, str] = {}
        for w in records:
            name, wid = w.get("workspaceName"), w.get("id")
            if not name or not wid:
                continue
            if name in names and names[name] != wid:
                raise ValueError(f"two workspaces are named {name!r}; pass the id")
            names[str(name)] = str(wid)
        self._ws_ids = names

    def _ws(self, ws: WsRef) -> str:
        """The URL segment for a workspace argument."""
        return _q(self.resolve_workspace(ws))

    def workspaces(self) -> list[Workspace]:
        """Every workspace (org admin)."""
        return cast("list[Workspace]", self._list("/api/v1/admin/workspaces"))

    def my_workspaces(self) -> list[MyWorkspace]:
        """The workspaces the logged-in user is a member of."""
        return cast("list[MyWorkspace]", self._list("/api/v1/me/workspaces"))

    def workspace_by_name(self, name: str) -> Workspace | None:
        return next((w for w in self.workspaces() if w.get("workspaceName") == name), None)

    def create_workspace(
        self,
        name: str,
        admin_ids: Iterable[str],
        provider_ids: Iterable[str],
        description: str = "",
    ) -> Workspace:
        """``admin_ids`` must be EXISTING user ids (a pending invitation is not one)."""
        created = self.post(
            "/api/v1/admin/workspaces",
            {
                "workspaceName": name,
                "description": description,
                "admins": [{"id": i} for i in admin_ids],
                "budget": None,
                "budgetCycle": "monthly",
                "providerAccess": [
                    {"providerId": p, "allKeys": True, "allModels": True} for p in provider_ids
                ],
            },
        )
        if isinstance(created, dict) and created.get("id"):
            self._ws_ids[name] = str(created["id"])
        return cast(Workspace, created)

    def delete_workspace(self, ws_id: WsRef, *, delete_projects: bool = False) -> None:
        """Delete a workspace (org admin; the workspace-scoped
        ``DELETE .../workspaces/{id}`` answers 405). 8.0.3 answers
        ``Conflict`` while the workspace still has projects: pass
        ``delete_projects=True`` to delete them first and retry, or catch
        ``Conflict`` and clear them yourself (``projects``/``delete_project``)."""
        wid = self.resolve_workspace(ws_id)
        path = f"/api/v1/admin/workspaces/{_q(wid)}"
        try:
            self.delete(path)  # pyfsr-gap: FortiAIGate appliance, not FortiSOAR
        except Conflict:
            if not delete_projects:
                raise
            for record in self.projects(wid):
                self.delete_project(wid, record)
            self.delete(path)  # a second Conflict propagates
        self._ws_ids = {n: i for n, i in self._ws_ids.items() if i != wid}

    def workspace_members(self, ws_id: WsRef) -> WorkspaceMembers:
        return cast(WorkspaceMembers, self.get(f"/api/v1/workspaces/{self._ws(ws_id)}/members"))

    def workspace_budget(self, ws_id: WsRef) -> WorkspaceBudget:
        return cast(WorkspaceBudget, self.get(f"/api/v1/workspaces/{self._ws(ws_id)}/budget"))

    def permission_profiles(self, ws_id: WsRef) -> list[PermissionProfile]:
        """A workspace's permission profiles (8.0.3, org admin). As shipped the
        workspace-scope slugs ``workspace-owner``, ``workspace-contributor``,
        ``workspace-member`` and ``workspace-viewer``, each with the resources
        its ``grants`` allow; an invitation's ``profile_id`` is one of these
        ids. The org-level list (``/api/v1/admin/permission-profiles``) holds
        only the organization-scope profiles."""
        path = f"/api/v1/admin/workspaces/{self._ws(ws_id)}/permission-profiles"
        # pyfsr-gap: FortiAIGate appliance, not FortiSOAR
        return cast("list[PermissionProfile]", self._list(path))

    def projects(self, ws_id: WsRef) -> list[Project]:
        """A workspace's projects, on the workspace path (which a member may
        read; the org-admin list is not wrapped). Virtual keys may carry one
        (a key record's ``project``)."""
        path = f"/api/v1/workspaces/{self._ws(ws_id)}/projects"
        # pyfsr-gap: FortiAIGate appliance, not FortiSOAR
        return cast("list[Project]", self._list(path))

    def delete_project(self, ws_id: WsRef, project: Ref) -> None:
        """Delete one project, by id, name or record. ``delete_workspace``
        answers ``Conflict`` while projects remain."""
        pid = _q(self._project_id(project, ws_id))
        path = f"/api/v1/workspaces/{self._ws(ws_id)}/projects/{pid}"
        # pyfsr-gap: FortiAIGate appliance, not FortiSOAR
        self.delete(path)

    def _project_id(self, project: Ref, ws_id: WsRef) -> str:
        """A project's id from its id, name or record (a name must be unique
        in the workspace, or pass the id)."""
        if isinstance(project, Mapping):
            return str(project.get("uuid") or project["id"])
        if _UUID.match(project):
            return project
        found = {
            str(p["id"]) for p in self.projects(ws_id) if project in (p.get("id"), p.get("name"))
        }
        if not found:
            raise LookupError(f"no project named {project!r} in workspace {ws_id!r}")
        if len(found) > 1:
            raise ValueError(f"{len(found)} projects are named {project!r}; pass the id")
        return found.pop()

    def workspace(self, ws_id: WsRef) -> WorkspaceSettings:
        """A workspace's settings: ``allowedModels``, ``allowedPolicies``,
        ``allowedGuardrails``, budgets and member defaults."""
        data = self.get(f"/api/v1/workspaces/{self._ws(ws_id)}")
        return cast(WorkspaceSettings, dict(data) if isinstance(data, dict) else {})

    def workspace_analytics(
        self, ws_id: WsRef, frm: Day | None = None, to: Day | None = None, limit: int = 10
    ) -> Analytics:
        """Guardrail analytics for a workspace; see ``analytics``."""
        return self.analytics(frm, to, limit=limit, ws_id=ws_id)

    # -- names -> ids -------------------------------------------------------------------
    def _resolve(self, kind: str, ref: Ref, ws_id: WsRef | None) -> str:
        """The id of a detector/guardrail/policy/key from its id, name or record.
        Names are unique per workspace for detectors, guardrails and policies
        (a duplicate create is a 409); key names are not, so two keys with one
        name are refused as ambiguous."""
        if isinstance(ref, Mapping):
            return str(ref.get("uuid") or ref["id"])
        if _UUID.match(ref):
            return ref
        if kind == "virtual-keys" and ref.startswith("faig_"):
            return key_id_from_secret(ref)
        records: list[Any]
        if kind == "detectors":
            records = self.detectors(ws_id)
        elif kind == "guardrails":
            records = self.guardrails(ws_id)
        elif kind == "policies":
            records = self.policies(ws_id)
        else:
            records = self.virtual_keys(ws_id)
        field = "keyName" if kind == "virtual-keys" else "name"
        found = {str(r.get("uuid") or r.get("id")) for r in records if r.get(field) == ref}
        if kind == "detectors":
            # A built-in detector's id is a slug ("prompt-injection"), not a UUID.
            # A custom detector may carry a built-in's name or slug: refuse to
            # guess which one is meant.
            builtin = {
                str(b["id"]) for b in self._builtins(ws_id) if ref in (b.get("id"), b.get("name"))
            }
            if found and builtin:
                raise ValueError(
                    f"{ref!r} names both a custom and a built-in detector; pass the custom"
                    f" detector's uuid, or {{'id': {next(iter(builtin))!r}}} for the built-in"
                )
            found = found or builtin
        where = "this account" if ws_id is None else f"workspace {ws_id!r}"
        if not found:
            raise LookupError(f"no {_SINGULAR[kind]} named {ref!r} in {where}")
        if len(found) > 1 and kind == "virtual-keys":
            # A renewed key keeps its name, so the one active key is the one meant.
            active = {
                str(r.get("id"))
                for r in records
                if r.get(field) == ref and r.get("status") == "active"
            }
            found = active if len(active) == 1 else found
        if len(found) > 1:
            raise ValueError(
                f"{len(found)} {kind.replace('-', ' ')} are named {ref!r}; pass the id"
            )
        return found.pop()

    def _builtins(self, ws_id: WsRef | None = None) -> list[BuiltinDetector]:
        """The built-in catalogue, cached. A workspace member may only read the
        workspace path, so it is used whenever a workspace is in play."""
        if self._builtin_cache is None:
            self._builtin_cache = self.builtin_detectors(ws_id)
        return self._builtin_cache

    def resolve_detector(self, ref: Ref, ws_id: WsRef | None = None) -> str:
        """A detector's uuid from its uuid, name (custom or built-in) or record.
        Every method that takes a detector accepts all three."""
        return self._resolve("detectors", ref, ws_id)

    def resolve_guardrail(self, ref: Ref, ws_id: WsRef | None = None) -> str:
        """A guardrail's id from its id, name or record."""
        return self._resolve("guardrails", ref, ws_id)

    def resolve_policy(self, ref: Ref, ws_id: WsRef | None = None) -> str:
        """A policy's id from its id, name or record."""
        return self._resolve("policies", ref, ws_id)

    def resolve_virtual_key(self, ref: Ref, ws_id: WsRef | None = None) -> str:
        """A virtual key's id from its id, name, record or ``faig_...`` secret."""
        return self._resolve("virtual-keys", ref, ws_id)

    def _ids(self, kind: str, refs: Iterable[Ref], ws_id: WsRef | None) -> list[str]:
        return [self._resolve(kind, r, ws_id) for r in refs]

    # -- detectors -----------------------------------------------------------------
    def detectors(self, ws_id: WsRef | None = None) -> list[Detector]:
        """Custom detectors in a workspace, or (no ``ws_id``) every custom detector."""
        if ws_id:
            return cast(
                "list[Detector]", self._list(f"/api/v1/workspaces/{self._ws(ws_id)}/detectors")
            )
        return cast("list[Detector]", self._list("/api/v1/admin/detectors"))

    def builtin_detectors(self, ws_id: WsRef | None = None) -> list[BuiltinDetector]:
        """Built-in detectors, identified by a slug id; a guardrail can use either
        kind. ``ws_id`` uses the workspace path, which a workspace member can call."""
        if ws_id:
            path = f"/api/v1/workspaces/{self._ws(ws_id)}/built-in-detectors"
        else:
            path = "/api/v1/admin/built-in-detectors"
        return cast("list[BuiltinDetector]", self._list(path))

    def detector_by_name(self, ws_id: WsRef, name: str) -> Detector | None:
        return next((d for d in self.detectors(ws_id) if d.get("name") == name), None)

    def create_detector(self, ws_id: WsRef, body: Mapping[str, Any]) -> Detector:
        """See ``regex_detector_body``, ``dlp_detector_body`` and ``ai_detector_body``.
        A name already used in the workspace is a ``Conflict``."""
        return cast(
            Detector, self.post(f"/api/v1/workspaces/{self._ws(ws_id)}/detectors", dict(body))
        )

    def update_detector(self, ws_id: WsRef, uuid: Ref, body: Mapping[str, Any]) -> Detector:
        did = _q(self.resolve_detector(uuid, ws_id))
        return cast(
            Detector, self.put(f"/api/v1/workspaces/{self._ws(ws_id)}/detectors/{did}", dict(body))
        )

    def delete_detector(self, uuid: Ref, ws_id: WsRef | None = None) -> None:
        """Delete a workspace detector (``ws_id``) or, as org admin, any detector."""
        did = _q(self.resolve_detector(uuid, ws_id))
        if ws_id:
            self.delete(f"/api/v1/workspaces/{self._ws(ws_id)}/detectors/{did}")
        else:
            self.delete(f"/api/v1/admin/detectors/{did}")

    def playground(
        self, text: str, body: Mapping[str, Any], ws_id: WsRef | None = None
    ) -> DetectorTest:
        """Scan ``text`` with a detector BODY that need not be saved (the
        console's Playground): build it with ``regex_detector_body``,
        ``dlp_detector_body`` or ``ai_detector_body``.

        Builds without the unsaved-detector endpoint (it answers 404/405) can only
        test a SAVED detector. There a regex body is matched locally, as the
        console's own Playground does, and the result carries
        ``checkedLocally: True``; a DLP or AI body raises ``FaigError``."""
        detector = {k: v for k, v in body.items() if k not in ("name", "description")}
        payload = {"input": text, "detector": detector}
        path = (
            f"/api/v1/workspaces/{self._ws(ws_id)}/detectors/test"
            if ws_id
            else "/api/v1/admin/detectors/test"
        )
        if not self._no_server_playground:
            try:
                return cast(DetectorTest, self.post(path, payload))
            except FaigError as e:
                if e.status not in (404, 405):
                    raise
                self._no_server_playground = True
        if detector.get("detectorType") != "regex":
            raise FaigError(
                "POST",
                path,
                405,
                "this FortiAIGate has no endpoint for testing an unsaved detector; "
                "save it and use test_detector(), or test a regex body (matched locally)",
            )
        return _match_regex_rules(text, detector.get("rules") or [])

    def test_detector(self, ws_id: WsRef, uuid: Ref, text: str) -> DetectorTest:
        """Scan text with a SAVED detector: ``matched``, ``finalDisposition``,
        ``score``, ``spans``. For an unsaved body use ``playground``."""
        did = _q(self.resolve_detector(uuid, ws_id))
        return cast(
            DetectorTest,
            self.post(
                f"/api/v1/workspaces/{self._ws(ws_id)}/detectors/{did}/test", {"input": text}
            ),
        )

    def ensure_detector(
        self, ws_id: WsRef, body: Mapping[str, Any], *, approve: bool = True
    ) -> Ensured:
        """Make the workspace's detector named ``body["name"]`` match ``body``:
        create it if missing, update it if any field in ``body`` differs, leave
        it alone otherwise. ``approve`` (org admin) walks a new or still-draft
        detector to ``active``. Safe to re-run."""
        ws = self.resolve_workspace(ws_id)
        name = str(body["name"])
        current = self.detector_by_name(ws, name)
        if current is None:
            created = self.create_detector(ws, body)
            action = "created"
            current = created
        elif _differs(body, current):
            self.update_detector(ws, current["uuid"], body)
            action = "updated"
        else:
            action = "unchanged"
        if approve:
            approve_new(self, ws, "detectors", self.detector_by_name(ws, name) or current)
        return Ensured(dict(self.detector_by_name(ws, name) or current), action)

    # -- guardrails ----------------------------------------------------------------
    def guardrails(self, ws_id: WsRef | None = None) -> list[Guardrail]:
        """A workspace's guardrails, or (no ``ws_id``) the org's."""
        if ws_id:
            return cast(
                "list[Guardrail]", self._list(f"/api/v1/workspaces/{self._ws(ws_id)}/guardrails")
            )
        return cast("list[Guardrail]", self._list("/api/v1/admin/guardrails"))

    def guardrail(self, gid: Ref, ws_id: WsRef | None = None) -> Guardrail:
        """One guardrail, by the workspace path (``ws_id``) or the org-admin path."""
        g = _q(self.resolve_guardrail(gid, ws_id))
        if ws_id:
            data = self.get(f"/api/v1/workspaces/{self._ws(ws_id)}/guardrails/{g}")
        else:
            data = self.get(f"/api/v1/admin/guardrails/{g}")
        return cast(Guardrail, dict(data.get("guardrail", data)) if isinstance(data, dict) else {})

    def guardrail_by_name(self, ws_id: WsRef | None, name: str) -> Guardrail | None:
        return next((g for g in self.guardrails(ws_id) if g.get("name") == name), None)

    def create_guardrail(
        self,
        ws_id: WsRef,
        name: str,
        detector_ids: Sequence[Ref],
        description: str = "",
        *,
        deny_suspicious_characters: bool = False,
    ) -> Guardrail:
        """``detector_ids`` may be detector names (custom or built-in)."""
        return cast(
            Guardrail,
            self.post(
                f"/api/v1/workspaces/{self._ws(ws_id)}/guardrails",
                guardrail_body(
                    name,
                    self._ids("detectors", detector_ids, ws_id),
                    description,
                    deny_suspicious_characters=deny_suspicious_characters,
                ),
            ),
        )

    def update_guardrail(
        self,
        ws_id: WsRef,
        gid: Ref,
        name: str,
        detector_ids: Sequence[Ref],
        description: str = "",
        *,
        deny_suspicious_characters: bool = False,
    ) -> Guardrail:
        g = _q(self.resolve_guardrail(gid, ws_id))
        return cast(
            Guardrail,
            self.put(
                f"/api/v1/workspaces/{self._ws(ws_id)}/guardrails/{g}",
                guardrail_body(
                    name,
                    self._ids("detectors", detector_ids, ws_id),
                    description,
                    deny_suspicious_characters=deny_suspicious_characters,
                ),
            ),
        )

    def delete_guardrail(self, gid: Ref, ws_id: WsRef | None = None) -> None:
        """Delete a workspace guardrail (``ws_id``) or an org guardrail."""
        g = _q(self.resolve_guardrail(gid, ws_id))
        if ws_id:
            self.delete(f"/api/v1/workspaces/{self._ws(ws_id)}/guardrails/{g}")
        else:
            self.delete(f"/api/v1/admin/guardrails/{g}")

    def test_guardrail(
        self,
        text: str,
        detector_ids: Sequence[Ref] | None = None,
        *,
        guardrail_id: Ref | None = None,
        deny_suspicious_characters: bool = False,
        ws_id: WsRef | None = None,
    ) -> GuardrailTest:
        """Scan text through a guardrail without an LLM. Pass ``detector_ids``, or
        ``guardrail_id`` to reuse a saved guardrail's detectors and its
        denySuspiciousCharacters setting. ``ws_id`` uses the workspace path, which
        a workspace member can call. Returns ``finalDisposition`` plus a
        ``results`` row per detector.

        Builds without the guardrail tester (it answers 404/405) are scanned one
        CUSTOM detector at a time with the saved-detector test. Those builds
        cannot test a built-in (Governance) detector offline: its row has
        ``status: "untested"`` and only a real request through the gateway
        (``chat_completion``) shows what it does. ``finalDisposition`` then
        covers the custom detectors only."""
        if not detector_ids and not guardrail_id:
            raise ValueError("detector_ids or guardrail_id is required")
        ids: list[str] = []
        if detector_ids:
            ids = self._ids("detectors", detector_ids, ws_id)
        elif guardrail_id:
            g = self.guardrail(guardrail_id, ws_id)
            ids = list(g.get("detectorIds") or [])
            deny_suspicious_characters = bool(
                g.get("denySuspiciousCharacters", deny_suspicious_characters)
            )
        path = (
            f"/api/v1/workspaces/{self._ws(ws_id)}/guardrails/test"
            if ws_id
            else "/api/v1/admin/guardrails/test"
        )
        if not self._no_guardrail_tester:
            try:
                return cast(
                    GuardrailTest,
                    self.post(
                        path,
                        {
                            "input": text,
                            "detectorIds": ids,
                            "denySuspiciousCharacters": deny_suspicious_characters,
                        },
                    ),
                )
            except FaigError as e:
                if e.status not in (404, 405):
                    raise
                self._no_guardrail_tester = True
        results: list[GuardrailTestResult] = []
        for did in ids:
            if not _UUID.match(did):
                results.append(
                    {
                        "detectorId": did,
                        "status": "untested",
                        "matched": False,
                        "finalDisposition": None,
                        "details": "built-in detector: no offline test on this "
                        "FortiAIGate; send the text through the gateway",
                    }
                )
                continue
            one = (
                f"/api/v1/workspaces/{self._ws(ws_id)}/detectors/{_q(did)}/test"
                if ws_id
                else f"/api/v1/admin/detectors/{_q(did)}/test"
            )
            r = cast(DetectorTest, self.post(one, {"input": text}))
            results.append(
                {
                    "detectorId": did,
                    "status": "tested",
                    "matched": bool(r.get("matched")),
                    "finalDisposition": r.get("finalDisposition"),
                    "score": r.get("score", 0),
                    "details": r.get("details", ""),
                    "spans": r.get("spans") or [],
                }
            )
        return {
            "finalDisposition": _strongest(r.get("finalDisposition") for r in results),
            "results": results,
            "scannedChars": len(text),
        }

    def ensure_guardrail(
        self,
        ws_id: WsRef,
        name: str,
        detector_ids: Sequence[Ref],
        description: str = "",
        *,
        deny_suspicious_characters: bool = False,
        approve: bool = True,
    ) -> Ensured:
        """Create or update the workspace guardrail ``name`` to use exactly these
        detectors (ids or names); see ``ensure_detector``."""
        ws = self.resolve_workspace(ws_id)
        body = guardrail_body(
            name,
            self._ids("detectors", detector_ids, ws),
            description,
            deny_suspicious_characters=deny_suspicious_characters,
        )
        current = self.guardrail_by_name(ws, name)
        if current is None:
            current = cast(Guardrail, self.post(f"/api/v1/workspaces/{_q(ws)}/guardrails", body))
            action = "created"
        elif _differs(body, current):
            self.put(f"/api/v1/workspaces/{_q(ws)}/guardrails/{_q(current['id'])}", body)
            action = "updated"
        else:
            action = "unchanged"
        if approve:
            approve_new(self, ws, "guardrails", self.guardrail_by_name(ws, name) or current)
        return Ensured(dict(self.guardrail_by_name(ws, name) or current), action)

    # -- policies --------------------------------------------------------------------
    def policies(self, ws_id: WsRef | None = None) -> list[Policy]:
        """A workspace's policies, or (no ``ws_id``) the org's."""
        if ws_id:
            return cast(
                "list[Policy]", self._list(f"/api/v1/workspaces/{self._ws(ws_id)}/policies")
            )
        return cast("list[Policy]", self._list("/api/v1/admin/policies"))

    def policy(self, pid: Ref, ws_id: WsRef | None = None) -> Policy:
        """One policy, by the workspace path (``ws_id``, which also scopes a name
        lookup) or the org-admin path."""
        pid = _q(self.resolve_policy(pid, ws_id))
        if ws_id:
            data = self.get(f"/api/v1/workspaces/{self._ws(ws_id)}/policies/{pid}")
        else:
            data = self.get(f"/api/v1/admin/policies/{pid}")
        return cast(Policy, dict(data.get("policy", data)) if isinstance(data, dict) else {})

    def policy_by_name(self, ws_id: WsRef | None, name: str) -> Policy | None:
        return next((p for p in self.policies(ws_id) if p.get("name") == name), None)

    def _policy(
        self,
        ws_id: WsRef,
        name: str,
        inputs: Sequence[Ref],
        outputs: Sequence[Ref],
        provider_ids: list[str] | None,
        description: str,
        response_scan_mode: str,
    ) -> dict[str, Any]:
        return _policy_body(
            name,
            self._ids("guardrails", inputs, ws_id),
            self._ids("guardrails", outputs, ws_id),
            provider_ids,
            description,
            response_scan_mode,
        )

    def create_policy(
        self,
        ws_id: WsRef,
        name: str,
        input_guardrail_ids: Sequence[Ref],
        output_guardrail_ids: Sequence[Ref],
        *,
        provider_ids: list[str] | None = None,
        description: str = "",
        response_scan_mode: str = "post_stream",
    ) -> Policy:
        """Guardrails may be given by name. ``provider_ids`` grants every model
        of those providers. Some 8.0.2 builds refuse a policy that grants no
        model (HTTP 422 "a policy must grant at least one model")."""
        body = self._policy(
            ws_id,
            name,
            input_guardrail_ids,
            output_guardrail_ids,
            provider_ids,
            description,
            response_scan_mode,
        )
        return cast(Policy, self.post(f"/api/v1/workspaces/{self._ws(ws_id)}/policies", body))

    def update_policy(
        self,
        ws_id: WsRef,
        pid: Ref,
        name: str,
        input_guardrail_ids: Sequence[Ref],
        output_guardrail_ids: Sequence[Ref],
        *,
        provider_ids: list[str] | None = None,
        description: str = "",
        response_scan_mode: str = "post_stream",
    ) -> Policy:
        """Replace a workspace policy. Made by an org admin, an edit to an ACTIVE
        policy applies at once (verified on 8.0.2); otherwise check
        ``hasPendingChange`` for an edit held for review."""
        body = self._policy(
            ws_id,
            name,
            input_guardrail_ids,
            output_guardrail_ids,
            provider_ids,
            description,
            response_scan_mode,
        )
        p = _q(self.resolve_policy(pid, ws_id))
        return cast(Policy, self.put(f"/api/v1/workspaces/{self._ws(ws_id)}/policies/{p}", body))

    def delete_policy(self, pid: Ref, ws_id: WsRef | None = None) -> None:
        """Delete a workspace policy (``ws_id``) or an org policy."""
        p = _q(self.resolve_policy(pid, ws_id))
        if ws_id:
            self.delete(f"/api/v1/workspaces/{self._ws(ws_id)}/policies/{p}")
        else:
            self.delete(f"/api/v1/admin/policies/{p}")

    def ensure_policy(
        self,
        ws_id: WsRef,
        name: str,
        input_guardrail_ids: Sequence[Ref],
        output_guardrail_ids: Sequence[Ref],
        *,
        provider_ids: list[str] | None = None,
        description: str = "",
        response_scan_mode: str = "post_stream",
        approve: bool = True,
    ) -> Ensured:
        """Create or update the workspace policy ``name``; see ``ensure_detector``."""
        ws = self.resolve_workspace(ws_id)
        body = self._policy(
            ws,
            name,
            input_guardrail_ids,
            output_guardrail_ids,
            provider_ids,
            description,
            response_scan_mode,
        )
        current = self.policy_by_name(ws, name)
        if current is None:
            current = cast(Policy, self.post(f"/api/v1/workspaces/{_q(ws)}/policies", body))
            action = "created"
        elif _differs(body, current):
            self.put(f"/api/v1/workspaces/{_q(ws)}/policies/{_q(current['id'])}", body)
            action = "updated"
        else:
            action = "unchanged"
        if approve:
            approve_new(self, ws, "policies", self.policy_by_name(ws, name) or current)
        return Ensured(dict(self.policy_by_name(ws, name) or current), action)

    # -- approval (org admin) ----------------------------------------------------------
    def submit(self, ws_id: WsRef, kind: str, obj_id: Ref) -> Detector | Guardrail | Policy:
        """kind: detectors | guardrails | policies. The object may be given by name."""
        oid = _q(self._resolve(_kind(kind), obj_id, ws_id))
        return cast(
            "Detector | Guardrail | Policy",
            self.post(f"/api/v1/workspaces/{self._ws(ws_id)}/{kind}/{oid}/submit"),
        )

    def withdraw(self, ws_id: WsRef, kind: str, obj_id: Ref) -> None:
        """Cancel a pending submission or pending change (kind as for ``submit``)."""
        oid = _q(self._resolve(_kind(kind), obj_id, ws_id))
        self.delete(f"/api/v1/workspaces/{self._ws(ws_id)}/{kind}/{oid}/pending")

    def _queued(self, kind: str, obj_id: Ref, ws_id: WsRef | None) -> str:
        """An id for approve/reject. A name is looked up ONLY in ``ws_id``: the
        same name can be pending in several workspaces, and approving another
        workspace's object by mistake is not undoable."""
        if isinstance(obj_id, Mapping) or _UUID.match(obj_id):
            return self._resolve(_kind(kind), obj_id, None)
        if ws_id is None:
            raise ValueError(f"approving or rejecting {obj_id!r} by name needs ws_id")
        return self._resolve(_kind(kind), obj_id, ws_id)

    def approve(
        self, kind: str, obj_id: Ref, ws_id: WsRef | None = None
    ) -> Detector | Guardrail | Policy:
        """Approve a submitted object, by id, record, or (with ``ws_id``) name."""
        return cast(
            "Detector | Guardrail | Policy",
            self.post(f"/api/v1/admin/{kind}/{_q(self._queued(kind, obj_id, ws_id))}/approve"),
        )

    def reject(
        self, kind: str, obj_id: Ref, reason: str = "rejected", ws_id: WsRef | None = None
    ) -> Detector | Guardrail | Policy:
        oid = _q(self._queued(kind, obj_id, ws_id))
        return cast(
            "Detector | Guardrail | Policy",
            self.post(f"/api/v1/admin/{kind}/{oid}/reject", {"reason": reason}),
        )

    def review_queue(self) -> list[ReviewItem]:
        return cast("list[ReviewItem]", self._list("/api/v1/admin/review-queue"))

    # -- virtual keys ----------------------------------------------------------------------
    def virtual_keys(
        self, ws_id: WsRef | None = None, *, status: str | None = None
    ) -> list[VirtualKey]:
        """A workspace's keys, or (no ``ws_id``) every key; ``status`` filters."""
        if ws_id:
            keys = self._list(f"/api/v1/workspaces/{self._ws(ws_id)}/virtual-keys")
        else:
            keys = self._list("/api/v1/admin/virtual-keys")
        return cast(
            "list[VirtualKey]", [k for k in keys if not status or k.get("status") == status]
        )

    def _key_path(self, key_id: Ref, ws_id: WsRef | None) -> str:
        kid = _q(self.resolve_virtual_key(key_id, ws_id))
        if ws_id:
            return f"/api/v1/workspaces/{self._ws(ws_id)}/virtual-keys/{kid}"
        return f"/api/v1/admin/virtual-keys/{kid}"

    def virtual_key(self, key_id: Ref, ws_id: WsRef | None = None) -> VirtualKey:
        """One key, by the workspace path (``ws_id``) or the org-admin path. The
        key may be given by id, name, record or its ``faig_...`` secret."""
        data = self.get(self._key_path(key_id, ws_id))
        return cast(VirtualKey, dict(data.get("key", data)) if isinstance(data, dict) else {})

    def create_virtual_key(
        self,
        ws_id: WsRef,
        name: str,
        *,
        policy_ids: Sequence[Ref] | None = None,
        provider_ids: list[str] | None = None,
        expires_at: str | None = None,
        tpm: int | str | None = None,
        rpm: int | str | None = None,
    ) -> NewVirtualKey:
        """Create a key in a workspace; policies may be given by name. The
        secret is in the response ONCE (``secret_from_response``) and never
        readable again. Key names need not be unique."""
        body: dict[str, Any] = {"keyName": name}
        if policy_ids is not None:
            body["policyIds"] = self._ids("policies", policy_ids, ws_id)
        if provider_ids is not None:
            body["providerAccess"] = _provider_access(provider_ids)
        for field, value in (("expiresAt", expires_at), ("tpm", tpm), ("rpm", rpm)):
            if value is not None and value != "":
                body[field] = value
        return cast(
            NewVirtualKey, self.post(f"/api/v1/workspaces/{self._ws(ws_id)}/virtual-keys", body)
        )

    def update_virtual_key(
        self,
        key_id: Ref,
        *,
        expires_at: str | None = None,
        tpm: int | str | None = None,
        rpm: int | str | None = None,
        policy_ids: Sequence[Ref] | None = None,
        provider_ids: list[str] | None = None,
        ws_id: WsRef | None = None,
    ) -> VirtualKey:
        """The update REPLACES the record, so the current one is read and its
        writable fields resent with the changes (8.0.2 rejects read-only fields
        such as ``status`` or ``spend``). ``policy_ids`` replaces the attached
        policies (org-assigned policies stay forced onto the key regardless);
        ``provider_ids`` replaces the providers granted."""
        path = self._key_path(key_id, ws_id)
        data = self.get(path)
        record = dict(data.get("key", data)) if isinstance(data, dict) else {}
        body = key_update_body(record)
        for field, value in (("expiresAt", expires_at), ("tpm", tpm), ("rpm", rpm)):
            if value is not None and value != "":
                body[field] = value
        if policy_ids is not None:
            # Leaving an org-assigned policy out of the list reads as detaching it, which
            # only an org admin may do (422), so they are always sent back.
            wanted = self._ids("policies", policy_ids, ws_id)
            body["policyIds"] = list(dict.fromkeys(org_policy_ids(record) + wanted))
        if provider_ids is not None:
            body["providerAccess"] = _provider_access(provider_ids)
        return cast(VirtualKey, self.put(path, body))

    def rotate_virtual_key(self, key_id: Ref, ws_id: WsRef | None = None) -> NewVirtualKey:
        """New secret, once, in the response (``secret_from_response``)."""
        return cast(NewVirtualKey, self.post(self._key_path(key_id, ws_id) + "/rotate"))

    def revoke_virtual_key(
        self, key_id: Ref, reason: str = "revoked", ws_id: WsRef | None = None
    ) -> VirtualKey:
        """The secret stops working; 8.0.2 requires a ``reason``."""
        return cast(
            VirtualKey, self.post(self._key_path(key_id, ws_id) + "/revoke", {"reason": reason})
        )

    def renew_virtual_key(
        self,
        key_id: Ref,
        *,
        expires_in_days: float = 30,
        ws_id: WsRef | None = None,
    ) -> Renewed:
        """Give a key a new secret, keeping its id, name, limits and policies.

        8.0.2 rotates only an ACTIVE key ("a expired key cannot be rotated: mint
        a new key instead"). An expired key becomes active again when its
        ``expiresAt`` moves into the future, so an expired key is extended
        ``expires_in_days`` from now and then rotated. A revoked key was shut off
        on purpose and a suspended one has no API to lift it: both are refused
        and nothing is changed. The old secret stops working at once."""
        old = self.virtual_key(key_id, ws_id)
        kid = str(old.get("id"))
        status = str(old.get("status"))
        now = dt.datetime.now(dt.timezone.utc)
        expires = _parse_time(old.get("expiresAt"))
        expired = status == "expired" or (
            status == "active" and expires is not None and expires <= now
        )
        if not expired and status != "active":
            raise ValueError(
                f"key {kid} is {status}; only an active or expired key can be renewed"
                + (" (a revoked key was shut off on purpose)" if status == "revoked" else "")
            )
        new_expiry = None
        if expired:
            days = float(expires_in_days)
            if not 0 < days <= 3650:
                raise ValueError(f"expires_in_days must be between 0 and 3650, not {days:g}")
            new_expiry = (now + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            self.update_virtual_key(kid, expires_at=new_expiry, ws_id=ws_id)
        try:
            rotated = self.rotate_virtual_key(kid, ws_id)
        except Exception:
            # The extend made the OLD secret work again; never leave it that way.
            if expired:
                self._restore_expiry(kid, old.get("expiresAt"), ws_id)
            raise
        method = "extended_and_rotated" if expired else "rotated"
        return Renewed(
            dict(rotated), method, secret_from_response(rotated), kid, status, new_expiry
        )

    def _restore_expiry(self, kid: str, expires_at: str | None, ws_id: WsRef | None) -> None:
        """Put back an expired key's original expiry (8.0.2 accepts a past date and
        the key is expired again); revoke it if that fails, so the old secret is
        never left working."""
        try:
            if not expires_at:
                raise ValueError("no original expiry to restore")
            self.update_virtual_key(kid, expires_at=expires_at, ws_id=ws_id)
        except Exception:
            self.revoke_virtual_key(kid, "Renewal failed after the expiry was extended", ws_id)

    def delete_virtual_key(self, key_id: Ref, ws_id: WsRef | None = None) -> None:
        self.delete(self._key_path(key_id, ws_id))

    def ensure_virtual_key(
        self,
        ws_id: WsRef,
        name: str,
        *,
        policy_ids: Sequence[Ref] | None = None,
        provider_ids: list[str] | None = None,
        expires_at: str | None = None,
        tpm: int | str | None = None,
        rpm: int | str | None = None,
    ) -> Ensured:
        """Create the workspace's active key ``name``, or bring an existing one's
        policies, providers and limits in line (only the arguments given are
        checked). A created key's secret is in ``Ensured.secret``; an existing
        key's secret cannot be read again (rotate it if you need one). Revoked
        keys are ignored; two active keys with the name are refused."""
        ws = self.resolve_workspace(ws_id)
        active = [k for k in self.virtual_keys(ws) if k.get("keyName") == name]
        active = [k for k in active if k.get("status") != "revoked"]
        if len(active) > 1:
            raise ValueError(f"{len(active)} active keys are named {name!r}; pass the id")
        policies = None if policy_ids is None else self._ids("policies", policy_ids, ws)
        if not active:
            created = self.create_virtual_key(
                ws,
                name,
                policy_ids=policies,
                provider_ids=provider_ids,
                expires_at=expires_at,
                tpm=tpm,
                rpm=rpm,
            )
            secret = secret_from_response(created)
            record = self.virtual_key(key_id_from_secret(secret)) if secret else created
            return Ensured(dict(record), "created", secret)
        current = self.virtual_key(active[0]["id"], ws)
        have = key_update_body(current)
        own = [p for p in have.get("policyIds") or [] if p not in org_policy_ids(current)]
        want: dict[str, Any] = {}
        if policies is not None and sorted(policies) != sorted(own):
            want["policy_ids"] = policies
        if provider_ids is not None and sorted(provider_ids) != sorted(
            str(a.get("providerId")) for a in have.get("providerAccess") or []
        ):
            want["provider_ids"] = provider_ids
        for arg, field, value in (
            ("expires_at", "expiresAt", expires_at),
            ("tpm", "tpm", tpm),
            ("rpm", "rpm", rpm),
        ):
            if value not in (None, "") and str(value) != str(have.get(field)):
                want[arg] = value
        if not want:
            return Ensured(dict(current), "unchanged")
        self.update_virtual_key(current["id"], ws_id=ws, **want)
        return Ensured(dict(self.virtual_key(current["id"], ws)), "updated")

    # -- providers, models, audit ----------------------------------------------------------
    def ai_providers(self) -> list[AiProvider]:
        return cast("list[AiProvider]", self._list("/api/v1/admin/ai-providers"))

    def model_groups(self, ws_id: WsRef | None = None) -> list[ModelGroup]:
        """Model groups: the org's, or those a workspace can use."""
        if ws_id:
            return cast(
                "list[ModelGroup]", self._list(f"/api/v1/workspaces/{self._ws(ws_id)}/model-groups")
            )
        return cast("list[ModelGroup]", self._list("/api/v1/model-groups"))

    def models(self) -> list[Model]:
        """Every model the org knows: costs, health, provider (org admin)."""
        return cast("list[Model]", self._list("/api/v1/admin/models"))

    def workspace_models(self, ws_id: WsRef) -> list[str]:
        """The models a workspace allows (its ``allowedModels``)."""
        return cast("list[str]", list(self.workspace(ws_id).get("allowedModels") or []))

    def grantable_providers(self, ws_id: WsRef | None = None) -> list[GrantableProvider]:
        """Providers, models and upstream keys that can be granted: to keys in a
        workspace (``ws_id``), or org-wide."""
        if ws_id:
            data = self.get(f"/api/v1/workspaces/{self._ws(ws_id)}/grantable-providers")
            return cast(
                "list[GrantableProvider]",
                list(data.get("providers") or []) if isinstance(data, dict) else [],
            )
        return cast("list[GrantableProvider]", self._list("/api/v1/admin/grantable-providers"))

    def attachable_policies(self, ws_id: WsRef) -> list[Policy]:
        """Policies a key in this workspace can attach."""
        return cast(
            "list[Policy]", self._list(f"/api/v1/workspaces/{self._ws(ws_id)}/attachable-policies")
        )

    def dlp_labels(self) -> list[DlpLabel]:
        """The DLP category names ``dlp_detector_body`` takes."""
        return cast("list[DlpLabel]", self._list("/api/v1/admin/dlp-labels"))

    def audit_logs(self, offset: int = 0, limit: int = 25) -> AuditLogPage:
        """One page of the org audit log, newest first. ``iter_audit_logs``
        filters by time, user, role, action and workspace, and follows pages."""
        return cast(
            AuditLogPage,
            self.get("/api/v1/admin/audit-logs", {"offset": int(offset), "limit": int(limit)}),
        )

    def audit_logs_page(
        self,
        cursor: str | None = None,
        *,
        range: str = "24h",
        start: When | None = None,
        end: When | None = None,
        filters: Mapping[str, Any] | None = None,
        limit: int = LOG_PAGE,
        ws_id: WsRef | None = None,
    ) -> AuditLogPage:
        """One page of audit log rows, cursor-paged like ``traffic_logs_page``.
        ``filters`` fields: user, role, action, message, workspace (spell
        actions as ``audit_log_filter_options`` lists them: ``Approve``, ...)."""
        q = _log_window(range, start, end)
        q.update(_log_filters(filters, AUDIT_FILTERS))
        return cast(
            AuditLogPage,
            self.get(self._logs_base("audit-logs", ws_id), _cursor_query(q, cursor, limit)),
        )

    def iter_audit_logs(
        self,
        *,
        range: str = "24h",
        start: When | None = None,
        end: When | None = None,
        filters: Mapping[str, Any] | None = None,
        max_items: int | None = None,
        page_size: int = LOG_PAGE,
        ws_id: WsRef | None = None,
    ) -> Iterator[AuditLogRow]:
        """Every matching audit log row, newest first, following ``nextCursor``."""
        rows = _follow(
            lambda cursor: self.audit_logs_page(
                cursor,
                range=range,
                start=start,
                end=end,
                filters=filters,
                limit=page_size,
                ws_id=ws_id,
            ),
            max_items,
        )
        return cast("Iterator[AuditLogRow]", rows)

    def audit_log_filter_options(
        self,
        *,
        range: str | None = None,
        start: When | None = None,
        end: When | None = None,
        ws_id: WsRef | None = None,
    ) -> AuditFilterOptions:
        """The values each audit filter can take (users, roles, actions, ...)."""
        q = (
            _log_window(range or "24h", start, end)
            if range or start is not None or end is not None
            else {}
        )
        return cast(
            AuditFilterOptions,
            self.get(f"{self._logs_base('audit-logs', ws_id)}/filter-options", q or None),
        )

    def licenses(self) -> Licenses:
        """The appliance's licenses (serial, status, end date, GPU mapping)."""
        return cast(Licenses, self.get("/api/v1/licenses"))

    # -- usage, cost and analytics ---------------------------------------------------------
    def _report(
        self, kind: str, view: str, frm: Day | None, to: Day | None, ws_id: WsRef | None, **q: Any
    ) -> JSON:
        query = {**_window(frm, to), **{k: v for k, v in q.items() if v is not None}}
        if ws_id:
            return self.get(f"/api/v1/workspaces/{self._ws(ws_id)}/{kind}/{view}", query)
        return self.get(f"/api/v1/admin/{kind}/{view}", query)

    def usage_summary(
        self, frm: Day | None = None, to: Day | None = None, ws_id: WsRef | None = None
    ) -> UsageSummary:
        """Requests and tokens in the window, the previous window, and key/user
        adoption. Dates are ``date`` objects or ``"YYYY-MM-DD"``; the default
        window is the last 30 days. ``ws_id`` scopes it to a workspace."""
        return cast(UsageSummary, self._report("usage", "summary", frm, to, ws_id))

    def usage_trend(
        self,
        frm: Day | None = None,
        to: Day | None = None,
        interval: str = "daily",
        ws_id: WsRef | None = None,
    ) -> UsageTrend:
        """``{"interval", "points": [{"at", "requests", "tokens"}]}``."""
        return cast(
            UsageTrend,
            self._report(
                "usage",
                "trend",
                frm,
                to,
                ws_id,
                interval=_one_of("interval", interval, INTERVALS),
            ),
        )

    def usage_rankings(
        self,
        frm: Day | None = None,
        to: Day | None = None,
        by: str = "key",
        limit: int = 5,
        *,
        end: str | None = None,
        order_by: str | None = None,
        interval: str | None = None,
        ws_id: WsRef | None = None,
    ) -> Rankings:
        """Top (or ``end="bottom"``) keys, users, workspaces or models by usage:
        ``{"items": [...], "meta": {...}}``. ``order_by``: tokens | requests."""
        return cast(
            Rankings,
            self._report(
                "usage",
                "rankings",
                frm,
                to,
                ws_id,
                **_rank_query(by, limit, end, order_by, interval, USAGE_ORDER),
            ),
        )

    def usage_breakdown(
        self,
        by: str,
        item_id: str,
        frm: Day | None = None,
        to: Day | None = None,
        ws_id: WsRef | None = None,
    ) -> Breakdown:
        """One ranked item broken down: a key, user or workspace by model, a
        model by who used it. Read the rows with ``breakdown_items()``.
        Rankings still list deleted keys (``deleted: true``); their breakdown
        is a 404."""
        return cast(
            Breakdown,
            self._report(
                "usage", "breakdown", frm, to, ws_id, by=_one_of("by", by, RANK_BY), id=item_id
            ),
        )

    def cost_summary(
        self, frm: Day | None = None, to: Day | None = None, ws_id: WsRef | None = None
    ) -> CostSummary:
        """Spend (``totals.chargebackSpend``), volume and unit costs in the window."""
        return cast(CostSummary, self._report("cost", "summary", frm, to, ws_id))

    def cost_trend(
        self,
        frm: Day | None = None,
        to: Day | None = None,
        interval: str = "daily",
        ws_id: WsRef | None = None,
    ) -> CostTrend:
        return cast(
            CostTrend,
            self._report(
                "cost",
                "trend",
                frm,
                to,
                ws_id,
                interval=_one_of("interval", interval, INTERVALS),
            ),
        )

    def cost_rankings(
        self,
        frm: Day | None = None,
        to: Day | None = None,
        by: str = "key",
        limit: int = 5,
        *,
        end: str | None = None,
        order_by: str | None = None,
        interval: str | None = None,
        ws_id: WsRef | None = None,
    ) -> Rankings:
        """Top spenders by key, user, workspace or model. ``order_by``:
        providerSpend | chargebackSpend | per1kTokens | perRequest."""
        return cast(
            Rankings,
            self._report(
                "cost",
                "rankings",
                frm,
                to,
                ws_id,
                **_rank_query(by, limit, end, order_by, interval, COST_ORDER),
            ),
        )

    def cost_breakdown(
        self,
        by: str,
        item_id: str,
        frm: Day | None = None,
        to: Day | None = None,
        ws_id: WsRef | None = None,
    ) -> Breakdown:
        return cast(
            Breakdown,
            self._report(
                "cost", "breakdown", frm, to, ws_id, by=_one_of("by", by, RANK_BY), id=item_id
            ),
        )

    def analytics(
        self,
        frm: Day | None = None,
        to: Day | None = None,
        limit: int = 10,
        ws_id: WsRef | None = None,
    ) -> Analytics:
        """Guardrail analytics: violations by detector, key, user and workspace,
        severity, trend and scanner latency."""
        if ws_id:
            return cast(
                Analytics,
                self.get(
                    f"/api/v1/workspaces/{self._ws(ws_id)}/analytics",
                    {**_window(frm, to), "limit": int(limit)},
                ),
            )
        return cast(
            Analytics,
            self.get("/api/v1/admin/analytics", {**_window(frm, to), "limit": int(limit)}),
        )

    # -- traffic and ICAP logs --------------------------------------------------------------
    def _logs_base(self, kind: str, ws_id: WsRef | None) -> str:
        if ws_id:
            return f"/api/v1/workspaces/{self._ws(ws_id)}/{kind}"
        return f"/api/v1/admin/{kind}"

    def traffic_logs_page(
        self,
        cursor: str | None = None,
        *,
        range: str = "24h",
        start: When | None = None,
        end: When | None = None,
        filters: Mapping[str, Any] | None = None,
        limit: int = LOG_PAGE,
        ws_id: WsRef | None = None,
    ) -> TrafficLogPage:
        """One page: ``{"items", "nextCursor", "hasNext", "total"}`` (``total``
        on the first page only). Pass the previous ``nextCursor`` to go on."""
        q = _log_window(range, start, end)
        q.update(_log_filters(filters, TRAFFIC_FILTERS))
        return cast(
            TrafficLogPage,
            self.get(self._logs_base("traffic-logs", ws_id), _cursor_query(q, cursor, limit)),
        )

    def traffic_logs(
        self,
        *,
        range: str = "24h",
        start: When | None = None,
        end: When | None = None,
        filters: Mapping[str, Any] | None = None,
        max_items: int | None = None,
        page_size: int = LOG_PAGE,
        ws_id: WsRef | None = None,
    ) -> Iterator[TrafficLogRow]:
        """Every matching traffic log row, newest first, following ``nextCursor``.

        ``range``: 24h | 7d | month | all, or pass ``start``/``end``
        (``datetime`` or epoch milliseconds) for a custom window. ``filters``
        maps a field (verdict, user, workspace, virtual_key, model,
        traffic_type, request_path) to a value, a list of values (``is``), or
        ``{"operator": ..., "value": [...]}``. ``virtual_key`` takes the key's
        NAME. Rows are summaries; the full record (tokens, cost, prompt,
        detector) is ``traffic_log(uuid)``."""
        rows = _follow(
            lambda cursor: self.traffic_logs_page(
                cursor,
                range=range,
                start=start,
                end=end,
                filters=filters,
                limit=page_size,
                ws_id=ws_id,
            ),
            max_items,
        )
        return cast("Iterator[TrafficLogRow]", rows)

    def wait_for_traffic(
        self,
        since: When,
        *,
        filters: Mapping[str, Any] | None = None,
        count: int = 1,
        timeout: float = 60,
        interval: float = 2,
        ws_id: WsRef | None = None,
    ) -> list[TrafficLogRow]:
        """Poll until ``count`` traffic log rows matching ``filters`` exist from
        ``since`` (a ``datetime`` or epoch ms, taken BEFORE sending the request)
        on; rows land a few seconds after the request. Returns them, newest
        first; raises ``TimeoutError`` after ``timeout`` seconds."""
        start = _ms(since) - 2000  # tolerate a little clock skew with the appliance
        deadline = time.monotonic() + timeout
        while True:
            end = int(time.time() * 1000) + 60_000
            rows = list(self.traffic_logs(start=start, end=end, filters=filters, ws_id=ws_id))
            if len(rows) >= count:
                return rows
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"{len(rows)} of {count} traffic log rows after {timeout:g}s"
                    f" (filters: {filters})"
                )
            time.sleep(interval)

    def traffic_log(self, uuid: str, ws_id: WsRef | None = None) -> TrafficLog:
        """The full record: model, verdict, action, detector, guardrail, policy,
        prompt, cost, latency, http status, request id."""
        data = self.get(f"{self._logs_base('traffic-logs', ws_id)}/{_q(uuid)}")
        return cast(TrafficLog, dict(data) if isinstance(data, dict) else {})

    def blocked_requests(
        self,
        *,
        since: When | None = None,
        until: When | None = None,
        range: str = "24h",
        max_items: int | None = None,
        ws_id: WsRef | None = None,
    ) -> list[BlockedRequest]:
        """Requests the gateway blocked, newest first, each with what was sent,
        which detectors fired and why, and the virtual key that sent it (id,
        status, owner name and email). A traffic log names its key only by
        ``keyAlias`` and prefix, so the key is looked up in the same scope.

        ``since``/``until`` (``datetime`` or epoch ms; ``until`` defaults to
        now) give a custom window, for a poller's last-pull time; otherwise
        ``range``. One ``traffic_log`` call per row: bound it with ``max_items``."""
        if since is not None and until is None:
            until = int(time.time() * 1000)
        rows = list(
            self.traffic_logs(
                range=range,
                start=since,
                end=until,
                filters={"verdict": "Block"},
                max_items=max_items,
                ws_id=ws_id,
            )
        )
        if not rows:
            return []
        by_name: dict[str, list[VirtualKey]] = {}
        for k in self.virtual_keys(ws_id):
            by_name.setdefault(str(k.get("keyName")), []).append(k)
        return [self._blocked(self.traffic_log(r["uuid"], ws_id), by_name) for r in rows]

    @staticmethod
    def _blocked(log: TrafficLog, by_name: Mapping[str, list[VirtualKey]]) -> BlockedRequest:
        alias, prefix = str(log.get("keyAlias") or ""), str(log.get("keyPrefix") or "")
        keys = by_name.get(alias, [])
        if len(keys) > 1:  # same name twice: the previews share the secret's tail
            keys = [k for k in keys if str(k.get("keyPreview") or "") == prefix] or keys
        key = keys[0] if len(keys) == 1 else None
        # A key's `owner` is assigned by the gateway and is often null (a key
        # created outside "the owner acting in their own workspace" never gets
        # one), whereas `createdBy` is always the account that made the key. Fall
        # back to it so ownerName/ownerEmail name a real person instead of null.
        key_d = key or {}
        owner = key_d.get("owner") or key_d.get("createdBy") or {}
        found: list[BlockedDetector] = []
        for side, hits in (log.get("violation") or {}).items():
            for h in hits or []:
                found.append(
                    {
                        "name": str(h.get("detectorName") or h.get("detectorId") or ""),
                        "type": str(h.get("type") or ""),
                        "details": str(h.get("details") or ""),
                        "side": str(side),
                        "id": str(h.get("detectorId") or ""),
                    }
                )
        ts = int(log.get("timeStamp") or 0)
        when = dt.datetime.fromtimestamp(ts / 1000, dt.timezone.utc)
        return {
            "uuid": str(log.get("uuid") or ""),
            "time": when.isoformat().replace("+00:00", "Z"),
            "timeStamp": ts,
            "workspace": str(log.get("workspace") or ""),
            "user": str(log.get("user") or ""),
            "model": str(log.get("model") or ""),
            "requestPath": str(log.get("requestPath") or ""),
            "action": str(log.get("action") or ""),
            "prompt": str((log.get("prompt") or {}).get("original") or ""),
            "response": str((log.get("response") or {}).get("original") or ""),
            "detectors": found,
            "reason": found[0]["details"] if found else "",
            "keyName": alias,
            "keyPrefix": prefix,
            "keyId": str(key["id"]) if key else None,
            "keyStatus": str(key.get("status")) if key else None,
            "ownerName": owner.get("fullName"),
            "ownerEmail": owner.get("email"),
        }

    def traffic_log_filter_options(
        self,
        *,
        range: str = "24h",
        start: When | None = None,
        end: When | None = None,
        ws_id: WsRef | None = None,
    ) -> TrafficFilterOptions:
        """The values each filter can take in the window (models, users, keys, ...)."""
        return cast(
            TrafficFilterOptions,
            self.get(
                f"{self._logs_base('traffic-logs', ws_id)}/filter-options",
                _log_window(range, start, end),
            ),
        )

    def icap_logs_page(
        self,
        offset: int = 0,
        *,
        range: str = "24h",
        start: When | None = None,
        end: When | None = None,
        filters: Mapping[str, Any] | None = None,
        limit: int = LOG_PAGE,
        ws_id: WsRef | None = None,
    ) -> IcapLogPage:
        """One page of ICAP logs (FortiGate-inspected traffic; offset paging).
        404 when the appliance has ICAP turned off."""
        q = _log_window(range, start, end)
        q.update(_log_filters(filters, ICAP_FILTERS))
        q.update({"offset": int(offset), "limit": int(limit)})
        return cast(IcapLogPage, self.get(self._logs_base("icap-logs", ws_id), q))

    def icap_logs(
        self,
        *,
        range: str = "24h",
        start: When | None = None,
        end: When | None = None,
        filters: Mapping[str, Any] | None = None,
        max_items: int | None = None,
        page_size: int = LOG_PAGE,
        ws_id: WsRef | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Every matching ICAP log row. ``filters`` fields: verdict, direction,
        user, application, fortigate, shadow_ai, inspection."""
        offset = 0
        seen = 0
        while True:
            page = self.icap_logs_page(
                offset,
                range=range,
                start=start,
                end=end,
                filters=filters,
                limit=page_size,
                ws_id=ws_id,
            )
            rows = items(page)
            for row in rows:
                yield row
                seen += 1
                if max_items is not None and seen >= max_items:
                    return
            offset += len(rows)
            if not rows or not page.get("hasNext", len(rows) == page_size):
                return

    def icap_log(self, uuid: str, ws_id: WsRef | None = None) -> dict[str, Any]:
        """One ICAP log record. Not verified live (ICAP was off on the test
        appliance), so it is untyped."""
        data = self.get(f"{self._logs_base('icap-logs', ws_id)}/{_q(uuid)}")
        return dict(data) if isinstance(data, dict) else {}

    def icap_log_filter_options(
        self,
        *,
        range: str = "24h",
        start: When | None = None,
        end: When | None = None,
        ws_id: WsRef | None = None,
    ) -> dict[str, Any]:
        return cast(
            "dict[str, Any]",
            self.get(
                f"{self._logs_base('icap-logs', ws_id)}/filter-options",
                _log_window(range, start, end),
            ),
        )

    # -- gateway (data plane) ----------------------------------------------------------------
    def _gateway(
        self, method: str, path: str, api_key: str, body: JSON = None, timeout: float | None = None
    ) -> tuple[int, str]:
        return self._raw(
            method,
            self.gateway_url + path,
            body,
            {"Authorization": f"Bearer {api_key}"},
            timeout=timeout,
            retry_server=True,  # inference and model lists: a repeat changes nothing
        )

    def check_key(self, api_key: str) -> KeyCheck:
        """Is a virtual key secret accepted by the gateway? Returns ``valid`` and
        ``model_count``; only an unexpected status raises."""
        path = "/ai/openai/v1/models"
        st, txt = self._gateway("GET", path, api_key)
        if st == 200:
            return cast(
                KeyCheck,
                {"valid": True, "model_count": len(items(json.loads(txt))), "http_status": st},
            )
        if st in (401, 403):
            return cast(KeyCheck, {"valid": False, "model_count": 0, "http_status": st})
        raise error_for("GET", path, st, txt)

    def available_models(self, api_key: str) -> list[str]:
        """The model names a virtual key may call (what ``chat_completion``
        takes as ``model``). A model missing here fails with 404 "model not
        available to this API key"."""
        path = "/ai/openai/v1/models"
        st, txt = self._gateway("GET", path, api_key)
        if st != 200:
            raise error_for("GET", path, st, txt)
        return [str(m.get("id")) for m in items(json.loads(txt)) if m.get("id")]

    def can_use_model(self, api_key: str, model: str) -> bool:
        return model in self.available_models(api_key)

    def chat_completion(
        self,
        api_key: str,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
        timeout: float = 120,
        **extra: Any,
    ) -> ChatCompletion:
        """One OpenAI-compatible chat completion through the gateway; the key's
        policies apply. A guardrail block is HTTP 200 with ``finish_reason``
        ``content_filter`` (see ``blocked``), not an exception."""
        if not messages:
            raise ValueError("messages must be a non-empty list")
        body: dict[str, Any] = {"model": model, "messages": messages, "stream": False, **extra}
        if max_tokens:
            body["max_tokens"] = int(max_tokens)
        if temperature is not None:
            body["temperature"] = float(temperature)
        path = "/ai/openai/v1/chat/completions"
        st, txt = self._gateway("POST", path, api_key, body, timeout=max(self.timeout, timeout))
        if st != 200:
            raise error_for("POST", path, st, txt)
        return cast(ChatCompletion, json.loads(txt))

    def chat_completion_stream(
        self,
        api_key: str,
        model: str,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
        timeout: float = 120,
        **extra: Any,
    ) -> Iterator[dict[str, Any]]:
        """A streamed chat completion: yields each ``chat.completion.chunk`` as
        it arrives. A guardrail block arrives as chunks too (the block message,
        then ``finish_reason: content_filter``), including one raised by
        ``in_stream`` response scanning mid-answer. ``collect_stream`` joins
        the chunks into one completion that ``blocked`` understands.

        Runs on its own connection. A 500/502/503/504 answered before any chunk
        is retried up to ``server_retries`` times; once chunks flow it is never
        resent."""
        if not messages:
            raise ValueError("messages must be a non-empty list")
        body: dict[str, Any] = {"model": model, "messages": messages, "stream": True, **extra}
        if max_tokens:
            body["max_tokens"] = int(max_tokens)
        if temperature is not None:
            body["temperature"] = float(temperature)
        path = "/ai/openai/v1/chat/completions"
        u = urllib.parse.urlsplit(self.gateway_url)
        t = max(self.timeout, timeout)

        def connect() -> http.client.HTTPConnection:
            if u.scheme == "https":
                return http.client.HTTPSConnection(
                    u.hostname or "", u.port or 443, context=self._ctx, timeout=t
                )
            return http.client.HTTPConnection(u.hostname or "", u.port or 80, timeout=t)

        conn = connect()
        try:
            tries = 0
            while True:
                t0 = time.monotonic()
                conn.request(
                    "POST",
                    path,
                    body=json.dumps(body).encode(),
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                        "Accept": "text/event-stream",
                    },
                )
                resp = conn.getresponse()
                ms = (time.monotonic() - t0) * 1000
                if resp.status in _TRANSIENT and tries < self.server_retries:
                    log.warning(
                        "POST %s: HTTP %d in %.0f ms (stream): %s",
                        path,
                        resp.status,
                        ms,
                        _snip(resp.read().decode(errors="replace")),
                    )
                    conn.close()
                    wait = 2.0**tries
                    tries += 1
                    log.warning(
                        "POST %s: HTTP %d; retry %d/%d in %ds",
                        path,
                        resp.status,
                        tries,
                        self.server_retries,
                        wait,
                    )
                    time.sleep(wait)
                    conn = connect()
                    continue
                break
            if resp.status != 200:
                err_body = resp.read().decode(errors="replace")
                log.warning(
                    "POST %s -> HTTP %d in %.0f ms (stream): %s",
                    path,
                    resp.status,
                    ms,
                    _snip(err_body),
                )
                raise error_for("POST", path, resp.status, err_body)
            log.debug("POST %s -> HTTP 200 in %.0f ms to first byte (stream)", path, ms)
            if "event-stream" not in (resp.getheader("Content-Type") or ""):
                yield json.loads(resp.read() or b"{}")  # answered without streaming
                return
            for raw in resp:
                line = raw.decode(errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    return
                if data:
                    yield json.loads(data)
        finally:
            conn.close()


def _default_ws_id(fn: Any) -> Any:
    """Wrap a method taking ``ws_id`` so that leaving it out uses the client's
    ``default_workspace()`` (a workspace login's own workspace)."""
    sig = inspect.signature(fn)

    @functools.wraps(fn)
    def wrapper(self: FortiAIGate, *args: Any, **kwargs: Any) -> Any:
        bound = sig.bind(self, *args, **kwargs)
        if bound.arguments.get("ws_id") is None:
            ws = self.default_workspace()
            if ws:
                bound.arguments["ws_id"] = ws
        return fn(*bound.args, **bound.kwargs)

    return wrapper


for _name, _fn in list(vars(FortiAIGate).items()):
    if inspect.isfunction(_fn) and "ws_id" in inspect.signature(_fn).parameters:
        setattr(FortiAIGate, _name, _default_ws_id(_fn))


Day = dt.date | str
When = dt.datetime | int


def _day(d: Day) -> str:
    return d.isoformat()[:10] if isinstance(d, dt.date) else str(d)


def _window(frm: Day | None, to: Day | None) -> dict[str, str]:
    """``from``/``to`` as YYYY-MM-DD; the default is the 30 days up to today."""
    end = to if to is not None else dt.date.today()
    if frm is None:
        base = end if isinstance(end, dt.date) else dt.date.fromisoformat(str(end)[:10])
        frm = base - dt.timedelta(days=29)
    return {"from": _day(frm), "to": _day(end)}


def _one_of(name: str, value: str, allowed: Iterable[str]) -> str:
    allowed = tuple(allowed)
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(allowed)}; got {value!r}")
    return value


def _rank_query(
    by: str,
    limit: int,
    end: str | None,
    order_by: str | None,
    interval: str | None,
    orders: Iterable[str],
) -> dict[str, Any]:
    q: dict[str, Any] = {"by": _one_of("by", by, RANK_BY), "limit": int(limit)}
    if end is not None:
        q["end"] = _one_of("end", end, RANK_END)
    if order_by is not None:
        q["orderBy"] = _one_of("order_by", order_by, orders)
    if interval is not None:
        q["interval"] = _one_of("interval", interval, INTERVALS)
    return q


def _cursor_query(q: dict[str, Any], cursor: str | None, limit: int) -> dict[str, Any]:
    q.update({"limit": int(limit), "direction": "next"})
    if cursor:
        q["cursor"] = cursor
    else:
        q["includeTotal"] = "true"
    return q


def _follow(page: Any, max_items: int | None) -> Iterator[dict[str, Any]]:
    """Rows from ``page(cursor)`` calls, following ``nextCursor``."""
    cursor: str | None = None
    seen = 0
    while True:
        data = page(cursor)
        for row in items(data):
            yield row
            seen += 1
            if max_items is not None and seen >= max_items:
                return
        cursor = data.get("nextCursor") if isinstance(data, dict) else None
        if not cursor or not data.get("hasNext", True):
            return


_SINGULAR = {
    "detectors": "detector",
    "guardrails": "guardrail",
    "policies": "policy",
    "virtual-keys": "virtual key",
}


def _kind(kind: str) -> str:
    return _one_of("kind", kind, ("detectors", "guardrails", "policies"))


def _provider_access(provider_ids: Iterable[str]) -> list[dict[str, Any]]:
    return [{"providerId": p, "allKeys": True, "allModels": True} for p in provider_ids]


def _differs(want: Any, have: Any) -> bool:
    """Does the stored record ``have`` differ from ``want`` in any field
    ``want`` sets? Fields the appliance adds are ignored, ``None`` in ``want``
    means "not set", and lists of plain ids compare as sets."""
    if want is None:
        return False
    if isinstance(want, Mapping):
        if not isinstance(have, Mapping):
            return True
        return any(_differs(v, have.get(k)) for k, v in want.items())
    if isinstance(want, (list, tuple)):
        if not isinstance(have, (list, tuple)) or len(want) != len(have):
            return True
        if all(isinstance(x, str) for x in want) and all(isinstance(x, str) for x in have):
            return sorted(want) != sorted(have)
        return any(_differs(w, h) for w, h in zip(want, have, strict=True))
    return bool(want != have)


def _retry_after(headers: Any) -> float | None:
    """A ``Retry-After`` header as seconds (it may be a delay or an HTTP date)."""
    value = headers.get("Retry-After") if headers is not None else None
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, (when - dt.datetime.now(dt.timezone.utc)).total_seconds())


def _ms(t: When) -> int:
    if isinstance(t, dt.datetime):
        if t.tzinfo is None:
            t = t.replace(tzinfo=dt.timezone.utc)
        return int(t.timestamp() * 1000)
    return int(t)


def _log_window(range: str, start: When | None, end: When | None) -> dict[str, Any]:
    if start is not None or end is not None:
        if start is None or end is None:
            raise ValueError("a custom window needs both start and end")
        return {"range": "custom", "startTime": _ms(start), "endTime": _ms(end)}
    return {"range": _one_of("range", range, LOG_RANGES)}


def _log_filters(filters: Mapping[str, Any] | None, fields: Mapping[str, str]) -> dict[str, str]:
    """``{"model": "gpt", "verdict": ["Block"]}`` -> the API's
    ``<field>Filters`` JSON. Unknown fields and operators raise: the API
    would silently ignore them and return every row."""
    out: dict[str, str] = {}
    for field, spec in (filters or {}).items():
        if field not in fields:
            raise ValueError(f"unknown filter {field!r}; one of {', '.join(fields)}")
        if isinstance(spec, Mapping):
            op = _one_of("operator", str(spec.get("operator", "is")), FILTER_OPERATORS)
            value = spec.get("value")
        else:
            op, value = "is", spec
        values = [str(v) for v in (value if isinstance(value, (list, tuple, set)) else [value])]
        values = [v for v in values if v not in ("", "None")]
        if values:
            out[fields[field]] = json.dumps({"operator": op, "value": values})
    return out


def _policy_body(
    name: str,
    input_ids: list[str],
    output_ids: list[str],
    provider_ids: list[str] | None,
    description: str,
    response_scan_mode: str,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "name": name,
        "description": description or name,
        "inputGuardrailIds": input_ids,
        "outputGuardrailIds": output_ids,
        "responseScanMode": response_scan_mode,
    }
    if provider_ids is not None:
        body["providerAccess"] = [{"providerId": p, "allModels": True} for p in provider_ids]
    return body


def _ssl_context(verify: bool | str) -> ssl.SSLContext:
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _q(segment: str) -> str:
    return urllib.parse.quote(str(segment), safe="")


def collect_stream(chunks: Iterable[Mapping[str, Any]]) -> ChatCompletion:
    """Join ``chat_completion_stream`` chunks into one ``chat.completion``:
    each choice's ``message.content`` is its deltas joined, ``finish_reason``
    the last one given. A non-streamed completion passes through unchanged."""
    out: dict[str, Any] = {"object": "chat.completion", "choices": []}
    choices: dict[int, dict[str, Any]] = {}
    for chunk in chunks:
        if any("message" in c for c in chunk.get("choices") or []):
            return cast(ChatCompletion, dict(chunk))
        for key in ("id", "model", "created", "usage"):
            if chunk.get(key) is not None:
                out[key] = chunk[key]
        for c in chunk.get("choices") or []:
            slot = choices.setdefault(
                int(c.get("index", 0)),
                {
                    "index": int(c.get("index", 0)),
                    "message": {"role": "assistant", "content": ""},
                    "finish_reason": None,
                },
            )
            delta = c.get("delta") or {}
            if delta.get("role"):
                slot["message"]["role"] = delta["role"]
            if delta.get("content"):
                slot["message"]["content"] += delta["content"]
            if c.get("finish_reason"):
                slot["finish_reason"] = c["finish_reason"]
    out["choices"] = [choices[i] for i in sorted(choices)]
    return cast(ChatCompletion, out)


def blocked(completion: JSON) -> bool:
    """Did a guardrail block this chat completion?"""
    choices = completion.get("choices") if isinstance(completion, dict) else None
    if not isinstance(choices, list):
        return False
    return any(c.get("finish_reason") == "content_filter" for c in choices if isinstance(c, dict))


# Fields a virtual-key PUT accepts; every other field of the GET is read-only.
KEY_WRITABLE = (
    "keyName",
    "expiresAt",
    "tpm",
    "rpm",
    "policyIds",
    "providerAccess",
    "modelGroups",
    "budgetWindows",
)


def org_policy_ids(record: Mapping[str, Any]) -> list[str]:
    """The policies an organization forces onto a key (``assignedByOrg``)."""
    return [
        str(p["id"])
        for p in record.get("policyIds") or []
        if isinstance(p, dict) and p.get("assignedByOrg")
    ]


def key_update_body(record: Mapping[str, Any]) -> dict[str, Any]:
    """A virtual-key record (as read) reduced to what an update may send. A
    read returns ``policyIds`` as ``{"id", "assignedByOrg"}`` objects; the
    update takes plain id strings."""
    body = {k: record[k] for k in KEY_WRITABLE if k in record}
    if "policyIds" in body:
        body["policyIds"] = [
            str(p["id"]) if isinstance(p, dict) else str(p) for p in body["policyIds"] or []
        ]
    return body


# -- body builders ------------------------------------------------------------------------
def guardrail_body(
    name: str,
    detector_ids: list[str],
    description: str = "",
    *,
    deny_suspicious_characters: bool = False,
) -> dict[str, Any]:
    if not detector_ids:
        raise ValueError("a guardrail needs at least one detector")
    return {
        "name": name,
        "description": description or name,
        "detectorIds": list(detector_ids),
        "denySuspiciousCharacters": deny_suspicious_characters,
    }


_DISPOSITION_RANK = {"log": 1, "alert": 2, "redact": 3, "block": 4}


def _strongest(dispositions: Iterable[str | None]) -> str | None:
    """The disposition that wins: block > redact > alert > log."""
    best: str | None = None
    for d in dispositions:
        if d and _DISPOSITION_RANK.get(d, 0) > _DISPOSITION_RANK.get(best or "", 0):
            best = d
    return best


def _match_regex_rules(text: str, rules: Iterable[Mapping[str, Any]]) -> DetectorTest:
    """Match a regex detector's flat ``rules`` against ``text`` locally, the
    way the console's Playground does when the appliance cannot test an
    unsaved body. Python's ``re`` stands in for the appliance's engine."""
    spans: list[Span] = []
    hits: list[str] = []
    for rule in rules:
        pattern = str(rule.get("pattern") or "")
        found = [m for m in re.finditer(pattern, text) if m.end() > m.start()] if pattern else []
        if found:
            hits.append(str(rule.get("disposition") or "block"))
            spans.extend({"start": m.start(), "end": m.end()} for m in found)
    final = _strongest(hits)
    return {
        "matched": bool(hits),
        "finalDisposition": final,
        "score": 1.0 if hits else 0,
        "details": f"Matched {len(hits)} pattern(s) ({final})" if hits else "",
        "spans": sorted(spans, key=lambda sp: sp["start"]),
        "latencyMs": 0,
        "scannedChars": len(text),
        "truncated": False,
        "checkedLocally": True,
    }


def regex_detector_body(
    name: str, rules: Iterable[tuple[str, str, str]], description: str = ""
) -> dict[str, Any]:
    """rules: ``[(rule_name, pattern, disposition)]``. Fills BOTH ``regexRules``
    (the editor's grouping) and the flat ``rules`` list the engine matches on."""
    regex_rules: list[dict[str, Any]] = [
        {
            "id": f"r{i}",
            "name": rn,
            "enabled": True,
            "description": rn,
            "conditions": [{"id": f"c{i}", "pattern": pat, "disposition": disp}],
        }
        for i, (rn, pat, disp) in enumerate(rules, 1)
    ]
    if not regex_rules:
        raise ValueError("a regex detector with no rules matches nothing")
    return {
        "name": name,
        "description": description or name,
        "inputGuards": ["Regex patterns"],
        "outputGuards": ["Regex patterns"],
        "sensitivity": None,
        "detectorType": "regex",
        "managedEngine": None,
        "action": None,
        "aiRules": None,
        "regexRules": regex_rules,
        "rules": [c for r in regex_rules for c in r["conditions"]],
    }


def dlp_detector_body(
    name: str,
    categories: Iterable[str],
    disposition: str = "block",
    threshold: float = 0.7,
    description: str = "",
) -> dict[str, Any]:
    """categories: DLP label names as ``dlp_labels()`` spells them."""
    cats = list(categories)
    return {
        "name": name,
        "description": description or name,
        "inputGuards": cats,
        "outputGuards": cats,
        "sensitivity": None,
        "detectorType": "managed",
        "managedEngine": "dlp",
        "action": None,
        "regexRules": None,
        "aiRules": None,
        "rules": [
            {"id": f"d{i}", "category": c, "disposition": disposition, "threshold": threshold}
            for i, c in enumerate(cats)
        ],
    }


def ai_detector_body(
    name: str,
    rules: Iterable[tuple[Any, ...]],
    action: str = "block",
    description: str = "",
) -> dict[str, Any]:
    """A Natural Language detector: the engine judges text against plain-language
    descriptions. rules: ``[(rule_name, violate_if)]`` or
    ``[(rule_name, violate_if, exempt_if)]``, where each is a string or a list of
    strings. Like a regex detector it fills BOTH ``aiRules`` (the editor's
    grouping) and the flat ``rules`` list the engine matches on."""
    ai_rules: list[dict[str, Any]] = []
    for i, rule in enumerate(rules, 1):
        rule_name, violate = rule[0], rule[1]
        exempt = rule[2] if len(rule) > 2 else []
        violate_if = [violate] if isinstance(violate, str) else list(violate)
        exempt_if = [exempt] if isinstance(exempt, str) else list(exempt)
        if not violate_if:
            raise ValueError(f"rule {rule_name!r} needs at least one violate_if description")
        ai_rules.append(
            {
                "id": f"r{i}",
                "name": rule_name,
                "enabled": True,
                "description": rule_name,
                "violateIf": violate_if,
                "exemptIf": exempt_if,
                "conditions": [
                    {"id": f"c{i}-{j}", "description": text} for j, text in enumerate(violate_if, 1)
                ],
            }
        )
    if not ai_rules:
        raise ValueError("a natural-language detector with no rules matches nothing")
    return {
        "name": name,
        "description": description or name,
        "inputGuards": ["AI descriptions"],
        "outputGuards": ["AI descriptions"],
        "sensitivity": None,
        "detectorType": "ai",
        "managedEngine": None,
        "action": action,
        "regexRules": None,
        "aiRules": ai_rules,
        "rules": [c for r in ai_rules for c in r["conditions"]],
    }


def approve_new(admin: FortiAIGate, ws_id: WsRef, kind: str, obj: Mapping[str, Any]) -> JSON:
    """Walk a workspace object draft -> pending -> active, or approve an
    active one's pending change. Losing the race to another approver (it is no
    longer pending) is not an error."""
    oid = str(obj.get("uuid") or obj["id"])
    status = obj.get("approvalStatus") or obj.get("status")
    if status == "draft":
        admin.submit(ws_id, kind, oid)
        status = "pending"
    if status == "pending" or (status == "active" and obj.get("hasPendingChange")):
        try:
            return admin.approve(kind, oid)
        except FaigError as e:
            if e.status != 409 or "pending submission" not in e.body:
                raise
    return obj
