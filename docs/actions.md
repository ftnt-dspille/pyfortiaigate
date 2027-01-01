# Actions

Every client method, the API call it makes, and what it returns. Click a method
for its full signature; click a type in **Returns** for every field it carries
(see [Response types](reference/types.md)). `{ws}` is a workspace id. List
methods return the records already unwrapped from `{"items": [...]}`.

**Names work everywhere.** A workspace, detector, guardrail, policy or virtual
key argument takes its id, its name, or its record. Detector, guardrail and
policy names are unique in a workspace (8.0.2 refuses a duplicate with 409), so
a name is looked up in the method's `ws_id` (org-wide without one). A detector
name may also be a built-in detector's name or slug (a custom detector sharing
one is refused as ambiguous). Key names are NOT unique:
two keys with one name raise `ValueError`; a key can also be given by its
`faig_...` secret. An unknown name raises `LookupError`.

## Session & raw calls

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`login(username, password)`](reference/client.md#pyfortiaigate.FortiAIGate.login) | `POST /api/v1/login` | None | Optional: the client logs in on its first call. Falls back to the legacy `/api/login`. |
| [`close()`](reference/client.md#pyfortiaigate.FortiAIGate.close) | `POST /api/v1/logout` | None | Also runs on leaving a `with` block. |
| [`me()`](reference/client.md#pyfortiaigate.FortiAIGate.me) | `GET /api/v1/user` | [Me](reference/types.md#me) | The logged-in user: `email`, `role`, `memberships`, ... |
| [`default_workspace()`](reference/client.md#pyfortiaigate.FortiAIGate.default_workspace) | `GET /api/v1/user`, `GET /api/v1/me/workspaces` (once) | str \| None | Where a call without `ws_id` goes: `workspace=` (or `FAIG_WORKSPACE`), else a workspace login's only workspace. None for an org admin: admin paths. |
| [`request(method, path, body, params)`](reference/client.md#pyfortiaigate.FortiAIGate.request) | any | JSON (untyped) | Raw management call with auth, CSRF and retries. |
| [`get(path, params)`](reference/client.md#pyfortiaigate.FortiAIGate.get) | `GET` | JSON (untyped) |  |
| [`post(path, body)`](reference/client.md#pyfortiaigate.FortiAIGate.post) | `POST` | JSON (untyped) | Sends `{}` when there is no body. |
| [`put(path, body)`](reference/client.md#pyfortiaigate.FortiAIGate.put) | `PUT` | JSON (untyped) |  |
| [`patch(path, body)`](reference/client.md#pyfortiaigate.FortiAIGate.patch) | `PATCH` | JSON (untyped) |  |
| [`delete(path)`](reference/client.md#pyfortiaigate.FortiAIGate.delete) | `DELETE` | JSON (untyped) |  |

### Gateway formats and MCP tools

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`anthropic_messages(key, model, messages)`](reference/client.md#pyfortiaigate.FortiAIGate.anthropic_messages) | `POST /ai/anthropic/v1/messages` | dict\[str, Any\] |  |
| [`responses(key, model, input)`](reference/client.md#pyfortiaigate.FortiAIGate.responses) | `POST /ai/openai/v1/responses` | dict\[str, Any\] |  |
| [`gemini_generate_content(key, model, contents)`](reference/client.md#pyfortiaigate.FortiAIGate.gemini_generate_content) | Gemini `generateContent` (Google models only) | dict\[str, Any\] |  |
| [`cohere_chat(key, model, messages)`](reference/client.md#pyfortiaigate.FortiAIGate.cohere_chat) | Cohere v2 chat (Cohere models only) | dict\[str, Any\] |  |
| [`mcp(endpoint_id, key)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp) | `list_tools` and `call_tool` on an MCP endpoint | McpSession | `8.0.3` |
| [`set_user_budget(user_id, amount)`](reference/client.md#pyfortiaigate.FortiAIGate.set_user_budget) | a user's own spending limit | Any |  |

```python
key = secret_from_response(
    faig.create_virtual_key(None, "agent", key_type="service", mcp_endpoint_ids=[endpoint_id])
)
mcp = faig.mcp(endpoint_id, key)
for tool in mcp.list_tools():  # names are prefixed with the server's
    print(tool["name"])
```

A guardrail policy only inspects the models it covers: pass `provider_ids` to
`create_policy`, or the request goes through unchecked.

### Log pull with an API key

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`log_access(source)`](reference/client.md#pyfortiaigate.FortiAIGate.log_access) | `GET /api/v1/log-access/logs` | Any | `8.0.3` |
| [`iter_log_access(source)`](reference/client.md#pyfortiaigate.FortiAIGate.iter_log_access) | every page of it | Iterator\[dict\[str, Any\]\] | `8.0.3` |

## Users & invitations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`users()`](reference/client.md#pyfortiaigate.FortiAIGate.users) | `GET /api/v1/admin/users` | list\[[User](reference/types.md#user)\] |  |
| [`user(user_id)`](reference/client.md#pyfortiaigate.FortiAIGate.user) | `GET /api/v1/admin/users/{id}` | [User](reference/types.md#user) |  |
| [`user_by_email(email)`](reference/client.md#pyfortiaigate.FortiAIGate.user_by_email) | `GET /api/v1/admin/users` | [User](reference/types.md#user) \| None | Case-insensitive match; `None` if absent. |
| [`invite(email, role, ws_id=, profile_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.invite) | `POST /api/v1/admin/user-invitations` | [Invitation](reference/types.md#invitation) | `8.0.3` for `profile_id`. Users exist only via invitation; no email is sent. A second invite while one is pending is refused (422). 8.0.3: `ws_id` + `profile_id` land the new account in that workspace at that permission profile, in the one call that can grant it. |
| [`invitations()`](reference/client.md#pyfortiaigate.FortiAIGate.invitations) | `GET /api/v1/admin/user-invitations` | list\[[Invitation](reference/types.md#invitation)\] | Pending invitations. |
| [`invitation_by_email(email)`](reference/client.md#pyfortiaigate.FortiAIGate.invitation_by_email) | `GET /api/v1/admin/user-invitations` | [Invitation](reference/types.md#invitation) \| None | Case-insensitive; `None` if there is none. |
| [`revoke_invitation(invitation_id)`](reference/client.md#pyfortiaigate.FortiAIGate.revoke_invitation) | `DELETE /api/v1/admin/user-invitations/{id}` | None | Needed before re-inviting an address with one pending. |
| [`accept_invite(invitation_id, email, password, display_name)`](reference/client.md#pyfortiaigate.FortiAIGate.accept_invite) | `POST /api/v1/invitations/{id}/accept` | [AcceptedInvite](reference/types.md#acceptedinvite) | Unauthenticated; sets the password. |
| [`delete_user(user_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_user) | `DELETE /api/v1/admin/users/{id}` | None |  |
| [`make_workspace_admin(user_id, ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.make_workspace_admin) | `GET` + `PUT /api/v1/admin/users/{id}` | [User](reference/types.md#user) | Keeps the user's other memberships. |

## Workspaces

Every method that takes a workspace (`ws_id`) accepts its **id**, its **name**
(names are unique), or its **record** from `workspaces()` / `workspace_by_name()`.
Names are resolved once and cached; an unknown name raises `LookupError`.


| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`resolve_workspace(ws)`](reference/client.md#pyfortiaigate.FortiAIGate.resolve_workspace) | `GET /api/v1/admin/workspaces` (or `/api/v1/me/workspaces`) | str | A workspace's id from its id, name or record; cached. |
| [`workspaces()`](reference/client.md#pyfortiaigate.FortiAIGate.workspaces) | `GET /api/v1/admin/workspaces` | list\[[Workspace](reference/types.md#workspace)\] | Every workspace (org admin). |
| [`my_workspaces()`](reference/client.md#pyfortiaigate.FortiAIGate.my_workspaces) | `GET /api/v1/me/workspaces` | list\[[MyWorkspace](reference/types.md#myworkspace)\] | Workspaces the caller belongs to. |
| [`workspace_by_name(name)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace_by_name) | `GET /api/v1/admin/workspaces` | [Workspace](reference/types.md#workspace) \| None |  |
| [`create_workspace(name, admin_ids, provider_ids, description)`](reference/client.md#pyfortiaigate.FortiAIGate.create_workspace) | `POST /api/v1/admin/workspaces` | [Workspace](reference/types.md#workspace) | Admins must be existing users. |
| [`delete_workspace(ws_id, delete_projects=)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_workspace) | `DELETE /api/v1/admin/workspaces/{ws}` | None | Org admin; the workspace-scoped path answers 405. 8.0.3 answers `Conflict` while projects remain — `delete_projects=True` clears them first. |
| [`workspace(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace) | `GET /api/v1/workspaces/{ws}` | [WorkspaceSettings](reference/types.md#workspacesettings) | Settings: `allowedModels`, `allowedPolicies`, budgets, member defaults. |
| [`workspace_members(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace_members) | `GET /api/v1/workspaces/{ws}/members` | [WorkspaceMembers](reference/types.md#workspacemembers) |  |
| [`workspace_budget(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace_budget) | `GET /api/v1/workspaces/{ws}/budget` | [WorkspaceBudget](reference/types.md#workspacebudget) |  |
| [`permission_profiles(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.permission_profiles) | `GET /api/v1/admin/workspaces/{ws}/permission-profiles` | list\[[PermissionProfile](reference/types.md#permissionprofile)\] | `8.0.3` 8.0.3, org admin: the workspace-scope profiles (`workspace-owner`, ...), each with its `grants`. |
| [`projects(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.projects) | `GET /api/v1/workspaces/{ws}/projects` | list\[[Project](reference/types.md#project)\] | The workspace's projects; keys may carry one. |
| [`delete_project(ws_id, project)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_project) | `DELETE /api/v1/workspaces/{ws}/projects/{id}` | None | By id, name or record. |
| [`workspace_analytics(ws_id, frm, to, limit)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace_analytics) | `GET /api/v1/workspaces/{ws}/analytics` | [Analytics](reference/types.md#analytics) | Same as `analytics(..., ws_id=)`. |

## Detectors

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`detectors(ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.detectors) | `GET /api/v1/workspaces/{ws}/detectors` or `GET /api/v1/admin/detectors` | list\[[Detector](reference/types.md#detector)\] | Custom detectors. |
| [`builtin_detectors(ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.builtin_detectors) | `GET /api/v1/workspaces/{ws}/built-in-detectors` or `GET /api/v1/admin/built-in-detectors` | list\[[BuiltinDetector](reference/types.md#builtindetector)\] | Identified by slug id. |
| [`detector_by_name(ws_id, name)`](reference/client.md#pyfortiaigate.FortiAIGate.detector_by_name) | `GET /api/v1/workspaces/{ws}/detectors` | [Detector](reference/types.md#detector) \| None |  |
| [`create_detector(ws_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_detector) | `POST /api/v1/workspaces/{ws}/detectors` | [Detector](reference/types.md#detector) | Build `body` with [`regex_detector_body`](reference/helpers.md#pyfortiaigate.regex_detector_body) / [`dlp_detector_body`](reference/helpers.md#pyfortiaigate.dlp_detector_body). |
| [`update_detector(ws_id, uuid, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_detector) | `PUT /api/v1/workspaces/{ws}/detectors/{uuid}` | [Detector](reference/types.md#detector) | An active detector changes at once. |
| [`delete_detector(uuid, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_detector) | `DELETE /api/v1/workspaces/{ws}/detectors/{uuid}` or `DELETE /api/v1/admin/detectors/{uuid}` | None |  |
| [`playground(text, body, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.playground) | `POST /api/v1/workspaces/{ws}/detectors/test` or `POST /api/v1/admin/detectors/test` (builds without it: a regex body is matched locally, `checkedLocally`) | [DetectorTest](reference/types.md#detectortest) | Scan text with an UNSAVED detector body (the console Playground). |
| [`test_detector(ws_id, uuid, text)`](reference/client.md#pyfortiaigate.FortiAIGate.test_detector) | `POST /api/v1/workspaces/{ws}/detectors/{uuid}/test` | [DetectorTest](reference/types.md#detectortest) | Scan with a SAVED detector: `matched`, `score`, `spans`. |
| [`resolve_detector(ref, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.resolve_detector) | `GET .../detectors` (+ built-ins, cached) | str | A detector's uuid from its uuid, name, slug or record. |
| [`ensure_detector(ws_id, body, approve=True)`](reference/client.md#pyfortiaigate.FortiAIGate.ensure_detector) | list, then `POST` or `PUT`, then approval | [Ensured](reference/helpers.md#pyfortiaigate.Ensured) | Create, update or leave alone, by `body["name"]`. Returns `Ensured`. |

## Guardrails

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`guardrails(ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.guardrails) | `GET /api/v1/workspaces/{ws}/guardrails` or `GET /api/v1/admin/guardrails` | list\[[Guardrail](reference/types.md#guardrail)\] |  |
| [`guardrail(gid, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.guardrail) | `GET /api/v1/workspaces/{ws}/guardrails/{id}` or `GET /api/v1/admin/guardrails/{id}` | [Guardrail](reference/types.md#guardrail) |  |
| [`guardrail_by_name(ws_id, name)`](reference/client.md#pyfortiaigate.FortiAIGate.guardrail_by_name) | as `guardrails` | [Guardrail](reference/types.md#guardrail) \| None | `ws_id=None` searches org guardrails. |
| [`create_guardrail(ws_id, name, detector_ids, description, deny_suspicious_characters=)`](reference/client.md#pyfortiaigate.FortiAIGate.create_guardrail) | `POST /api/v1/workspaces/{ws}/guardrails` | [Guardrail](reference/types.md#guardrail) | Needs at least one detector (ids or names). |
| [`update_guardrail(ws_id, gid, name, detector_ids, description, deny_suspicious_characters=)`](reference/client.md#pyfortiaigate.FortiAIGate.update_guardrail) | `PUT /api/v1/workspaces/{ws}/guardrails/{id}` | [Guardrail](reference/types.md#guardrail) |  |
| [`delete_guardrail(gid, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_guardrail) | `DELETE /api/v1/workspaces/{ws}/guardrails/{id}` or `DELETE /api/v1/admin/guardrails/{id}` | None |  |
| [`test_guardrail(text, detector_ids, guardrail_id=, deny_suspicious_characters=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.test_guardrail) | `POST /api/v1/workspaces/{ws}/guardrails/test` or `POST /api/v1/admin/guardrails/test` (builds without it: one `POST .../detectors/{uuid}/test` per custom detector; built-ins `untested`) | [GuardrailTest](reference/types.md#guardrailtest) | The guardrail tester: scans text without an LLM; `finalDisposition` plus a result per detector. |
| [`resolve_guardrail(ref, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.resolve_guardrail) | `GET .../guardrails` | str | A guardrail's id from its id, name or record. |
| [`ensure_guardrail(ws_id, name, detector_ids, description, deny_suspicious_characters=, approve=True)`](reference/client.md#pyfortiaigate.FortiAIGate.ensure_guardrail) | list, then `POST` or `PUT`, then approval | [Ensured](reference/helpers.md#pyfortiaigate.Ensured) | Returns `Ensured`. |

## Policies

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`policies(ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.policies) | `GET /api/v1/workspaces/{ws}/policies` or `GET /api/v1/admin/policies` | list\[[Policy](reference/types.md#policy)\] |  |
| [`policy(pid, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.policy) | `GET /api/v1/admin/policies/{id}` | [Policy](reference/types.md#policy) | `ws_id` scopes a name lookup. |
| [`policy_by_name(ws_id, name)`](reference/client.md#pyfortiaigate.FortiAIGate.policy_by_name) | as `policies` | [Policy](reference/types.md#policy) \| None |  |
| [`create_policy(ws_id, name, input_guardrail_ids, output_guardrail_ids, provider_ids=, description=, response_scan_mode=)`](reference/client.md#pyfortiaigate.FortiAIGate.create_policy) | `POST /api/v1/workspaces/{ws}/policies` | [Policy](reference/types.md#policy) | `provider_ids` grants all of those providers' models; some builds require at least one. |
| [`update_policy(ws_id, pid, name, input_guardrail_ids, output_guardrail_ids, provider_ids=, description=, response_scan_mode=)`](reference/client.md#pyfortiaigate.FortiAIGate.update_policy) | `PUT /api/v1/workspaces/{ws}/policies/{id}` | [Policy](reference/types.md#policy) | By an org admin, an edit to an active policy applies at once. |
| [`delete_policy(pid, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_policy) | `DELETE /api/v1/workspaces/{ws}/policies/{id}` or `DELETE /api/v1/admin/policies/{id}` | None |  |
| [`resolve_policy(ref, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.resolve_policy) | `GET .../policies` | str | A policy's id from its id, name or record. |
| [`ensure_policy(ws_id, name, input_guardrail_ids, output_guardrail_ids, provider_ids=, description=, response_scan_mode=, approve=True)`](reference/client.md#pyfortiaigate.FortiAIGate.ensure_policy) | list, then `POST` or `PUT`, then approval | [Ensured](reference/helpers.md#pyfortiaigate.Ensured) | Guardrails by id or name. Returns `Ensured`. |

## Approval workflow

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`submit(ws_id, kind, obj_id)`](reference/client.md#pyfortiaigate.FortiAIGate.submit) | `POST /api/v1/workspaces/{ws}/{kind}/{id}/submit` | [Detector](reference/types.md#detector) \| [Guardrail](reference/types.md#guardrail) \| [Policy](reference/types.md#policy) | `kind`: `detectors`, `guardrails`, `policies`. |
| [`withdraw(ws_id, kind, obj_id)`](reference/client.md#pyfortiaigate.FortiAIGate.withdraw) | `DELETE /api/v1/workspaces/{ws}/{kind}/{id}/pending` | None | Cancel a pending submission or change. |
| [`approve(kind, obj_id, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.approve) | `POST /api/v1/admin/{kind}/{id}/approve` | [Detector](reference/types.md#detector) \| [Guardrail](reference/types.md#guardrail) \| [Policy](reference/types.md#policy) | By name only with `ws_id` (a name can be pending in several workspaces). |
| [`reject(kind, obj_id, reason, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.reject) | `POST /api/v1/admin/{kind}/{id}/reject` | [Detector](reference/types.md#detector) \| [Guardrail](reference/types.md#guardrail) \| [Policy](reference/types.md#policy) | As `approve`. |
| [`review_queue()`](reference/client.md#pyfortiaigate.FortiAIGate.review_queue) | `GET /api/v1/admin/review-queue` | list\[[ReviewItem](reference/types.md#reviewitem)\] | Map an item's `type` with `QUEUE_KIND`. |

See also [`approve_new`](reference/helpers.md#pyfortiaigate.approve_new).

## Virtual keys

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`virtual_keys(ws_id=None, status=)`](reference/client.md#pyfortiaigate.FortiAIGate.virtual_keys) | `GET /api/v1/workspaces/{ws}/virtual-keys` or `GET /api/v1/admin/virtual-keys` | list\[[VirtualKey](reference/types.md#virtualkey)\] |  |
| [`virtual_key(key_id, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.virtual_key) | `GET /api/v1/workspaces/{ws}/virtual-keys/{id}` or `GET /api/v1/admin/virtual-keys/{id}` | [VirtualKey](reference/types.md#virtualkey) | Every key call takes `ws_id=` for the workspace path. |
| [`create_virtual_key(ws_id, name, policy_ids=, provider_ids=, expires_at=, tpm=, rpm=)`](reference/client.md#pyfortiaigate.FortiAIGate.create_virtual_key) | `POST /api/v1/workspaces/{ws}/virtual-keys` | [NewVirtualKey](reference/types.md#newvirtualkey) | `8.0.3` for `all_models`, `all_mcp`, `mcp_endpoint_ids`, `mcp_policy_ids`. The secret is returned once. |
| [`update_virtual_key(key_id, expires_at=, tpm=, rpm=, policy_ids=, provider_ids=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.update_virtual_key) | `GET` + `PUT .../virtual-keys/{id}` | [VirtualKey](reference/types.md#virtualkey) | Resends the record's writable fields with your changes. |
| [`rotate_virtual_key(key_id, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.rotate_virtual_key) | `POST .../virtual-keys/{id}/rotate` | [NewVirtualKey](reference/types.md#newvirtualkey) | New secret, once. |
| [`renew_virtual_key(key_id, expires_in_days=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.renew_virtual_key) | `GET`, `PUT` (expired only), then `POST .../rotate` | Renewed | A new secret for the same key: rotates an active key, and extends an expired one first (8.0.2 only rotates an active key). Refuses a revoked or suspended key. |
| [`revoke_virtual_key(key_id, reason, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.revoke_virtual_key) | `POST .../virtual-keys/{id}/revoke` | [VirtualKey](reference/types.md#virtualkey) | The secret stops working; a reason is required. |
| [`delete_virtual_key(key_id, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_virtual_key) | `DELETE .../virtual-keys/{id}` | None |  |
| [`resolve_virtual_key(ref, ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.resolve_virtual_key) | `GET .../virtual-keys` | str | A key's id from its id, name, record or `faig_...` secret. |
| [`ensure_virtual_key(ws_id, name, policy_ids=, provider_ids=, expires_at=, tpm=, rpm=)`](reference/client.md#pyfortiaigate.FortiAIGate.ensure_virtual_key) | list, then `POST` or `GET` + `PUT` | [Ensured](reference/helpers.md#pyfortiaigate.Ensured) | Create the active key `name` (secret in `Ensured.secret`) or bring it in line. |

## Models & what a key can use

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`ai_providers()`](reference/client.md#pyfortiaigate.FortiAIGate.ai_providers) | `GET /api/v1/admin/ai-providers` | list\[[AiProvider](reference/types.md#aiprovider)\] |  |
| [`models()`](reference/client.md#pyfortiaigate.FortiAIGate.models) | `GET /api/v1/admin/models` | list\[[Model](reference/types.md#model)\] | Every model: costs, health, provider. |
| [`model_groups(ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.model_groups) | `GET /api/v1/workspaces/{ws}/model-groups` or `GET /api/v1/model-groups` | list\[[ModelGroup](reference/types.md#modelgroup)\] |  |
| [`workspace_models(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace_models) | `GET /api/v1/workspaces/{ws}` | list\[str\] | The workspace's `allowedModels`. |
| [`grantable_providers(ws_id=None)`](reference/client.md#pyfortiaigate.FortiAIGate.grantable_providers) | `GET /api/v1/workspaces/{ws}/grantable-providers` or `GET /api/v1/admin/grantable-providers` | list\[[GrantableProvider](reference/types.md#grantableprovider)\] | Providers, models and upstream keys a key can be granted. |
| [`attachable_policies(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.attachable_policies) | `GET /api/v1/workspaces/{ws}/attachable-policies` | list\[[Policy](reference/types.md#policy)\] | Policies a key in the workspace can attach. |
| [`dlp_labels()`](reference/client.md#pyfortiaigate.FortiAIGate.dlp_labels) | `GET /api/v1/admin/dlp-labels` | list\[[DlpLabel](reference/types.md#dlplabel)\] | Category names for [`dlp_detector_body`](reference/helpers.md#pyfortiaigate.dlp_detector_body). |

## Usage, cost & analytics

Dates are `date` objects or `"YYYY-MM-DD"`; omitted, the window is the last 30
days. `ws_id=` switches every call to the workspace path. Values are
checked before sending: `by` workspace | user | key | model; `interval` hourly |
daily | weekly | monthly; `end` top | bottom | both. Read ranking rows with
`rank_items(result, end)`: the API answers `items`, `top`/`bottom` lists, or
only `meta` when nothing was used.

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`usage_summary(frm, to, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.usage_summary) | `GET .../usage/summary` | [UsageSummary](reference/types.md#usagesummary) | Requests, tokens, previous window, key/user adoption. |
| [`usage_trend(frm, to, interval, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.usage_trend) | `GET .../usage/trend` | [UsageTrend](reference/types.md#usagetrend) | `points: [{at, requests, tokens}]`. |
| [`usage_rankings(frm, to, by, limit, end=, order_by=, interval=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.usage_rankings) | `GET .../usage/rankings` | [Rankings](reference/types.md#rankings) | `order_by`: tokens \| requests. |
| [`usage_breakdown(by, item_id, frm, to, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.usage_breakdown) | `GET .../usage/breakdown` | [Breakdown](reference/types.md#breakdown) | A key/user/workspace by model; a model by who used it. Rows: [`breakdown_items()`](reference/helpers.md#pyfortiaigate.breakdown_items). 404 for a deleted key. |
| [`cost_summary(frm, to, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.cost_summary) | `GET .../cost/summary` | [CostSummary](reference/types.md#costsummary) | `totals.chargebackSpend`, volume, unit costs. |
| [`cost_trend(frm, to, interval, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.cost_trend) | `GET .../cost/trend` | [CostTrend](reference/types.md#costtrend) |  |
| [`cost_rankings(frm, to, by, limit, end=, order_by=, interval=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.cost_rankings) | `GET .../cost/rankings` | [Rankings](reference/types.md#rankings) | `order_by`: providerSpend \| chargebackSpend \| per1kTokens \| perRequest. |
| [`cost_breakdown(by, item_id, frm, to, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.cost_breakdown) | `GET .../cost/breakdown` | [Breakdown](reference/types.md#breakdown) | As `usage_breakdown`, with spend. Rows: [`breakdown_items()`](reference/helpers.md#pyfortiaigate.breakdown_items). |
| [`analytics(frm, to, limit, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.analytics) | `GET /api/v1/admin/analytics` or `.../workspaces/{ws}/analytics` | [Analytics](reference/types.md#analytics) | Guardrail violations, severity, trend, scanner latency. |

## Traffic & ICAP logs

Time: `range=` 24h (default) \| 7d \| month \| all, or `start=`/`end=`
(`datetime` or epoch ms). `filters=` maps a field to a value, a list (`is`), or
`{"operator": "is" | "is not" | "contains" | "does not contain", "value": [...]}`.
Unknown fields or operators raise `ValueError`: the API would silently ignore
them and return every row.

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`traffic_logs(range=, start=, end=, filters=, max_items=, page_size=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.traffic_logs) | `GET .../traffic-logs` | Iterator\[[TrafficLogRow](reference/types.md#trafficlogrow)\] | Iterator; follows `nextCursor`. Filters: verdict, user, workspace, virtual_key, model, traffic_type, request_path. |
| [`traffic_logs_page(cursor, ...)`](reference/client.md#pyfortiaigate.FortiAIGate.traffic_logs_page) | `GET .../traffic-logs` | [TrafficLogPage](reference/types.md#trafficlogpage) | One page with `nextCursor`, `hasNext`, `total` (first page). |
| [`traffic_log(uuid, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.traffic_log) | `GET .../traffic-logs/{uuid}` | [TrafficLog](reference/types.md#trafficlog) | Full record: verdict, action, detector, guardrail, policy, prompt, cost, latency. |
| [`traffic_log_filter_options(range=, start=, end=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.traffic_log_filter_options) | `GET .../traffic-logs/filter-options` | [TrafficFilterOptions](reference/types.md#trafficfilteroptions) | Values each filter can take. |
| [`blocked_requests(since=, until=, range=, max_items=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.blocked_requests) | `GET .../traffic-logs` + one `GET .../traffic-logs/{uuid}` per row + `GET .../virtual-keys` | list\[[BlockedRequest](reference/types.md#blockedrequest)\] | Blocked requests with the prompt, the detectors that fired and why, and the sending key's id, status and owner email (looked up by `keyAlias`). `since` alone means since then until now: a poller's last-pull time. |
| [`wait_for_traffic(since, filters=, count=1, timeout=60, interval=2, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.wait_for_traffic) | `GET .../traffic-logs` (polled) | list\[[TrafficLogRow](reference/types.md#trafficlogrow)\] | Rows land seconds after a request: wait for `count` rows from `since` on. `TimeoutError` otherwise. |
| [`icap_logs(...)`](reference/client.md#pyfortiaigate.FortiAIGate.icap_logs) | `GET .../icap-logs` | Iterator\[dict\[str, Any\]\] | Iterator (offset paging). Filters: verdict, direction, user, application, fortigate, shadow_ai, inspection. 404 when ICAP is off. |
| [`icap_logs_page(offset, ...)`](reference/client.md#pyfortiaigate.FortiAIGate.icap_logs_page) | `GET .../icap-logs` | [IcapLogPage](reference/types.md#icaplogpage) |  |
| [`icap_log(uuid, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.icap_log) | `GET .../icap-logs/{uuid}` | dict\[str, Any\] |  |
| [`icap_log_filter_options(...)`](reference/client.md#pyfortiaigate.FortiAIGate.icap_log_filter_options) | `GET .../icap-logs/filter-options` | dict\[str, Any\] |  |

## Audit log & licenses

The audit log takes the same `range=` / `start=` / `end=` and `filters=` as the
traffic log. Filters: user, role, action, message, workspace; spell actions as
`audit_log_filter_options()` lists them (`Approve`, `Create`, ...).

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`iter_audit_logs(range=, start=, end=, filters=, max_items=, page_size=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.iter_audit_logs) | `GET .../audit-logs` | Iterator\[[AuditLogRow](reference/types.md#auditlogrow)\] | Iterator; follows `nextCursor`. |
| [`audit_logs_page(cursor, ...)`](reference/client.md#pyfortiaigate.FortiAIGate.audit_logs_page) | `GET .../audit-logs` | [AuditLogPage](reference/types.md#auditlogpage) | One page. |
| [`audit_logs(offset, limit)`](reference/client.md#pyfortiaigate.FortiAIGate.audit_logs) | `GET /api/v1/admin/audit-logs` | [AuditLogPage](reference/types.md#auditlogpage) | One page by offset, no filters. |
| [`audit_log_filter_options(range=, start=, end=, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.audit_log_filter_options) | `GET .../audit-logs/filter-options` | [AuditFilterOptions](reference/types.md#auditfilteroptions) | Users, roles, actions, workspaces seen. |
| [`licenses()`](reference/client.md#pyfortiaigate.FortiAIGate.licenses) | `GET /api/v1/licenses` | [Licenses](reference/types.md#licenses) | Serial, status, end date, GPU mapping. |

## Gateway (data plane)

Authenticated with a virtual key secret, never the session.

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`check_key(api_key)`](reference/client.md#pyfortiaigate.FortiAIGate.check_key) | `GET /ai/openai/v1/models` | [KeyCheck](reference/types.md#keycheck) | `{"valid", "model_count", "http_status"}`. |
| [`available_models(api_key)`](reference/client.md#pyfortiaigate.FortiAIGate.available_models) | `GET /ai/openai/v1/models` | list\[str\] | Model names the key may call. A model missing here 404s with "model not available to this API key". |
| [`can_use_model(api_key, model)`](reference/client.md#pyfortiaigate.FortiAIGate.can_use_model) | `GET /ai/openai/v1/models` | bool | `model in available_models(api_key)`. |
| [`chat_completion(api_key, model, messages, max_tokens=, temperature=, **extra)`](reference/client.md#pyfortiaigate.FortiAIGate.chat_completion) | `POST /ai/openai/v1/chat/completions` | [ChatCompletion](reference/types.md#chatcompletion) | A guardrail block is a 200; test it with [`blocked()`](reference/helpers.md#pyfortiaigate.blocked). A model the key lacks raises `ModelNotAvailable`. |
| [`chat_completion_stream(api_key, model, messages, max_tokens=, temperature=, **extra)`](reference/client.md#pyfortiaigate.FortiAIGate.chat_completion_stream) | `POST /ai/openai/v1/chat/completions` (`stream: true`) | Iterator\[dict\[str, Any\]\] | Yields chunks; a block arrives as a `content_filter` chunk. [`collect_stream()`](reference/helpers.md#pyfortiaigate.collect_stream) joins them. |

<!-- generated-operations -->

The rest of the console's operations. Each returns the decoded JSON; a `GET` takes the console's query parameters as keywords and a write takes the request body as a dict.

## Organization, settings and licensing: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`organization()`](reference/client.md#pyfortiaigate.FortiAIGate.organization) | `GET /api/v1/organization` | Any |  |
| [`update_organization(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_organization) | `PATCH /api/v1/organization` | Any |  |
| [`security_settings()`](reference/client.md#pyfortiaigate.FortiAIGate.security_settings) | `GET /api/v1/settings/security` | Any |  |
| [`update_security_settings(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_security_settings) | `PATCH /api/v1/settings/security` | Any |  |
| [`general_settings()`](reference/client.md#pyfortiaigate.FortiAIGate.general_settings) | `GET /api/v1/settings/general` | Any |  |
| [`update_general_settings(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_general_settings) | `PATCH /api/v1/settings/general` | Any |  |
| [`email_settings()`](reference/client.md#pyfortiaigate.FortiAIGate.email_settings) | `GET /api/v1/settings/email` | Any | `8.0.3` |
| [`update_email_settings(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_email_settings) | `PUT /api/v1/settings/email` | Any | `8.0.3` |
| [`send_test_email(body)`](reference/client.md#pyfortiaigate.FortiAIGate.send_test_email) | `POST /api/v1/settings/email/test` | Any | `8.0.3` |
| [`system_settings()`](reference/client.md#pyfortiaigate.FortiAIGate.system_settings) | `GET /api/v1/admin/system-settings` | Any | `8.0.3` |
| [`update_system_settings(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_system_settings) | `PATCH /api/v1/admin/system-settings` | Any | `8.0.3` |
| [`deployment()`](reference/client.md#pyfortiaigate.FortiAIGate.deployment) | `GET /api/v1/admin/deployment` | Any |  |
| [`update_deployment(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_deployment) | `PUT /api/v1/admin/deployment` | Any |  |
| [`delete_license(serial_number)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_license) | `DELETE /api/v1/admin/licenses/{id}` | Any |  |
| [`setup_status()`](reference/client.md#pyfortiaigate.FortiAIGate.setup_status) | `GET /api/v1/setup-status` | Any |  |
| [`setup(body)`](reference/client.md#pyfortiaigate.FortiAIGate.setup) | `POST /api/v1/setup` | Any |  |
| [`branding()`](reference/client.md#pyfortiaigate.FortiAIGate.branding) | `GET /api/v1/branding` | Any | `8.0.3` |
| [`delete_branding(slot)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_branding) | `DELETE /api/v1/branding/{id}` | Any | `8.0.3` |
| [`auth_config()`](reference/client.md#pyfortiaigate.FortiAIGate.auth_config) | `GET /api/v1/auth/config` | Any |  |
| [`client_logs()`](reference/client.md#pyfortiaigate.FortiAIGate.client_logs) | `GET /api/v1/admin/client-logs` | Any | `8.0.3` |
| [`image_metadata()`](reference/client.md#pyfortiaigate.FortiAIGate.image_metadata) | `GET /api/image/metadata` | Any |  |

## Signed-in user: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`dashboard()`](reference/client.md#pyfortiaigate.FortiAIGate.dashboard) | `GET /api/v1/me/dashboard` | Any |  |
| [`change_password(body)`](reference/client.md#pyfortiaigate.FortiAIGate.change_password) | `POST /api/v1/me/password` | Any |  |
| [`password_strength(body)`](reference/client.md#pyfortiaigate.FortiAIGate.password_strength) | `POST /api/v1/me/password/strength` | Any |  |
| [`delete_avatar(body)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_avatar) | `DELETE /api/v1/me/avatar` | Any |  |
| [`revoke_session(family_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.revoke_session) | `POST /api/v1/me/auth/frontend-sessions/{id}/revoke` | Any | `8.0.3` |
| [`my_models()`](reference/client.md#pyfortiaigate.FortiAIGate.my_models) | `GET /api/v1/me/models` | Any | `8.0.3` |
| [`my_resources()`](reference/client.md#pyfortiaigate.FortiAIGate.my_resources) | `GET /api/v1/me/resources` | Any | `8.0.3` |
| [`my_permission_profiles()`](reference/client.md#pyfortiaigate.FortiAIGate.my_permission_profiles) | `GET /api/v1/me/permission-profiles` | Any | `8.0.3` |
| [`my_prompts()`](reference/client.md#pyfortiaigate.FortiAIGate.my_prompts) | `GET /api/v1/me/prompts` | Any |  |
| [`my_prompt(prompt_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_prompt) | `GET /api/v1/me/prompts/{id}` | Any |  |
| [`my_key_options(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_key_options) | `GET /api/v1/me/workspaces/{id}/key-options` | Any | `8.0.3` |
| [`my_workspace_members(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_workspace_members) | `GET /api/v1/me/workspaces/{id}/members` | Any | `8.0.3` |

## Users, invitations and sign-in providers: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`update_user(user_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_user) | `PUT /api/v1/admin/users/{id}` | Any |  |
| [`bulk_delete_users(body)`](reference/client.md#pyfortiaigate.FortiAIGate.bulk_delete_users) | `POST /api/v1/admin/users/bulk-delete` | Any |  |
| [`user_resources(user_id)`](reference/client.md#pyfortiaigate.FortiAIGate.user_resources) | `GET /api/v1/admin/users/{id}/resources` | Any | `8.0.3` |
| [`user_role_options()`](reference/client.md#pyfortiaigate.FortiAIGate.user_role_options) | `GET /api/v1/admin/users/role-options` | Any |  |
| [`scim_activity()`](reference/client.md#pyfortiaigate.FortiAIGate.scim_activity) | `GET /api/v1/admin/users/scim-activity` | Any |  |
| [`reset_user_password(user_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.reset_user_password) | `POST /api/v1/admin/users/{id}/password/reset` | Any |  |
| [`setup_local_signin(user_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.setup_local_signin) | `POST /api/v1/admin/users/{id}/local-signin-setup` | Any | `8.0.3` |
| [`complete_local_signin(body)`](reference/client.md#pyfortiaigate.FortiAIGate.complete_local_signin) | `POST /api/v1/local-signin-setup/complete` | Any | `8.0.3` |
| [`set_permission_override(user_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_permission_override) | `PUT /api/v1/admin/users/{id}/permission-profile-override` | Any | `8.0.3` |
| [`invitation(invitation_id)`](reference/client.md#pyfortiaigate.FortiAIGate.invitation) | `GET /api/v1/invitations/{id}` | Any |  |
| [`identify_invitation(invitation_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.identify_invitation) | `POST /api/v1/invitations/{id}/identify` | Any |  |
| [`invitation_password_strength(invitation_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.invitation_password_strength) | `POST /api/v1/invitations/{id}/password/strength` | Any |  |
| [`email_capability()`](reference/client.md#pyfortiaigate.FortiAIGate.email_capability) | `GET /api/v1/admin/user-invitations/email-capability` | Any |  |
| [`user_provisioning()`](reference/client.md#pyfortiaigate.FortiAIGate.user_provisioning) | `GET /api/v1/admin/user-provisioning` | Any | `8.0.3` |
| [`update_user_provisioning(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_user_provisioning) | `PUT /api/v1/admin/user-provisioning` | Any | `8.0.3` |
| [`rotate_provisioning_token(body)`](reference/client.md#pyfortiaigate.FortiAIGate.rotate_provisioning_token) | `POST /api/v1/admin/user-provisioning/rotate-token` | Any | `8.0.3` |
| [`provisioning_group_options()`](reference/client.md#pyfortiaigate.FortiAIGate.provisioning_group_options) | `GET /api/v1/admin/user-provisioning/group-options` | Any | `8.0.3` |
| [`authentication()`](reference/client.md#pyfortiaigate.FortiAIGate.authentication) | `GET /api/v1/admin/authentication` | Any |  |
| [`auth_providers()`](reference/client.md#pyfortiaigate.FortiAIGate.auth_providers) | `GET /api/v1/admin/authentication/providers` | Any | `8.0.3` |
| [`update_auth_provider(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_auth_provider) | `PUT /api/v1/admin/authentication/providers/{id}` | Any | `8.0.3` |
| [`set_auth_provider_activation(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_auth_provider_activation) | `PUT /api/v1/admin/authentication/providers/{id}/activation` | Any | `8.0.3` |
| [`auth_provider_activation_preview(provider_id)`](reference/client.md#pyfortiaigate.FortiAIGate.auth_provider_activation_preview) | `GET /api/v1/admin/authentication/providers/{id}/activation-preview` | Any | `8.0.3` |
| [`check_auth_provider(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.check_auth_provider) | `POST /api/v1/admin/authentication/providers/{id}/check` | Any | `8.0.3` |
| [`prepare_auth_provider_sp(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.prepare_auth_provider_sp) | `POST /api/v1/admin/authentication/providers/{id}/prepare-sp` | Any | `8.0.3` |
| [`regenerate_auth_provider_sp(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.regenerate_auth_provider_sp) | `POST /api/v1/admin/authentication/providers/{id}/regenerate-sp` | Any | `8.0.3` |
| [`rotate_auth_provider_scim_token(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.rotate_auth_provider_scim_token) | `POST /api/v1/admin/authentication/providers/{id}/scim/rotate-token` | Any | `8.0.3` |
| [`start_test_signin(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.start_test_signin) | `POST /api/v1/admin/authentication/providers/{id}/test-sign-in` | Any | `8.0.3` |
| [`test_signin(provider_id, test_id)`](reference/client.md#pyfortiaigate.FortiAIGate.test_signin) | `GET /api/v1/admin/authentication/providers/{id}/test-sign-in/{id}` | Any | `8.0.3` |
| [`cancel_test_signin(provider_id, test_id)`](reference/client.md#pyfortiaigate.FortiAIGate.cancel_test_signin) | `DELETE /api/v1/admin/authentication/providers/{id}/test-sign-in/{id}` | Any | `8.0.3` |

## Roles, access profiles, permission profiles and API tokens: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`roles()`](reference/client.md#pyfortiaigate.FortiAIGate.roles) | `GET /api/v1/admin/roles` | Any | `8.0.3` |
| [`org_role(role_id)`](reference/client.md#pyfortiaigate.FortiAIGate.org_role) | `GET /api/v1/admin/roles/{id}` | Any | `8.0.3` |
| [`create_role(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_role) | `POST /api/v1/admin/roles` | Any | `8.0.3` |
| [`update_role(role_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_role) | `PUT /api/v1/admin/roles/{id}` | Any | `8.0.3` |
| [`delete_role(role_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_role) | `DELETE /api/v1/admin/roles/{id}` | Any | `8.0.3` |
| [`role_impact(role_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.role_impact) | `POST /api/v1/admin/roles/{id}/impact` | Any | `8.0.3` |
| [`role_options()`](reference/client.md#pyfortiaigate.FortiAIGate.role_options) | `GET /api/v1/admin/roles/options` | Any | `8.0.3` |
| [`access_profiles()`](reference/client.md#pyfortiaigate.FortiAIGate.access_profiles) | `GET /api/v1/admin/access-profiles` | Any | `8.0.3` |
| [`access_profile(profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.access_profile) | `GET /api/v1/admin/access-profiles/{id}` | Any | `8.0.3` |
| [`create_access_profile(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_access_profile) | `POST /api/v1/admin/access-profiles` | Any | `8.0.3` |
| [`update_access_profile(profile_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_access_profile) | `PUT /api/v1/admin/access-profiles/{id}` | Any | `8.0.3` |
| [`delete_access_profile(profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_access_profile) | `DELETE /api/v1/admin/access-profiles/{id}` | Any | `8.0.3` |
| [`duplicate_access_profile(profile_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.duplicate_access_profile) | `POST /api/v1/admin/access-profiles/{id}/duplicate` | Any | `8.0.3` |
| [`access_profile_impact(profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.access_profile_impact) | `GET /api/v1/admin/access-profiles/{id}/impact` | Any | `8.0.3` |
| [`access_profile_resource_catalog()`](reference/client.md#pyfortiaigate.FortiAIGate.access_profile_resource_catalog) | `GET /api/v1/admin/access-profiles/resource-catalog` | Any | `8.0.3` |
| [`org_permission_profiles()`](reference/client.md#pyfortiaigate.FortiAIGate.org_permission_profiles) | `GET /api/v1/admin/permission-profiles` | Any | `8.0.3` |
| [`org_permission_profile(profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.org_permission_profile) | `GET /api/v1/admin/permission-profiles/{id}` | Any | `8.0.3` |
| [`create_org_permission_profile(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_org_permission_profile) | `POST /api/v1/admin/permission-profiles` | Any | `8.0.3` |
| [`update_org_permission_profile(profile_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_org_permission_profile) | `PUT /api/v1/admin/permission-profiles/{id}` | Any | `8.0.3` |
| [`delete_org_permission_profile(profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_org_permission_profile) | `DELETE /api/v1/admin/permission-profiles/{id}` | Any | `8.0.3` |
| [`org_permission_profile_holders(profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.org_permission_profile_holders) | `GET /api/v1/admin/permission-profiles/{id}/holders` | Any | `8.0.3` |
| [`permission_profile_options(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.permission_profile_options) | `GET /api/v1/admin/workspaces/{id}/permission-profile-options` | Any | `8.0.3` |
| [`access_tokens()`](reference/client.md#pyfortiaigate.FortiAIGate.access_tokens) | `GET /api/v1/admin/access-tokens` | Any | `8.0.3` |
| [`create_access_token(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_access_token) | `POST /api/v1/admin/access-tokens` | Any | `8.0.3` |
| [`update_access_token(token_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_access_token) | `PATCH /api/v1/admin/access-tokens/{id}` | Any | `8.0.3` |
| [`delete_access_token(token_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_access_token) | `DELETE /api/v1/admin/access-tokens/{id}` | Any | `8.0.3` |
| [`regenerate_access_token(token_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.regenerate_access_token) | `POST /api/v1/admin/access-tokens/{id}/regenerate` | Any | `8.0.3` |
| [`revoke_access_token(token_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.revoke_access_token) | `POST /api/v1/admin/access-tokens/{id}/revoke` | Any | `8.0.3` |
| [`access_token_scope_options()`](reference/client.md#pyfortiaigate.FortiAIGate.access_token_scope_options) | `GET /api/v1/admin/access-tokens/scope-options` | Any | `8.0.3` |

## Workspaces, members and projects: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`update_workspace(ws_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_workspace) | `PUT /api/v1/admin/workspaces/{id}` | Any |  |
| [`update_workspace_settings(ws_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_workspace_settings) | `PUT /api/v1/workspaces/{id}` | Any |  |
| [`add_workspace_member(ws_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.add_workspace_member) | `POST /api/v1/workspaces/{id}/members` | Any |  |
| [`remove_workspace_member(ws_id, member_id)`](reference/client.md#pyfortiaigate.FortiAIGate.remove_workspace_member) | `DELETE /api/v1/workspaces/{id}/members/{id}` | Any |  |
| [`set_member_permission_profile(ws_id, user_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_member_permission_profile) | `PUT /api/v1/workspaces/{id}/members/{id}/permission-profile` | Any | `8.0.3` |
| [`member_resources(ws_id, user_id)`](reference/client.md#pyfortiaigate.FortiAIGate.member_resources) | `GET /api/v1/workspaces/{id}/members/{id}/resources` | Any | `8.0.3` |
| [`member_permissions(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.member_permissions) | `GET /api/v1/workspaces/{id}/member-permissions` | Any |  |
| [`update_member_permissions(ws_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_member_permissions) | `PATCH /api/v1/workspaces/{id}/member-permissions` | Any |  |
| [`invitable_users(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.invitable_users) | `GET /api/v1/workspaces/{id}/invitable-users` | Any |  |
| [`project(ws_id, project_id)`](reference/client.md#pyfortiaigate.FortiAIGate.project) | `GET /api/v1/workspaces/{id}/projects/{id}` | Any |  |
| [`create_project(ws_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_project) | `POST /api/v1/workspaces/{id}/projects` | Any |  |
| [`update_project(ws_id, project_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_project) | `PUT /api/v1/workspaces/{id}/projects/{id}` | Any |  |
| [`org_projects()`](reference/client.md#pyfortiaigate.FortiAIGate.org_projects) | `GET /api/v1/admin/projects` | Any |  |
| [`org_project(project_id)`](reference/client.md#pyfortiaigate.FortiAIGate.org_project) | `GET /api/v1/admin/projects/{id}` | Any |  |
| [`create_org_project(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_org_project) | `POST /api/v1/admin/projects` | Any |  |
| [`update_org_project(project_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_org_project) | `PUT /api/v1/admin/projects/{id}` | Any |  |
| [`delete_org_project(project_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_org_project) | `DELETE /api/v1/admin/projects/{id}` | Any |  |
| [`project_llm_policies()`](reference/client.md#pyfortiaigate.FortiAIGate.project_llm_policies) | `GET /api/v1/admin/projects/llm-policies` | Any |  |

## AI providers, models and routing: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`ai_provider(provider_id)`](reference/client.md#pyfortiaigate.FortiAIGate.ai_provider) | `GET /api/v1/admin/ai-providers/{id}` | Any |  |
| [`create_ai_provider(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_ai_provider) | `POST /api/v1/admin/ai-providers` | Any |  |
| [`update_ai_provider(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_ai_provider) | `PUT /api/v1/admin/ai-providers/{id}` | Any |  |
| [`delete_ai_provider(provider_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_ai_provider) | `DELETE /api/v1/admin/ai-providers/{id}` | Any |  |
| [`test_ai_provider(body)`](reference/client.md#pyfortiaigate.FortiAIGate.test_ai_provider) | `POST /api/v1/admin/ai-providers/connectivity-tests` | Any |  |
| [`ai_provider_key_impact(provider_id, key_id)`](reference/client.md#pyfortiaigate.FortiAIGate.ai_provider_key_impact) | `GET /api/v1/admin/ai-providers/{id}/keys/{id}/impact` | Any |  |
| [`model_health_history(provider_id, model_uuid)`](reference/client.md#pyfortiaigate.FortiAIGate.model_health_history) | `GET /api/v1/admin/ai-providers/{id}/models/{id}/health-history` | Any |  |
| [`check_model_health(body)`](reference/client.md#pyfortiaigate.FortiAIGate.check_model_health) | `POST /api/v1/admin/models/health-checks` | Any |  |
| [`provider_catalog()`](reference/client.md#pyfortiaigate.FortiAIGate.provider_catalog) | `GET /api/v1/admin/provider-catalog` | Any |  |
| [`fetch_provider_models(platform, body)`](reference/client.md#pyfortiaigate.FortiAIGate.fetch_provider_models) | `POST /api/v1/admin/provider-catalog/{id}/fetch-models` | Any | `8.0.3` |
| [`create_model_group(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_model_group) | `POST /api/v1/model-groups` | Any |  |
| [`update_model_group(group_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_model_group) | `PUT /api/v1/model-groups/{id}` | Any |  |
| [`delete_model_groups(body)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_model_groups) | `DELETE /api/v1/model-groups` | Any |  |
| [`model_group_impact(group_id)`](reference/client.md#pyfortiaigate.FortiAIGate.model_group_impact) | `GET /api/v1/model-groups/{id}/impact` | Any |  |
| [`preview_model_group_impact(group_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.preview_model_group_impact) | `POST /api/v1/model-groups/{id}/impact/preview` | Any |  |
| [`model_fallbacks()`](reference/client.md#pyfortiaigate.FortiAIGate.model_fallbacks) | `GET /api/v1/model-fallbacks` | Any |  |
| [`create_model_fallback(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_model_fallback) | `POST /api/v1/model-fallbacks` | Any |  |
| [`update_model_fallback(rule_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_model_fallback) | `PUT /api/v1/model-fallbacks/{id}` | Any |  |
| [`delete_model_fallbacks(body)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_model_fallbacks) | `DELETE /api/v1/model-fallbacks` | Any |  |
| [`global_margin()`](reference/client.md#pyfortiaigate.FortiAIGate.global_margin) | `GET /api/v1/admin/pricing/global-margin` | Any |  |
| [`set_global_margin(body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_global_margin) | `PUT /api/v1/admin/pricing/global-margin` | Any |  |
| [`delete_global_margin(body)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_global_margin) | `DELETE /api/v1/admin/pricing/global-margin` | Any |  |
| [`provider_discounts()`](reference/client.md#pyfortiaigate.FortiAIGate.provider_discounts) | `GET /api/v1/admin/pricing/provider-discounts` | Any |  |
| [`set_provider_discount(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_provider_discount) | `PUT /api/v1/admin/pricing/provider-discounts/{id}` | Any |  |
| [`delete_provider_discount(provider_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_provider_discount) | `DELETE /api/v1/admin/pricing/provider-discounts/{id}` | Any |  |
| [`provider_margins()`](reference/client.md#pyfortiaigate.FortiAIGate.provider_margins) | `GET /api/v1/admin/pricing/provider-margins` | Any |  |
| [`set_provider_margin(provider_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_provider_margin) | `PUT /api/v1/admin/pricing/provider-margins/{id}` | Any |  |
| [`delete_provider_margin(provider_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_provider_margin) | `DELETE /api/v1/admin/pricing/provider-margins/{id}` | Any |  |
| [`pricing_source()`](reference/client.md#pyfortiaigate.FortiAIGate.pricing_source) | `GET /api/v1/admin/pricing/source` | Any |  |
| [`reload_pricing(body)`](reference/client.md#pyfortiaigate.FortiAIGate.reload_pricing) | `POST /api/v1/admin/pricing/reload` | Any |  |
| [`passthrough_routes()`](reference/client.md#pyfortiaigate.FortiAIGate.passthrough_routes) | `GET /api/v1/admin/passthrough-routes` | Any |  |
| [`create_passthrough_route(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_passthrough_route) | `POST /api/v1/admin/passthrough-routes` | Any |  |
| [`update_passthrough_route(route_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_passthrough_route) | `PUT /api/v1/admin/passthrough-routes/{id}` | Any |  |
| [`delete_passthrough_route(route_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_passthrough_route) | `DELETE /api/v1/admin/passthrough-routes/{id}` | Any |  |

## Detectors, guardrails and policies: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`get_detector(detector_uuid, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.get_detector) | `GET /api/v1/admin/detectors/{id}` | Any | Workspace path with `ws_id`. |
| [`detector_versions(detector_uuid, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.detector_versions) | `GET /api/v1/admin/detectors/{id}/versions` | Any | Workspace path with `ws_id`. |
| [`update_detector_version(detector_uuid, version, body, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.update_detector_version) | `PATCH /api/v1/admin/detectors/{id}/versions/{id}` | Any | Workspace path with `ws_id`. |
| [`restore_detector_version(detector_uuid, version, body, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.restore_detector_version) | `POST /api/v1/admin/detectors/{id}/versions/{id}/restore` | Any | Workspace path with `ws_id`. |
| [`builtin_detector_versions(detector_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.builtin_detector_versions) | `GET /api/v1/admin/built-in-detectors/{id}/versions` | Any | Workspace path with `ws_id`. |
| [`detector_impact(ws_id, detector_uuid)`](reference/client.md#pyfortiaigate.FortiAIGate.detector_impact) | `GET /api/v1/workspaces/{id}/detectors/{id}/impact` | Any |  |
| [`guardrail_impact(ws_id, guardrail_id)`](reference/client.md#pyfortiaigate.FortiAIGate.guardrail_impact) | `GET /api/v1/workspaces/{id}/guardrails/{id}/impact` | Any |  |
| [`policy_impact(ws_id, policy_id)`](reference/client.md#pyfortiaigate.FortiAIGate.policy_impact) | `GET /api/v1/workspaces/{id}/policies/{id}/impact` | Any |  |
| [`policy_resource_catalog()`](reference/client.md#pyfortiaigate.FortiAIGate.policy_resource_catalog) | `GET /api/v1/admin/policies/resource-catalog` | Any |  |

## Virtual keys: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`virtual_key_secret(key_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.virtual_key_secret) | `GET /api/v1/admin/virtual-keys/{id}/secret` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`delete_virtual_keys(body, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_virtual_keys) | `DELETE /api/v1/admin/virtual-keys` | Any | Workspace path with `ws_id`. |
| [`key_llm_policies(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.key_llm_policies) | `GET /api/v1/admin/virtual-keys/llm-policies` | Any | Workspace path with `ws_id`. |
| [`key_mcp_policies(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.key_mcp_policies) | `GET /api/v1/admin/virtual-keys/mcp-policies` | Any | Workspace path with `ws_id`. |
| [`key_owner_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.key_owner_options) | `GET /api/v1/admin/virtual-keys/owner-options` | Any | Workspace path with `ws_id`. |
| [`key_owner_resources(user_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.key_owner_resources) | `GET /api/v1/admin/virtual-keys/owners/{id}/resources` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`key_resource_catalog(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.key_resource_catalog) | `GET /api/v1/admin/virtual-keys/resource-catalog` | Any | Workspace path with `ws_id`. |
| [`my_virtual_keys()`](reference/client.md#pyfortiaigate.FortiAIGate.my_virtual_keys) | `GET /api/v1/me/virtual-keys` | Any |  |
| [`my_virtual_key(key_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_virtual_key) | `GET /api/v1/me/virtual-keys/{id}` | Any |  |
| [`my_virtual_key_secret(key_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_virtual_key_secret) | `GET /api/v1/me/virtual-keys/{id}/secret` | Any | `8.0.3` |
| [`create_my_virtual_key(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_my_virtual_key) | `POST /api/v1/me/virtual-keys` | Any |  |
| [`update_my_virtual_key(key_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_my_virtual_key) | `PUT /api/v1/me/virtual-keys/{id}` | Any |  |
| [`rotate_my_virtual_key(key_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.rotate_my_virtual_key) | `POST /api/v1/me/virtual-keys/{id}/rotate` | Any |  |
| [`revoke_my_virtual_key(key_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.revoke_my_virtual_key) | `POST /api/v1/me/virtual-keys/{id}/revoke` | Any |  |
| [`delete_my_virtual_key(key_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_my_virtual_key) | `DELETE /api/v1/me/virtual-keys/{id}` | Any |  |
| [`delete_my_virtual_keys(body)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_my_virtual_keys) | `DELETE /api/v1/me/virtual-keys` | Any |  |
| [`my_key_llm_policies()`](reference/client.md#pyfortiaigate.FortiAIGate.my_key_llm_policies) | `GET /api/v1/me/virtual-keys/llm-policies` | Any |  |
| [`my_key_mcp_policies()`](reference/client.md#pyfortiaigate.FortiAIGate.my_key_mcp_policies) | `GET /api/v1/me/virtual-keys/mcp-policies` | Any |  |

## MCP servers and endpoints: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`mcp_servers(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_servers) | `GET /api/v1/admin/mcp-servers` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`mcp_server(server_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_server) | `GET /api/v1/admin/mcp-servers/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`mcp_server_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_server_options) | `GET /api/v1/admin/mcp-servers/options` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`create_mcp_server(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_mcp_server) | `POST /api/v1/admin/mcp-servers` | Any | `8.0.3` |
| [`update_mcp_server(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_mcp_server) | `PUT /api/v1/admin/mcp-servers/{id}` | Any | `8.0.3` |
| [`delete_mcp_server(server_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_mcp_server) | `DELETE /api/v1/admin/mcp-servers/{id}` | Any | `8.0.3` |
| [`connect_mcp_server(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.connect_mcp_server) | `POST /api/v1/admin/mcp-servers/{id}/connect` | Any | `8.0.3` |
| [`disconnect_mcp_server(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.disconnect_mcp_server) | `POST /api/v1/admin/mcp-servers/{id}/disconnect` | Any | `8.0.3` |
| [`discover_mcp_server(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.discover_mcp_server) | `POST /api/v1/admin/mcp-servers/{id}/discover` | Any | `8.0.3` |
| [`set_mcp_tool_permissions(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_mcp_tool_permissions) | `PATCH /api/v1/admin/mcp-servers/{id}/tool-permissions` | Any | `8.0.3` |
| [`set_mcp_resource_permissions(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_mcp_resource_permissions) | `PATCH /api/v1/admin/mcp-servers/{id}/resource-permissions` | Any | `8.0.3` |
| [`mcp_management_catalog(server_id)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_management_catalog) | `GET /api/v1/admin/mcp-servers/{id}/management-catalog` | Any | `8.0.3` |
| [`update_mcp_management_catalog(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_mcp_management_catalog) | `PUT /api/v1/admin/mcp-servers/{id}/management-catalog` | Any | `8.0.3` |
| [`mcp_scans(server_id)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_scans) | `GET /api/v1/admin/mcp-servers/{id}/scans` | Any | `8.0.3` |
| [`start_mcp_scan(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.start_mcp_scan) | `POST /api/v1/admin/mcp-servers/{id}/scans` | Any | `8.0.3` |
| [`mcp_scan(scan_id)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_scan) | `GET /api/v1/admin/mcp-scans/{id}` | Any | `8.0.3` |
| [`mcp_server_settings()`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_server_settings) | `GET /api/v1/admin/mcp-server-settings` | Any | `8.0.3` |
| [`update_mcp_server_settings(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_mcp_server_settings) | `PUT /api/v1/admin/mcp-server-settings` | Any | `8.0.3` |
| [`entra_obo_settings()`](reference/client.md#pyfortiaigate.FortiAIGate.entra_obo_settings) | `GET /api/v1/admin/mcp-servers/entra-obo-settings` | Any | `8.0.3` |
| [`update_entra_obo_settings(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_entra_obo_settings) | `PUT /api/v1/admin/mcp-servers/entra-obo-settings` | Any | `8.0.3` |
| [`my_mcp_servers()`](reference/client.md#pyfortiaigate.FortiAIGate.my_mcp_servers) | `GET /api/v1/me/mcp-servers` | Any | `8.0.3` |
| [`my_mcp_server(server_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_mcp_server) | `GET /api/v1/me/mcp-servers/{id}` | Any | `8.0.3` |
| [`my_mcp_server_options()`](reference/client.md#pyfortiaigate.FortiAIGate.my_mcp_server_options) | `GET /api/v1/me/mcp-servers/options` | Any | `8.0.3` |
| [`connect_my_mcp_server(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.connect_my_mcp_server) | `POST /api/v1/me/mcp-servers/{id}/connect` | Any | `8.0.3` |
| [`disconnect_my_mcp_server(server_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.disconnect_my_mcp_server) | `POST /api/v1/me/mcp-servers/{id}/disconnect` | Any | `8.0.3` |
| [`mcp_endpoints(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_endpoints) | `GET /api/v1/admin/mcp-endpoints` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`mcp_endpoint(endpoint_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_endpoint) | `GET /api/v1/admin/mcp-endpoints/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`create_mcp_endpoint(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_mcp_endpoint) | `POST /api/v1/admin/mcp-endpoints` | Any | `8.0.3` |
| [`update_mcp_endpoint(endpoint_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_mcp_endpoint) | `PUT /api/v1/admin/mcp-endpoints/{id}` | Any | `8.0.3` |
| [`delete_mcp_endpoint(endpoint_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_mcp_endpoint) | `DELETE /api/v1/admin/mcp-endpoints/{id}` | Any | `8.0.3` |
| [`set_mcp_endpoint_servers(endpoint_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.set_mcp_endpoint_servers) | `PUT /api/v1/admin/mcp-endpoints/{id}/mcp-servers` | Any | `8.0.3` |
| [`create_mcp_oauth_client(endpoint_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_mcp_oauth_client) | `POST /api/v1/admin/mcp-endpoints/{id}/oauth-clients` | Any | `8.0.3` |
| [`delete_mcp_oauth_client(endpoint_id, client_record_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_mcp_oauth_client) | `DELETE /api/v1/admin/mcp-endpoints/{id}/oauth-clients/{id}` | Any | `8.0.3` |
| [`mcp_oauth_client(client_id)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_oauth_client) | `GET /api/v1/admin/mcp-endpoints/oauth-clients/{id}` | Any | `8.0.3` |
| [`mcp_endpoint_server_options()`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_endpoint_server_options) | `GET /api/v1/admin/mcp-endpoints/mcp-servers` | Any | `8.0.3` |
| [`mcp_endpoint_workspace_options()`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_endpoint_workspace_options) | `GET /api/v1/admin/mcp-endpoints/workspaces` | Any | `8.0.3` |
| [`my_mcp_endpoints()`](reference/client.md#pyfortiaigate.FortiAIGate.my_mcp_endpoints) | `GET /api/v1/me/mcp-endpoints` | Any | `8.0.3` |
| [`my_mcp_endpoint(endpoint_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_mcp_endpoint) | `GET /api/v1/me/mcp-endpoints/{id}` | Any | `8.0.3` |
| [`my_mcp_oauth_client(client_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_mcp_oauth_client) | `GET /api/v1/me/mcp-endpoints/oauth-clients/{id}` | Any | `8.0.3` |

## Agents and action (agent) policies: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`agents(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agents) | `GET /api/v1/admin/agents` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent(agent_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent) | `GET /api/v1/admin/agents/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`create_agent(body, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.create_agent) | `POST /api/v1/admin/agents` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`update_agent(agent_id, body, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.update_agent) | `PUT /api/v1/admin/agents/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`delete_agent(agent_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_agent) | `DELETE /api/v1/admin/agents/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent_policy_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_policy_options) | `GET /api/v1/admin/agents/agent-policies` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent_llm_policy_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_llm_policy_options) | `GET /api/v1/admin/agents/llm-policies` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent_endpoint_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_endpoint_options) | `GET /api/v1/admin/agents/mcp-endpoints` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent_server_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_server_options) | `GET /api/v1/admin/agents/mcp-servers` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent_model_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_model_options) | `GET /api/v1/admin/agents/models` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent_workspace_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_workspace_options) | `GET /api/v1/admin/agents/workspaces` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent_user_options(user_id)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_user_options) | `GET /api/v1/admin/agents/users/{id}` | Any | `8.0.3` |
| [`my_agents()`](reference/client.md#pyfortiaigate.FortiAIGate.my_agents) | `GET /api/v1/me/agents` | Any | `8.0.3` |
| [`my_agent(agent_id)`](reference/client.md#pyfortiaigate.FortiAIGate.my_agent) | `GET /api/v1/me/agents/{id}` | Any | `8.0.3` |
| [`create_my_agent(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_my_agent) | `POST /api/v1/me/agents` | Any | `8.0.3` |
| [`update_my_agent(agent_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_my_agent) | `PUT /api/v1/me/agents/{id}` | Any | `8.0.3` |
| [`delete_my_agent(agent_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_my_agent) | `DELETE /api/v1/me/agents/{id}` | Any | `8.0.3` |
| [`my_agent_policy_options()`](reference/client.md#pyfortiaigate.FortiAIGate.my_agent_policy_options) | `GET /api/v1/me/agents/agent-policies` | Any | `8.0.3` |
| [`my_agent_llm_policy_options()`](reference/client.md#pyfortiaigate.FortiAIGate.my_agent_llm_policy_options) | `GET /api/v1/me/agents/llm-policies` | Any | `8.0.3` |
| [`my_agent_endpoint_options()`](reference/client.md#pyfortiaigate.FortiAIGate.my_agent_endpoint_options) | `GET /api/v1/me/agents/mcp-endpoints` | Any | `8.0.3` |
| [`my_agent_server_options()`](reference/client.md#pyfortiaigate.FortiAIGate.my_agent_server_options) | `GET /api/v1/me/agents/mcp-servers` | Any | `8.0.3` |
| [`my_agent_model_options()`](reference/client.md#pyfortiaigate.FortiAIGate.my_agent_model_options) | `GET /api/v1/me/agents/models` | Any | `8.0.3` |
| [`my_agent_workspace_options()`](reference/client.md#pyfortiaigate.FortiAIGate.my_agent_workspace_options) | `GET /api/v1/me/agents/workspaces` | Any | `8.0.3` |
| [`agent_policies(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_policies) | `GET /api/v1/admin/agent-policies` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`agent_policy(policy_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.agent_policy) | `GET /api/v1/admin/agent-policies/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`create_agent_policy(body, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.create_agent_policy) | `POST /api/v1/admin/agent-policies` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`update_agent_policy(policy_id, body, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.update_agent_policy) | `PUT /api/v1/admin/agent-policies/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`delete_agent_policy(policy_id, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_agent_policy) | `DELETE /api/v1/admin/agent-policies/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`action_policy_guardrail_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.action_policy_guardrail_options) | `GET /api/v1/admin/agent-policies/guardrails` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`action_policy_endpoint_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.action_policy_endpoint_options) | `GET /api/v1/admin/agent-policies/mcp-endpoints` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`action_policy_workspace_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.action_policy_workspace_options) | `GET /api/v1/admin/agent-policies/workspaces` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`trajectories(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.trajectories) | `GET /api/v1/admin/trajectories` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`trajectory(identity, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.trajectory) | `GET /api/v1/admin/trajectories/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`trajectory_activity(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.trajectory_activity) | `GET /api/v1/admin/trajectories/activity/snapshot` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`trajectory_approvals(identity, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.trajectory_approvals) | `GET /api/v1/admin/trajectories/{id}/approvals` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`decide_trajectory_approvals(identity, body, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.decide_trajectory_approvals) | `POST /api/v1/admin/trajectories/{id}/approvals/decisions` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`trajectory_sessions(identity, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.trajectory_sessions) | `GET /api/v1/admin/trajectories/{id}/sessions` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`trajectory_session(identity, session, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.trajectory_session) | `GET /api/v1/admin/trajectories/{id}/sessions/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`aispm_posture()`](reference/client.md#pyfortiaigate.FortiAIGate.aispm_posture) | `GET /api/v1/admin/aispm/posture` | Any | `8.0.3` |
| [`aispm_blocks()`](reference/client.md#pyfortiaigate.FortiAIGate.aispm_blocks) | `GET /api/v1/admin/aispm/blocks` | Any | `8.0.3` |
| [`aispm_recent_traffic()`](reference/client.md#pyfortiaigate.FortiAIGate.aispm_recent_traffic) | `GET /api/v1/admin/aispm/recent-traffic` | Any | `8.0.3` |

## Logs, reporting and log forwarding: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`mcp_logs(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_logs) | `GET /api/v1/admin/mcp-logs` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`mcp_log(uuid, ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_log) | `GET /api/v1/admin/mcp-logs/{id}` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`mcp_log_filter_options(ws_id=)`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_log_filter_options) | `GET /api/v1/admin/mcp-logs/filter-options` | Any | `8.0.3` Workspace path with `ws_id`. |
| [`mcp_events()`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_events) | `GET /api/v1/admin/mcp-observability/events` | Any | `8.0.3` |
| [`mcp_event_filter_options()`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_event_filter_options) | `GET /api/v1/admin/mcp-observability/filter-options` | Any | `8.0.3` |
| [`mcp_summary()`](reference/client.md#pyfortiaigate.FortiAIGate.mcp_summary) | `GET /api/v1/admin/mcp-observability/summary` | Any | `8.0.3` |
| [`fabric_logs()`](reference/client.md#pyfortiaigate.FortiAIGate.fabric_logs) | `GET /api/v1/admin/fabric-logs` | Any | `8.0.3` |
| [`fabric_log(uuid)`](reference/client.md#pyfortiaigate.FortiAIGate.fabric_log) | `GET /api/v1/admin/fabric-logs/{id}` | Any | `8.0.3` |
| [`fabric_log_filter_options()`](reference/client.md#pyfortiaigate.FortiAIGate.fabric_log_filter_options) | `GET /api/v1/admin/fabric-logs/filter-options` | Any | `8.0.3` |
| [`fabric_analytics()`](reference/client.md#pyfortiaigate.FortiAIGate.fabric_analytics) | `GET /api/v1/admin/fabric-analytics` | Any | `8.0.3` |
| [`guardrail_scans()`](reference/client.md#pyfortiaigate.FortiAIGate.guardrail_scans) | `GET /api/v1/admin/usage/guardrail-scans` | Any | `8.0.3` |
| [`log_destinations()`](reference/client.md#pyfortiaigate.FortiAIGate.log_destinations) | `GET /api/v1/admin/logging/destinations` | Any |  |
| [`create_log_destination(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_log_destination) | `POST /api/v1/admin/logging/destinations` | Any |  |
| [`update_log_destination(destination_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_log_destination) | `PUT /api/v1/admin/logging/destinations/{id}` | Any |  |
| [`delete_log_destinations(body)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_log_destinations) | `POST /api/v1/admin/logging/destinations/bulk-delete` | Any |  |

## FortiGate connectors, ICAP and devices: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`icap_settings()`](reference/client.md#pyfortiaigate.FortiAIGate.icap_settings) | `GET /api/v1/admin/icap/settings` | Any | `8.0.3` |
| [`update_icap_settings(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_icap_settings) | `PUT /api/v1/admin/icap/settings` | Any | `8.0.3` |
| [`icap_fortigates()`](reference/client.md#pyfortiaigate.FortiAIGate.icap_fortigates) | `GET /api/v1/admin/icap/fortigates` | Any | `8.0.3` |
| [`connector_devices()`](reference/client.md#pyfortiaigate.FortiAIGate.connector_devices) | `GET /api/v1/admin/connectors/devices` | Any | `8.0.3` |
| [`update_connector_device(device_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_connector_device) | `PATCH /api/v1/admin/connectors/devices/{id}` | Any | `8.0.3` |
| [`connector_plugins()`](reference/client.md#pyfortiaigate.FortiAIGate.connector_plugins) | `GET /api/v1/admin/connectors/plugins` | Any | `8.0.3` |
| [`update_connector_plugin(plugin_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_connector_plugin) | `PATCH /api/v1/admin/connectors/plugins/{id}` | Any | `8.0.3` |
| [`connector_auth_sessions()`](reference/client.md#pyfortiaigate.FortiAIGate.connector_auth_sessions) | `GET /api/v1/admin/connectors/plugins/auth-sessions` | Any | `8.0.3` |
| [`connector_applications()`](reference/client.md#pyfortiaigate.FortiAIGate.connector_applications) | `GET /api/v1/admin/connectors/applications` | Any | `8.0.3` |
| [`create_connector_application(body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_connector_application) | `POST /api/v1/admin/connectors/applications` | Any | `8.0.3` |
| [`update_connector_application(application_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_connector_application) | `PATCH /api/v1/admin/connectors/applications/{id}` | Any | `8.0.3` |
| [`delete_connector_applications(body)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_connector_applications) | `POST /api/v1/admin/connectors/applications/bulk-delete` | Any | `8.0.3` |
| [`device(device_id)`](reference/client.md#pyfortiaigate.FortiAIGate.device) | `GET /api/v1/admin/devices/{id}` | Any | `8.0.3` |
| [`update_device(device_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_device) | `PATCH /api/v1/admin/devices/{id}` | Any | `8.0.3` |
| [`device_policy()`](reference/client.md#pyfortiaigate.FortiAIGate.device_policy) | `GET /api/v1/admin/devices/policy` | Any | `8.0.3` |
| [`update_device_policy(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_device_policy) | `PUT /api/v1/admin/devices/policy` | Any | `8.0.3` |
| [`device_deployment()`](reference/client.md#pyfortiaigate.FortiAIGate.device_deployment) | `GET /api/v1/admin/devices/deployment` | Any | `8.0.3` |
| [`device_plugin()`](reference/client.md#pyfortiaigate.FortiAIGate.device_plugin) | `GET /api/v1/admin/devices/plugin` | Any | `8.0.3` |
| [`update_device_plugin(body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_device_plugin) | `PATCH /api/v1/admin/devices/plugin` | Any | `8.0.3` |
| [`configure_device_plugin(body)`](reference/client.md#pyfortiaigate.FortiAIGate.configure_device_plugin) | `POST /api/v1/admin/devices/plugin/configure` | Any | `8.0.3` |
| [`device_enrollment_code(body)`](reference/client.md#pyfortiaigate.FortiAIGate.device_enrollment_code) | `POST /api/v1/admin/devices/plugin/enrollment-code` | Any | `8.0.3` |
| [`delete_device_build(platform)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_device_build) | `DELETE /api/v1/admin/devices/builds/{id}` | Any | `8.0.3` |

## Organization-wide reads: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`org_workspace(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.org_workspace) | `GET /api/v1/admin/workspaces/{id}` | Any |  |
| [`org_workspace_members(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.org_workspace_members) | `GET /api/v1/admin/workspaces/{id}/members` | Any | `8.0.3` |

## Workspace permission profiles: all operations

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`workspace_permission_profiles(ws_id)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace_permission_profiles) | `GET /api/v1/workspaces/{id}/permission-profiles` | Any | `8.0.3` |
| [`workspace_permission_profile(ws_id, profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace_permission_profile) | `GET /api/v1/workspaces/{id}/permission-profiles/{id}` | Any | `8.0.3` |
| [`create_workspace_permission_profile(ws_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.create_workspace_permission_profile) | `POST /api/v1/workspaces/{id}/permission-profiles` | Any | `8.0.3` |
| [`update_workspace_permission_profile(ws_id, profile_id, body)`](reference/client.md#pyfortiaigate.FortiAIGate.update_workspace_permission_profile) | `PUT /api/v1/workspaces/{id}/permission-profiles/{id}` | Any | `8.0.3` |
| [`delete_workspace_permission_profile(ws_id, profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.delete_workspace_permission_profile) | `DELETE /api/v1/workspaces/{id}/permission-profiles/{id}` | Any | `8.0.3` |
| [`workspace_permission_profile_holders(ws_id, profile_id)`](reference/client.md#pyfortiaigate.FortiAIGate.workspace_permission_profile_holders) | `GET /api/v1/workspaces/{id}/permission-profiles/{id}/holders` | Any | `8.0.3` |

## Files: uploads and downloads

| Method | HTTP | Returns | Notes |
|---|---|---|---|
| [`backup(password)`](reference/client.md#pyfortiaigate.FortiAIGate.backup) | `POST /api/v1/admin/backup` | bytes | `8.0.3` The encrypted backup file. |
| [`restore(file, password, check=)`](reference/client.md#pyfortiaigate.FortiAIGate.restore) | `POST /api/v1/admin/restore` | Any | `8.0.3` `check=True`, the default, changes nothing. |
| [`add_license(*files)`](reference/client.md#pyfortiaigate.FortiAIGate.add_license) | `POST /api/v1/admin/licenses` | Any |  |
| [`set_avatar(file)`](reference/client.md#pyfortiaigate.FortiAIGate.set_avatar) | `PUT /api/v1/me/avatar` | Any |  |
| [`set_branding(slot, file)`](reference/client.md#pyfortiaigate.FortiAIGate.set_branding) | `PUT /api/v1/branding/{id}` | Any | `8.0.3` |
| [`upload_device_build(platform, file, signature)`](reference/client.md#pyfortiaigate.FortiAIGate.upload_device_build) | `POST /api/v1/admin/devices/builds` | Any | `8.0.3` |
| [`generate_connector_plugin(plugin_id, agent)`](reference/client.md#pyfortiaigate.FortiAIGate.generate_connector_plugin) | `POST /api/v1/admin/connectors/plugins/{id}/generate` | bytes | `8.0.3` The plugin ZIP. |
