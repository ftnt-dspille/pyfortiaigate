# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.10] - 2027-01-01

### Added

- The docs say what needs FortiAIGate 8.0.3: a `8.0.3` tag on methods,
  arguments and record fields, and a "New in FortiAIGate 8.0.3" page.

### Fixed

- `McpSession.call_tool` on a tool the key cannot see now returns the gateway's
  refusal of the tool instead of an error about the session id.

## [0.5.9] - 2027-01-01

### Added

- Sign in with an 8.0.3 API key: `FortiAIGate(url, api_key=...)` or
  `FAIG_API_KEY`, and `log_access` / `iter_log_access` for the log pull API.
- `create_virtual_key` takes the 8.0.3 settings: `key_type` (service keys),
  `budgets`, `all_models`, `model_groups`, `project_id`, `user_id` and
  `mcp_policy_ids`; `ws_id=None` makes a global key.
- Tool calls through the MCP gateway: `faig.mcp(endpoint_id, key)` with
  `list_tools` and `call_tool`; `create_virtual_key` takes `mcp_endpoint_ids`
  and `all_mcp`.
- `set_user_budget` for a user's own spending limit.
- The gateway's other request formats: `anthropic_messages`, `responses`,
  `gemini_generate_content` and `cohere_chat`.
- A method for every operation the 8.0.3 web console calls (about 300 new
  ones), `backup` / `restore`, licence, picture and agent-build uploads, and
  `scripts/console_operations.py`, which says what a newer release added.
- Organization-level `create_*` / `update_*` for detectors, guardrails,
  policies and keys (`ws_id=None`), and `dlp_labels(ws_id)`.
- Response types declare the fields 8.0.3 added.

### Changed

- FortiAIGate 8.0.3 answers 403 `resource_denied` for a model a key may not
  use (8.0.2: 404 `model_not_found`). Both raise `ModelNotAvailable`, so a 403
  of this kind is no longer an `AuthError`.
- 8.0.3 policies ignore `provider_ids` (access profiles grant models), so
  `ensure_policy` no longer reports `updated` on every run.

- Workspace lifecycle for the 8.0.3 class model: `projects(ws_id)` and
  `delete_project(ws_id, project)` (the workspace path; a workspace delete
  answers `Conflict` while projects remain, so `delete_workspace` gained
  `delete_projects=` to clear them first), `permission_profiles(ws_id)` (the
  workspace-scope profiles and their `grants`), and `invite(..., ws_id=,
  profile_id=)`, which lands the new account in a workspace at a permission
  profile in the one call that can grant it.

- `scripts/verify_803_endpoints.py`: a read-only, env-credentials-only endpoint
  verification script for retesting the client against a new FortiAIGate
  release (built for the 8.0.3 retest). It probes every management path and,
  with a virtual key supplied, the gateway, and prints a pass/fail table that
  classifies failures as CHANGED (404/405/410), PERM (401/403) or ERROR.

- `examples/workshop/auto_approver.py` and an "Auto-approving a whole class" section in the approval guide: the instructor loop that clears every student change for the class's workspaces.

### Changed

- Workshop scripts: the examples use a payment card, a ticket with a hidden order (prompt
  injection) and FortiGate serial numbers. `01_hello.py` prints three models and the total
  instead of the whole catalog.

## [0.5.8] - 2026-11-04

### Added

- Troubleshooting logs. `pyfortiaigate.enable_logging(level="DEBUG", file=None)` (or the
  environment, `PYFORTIAIGATE_LOG=debug` and optionally `PYFORTIAIGATE_LOG_FILE=/path`, which
  the `faig` CLI picks up too) writes timestamped records to stderr or a file. DEBUG logs every
  HTTP attempt with its status and milliseconds; each retry and every 5xx that is finally raised
  is logged at WARNING with the start of the response body (streamed chat included). Credentials,
  request bodies and headers are never logged, and anything in a logged response body that looks like a
  key, bearer token, JWT or password value is replaced by `[redacted]`.

## [0.5.7] - 2026-11-03

### Added

- `server_retries` (default 3): a gateway call (chat completion, streamed chat before its
  first chunk, model list) or a management GET that answers `500`, `502`, `503` or `504`
  is retried up to three times, backing off 1, 2, 4 s, before `ServerError` is raised. A
  management mutation is never resent after a 5xx. `server_retries=0` turns it off. The 1, 2, 4 s schedule rides out a brief blip; a gateway
  that marks an upstream unavailable (503 "every upstream credential for this model is
  currently unavailable") can stay down for a minute or more, which `ServerError` still reports.

## [0.5.6] - 2026-11-02

### Fixed

- Blocked-request detail names the key's owner from `createdBy` when the
  gateway left `owner` unassigned (often null), so `ownerName`/`ownerEmail`
  name a real person instead of null.

### Added

- Opt-in live end-to-end test (`tests/live/test_live_e2e.py`): builds a full
  guardrail stack, pushes mixed traffic, and checks the traffic, blocked-request
  and audit logs.

## [0.5.5] - 2026-11-02

### Fixed

- CLI panels (e.g. `faig chat`'s result) hug their content instead of always
  spanning the terminal, so the border closes on the same line at any width.

## [0.5.4] - 2026-10-31

### Added

- `agent`: when the key may call more than one model, a Model picker above the
  input box, and `/model NAME`, switch models mid-conversation. The header
  shows the model in use.

## [0.5.3] - 2026-10-30

### Fixed

- The tool-approval dialog escapes every non-ASCII character in a call's
  arguments (`\uXXXX`), so invisible or right-to-left control characters
  can't make a call look like something else.

## [0.5.2] - 2026-10-30

### Fixed

- The agent's tool-approval dialog shows a call's arguments in full, as
  indented JSON in a scrolling box. 0.5.1 cut them at 600 characters, which
  could hide the part of a call you needed to see before allowing it.

## [0.5.1] - 2026-10-30

### Added

- `pyfortiaigate agent --mcp CMD` asks before every tool call of your own MCP
  server: **Allow**, **Always allow** (that tool, this session) or **Deny**
  (the default). A denied call is not run and the model is told so. `--yes`
  runs the tools without asking. The bundled demo server's tools still run
  unasked, and the scenario buttons appear only with the demo server.
- `Agent(approve=...)`: a callback asked before each tool call.

### Changed

- `pyfortiaigate agent` fits a small terminal: below 100 columns the tool-call
  trace stacks under the chat and the scenario buttons go two to a row. It
  switches layout live as the window is resized.

## [0.5.0] - 2026-10-30

### Added

- `pyfortiaigate agent`: a full-screen (Textual) chat with a tool-using agent.
  Every model call goes through the gateway, the tool results sent back
  included, so guardrails catch an injection hidden in what a tool returned.
  Buttons run the agent scenarios and report PASS or MISMATCH. `--mcp CMD`
  runs any MCP server that speaks stdio. `Agent` and `McpClient`
  (`pyfortiaigate.agent`) are the same thing as a library, standard library
  only.
- `pyfortiaigate mcp-demo`: a bundled helpdesk MCP server (`get_ticket`, a fake
  `send_email`) with one poisoned ticket.
- `pyfortiaigate scenarios agent`: the agent's scenario catalog. A catalog case
  may carry `messages`, a whole exchange such as a tool call and its result, in
  place of `prompt`.

### Changed

- The `cli` extra now installs Textual too.

### Fixed

- `UsageSummary`/`CostSummary` declare `previousTotals`, and `RankRow`
  `previousRequests`/`previousTokens`, which FortiAIGate 8.0.2 now returns.

## [0.4.0] - 2026-10-16

### Added

- A default workspace: `FortiAIGate(..., workspace=)` (or `FAIG_WORKSPACE`)
  sends every call made without `ws_id` to that workspace, and a workspace
  login (role not `org_admin`/`super_admin`) defaults to its only workspace, so
  it works without passing `ws_id` everywhere. `role`, `org_scope` and
  `default_workspace()` report it; an org admin with no `workspace` keeps the
  admin paths. The role is read once (`GET /api/v1/user`).
- `blocked_requests(since=, until=, range=, max_items=, ws_id=)`: blocked
  requests with the prompt, the detectors that fired and why, and the virtual
  key that sent it (id, status, owner name and email, looked up from the log's
  `keyAlias`; two keys with one name are told apart by their preview). Returns
  `BlockedRequest` records, flat enough to map onto a SOAR alert; `since` alone
  is a poller's last-pull time.
- `pyfortiaigate config`: `config init` asks for the address, login, workspace
  and virtual key (password and key typed hidden, Enter keeps a saved value),
  logs in and checks the key, then writes `~/.config/pyfortiaigate/.env` with
  mode 600; a refused login is never saved. Flags and `--password-stdin` answer
  without a terminal. `config` (`config list`) shows each setting, its value
  (secrets masked) and where it came from; `config set`, `config unset` and
  `config path` edit and locate the file, keeping its comments.
- `pyfortiaigate.settings`: the one settings reader, used by the command line
  and the workshop scripts. `load_settings()` returns the resolved `FAIG_*`
  values with their sources; it never changes `os.environ`.
- `FortiAIGate.from_env(env)` takes a mapping, such as `load_settings()`.
- `chat` prints the HTTP status and whether the prompt was answered, blocked or
  refused, and exits 0, 3 or 1 to match. `--repeat N` sends a burst and reports
  each request (a rate limit shows as 429 rows); `--why` names the detectors a
  blocked prompt matched, from its traffic log record. `--model` defaults to
  `FAIG_MODEL`, else the first model the key may call; `config init` saves the
  key's model so no request is spent on that lookup.
- `scenarios CATALOG`: send each prompt of a JSON catalog and compare blocked or
  allowed with its `expect` (PASS, MISMATCH, or ERROR when the gateway refused),
  with `--use-case`, `--scanner` and `--verbose`. Exit 0, 3 or 1. The workshop's
  catalog is `examples/workshop/scenarios.json`.
- A global `--url` flag.

### Changed

- Settings resolve flag > `FAIG_*` environment variable > settings file >
  default, and the file is read in the python-dotenv format (quotes, `export`,
  inline `#` comments, escapes in double quotes). `--env-file=path` works as
  well as `--env-file path`.
- `chat --json` prints a result (`result`, `status`, `text`, and the raw
  `completion`), or a list of them with `--repeat`, instead of the bare completion.
- The workshop's `lab.py` reads settings through `load_settings()`; the
  `env.example` file is gone (`pyfortiaigate config init` replaces it).

- `replace_virtual_key` is now `renew_virtual_key(key_id, expires_in_days=30)`,
  returning `Renewed` (was `Replaced`). It no longer creates a new key: an
  expired key becomes active again when its expiry moves into the future
  (live-verified on 8.0.2), so it is extended and then rotated in place, keeping
  its id, name, limits, policies and model access. A revoked or suspended key is
  refused. The `name`, `revoke_old`, `allow_revoked` and `allow_uncopied`
  arguments are gone, as is `Replaced.not_copied`.

### Fixed

- `update_virtual_key(policy_ids=...)` and `ensure_virtual_key` on a key with
  organization-assigned policies: the update now sends those policies back
  (leaving one out reads as detaching it, which only an org admin may do: 422),
  and `ensure_virtual_key` compares only the key's own policies.
- `VirtualKey` declares `hiddenByProject`, which 8.0.2 keys now carry.

### Removed

- `pyfortiaigate.cli.load_env` and `pyfortiaigate.cli.default_env_file`: use
  `pyfortiaigate.settings.load_settings` and `default_settings_file`.

## [0.3.2] - 2026-10-15

### Added

- `replace_virtual_key(key_id, ...)`: a working replacement for a key, and its
  new secret. 8.0.2 rotates only an active key (an expired, revoked or suspended
  one answers "cannot be rotated: mint a new key instead"), so an active key is
  rotated in place and any other is reissued as a new key in the same workspace
  with its name, limits, policies, whole-provider access and lifetime. It fails
  closed, creating nothing, for a revoked key (`allow_revoked`) and for a key
  with model groups or per-model provider limits that a replacement could not
  inherit (`allow_uncopied`). Returns `Replaced`.

### Fixed

- `test_guardrail` and `faig scan` on builds without the guardrail tester: later
  8.0.2 builds dropped `POST .../guardrails/test` (it answers 405). There the
  guardrail is scanned one custom detector at a time with the saved-detector test
  (`POST .../detectors/{uuid}/test`); a built-in detector cannot be tested offline
  on those builds, so its row says `status: "untested"` and `faig scan` points at
  `chat`. Builds that still have the tester use it, built-ins included.
- `playground` and `faig try-regex` on builds without the unsaved-detector test
  (`POST .../detectors/test`, also gone): a regex body is matched locally, as the
  console's Playground does, and flagged `checkedLocally`; a DLP or AI body raises.
- Resolving a detector by name inside a workspace read the org-only built-in
  list, so a workspace member got HTTP 403 from `test_detector("<name>")` and
  every other call that takes a detector name. It reads the workspace list now.

### Changed

- Workshop `03_scan_first.py` scans with the student's own DLP detector
  (`test_detector`), which every build can test without a model.
- `key_id_from_secret` raises `ValueError` for anything but `faig_<32 hex>_...`
  instead of returning a made-up id.
- A key name shared by several keys resolves to the single active one (a renewed
  key keeps its name); several active keys with one name are still refused.

## [0.3.1] - 2026-10-13

### Security

- The command line prints text from the server (traffic-log prompts and
  answers, detector, guardrail and workspace names) as text: control
  characters are shown escaped (`\x1b`) instead of reaching the terminal as
  escape sequences, and rich markup in a name (`[red]...`) is shown, not
  applied. 0.3.0 passed both through.

### Added

- Terminal screenshots in the command-line guide and the README, made by
  `scripts/cli_screenshots.py` from made-up data.

## [0.3.0] - 2026-10-13

### Added

- `pip install "pyfortiaigate[cli]"`: with rich installed, the command line
  draws coloured tables, panels and bar charts in a terminal. Pipes, and
  `--plain` or `FAIG_CLI_STYLE=plain`, get plain aligned text; the library
  itself still needs nothing.
- New commands: `dashboard` (traffic, blocks, blocks per detector, spend by
  model and a daily trend on one screen), `trend usage|cost` (a bar per hour,
  day, week or month), `try-regex` (a regex detector in the Playground, matches
  highlighted, nothing saved), `check-key`, `builtins` and `members`.
- `logs --follow` prints new traffic as it arrives.
- `FAIG_WS` is the default `--ws` (`--ws ''` for org-wide), and `--json` /
  `--plain` work after the command as well as before it.

### Changed

- Every command's output is easier to read: plain-English headers, names
  instead of ids (a guardrail's detectors, a deleted key), money as `$`, times
  as local time or "3h ago", verdicts and statuses coloured, and a share bar in
  `usage` / `cost` rankings.
- `log` shows a summary (verdict, prompt, answer, tokens, cost and what matched)
  instead of the raw record; `--json` still prints the record.
- `whoami` shows a summary instead of JSON (`--json` for the raw user).
- `scan` starts with `Verdict: BLOCK` (was `finalDisposition: block`).

### Fixed

- `workspaces --mine` printed columns the endpoint does not return (all `-`);
  it now shows your role, your key count and your budget.

## [0.2.2] - 2026-10-13

### Added

- The command line reads `~/.config/pyfortiaigate/.env` (or `FAIG_ENV_FILE`)
  when `--env-file` is not given, so settings live in one place and every
  command finds them. A `.env` in the current directory is still never read, and
  a settings file other users can read gets a warning.
- Tests and docs: a URL with any path (the console's `/ui`, the gateway's
  `/ai/openai/v1/chat/completions`) is reduced to its host, as it always was.
- `builtin_detectors(ws_id)`: the workspace path, which a workspace member can
  call.
- `pyfortiaigate scan` names each detector instead of printing its id.
- `examples/workshop/`: six short scripts for a hands-on lab (red-team a key,
  scan without a model call, blocks per detector, spend by model, a regex
  detector in the Playground), five with a FIXME to finish.

### Fixed

- Docs: `traffic_log()` names the matching detector in `violation`;
  `detector`, `guardrail` and `policy` come back empty on 8.0.2.

- Docs: types in method signatures (`-> User`, `list[Invitation]`, `WsRef`, ...)
  link to their entries; the docs build now fails on any reference that does
  not resolve.

## [0.2.1] - 2026-10-13

### Added

- Every method now declares what it returns: about 80 `TypedDict` response
  types (`UsageSummary`, `Rankings`, `Breakdown`, `Analytics`,
  `TrafficLogPage`, `DetectorTest`, `GuardrailTest`, `NewVirtualKey`,
  `ChatCompletion`, ...), recorded from a live 8.0.2 appliance and exported from
  the package. The docs list every field with its type and meaning, and the
  Actions page links each method to the type it returns.
- A live conformance test fails when the appliance returns a field the
  declared type lacks, so the documented fields stay complete.
- `invitations()`, `invitation_by_email()` and `revoke_invitation()`.
- Org-level calls verified live and typed: `invite` (`Invitation`),
  `accept_invite` (`AcceptedInvite`), `make_workspace_admin` (`User`),
  `create_workspace` (`Workspace`); an opt-in live test
  (`FAIG_ORG_WRITES`, `FAIG_TEST_INVITEE`) runs the whole invite, account and
  workspace lifecycle and cleans up.

### Changed

- `delete_detector`, `delete_guardrail`, `delete_policy`, `delete_virtual_key`,
  `delete_user`, `delete_workspace` and `withdraw` return None (the appliance
  answers with an empty body); `accept_invite` returns `{}` rather than None
  for an empty body.
- `create_workspace` and `delete_workspace` keep the workspace-name cache
  current.
- `my_workspaces()` is annotated as `list[MyWorkspace]` (its real shape),
  not `list[Workspace]`.

## [0.2.0] - 2026-10-13

### Added

- Usage, cost and analytics reports, org-wide or per workspace:
  `usage_summary/trend/rankings/breakdown`, `cost_summary/trend/rankings/breakdown`,
  `analytics`; `rank_items` and `breakdown_items` read the rows whatever shape
  the API answers in. Allowed values are checked before sending.
- Traffic logs: `traffic_logs()` iterator over the API cursor, `traffic_logs_page`,
  `traffic_log(uuid)` (cost, prompt, verdict, detector) and filter options; ICAP
  logs the same way. Filters are validated, since the API silently ignores
  unknown names and operators and returns every row.
- Workspace-path writes: `delete_detector(..., ws_id)`, `update_policy`,
  `withdraw` (cancel a pending submission), and `ws_id=` on every virtual-key
  call. `workspace()`.
- `test_guardrail(..., ws_id=)` and `guardrail(gid, ws_id=)`: the guardrail tester on
  the workspace path, usable by workspace members.
- The Playground (`playground()`: test an unsaved detector body) and
  `ai_detector_body()` for Natural Language detectors.
- What a key can call: `available_models()`, `can_use_model()`, plus `models()`,
  `workspace_models()`, `grantable_providers()`, `attachable_policies()` and
  workspace `model_groups()`.
- Workspaces by name: every `ws_id` argument accepts a workspace's id, its
  unique name, or its record; `resolve_workspace()` does the lookup (cached,
  refreshed on a miss; org admins and members alike). An unknown name raises
  `LookupError`.
- Detectors, guardrails, policies and virtual keys by name too, everywhere one
  is taken (including the detector list of a guardrail, a policy's guardrails
  and a key's policies). A detector name may be a built-in's name or slug; a
  key may also be given by its `faig_...` secret; `approve`/`reject` take a
  name with `ws_id`. A custom detector that shares a built-in's name or slug is
  refused as ambiguous. `resolve_detector/guardrail/policy/virtual_key()`.
- Re-runnable setup: `ensure_detector`, `ensure_guardrail`, `ensure_policy` and
  `ensure_virtual_key` create what is missing, update what differs, approve it,
  and leave a match alone; they return `Ensured(record, action, secret)`.
- Typed errors, all subclasses of `FaigError`: `AuthError`, `NotFound`,
  `ModelNotAvailable`, `Conflict`, `ValidationError`, `RateLimited`,
  `ServerError`; each carries the decoded `data`, the gateway's `code` and the
  `field` a 409/422 names. `error_for()` picks the class.
- `rate_limit_wait=`: wait out HTTP 429s for up to that many seconds
  (honouring `Retry-After` when sent) instead of raising.
- Streaming: `chat_completion_stream()` yields chunks, including a block's
  `content_filter` chunk; `collect_stream()` joins them.
- `wait_for_traffic()`: poll until a request's traffic log rows have landed.
- Audit log: `iter_audit_logs()` and `audit_logs_page()` with time windows and
  user/role/action/message/workspace filters; `licenses()`.
- `TypedDict` record types (`Workspace`, `Detector`, `Guardrail`, `Policy`,
  `VirtualKey`, `TrafficLogRow`, `TrafficLog`, `AuditLogRow`) on the methods
  that return them, for editor completion. Records are still plain dicts.
- A `pyfortiaigate` command (`python -m pyfortiaigate`): workspaces, objects,
  keys, models, usage and cost, traffic and audit logs, guardrail scans and a
  test chat, as tables or `--json`. Reads `FAIG_*` from the environment, or
  from a settings file only when `--env-file` names one.
- `pyfortiaigate.__version__`.
- `create_guardrail`/`update_guardrail` take `deny_suspicious_characters`;
  `update_virtual_key` takes `provider_ids`.

### Changed

- `workspace_analytics()` takes an optional date window.
- `approve_new()` also approves an active object's pending change.
- List and record methods are annotated with the record types above instead of
  `dict[str, Any]`; strict type checkers may need a `dict(...)` where a plain
  dict is expected.

## [0.1.0] - 2026-10-12

### Added

- `FortiAIGate` client for the 8.x management API and OpenAI-compatible
  gateway: users and invitations, workspaces, detectors, guardrails, policies,
  the approval workflow, virtual keys, providers, model groups, DLP labels,
  audit logs, `check_key` and `chat_completion`.
- Session login with re-login on expiry, a CSRF token per mutation, bearer
  token auth, and `verify` as a CA bundle path.
- Transport retries that never resend a mutation that may have landed, on one
  keep-alive connection.
- Body builders (`regex_detector_body`, `dlp_detector_body`, `guardrail_body`)
  and `approve_new`.
- `delete_detector`, `delete_guardrail`, `delete_policy`; `key_update_body`.
- Live test suites: read-only, and opt-in writes confined to one workspace
  (`FAIG_WRITE_WORKSPACE`) that delete everything they create. Settings load
  from a gitignored `.env` (template: `.env.example`).

### Verified live on FortiAIGate 8.0.2

- `me()` reads `GET /api/v1/user` (`/api/v1/me` does not exist).
- `create_policy` takes `provider_ids`: a policy that grants no model is
  refused with HTTP 422.
- `update_virtual_key` sends only the fields a key PUT accepts, with
  `policyIds` as plain strings; resending the whole record is refused.
- `revoke_virtual_key` sends the `reason` the API requires.
