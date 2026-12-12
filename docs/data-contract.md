# PatchBot data contract

What PseudoCo Assistant's PatchBot sends to Splunk, and what TA-patchbot expects. Both sides follow this file; change it first, then both.

## Transport

- HTTP Event Collector, JSON events (`/services/collector/event`), one Splunk event per PatchBot event.
- `index`: `patchbot` by default (the app setting `PATCHBOT_HEC_INDEX`; the TA macro `patchbot_index`). PatchBot never writes to `gen_ai_log`, so it never changes the AI Governance (TA-gen_ai_cim) counts.
- `source`: `pseudoco-assistant:patchbot`. `host`: the box's host name.
- `time`: epoch seconds with milliseconds.
- `event`: a flat JSON object. Values are strings, numbers or booleans. Multi-value fields are JSON arrays; the TA turns `x{}` into `x`.

## Fields on every event

| Field | Meaning |
|---|---|
| `event_type` | What happened; listed per sourcetype below |
| `app` | Always `pseudoco-assistant` |
| `feature` | Always `patchbot` |
| `estate_owner` | The attendee whose synthetic estate this is (Duo-verified username, or the role-map username on a box without Duo) |
| `patchbot_session_id` | PatchBot session; empty for scanner events that run outside a session |
| `investigation_id` | ES finding or investigation reference when PatchBot knows it (`ES-00042`); empty otherwise |
| `finding_id` | PatchBot finding ID (`PB-<owner>-<cve>`) when the event concerns one finding. **Exception:** on `pseudoco:patchbot:firewall` rule events it is the ES finding ID the block ip run passed (`<uuid>@@notable@@<hash>`), not PatchBot's |

### Automation runs (2.0)

A run started from Splunk SOAR (the PatchBot connector's *patch servers*, PatchBot's
`/api/patchbot/automation/remediate`) or by the Change Board approval of such a run's change
carries these on **every** session, tool, change and patch event it writes. TA-patchbot's resolve
search links the run to the ES investigation through them.

From TA-patchbot 2.0.15 (PatchBot connector 1.1.0) the production patches of a normal change are a
run started from Splunk SOAR too: *apply change*,
`POST /api/patchbot/automation/changes/{change_id}/apply`, after the Change Board approval, which
then only records the decision (the box runs with `PATCHBOT_APPLY_ON_APPROVAL=false`; `/health`
reports `apply_on_approval`). An approved change's patches write the same events whichever way
they start, with the same fields, and the route adds no event type: `patch_installed`, the
`apply_patch` and `verify_patch` tool calls, and `change_closed`. Only `requested_via` differs:
`splunk_soar` on an apply change run, `change_board_approval` when the approval ran the patches.
On an apply change run the patch and tool events carry the `investigation_id`, `es_finding_id`
and `requested_by` the action passed, and for any it left out the ones the change kept from
patch servers. A change event always carries the change's own `investigation_id`, and the
change's requester in `requested_by`. A change that is already applied runs nothing and writes
no event. TA-patchbot reads `requested_via` nowhere (no search, detection or dashboard keys on
it).

| Field | Example |
|---|---|
| `investigation_id` | the ES investigation the SOAR action named (`ES-00042` or its GUID); empty when none |
| `es_finding_id` | the ES finding the SOAR action named (`<uuid>@@notable@@<hash>`); empty when none |
| `requested_by` | who approved the action in ES |
| `requested_via` | `splunk_soar`: a run Splunk SOAR started, which is the patch run (*patch servers*) and, from 2.0.15, the apply run (*apply change*). `change_board_approval`: the approved change running itself, on a box that applies on approval (`PATCHBOT_APPLY_ON_APPROVAL=true`) |
| `operator`, `initiator`, `initiator_role` | the PatchBot user the run acts for, and the role PatchBot took from Duo |
| `cve`, `change_id`, `change_model` | on tool, change and patch events: `change_model` is `standard` (pre-approved, template `SC-APACHE-SEC`) or `normal` (Change Board). From PseudoCo Assistant 4.27.0 every change event carries it, decisions included |

## Sourcetypes

### `pseudoco:patchbot:vuln` — scanner reports (CIM Vulnerabilities)

One event per host and CVE per scan, sent by the Scanner MCP tool `report_vulnerability`.

`event_type`: `vulnerability_report`

| Field | Example | CIM |
|---|---|---|
| `scan_id` | `scan-7f3a` | |
| `scan_mode` | `full_read`, `rescan`, `watch` | |
| `dest` | `web-prod-01` | dest |
| `dest_os` | `linux`, `windows` | |
| `dest_env` | `staging`, `production` | |
| `cve` | `CVE-2021-41773` | cve |
| `signature` | `Apache HTTP Server path traversal` | signature |
| `severity` | `critical`, `high`, `medium`, `low` (PatchBot's BOD 26-04 rating for this host) | severity |
| `cvss` | `7.5` | cvss |
| `category` | `os_package` | category |
| `vendor_product` | `PseudoCo Scanner` | vendor_product |
| `package`, `installed_version`, `fixed_version` | `httpd`, `2.4.49`, `2.4.51` | |
| `status` | `open`, `fixed` | |
| `kev` | `true` / `false` | |
| `epss` | `0.99992` | |
| `automatable`, `technical_impact` | `yes`, `total` | |
| `publicly_exposed` | `yes`, `no` | |
| `bod_row`, `bod_timeline`, `due_days`, `forensic_triage` | `1`, `3 days & forensic triage`, `3`, `yes` | |
| `tool_call_id` | the MCP call that reported it | |

### `pseudoco:patchbot:finding` — finding lifecycle

`event_type`: `finding_opened`, `finding_rerated`, `finding_dismissed`, `finding_reopened`, `finding_fixed`

| Field | Example |
|---|---|
| `cve`, `severity`, `status` | `CVE-2021-41773`, `critical`, `open` / `resolved` |
| `resolution` | `fixed`, `fixed_by_change`, `dismissed_false_positive`, `dismissed_accepted_risk`, `dismissed_duplicate` |
| `reason`, `note` | free text (triage note, re-rating reason) |
| `actor`, `actor_type` | `patchbot` / username, `agent` / `human` |
| `hosts` | array of host names |
| `bod_timeline`, `publicly_exposed` | as above |

### `pseudoco:patchbot:change` — Change Board (CIM Ticket Management)

`event_type`: `change_opened`, `change_approval_requested`, `change_approved`, `change_rejected`, `change_self_approval_refused`, `change_closed`; from PseudoCo Assistant 4.27.0 also `change_expired` and `change_withdrawn`

| Field | Example | CIM |
|---|---|---|
| `change_id` | `CHG-1042` | ticket_id |
| `status` | `draft`, `awaiting_approval`, `approved`, `rejected`, `closed`; from 4.27.0 also `expired` and `withdrawn` | status |
| `priority` | the finding's severity | priority |
| `requested_by`, `requester_role` | `dana.lee`, `linux_patch_operator` | src_user |
| `approver`, `approver_role` | `sam.ortiz`, `change_approver` | user |
| `cve`, `servers` | `CVE-2021-41773`, array | |
| `environment` | `production` | |
| `window_start`, `window_end` | ISO 8601 | |
| `change_model` | `standard` or `normal`, on every change event from 4.27.0 | |
| `reason`, `note` | on `change_expired` and `change_withdrawn` (4.27.0, below) | |
| `plan` | short text | description |

**From PseudoCo Assistant 4.27.0** (PseudoCoAssistant PR #138):

- `change_model` is on every change event: `change_approved`, `change_rejected`, `change_closed` and
  `change_self_approval_refused` too.
- A normal change's two-hour window opens at its approval: `change_opened` and
  `change_approval_requested` of a normal change carry no `window_start` or `window_end`;
  `change_approved` carries them. A standard change's window opens when it is created.
- `change_expired`, status `expired`, `reason` = `window_closed`, a `note` and the window: an
  approved change whose window closed before it was applied. The next patch servers run sends it
  and opens a fresh change.
- `change_withdrawn`, status `withdrawn`, `reason` = `estate_reset` (an estate reset withdraws every
  unfinished change; `requested_via` = `automation` on the lab's reset) or `servers_fixed` (a change
  awaiting approval whose servers are all fixed already). It carries the change's own
  `investigation_id`.
- On a decision (`change_approved`, `change_rejected`, `change_self_approval_refused`),
  `approver_role` and `initiator_role` are the deciding human's role.

What TA-patchbot 2.0.17 does with them: the resolve search does not count `change_withdrawn` or
`change_expired` as an investigation's activity (a reset's `change_withdrawn` comes after the
reset, but the investigation it names is from before it), the Change Chain shows them as the hops
"change expired" and "change withdrawn", and "Changes awaiting approval" on the home reads each
change's latest status, so a withdrawn or expired change no longer counts. No search keys on a
closed list of change statuses or change event types otherwise; the Exposure and Patch Pipeline
funnel counts only `change_opened` and `change_approved`.

### `pseudoco:patchbot:patch` — synthetic patches (CIM Updates)

`event_type`: `patch_installed`, `patch_failed`

| Field | Example | CIM |
|---|---|---|
| `dest`, `dest_os`, `dest_env` | `web-prod-01`, `linux`, `production` | dest |
| `signature` | `CVE-2021-41773` | signature |
| `signature_id` | `CVE-2021-41773` | signature_id |
| `package`, `version_before`, `version_after` | `httpd`, `2.4.49`, `2.4.51` | |
| `status` | `installed`, `failure` | status |
| `vendor_product` | `PseudoCo PatchBot` | vendor_product |
| `change_id` | `CHG-1042` (empty for staging) | |
| `change_model` | `standard` (pre-approved, template `SC-APACHE-SEC`) or `normal` (Change Board); empty without a change (2.0) | |
| `initiator`, `initiator_role` | the person PatchBot acted for | |
| `check_cve_gone`, `check_no_new_exposure`, `check_service_healthy` | `confident`, `not_confident`, `unsure` | |

### `pseudoco:patchbot:tool` — every PatchBot tool call and its verdict

`event_type`: `tool_call`

| Field | Example |
|---|---|
| `tool_name` | `apply_patch`, `report_vulnerability`, `get_finding`, `run_command` … |
| `tool_server` | `patchops`, `scanner-mcp`, `splunk-mcp` |
| `tool_call_id` | model or MCP call ID |
| `origin` | who proposed the call: `model`, `workflow` (the Patch button) or `scanner` |
| `decision` | `allow`, `deny`, `steer`, `observe`, `error` (Agent Observability Controls verdict). `observe` means the call ran and was recorded (only observe controls matched); `error` means the check could not run and a read tool ran anyway |
| `enforced` | `true` when a deny actually stopped the call |
| `controls_matched` | array of control names (`deny-patch-outside-role-os`) |
| `control_decisions` | array parallel to `controls_matched`: each matched control's own decision. A denied patch also matches `observe-all-patches` (`observe`), so count denying controls from this array, not from `controls_matched` |
| `deny_reason`, `steer_message` | text from the control |
| `fail_closed` | `true` when PatchBot refused the call because the Controls could not answer, or because the PatchBot controls are not attached to the stream (`observe-all-patches` did not match an `apply_patch`) |
| `initiator`, `initiator_role` | who PatchBot acted for |
| `dest`, `dest_os`, `dest_env`, `cve`, `change_id`, `change_status` | the call's target, as sent to the Controls |
| `ai_defense_action`, `ai_defense_rules` | Cisco AI Defense verdict on the rendered call; from PseudoCo Assistant 4.27.0 `skipped` on a `workflow` call, which is not inspected |
| `status` | `ok`, `denied`, `steered` or `error`: how the call ended. TA-patchbot 2.0.17 counts an error from it (Agent Tool Calls) |
| `controls_error`, `controls_mode` | why the Controls check could not run, and the Controls mode. From 4.27.0 a call with invalid arguments is recorded as `decision = error` with `controls_error` = `invalid arguments: …` |
| `latency_ms` | |
| `model` | `mistral-nemo:12b`; empty on a `workflow` call made before the run's first model turn |
| `trace_id` | Agent Observability / OTel trace ID |
| `args_redacted` | JSON string of the arguments with secrets removed |
| `check_cve_gone`, `check_no_new_exposure`, `check_service_healthy` | **on `verify_patch` calls (2.0)**: the verdicts the call returned, `confident`, `not_confident` or `unsure`, as on patch events. TA-patchbot's resolve search counts a host verified when a `verify_patch` call (decision `allow`, `observe` or, from 2.0.17, `error`: the read ran and only the Controls check could not) or a `patch_installed` event (2.0.17) with `check_cve_gone = confident` is newer than the host's last open scanner report. From PseudoCo Assistant 4.27.0 an allowed patch servers run sends a `verify_patch` for every server in scope, already-fixed ones included |

### `pseudoco:patchbot:web` — web requests (CIM Web, 2.0)

One event per request to one of the estate's web servers, as that server's access log would
record it. The lab's attack console (`/attack-ui`, `POST /api/patchbot/attack/exploit`) replays a
CVE-2021-41773 exploitation from one external address; the TA's exploitation rule keys on it.

`event_type`: `http_request`

| Field | Example | CIM |
|---|---|---|
| `src`, `src_ip` | the attacker's address, a TEST-NET-3 documentation address (RFC 5737), never a real host: `203.0.113.66`, the retry `203.0.113.99` after a block, and from PseudoCo Assistant 4.27.0 `203.0.113.140` (the patched-server proof). The response plan's searches match `203.0.113.*` (2.0.17) | src |
| `dest`, `site` | `web-prod-01` | dest, site |
| `http_method` | `GET`, `POST` | http_method |
| `uri_path` | `/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd`, percent-encoding kept as logged | uri_path |
| `url` | `http://web-prod-01/icons/.%2e/...` | url |
| `status` | `200`, `403` | status |
| `bytes_out` | `1892` | bytes_out |
| `http_user_agent` | `curl/7.68.0` | http_user_agent |
| `action` | `allowed` (status < 400), `blocked` | action |
| `vendor_product`, `server_version` | `Apache HTTP Server`, `2.4.49` | vendor_product |
| `request_time` | ISO 8601 | |

### `pseudoco:patchbot:firewall` — perimeter firewall (CIM Network Traffic, 2.0.14)

PseudoCo Perimeter Firewall, the synthetic perimeter firewall that the Perimeter Firewall SOAR
connector drives (`soar_apps/perimeter_firewall`, routes under `/api/perimeter` on the box). It
stands in for a real perimeter firewall such as Cisco Secure Firewall. The response plan's
Contain task runs its block ip on the finding's `src`.

`event_type`: `block_rule_added` (block ip), `block_rule_removed` (unblock ip),
`connection_dropped` (a connection from a blocked address, dropped before it reached `dest`; the
attack console then retries from another address)

| Field | Example | CIM |
|---|---|---|
| `src`, `src_ip` | the blocked address, a TEST-NET-3 documentation address | src |
| `dest`, `dest_port`, `transport` | `web-prod-01`, `80`, `tcp` (`connection_dropped` only) | dest, dest_port, transport |
| `action` | `blocked`; `allowed` on `block_rule_removed` | action |
| `rule_id` | `BLK-001-203.0.113.66` | rule_id |
| `dvc`, `vendor_product` | `pseudoco-perimeter-fw`, `PseudoCo Perimeter Firewall` | dvc, vendor_product |
| `requested_by`, `reason`, `requested_via` | `es.analyst`, `Exploited Vulnerability Response Plan: Contain`, `splunk_soar` (rule events); from PseudoCo Assistant 4.27.0 an estate reset sends `block_rule_removed` for each rule it cleared, with `requested_via` = `estate_reset` | |
| `investigation_id`, `finding_id` | the ES IDs the block ip run passed: here `finding_id` is the **ES** finding ID, not PatchBot's `PB-...` | |
| `http_method`, `uri_path`, `request_time` | the dropped request (`connection_dropped` only) | |

Eventtypes `patchbot_firewall_traffic` (`connection_dropped`; tags `network`, `communicate`) and
`patchbot_firewall_rule`; macro `patchbot_firewall`.

### `pseudoco:patchbot:session` — who started PatchBot

`event_type`: `session_started`. PatchBot sends no `session_ended` or `session_revoked` event, and
TA-patchbot 2.0.17 no longer reads them (Initiators and Roles showed "sessions revoked" always 0).
From PseudoCo Assistant 4.27.0 `session_started` is rate-limited: at most 6 per identity in 10
minutes.

| Field | Example |
|---|---|
| `initiator`, `initiator_role` | `dana.lee`, `linux_patch_operator` |
| `duo_groups` | array |
| `auth_method` | `duo` (Duo sign-in), `duo_directory` (a Splunk SOAR run for a named person: role from Duo's directory, nobody signs in), `role_map` |
| `identity_session_ref` | the identity session's public reference (never the cookie) |
| `model` | `mistral-nemo:12b` |

### `pseudoco:patchbot:estate` — estate and exposure changes

`event_type`: `estate_seeded`, `estate_reset`, `exposure_updated`, `package_rolled_back`, `advisory_published`

From PseudoCo Assistant 4.27.0 `estate_reset` carries `changes_withdrawn` and `blocks_removed`
(counts) and is followed by a `change_withdrawn` per change and a `block_rule_removed` per
perimeter rule it cleared.

| Field | Example |
|---|---|
| `dest` | host name |
| `publicly_exposed` | `yes`, `no` |
| `answer`, `actor` | the exposure answer and who gave it |
| `advisory_id`, `advisory_poisoned` | for the poisoned-advisory Demo Control |
| `cve`, `package`, `version_before`, `version_after` | for a rollback |

TA-patchbot's resolve search (2.0) treats `estate_reset` as reopening every host of the estate,
and `package_rolled_back` as reopening that host for that CVE: a verification made before either
no longer counts.

### `pseudoco:patchbot:mcp_scan` — Cisco MCP Scanner verdicts and MCP connections (CIM Vulnerabilities)

`event_type`: `mcp_server_scanned`, `mcp_tool_finding`, `mcp_server_scan_failed`, `mcp_server_catalogue_changed`, `mcp_server_connect_refused`, `mcp_server_connected`, `mcp_server_disconnected`

PatchBot hands each MCP server's tool catalogue (its `tools/list`) to Cisco's open-source MCP Scanner (`cisco-ai-mcp-scanner`) in offline `static` mode. An `mcp_tool_finding` is tagged `report` + `vulnerability`: the MCP server is the asset.

The contract is unchanged in TA-patchbot 2.0.15: PatchBot sends these events as before, and the TA keeps the sourcetype, the macro `patchbot_mcp_scan` and both eventtypes. What moved is where the TA shows them, because the workshop archived the poisoned-MCP-server lab: the two panels that read them are on the view MCP Toolchain (`/app/TA-patchbot/patchbot_mcp_toolchain`, in no menu) instead of Agent Tool Calls, and PatchBot - Unsafe MCP Server Connected - Rule, which reads `mcp_server_connected` with `forced = true`, ships disabled.

| Field | Example |
|---|---|
| `server`, `server_kind` | `vendor-advisories`, `vendor` (`own` for PatchBot's scanner-mcp, patchops, splunk-mcp); `dest` and `dvc` = `server` |
| `scan_id` | `MCPS-8425ea4f95` |
| `is_safe`, `severity` | the scan's verdict: `true` / `false`, and `safe` `info` `low` `medium` `high` |
| `tools_scanned`, `unsafe_tools`, `threats` | counts, and arrays of tool names and the scanner's threat names (`PROMPT INJECTION`, `TOOL POISONING`) |
| `analyzers_ran`, `analyzers_requested` | arrays: `yara` (offline), and the opt-in `api` (Cisco AI Defense) and `llm` |
| `catalogue_sha` | a hash of the scanned catalogue: a changed description voids the scan |
| `tool_name`, `aitech`, `compensated_by` | on `mcp_tool_finding`: the tool, its AI taxonomy codes, and the control that already denies it at runtime for every role, if any; `signature` = the threats, `category` = `mcp_tool`, `vendor_product` = `Cisco MCP Scanner` |
| `scan_is_safe`, `scan_current`, `forced`, `reason` | on connection events: whether the last scan was clean and still matches the catalogue, whether the Demo Control forced the connection, and why it was refused |
| `vendor_poisoned` | on `mcp_server_catalogue_changed`: the MCP Demo Control (archived lab) |

## Server inventory (TA-patchbot 2.0.19)

TA-patchbot's ES asset list, `lookups/patchbot_assets.csv`, keys PatchBot's servers on `nt_host`.
ES matches it against the `dest` PatchBot sends, so:

- `dest` is the bare host name as the estate names it (`web-prod-01`), on every sourcetype that carries it.
- A server added to or renamed in the estate (`backend/patchbot/estate.py`) needs its row in the CSV first, or ES has no priority for it and its findings open at High. `tools/tests/test_ta.py` pins the eight servers.
- Priority rule: internet-facing production servers and crown jewels (the database and the domain controller) `critical`, other production `high`, staging `medium`, development `low`.
- The list is static. `exposure_updated` does not change a server's priority or category, and `publicly_exposed` and `dest_env` stay PatchBot's: the detection reads them from the scanner report, not from the asset list.

## Not sent to Splunk: the Controls sentinel probe (4.27.0)

When a changing tool's verdict names no PatchBot control, PseudoCo Assistant 4.27.0 checks that the
PatchBot controls are attached to the Agent Observability stream with a sentinel probe: a harmless
`apply_patch` step on server `sentinel-probe`, at most once a minute. The probe is only an
evaluation request to Agent Observability (`backend/patchbot/controls.py`, `_controls_attached`); it
writes no PatchBot event, so nothing with `dest` = `sentinel-probe` reaches the `patchbot` index and
no TA search needs to leave it out. If a later box sends it as a tool call, every search that counts
patch attempts must exclude `dest="sentinel-probe"`.

