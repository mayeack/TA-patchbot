# TA-patchbot

**Splunk Technology Add-on for PseudoCo Assistant's PatchBot**

Version: 2.0.16  
Author: Splunk AI Governance Team  
License: Apache 2.0

---

## Overview

PatchBot is the patch-operations agent in PseudoCo Assistant. It scans an
attendee's synthetic estate, opens findings, asks the Change Board for
changes, applies synthetic patches and checks them, and every tool call it
makes goes through Cisco Agent Observability Controls (allow, deny, steer,
observe) and Cisco AI Defense. PseudoCo Assistant sends all of it to Splunk
over HTTP Event Collector.

TA-patchbot **ingests nothing itself**. It gives those events search-time
knowledge, Enterprise Security content and dashboards:

| What | Where |
|---|---|
| Search-time JSON extraction, arrays as multivalue fields, CIM mappings (Vulnerabilities, Updates, Ticket Management, Authentication, Web) | `default/props.conf` |
| Index and sourcetype macros (`patchbot_index`, `patchbot_events`, one per sourcetype) | `default/macros.conf` |
| Eventtypes and CIM tags | `default/eventtypes.conf`, `default/tags.conf` |
| BOD 26-04 timeline table and CVE catalog lookups | `default/transforms.conf`, `lookups/` |
| Five ES correlation searches (four findings, one risk-only rule) and the resolve search | `default/savedsearches.conf` |
| `\| patchbotresolve`: resolves the ES investigation once PatchBot has verified every fix (ES public API) | `bin/`, `lib/splunklib`, `default/commands.conf` |
| PatchBot Vulnerability Remediation Plan (NIST SP 800-40 Rev. 4 phases) and the Exploited Vulnerability Response Plan (Contain, Remediate, Verify, Close) | `default/data/response_plans/` |
| Home plus five Dashboard Studio dashboards, and the MCP Toolchain view that is in no menu | `default/data/ui/views/` |
| PatchBot SOAR connector (patch servers, get change status, apply change, scan toolchain). Installs on SOAR; **not in the TA package** | `soar_apps/patchbot/`, `soar_apps/patchbot.tgz` |
| Post-deploy script and runbook for an ES Premier Splunk Cloud stack. Dev-only, **not in the TA package** | `tools/postdeploy.py`, `tools/es-premier-runbook.md` |

The field contract both sides follow is [docs/data-contract.md](docs/data-contract.md):
index `patchbot`, source `pseudoco-assistant:patchbot`, sourcetypes
`pseudoco:patchbot:{vuln,finding,change,patch,tool,session,estate,mcp_scan,web}`, flat JSON,
arrays arriving as `x{}` and normalized to `x`. PatchBot never writes to
`gen_ai_log`, so it never changes the AI Governance (TA-gen_ai_cim) counts.

## Installation

### Prerequisites

1. Splunk Enterprise 9.0+ or Splunk Cloud Platform.
2. Splunk Enterprise Security 8.x for the findings, risk and response plan
   (the dashboards and CIM mappings work without it).
3. Splunk Common Information Model add-on, for the CIM data models.

### 1. Install the app

Splunk Enterprise:

```bash
cp -r TA-patchbot $SPLUNK_HOME/etc/apps/
$SPLUNK_HOME/bin/splunk restart
```

Splunk Cloud Platform (private app; ACS vets the package with AppInspect
first and asks for your splunk.com credentials):

```bash
bash package.sh                       # writes ../TA-patchbot-1.1.0.tgz
acs apps install private --acs-legal-ack=Y --app-package ../TA-patchbot-1.1.0.tgz
```

### 2. Create the index and a HEC token

The app cannot create an index on Splunk Cloud, so both are provisioning
steps. On Splunk Cloud, with the ACS CLI logged in to the stack
(`acs config add-stack <stack>`, `acs config use-stack <stack>`, `acs login`):

```bash
acs indexes create --name patchbot --data-type event --searchable-days 90
acs hec-token create --name patchbot \
    --default-index patchbot --allowed-indexes patchbot \
    --default-source pseudoco-assistant:patchbot
acs hec-token describe patchbot        # the token value, once ACS has created it
```

ACS answers the create with the token's name only; read the value with
`describe` once it exists. On Splunk Enterprise, create the index under
**Settings > Indexes** and the token under **Settings > Data inputs > HTTP
Event Collector**, with `patchbot` as its default and only allowed index.

The token must allow the index PatchBot writes to; the sourcetype comes from
each event, so leave the token's default sourcetype empty.

### 3. Point PatchBot at it

On the PseudoCo Assistant box, set:

| Setting | Value |
|---|---|
| `PATCHBOT_HEC_URL` | The stack's HEC address: `https://http-inputs-<stack>.splunkcloud.com:443` on Splunk Cloud (not `<stack>:8088`), `https://<host>:8088` on Splunk Enterprise. PatchBot posts to the event endpoint, `/services/collector/event`. |
| `PATCHBOT_HEC_TOKEN` | The token value from step 2 |
| `PATCHBOT_HEC_INDEX` | `patchbot` (or the index you created) |

Then restart PseudoCo Assistant so it reads them.

### 4. Verify

```spl
`patchbot_events` earliest=-1h | stats count by sourcetype, event_type
```

Every sourcetype PatchBot has used shows up, and on a scanner report
`dest`, `cve` and `severity` resolve. If `PATCHBOT_HEC_INDEX` names another
index, override the macro in `local/macros.conf`:

```ini
[patchbot_index]
definition = index=<your index>
iseval = 0
```

Every search in the app (rules, plan, dashboards) reads through that macro.

## Correlation searches

| Search | Fires | Finding | Risk |
|---|---|---|---|
| PatchBot - Vulnerability Remediation Required - Rule | A critical or high CVE open on an estate (latest scanner report per host, last 24 hours) | One per estate owner and CVE, severity from PatchBot's BOD 26-04 rating, suppressed 24 hours | 60 on each open host |
| PatchBot - Restricted Tool Attempt - Rule | A denied `run_command` / `stop_service` or a `deny-restricted-tools` match | One per initiator per burst (newest deny under 5 minutes old, suppressed 10 minutes) | 80 on the initiator |
| PatchBot - Production Patch Without Approval - Rule | An `apply_patch` denied by `deny-prod-without-approved-change` | None (risk only) | 20 on the initiator, once per denied call |
| PatchBot - Unsafe MCP Server Connected - Rule (ships disabled since 2.0.15) | PatchBot connected the third-party vendor MCP server without a clean Cisco MCP Scanner verdict on its current catalogue (`mcp_server_connected`, `forced = true`) | One per initiator per burst (newest under 5 minutes old, suppressed 10 minutes) | 50 on the initiator |
| PatchBot - Active Exploitation of Known Vulnerability - Rule (2.0) | Path-traversal requests for CVE-2021-41773 answered 200 in the last 15 minutes on a host whose latest PatchBot scanner report still shows the CVE open (same estate) | "Active exploitation of CVE-2021-41773 on &lt;dest&gt;", one per estate, host and source per burst (newest under 5 minutes old, suppressed 10 minutes), investigation type `exploited_vulnerability` | 80 on the host, 60 on the source address |

**The first three rules ship enabled** (`disabled = 0`): the PatchBot workshop
needs them live, so an attendee's session reaches an ES finding with no
enablement step. They are read-only (their only adaptive responses are the ES
notable and risk actions) and copy no tool arguments or other free text into
a finding. Turn any of them off in `local/savedsearches.conf`.

**PatchBot - Unsafe MCP Server Connected - Rule ships disabled since 2.0.15.**
It shipped enabled from 1.1.0 to 2.0.14, so an upgrade turns it off unless
`local/savedsearches.conf` enables it. The workshop archived the
poisoned-MCP-server lab it belonged to. The rule itself is unchanged: enable it
in ES (Content management) to bring it back.

**The 2.0 exploitation rule and the resolve search ship disabled.** The rule
names the investigation type `exploited_vulnerability`, which a stack does not
have until `tools/postdeploy.py` creates it; the resolve search writes to ES.
The post-deploy script enables both (see below).

## Splunk-first labs (2.0)

The Agentic Patch Ops labs start and end in Enterprise Security; PatchBot is
the hands:

1. An attendee replays a CVE-2021-41773 exploitation from the lab's attack
   console. PatchBot sends the requests as `pseudoco:patchbot:web` events
   (CIM Web). **PatchBot - Active Exploitation of Known Vulnerability - Rule**
   joins them with PatchBot's latest scanner report and raises the finding,
   with risk on the host and the source and next steps that name the
   PatchBot connector actions.
2. The response plan's Contain task **Block the source address** runs the
   Perimeter Firewall SOAR connector's **block ip** on the finding's source:
   the perimeter drops that address's connections from then on
   (`pseudoco:patchbot:firewall`). Then the AI SOC analyst and the Guided
   Response agent run the PatchBot SOAR connector's **patch servers**, naming
   the operator. The connector's
   actions are on "Ask for approval". PatchBot takes the operator's role from
   Cisco Duo; the Agent Observability Controls deny a Windows Patch Operator
   on the Linux web servers.
3. For a Linux Patch Operator the standard change for the non-production
   servers is applied automatically, and the normal change for the production
   servers waits for approval on PatchBot's Change Board. Within a
   minute or so of the standard change's verified fixes the investigation
   carries the note **PatchBot: progress**: the servers verified so far
   (web-dev-01, web-stg-01), the servers still waiting, and the changes with
   their change model. Its status does not change.
4. A Change Approver approves the normal change on the Change Board. The
   approval only records the decision (2.0.15). The plan's approval task,
   **Get the normal change approved** (the last Remediate task since 2.0.16),
   then runs **get change status**, which reads the approval, and **apply change**,
   with which Splunk SOAR has PatchBot patch the production servers under the
   approved change. The hand-off runs Change Board, Enterprise Security,
   PatchBot, never from the Change Board straight to PatchBot: the two will
   likely be different applications. PatchBot acts for the operator who
   opened the change, and a run later than the change's 2-hour window is
   steered (`steer-outside-window`) and leaves the change approved. The box
   must run with `PATCHBOT_APPLY_ON_APPROVAL=false`, set last, once the plan
   carries apply change (the runbook has the order); its `/health` reports
   `apply_on_approval`, and the connector's test connectivity says so.
5. **PatchBot - ES - Resolve Verified Investigations** runs every minute. When
   every host with an open report for the estate and CVE (last 7 days) has a
   `verify_patch` call with `check_cve_gone = confident` newer than its last
   reopening, it runs
   `| patchbotresolve`, which sets the investigation to Resolved (disposition
   True Positive - Suspicious Activity) with `inherit_fields=true` so the
   findings follow, and adds the note "PatchBot: verified fix" naming the
   changes and servers. A host's last reopening is its latest open report, a
   `package_rolled_back` of that CVE on it, or the estate's latest
   `estate_reset`, so a reset for the next room needs fresh verifications. On ES 8.8 Mission Control refuses `inherit_fields` (400 MC_0215, "not allowed to be updated"): the command then sends the same update without it and sets each included finding (the record's `consolidated_findings.event_id`) the same way, because ES 8.8 does not carry the status down.

| Piece | Where |
|---|---|
| Detection, resolve search | `default/savedsearches.conf` |
| `\| patchbotresolve` | `bin/patchbotresolve.py`, `bin/patchbot_es.py`, `lib/splunklib` (SDK 2.1.1) |
| Exploited Vulnerability Response Plan (Contain bound to block ip; Remediate to patch servers and, in its approval task, get change status and then apply change; Verify and Close carry searches) | `default/data/response_plans/patchbot_exploited_vulnerability.json` |
| PatchBot SOAR connector | `soar_apps/patchbot/` ([soar_apps/README.md](soar_apps/README.md)) |
| Perimeter Firewall SOAR connector (the Contain task's block ip) | `soar_apps/perimeter_firewall/` ([soar_apps/README.md](soar_apps/README.md)) |
| Stack setup | `tools/postdeploy.py`, [tools/es-premier-runbook.md](tools/es-premier-runbook.md) |

`| patchbotresolve` is idempotent and never overrides an analyst. It leaves
an investigation that is already in an end status alone, adding PatchBot's
note if a previous run missed it. It also leaves alone an investigation that
carries PatchBot's note but is open again: an analyst reopened it. A row with
some, not all, servers verified (`resolve_step = progress`) changes no status
and adds the progress note once per set of verified servers; the progress
note never counts as PatchBot's verified-fix note. It writes
only the CVE, the estate, host names, change IDs and counts. It runs on the
search's own session: the search is owned by `admin`, and the command is
readable by `admin` and `sc_admin` only. Its result fields are
`resolve_status`, `resolve_detail`, `resolve_target` and `resolve_http`.

What the resolve search needs from PatchBot is in the data contract:
automation events carry `investigation_id` and `es_finding_id`, and a
`verify_patch` tool call carries `check_cve_gone`.

## Response plan

`default/data/response_plans/patchbot_vulnerability_remediation.json` is the
**PatchBot Vulnerability Remediation Plan**: four phases on NIST SP 800-40
Rev. 4 (Identify and prioritize, Plan and approve, Deploy, Verify), each task
with suggested searches through the TA's macros.

The TA does **not** seed it in-product: no search or command writes plans.
The 2.0 Exploited Vulnerability Response Plan is seeded by
`tools/postdeploy.py` (step 5, with its SOAR task actions bound). Seed this
1.x plan once per stack into Mission Control's `mc_response_templates` KV
collection, as an admin, in the shape the stack's Mission Control reads:

- **ES 8.8 (Mission Control 6.8)**: plain text, with an id on every phase and
  task (`tools/postdeploy_steps.py`'s `mc_shape` adds them, stable across
  re-runs). Without phase ids, **Start investigation** on a finding whose type
  carries the plan fails ("Failure when ingesting finding").
- **ES 8.6 (Mission Control 6.6)**: plain text too, with the same ids. Mission
  Control 6.6.1 shows URL-encoded plan text undecoded (`%3A`, `%20`).
- **ES 8.5 (Mission Control 6.5)**: every string URL-encoded
  (`encodeURIComponent`: parentheses and `!~*'` stay literal).

```bash
python3 - <<'EOF' > patchbot_plan.json
import json, sys, time
sys.path.insert(0, 'tools')
import postdeploy_steps as steps
plan = steps.load_plan('default/data/response_plans/patchbot_vulnerability_remediation.json')
now = int(time.time())
plan['create_time'] = plan['update_time'] = now
steps.mc_shape(plan, now)
encoded = False    # True on ES 8.5: Mission Control 6.5 stores every string URL-encoded
print(json.dumps(steps.encode_plan(plan) if encoded else plan))
EOF
curl -k -u <admin> -H 'Content-Type: application/json' -d @patchbot_plan.json \
    https://<search-head>:8089/servicesNS/nobody/missioncontrol/storage/collections/data/mc_response_templates
```

To update a seeded plan, POST the same body to
`.../mc_response_templates/patchbot_vulnerability_remediation`. A response
plan never binds to a detection: assign it to an investigation type of your
own in ES (type names must be lowercase) and select that type on the
detection in `local/`, or add the plan to an investigation by hand.

## Dashboards

| Dashboard | View |
|---|---|
| Home (default view) | `TA-patchbot_home` |
| Exposure and Patch Pipeline | `patchbot_exposure_pipeline` |
| Initiators and Roles | `patchbot_initiators_roles` |
| Tool-Call Policy | `patchbot_tool_policy` |
| Agent Tool Calls | `patchbot_tool_calls` |
| Change Chain | `patchbot_change_chain` |
| MCP Toolchain (in no menu) | `patchbot_mcp_toolchain` |

All are Dashboard Studio, dark, absolute layout. The home opens on the
scoreboard (five headline numbers, last 24 hours), then one card per
dashboard. The five dashboards have a time range input (default last 24
hours); the Change Chain also takes a finding ID, change ID or investigation
ID, and with none typed it shows the latest remediation in the time range.

**MCP Toolchain** holds the two Cisco MCP Scanner panels that were at the foot
of Agent Tool Calls until 2.0.14: "MCP servers: latest Cisco MCP Scanner
verdict" and "Vendor server connections". The workshop archived the
poisoned-MCP-server lab, so the view is out of an attendee's sight: it is not
in the menu, no home card links to it, and it is not exported to other apps
(`metadata/default.meta`), so no Dashboards page outside this app lists it.
It opens by its address, `/app/TA-patchbot/patchbot_mcp_toolchain`, and has
the same time range input. To bring it back, add it to
`default/data/ui/nav/default.xml` and delete its stanza in
`metadata/default.meta`.

## Development

```bash
python3 -I -m unittest discover -s tools/tests     # conf, SPL, dashboard, resolve, connector and post-deploy tests
python3 tools/render_docs.py                       # regenerate the .html of every Markdown doc
python3 tools/soar/build.py                        # soar_apps/patchbot.tgz (reproducible; --check)
bash package.sh                                    # ../TA-patchbot-<version>.tgz
splunk-appinspect inspect ../TA-patchbot-2.0.16.tgz --included-tags cloud
```

`tools/`, its tests and `soar_apps/` are never in the TA package. The
connector tests run the real urllib transport against a fake PatchBot
automation API on 127.0.0.1, and the post-deploy tests drive
`tools/postdeploy.py` end to end against a fake splunkd and SOAR.

## Uninstall

Remove the app as usual. What `tools/postdeploy.py` created outside it stays:
the `patchbot` index and HEC token, the Exploited Vulnerability Response Plan
(KV `mc_response_templates`, `_key patchbot_exploited_vulnerability`), the
AI SOC analyst opt-in and the connector policy (`es_ai_settings`), and the
SOAR app and asset. Mission Control answers `DELETE` on an investigation type
with 405, so `exploited_vulnerability` outlives the TA; remove its KV record
(`mc_incident_types`) by hand if needed.

## Changelog

### v2.0.16 (2026-11-30)

- CHANGED: the Exploited Vulnerability Response Plan's approval task is now
  **Get the normal change approved** (was "Get the production change
  approved") and the third task of Remediate (was the first of Verify).
  Approving and applying the normal change is part of remediating; Verify
  keeps one task, **Confirm every server has a verified fix**. The task keeps
  its description and its two actions, get change status and then apply
  change; apply change's reason reads "Exploited Vulnerability Response Plan:
  Remediate". Phases: Contain 2 tasks, Remediate 3, Verify 1, Close 2.
- CHANGED: the plan's description names the approval and apply change inside
  Remediate, and the Close task "Record the time to remediate" says "a normal
  change that waited long on the Change Board".
- CHANGED: the exploitation rule's next steps follow the plan: step 4 is
  "Get the normal change approved" (was "Verify") and step 5 "Verify and
  close" (was "Close").
- UPGRADE: install the TA, then re-run `python3 tools/postdeploy.py --stack
  ... --es-only` (with a SOAR credential or `--soar-action-ids`) so the plan
  in `mc_response_templates` takes the new layout; "bound 4 task action(s)"
  as before. The renamed task gets new stable ids. Investigations that
  already exist keep the plan they were opened with; new ones get the new
  layout.

### v2.0.15 (2026-11-30)

Three changes: the concise dashboards (the first three items, built as 2.0.11
on a branch that was never merged; no 2.0.11 release was cut), the Cisco MCP
Scanner out of an attendee's sight (the next five), and a SOAR action that
applies an approved normal change (the rest).

- CHANGED: the home dashboard opens on the scoreboard. The order is now the
  heading, **Scoreboard, last 24h** with its five tiles, then the five
  numbered cards; before, the scoreboard was at the bottom. Only vertical
  positions moved (the canvas is 950 px tall, was 1000). The searches, the
  card numbers and counts and the tile titles are unchanged. The Scoreboard
  title no longer repeats two dashboard links: the cards link to all five.
- CHANGED: shorter text on all six dashboards. Every dashboard description
  and panel description is now at most 12 words, and the text under a
  dashboard's heading at most 25, in plain language, with a field name only
  where a reader needs it to read the panel (`duo_directory`, `trace_id`).
  They say "human", not "person", and name the Agent Observability Controls
  in full. The Agent Tool Calls heading no longer names the MCP Scanner.
  Apart from the two MCP panels that moved (below), no panel title, input,
  colour or position changed on the five dashboards, and no search except the
  Change Chain's (next item).
- CHANGED: the Change Chain shows the latest remediation on a first visit.
  With no ID typed (all three inputs still `none`) it matched nothing and
  showed eight "missing" hops. It now starts from the newest event in the
  time range that carries an `investigation_id` or, on an event without one,
  a `change_id`, exactly as if that ID had been typed. A typed finding,
  change or investigation ID works as before (wildcards, any case), and a
  time range with no such event still shows the empty chain.
- CHANGED: the Cisco MCP Scanner is out of an attendee's sight. The workshop
  archived its poisoned-MCP-server lab, and the guide, deck and demo no longer
  mention the scanner. The next four items hide it in the four places the app
  still showed it. Nothing was deleted, so each is easy to bring back, and
  PatchBot still scans its MCP servers and sends `pseudoco:patchbot:mcp_scan`
  events. Kept as they are: the SOAR connector's scan toolchain action, the
  `patchbot_mcp_scan` macro, the `mcp_scan` sourcetype with its eventtypes and
  tags, and the `toolchain` block in the connector's results.
- CHANGED: the panels "MCP servers: latest Cisco MCP Scanner verdict" and
  "Vendor server connections" moved, with their searches, from Agent Tool
  Calls to a new view, **MCP Toolchain** (`patchbot_mcp_toolchain`). It is in
  no menu, no home card links to it and it is not exported to other apps
  (`metadata/default.meta`), so it opens only by its address,
  `/app/TA-patchbot/patchbot_mcp_toolchain`. The Agent Tool Calls canvas
  shrank to what is left on it (1344 px tall, was 1680).
- CHANGED: **PatchBot - Unsafe MCP Server Connected - Rule** ships disabled
  (`disabled = 1`; it shipped enabled from 1.1.0 to 2.0.14). An upgrade turns
  it off unless `local/savedsearches.conf` enables it. The rule is otherwise
  unchanged: enable it in ES (Content management) to bring it back.
- CHANGED: the Exploited Vulnerability Response Plan's task **Review denied
  and refused calls** is two short paragraphs: a deny is an outcome, not an
  error, and a deny by `deny-patch-outside-role-os` means the wrong operator
  was named. Plan text only: `tools/postdeploy.py` step 5 writes it to
  `mc_response_templates`.
- CHANGED: the exploitation rule's next steps no longer send the analyst to
  scan toolchain after an HTTP 409, and its recommended actions no longer
  list scan toolchain.
- ADDED: the PatchBot SOAR connector's action **apply change**
  (`soar_apps/patchbot` 1.1.0, `POST /api/patchbot/automation/changes/{change_id}/apply`).
  Until now the Change Board's approval ran the production patches by itself.
  The approval now only records the decision, and Splunk SOAR tells PatchBot
  to apply the approved change, so the automation flows Change Board,
  Enterprise Security, PatchBot: the Change Board and PatchBot will likely be
  different applications. Parameters: `change_id` (required), and the optional
  `investigation_id`, `finding_id`, `requested_by` and `reason`, checked like
  patch servers' (an unresolved ES token is refused before any call). The
  summary holds `patched`, `denied`, `failed`, `already_fixed`, `change_id`,
  `status`, `approver`, `operator`, `run_id` and `simulated` (false). A deny
  is an outcome, for example `steer-outside-window` when the run comes after
  the change's 2-hour window. A change that cannot be applied (HTTP 409) is an
  action failure that names its status: "Change CHG-... cannot be applied
  (HTTP 409): its status is ...". That is a change awaiting approval, rejected,
  withdrawn or still a draft, an approved change that was not opened through
  patch servers, or a closed change with a server that is vulnerable again. A
  change applied before answers `already_fixed`, with no `run_id` and the
  operator from the change record. An over-long field (HTTP 422) fails with
  the field's name, for patch servers too. get change status stays a read.
  Test connectivity names the box's apply-on-approval setting when `/health`
  reports it.
- CHANGED: the Exploited Vulnerability Response Plan's Verify task **Get the
  production change approved** carries two actions, get change status and then
  apply change, and its description is two short paragraphs: a Change
  Approver approves the normal change on the Change Board and nobody approves
  their own request; then get change status reads the approval and apply
  change has PatchBot patch the production servers under the approved change,
  each call judged by the Agent Observability Controls. The exploitation
  rule's next steps (step 4) say the same and its recommended actions end
  with apply change; step 3 says the standard change is applied automatically
  and the normal change waits for approval, instead of "pre-approved".
- CHANGED: `tools/postdeploy.py` binds apply change in the Verify task like
  the other plan actions (on ES 8.8 by its SOAR app_action id:
  `--soar-action-ids "...,apply change=<id>"` through the ES pairing proxy) and
  step 8 puts it on "Ask for approval" with the connector's other actions. A
  stack whose SOAR still runs the connector 1.0.1 is told that apply change is
  not offered, and its Verify task keeps get change status only.
- CHANGED: the progress note's sentence about change models now reads
  "Normal changes wait for approval on the Change Board; once approved, Splunk
  SOAR's apply change action has PatchBot patch under them." It replaces
  "Standard changes are applied automatically; normal changes wait for
  approval on PatchBot's Change Board, and the approval runs their patches."
  A progress note already on an investigation is not written again for the
  new wording.
- CHANGED: the patch servers action's description (`patchbot.json`) no longer
  says "pre-approved" or that the approval runs the patches. Its behaviour is
  unchanged.

Needs the PatchBot build with the apply route (PseudoCoAssistant
`feat/patchbot-apply-change`). The box's `.env` setting
`PATCHBOT_APPLY_ON_APPROVAL` defaults to `true`, the approval patching by
itself, and apply change then finds every server already fixed. The labs set
it to `false`, and only after the plan carries apply change: with it off and
no apply change action in the plan, an approved normal change would never be
applied. The order, and the steps for a stack that already runs an earlier
2.0.x, are in **Apply-on-approval: turn it off last** and **Upgrading a stack
to 2.0.15** in [tools/es-premier-runbook.md](tools/es-premier-runbook.md).
apply change follows the route as PatchBot built it and is tested against a
stub that answers with PatchBot's own texts; it has not run against a box or a
stack yet.

### v2.0.14 (2026-11-30)

- ADDED: the **Perimeter Firewall** SOAR connector (`soar_apps/perimeter_firewall`, 1.0.0:
  test connectivity, block ip, unblock ip). It drives PseudoCo Perimeter Firewall, a synthetic
  perimeter firewall on the PseudoCo Assistant box that stands in for a real one such as Cisco
  Secure Firewall. The asset takes PatchBot's four values.
- CHANGED: the Exploited Vulnerability Response Plan's Contain task **Block the source address
  by hand** is now **Block the source address**, bound to Perimeter Firewall's block ip. The note
  is no longer required (the action run is the record), and a second search, **Perimeter firewall
  events for the source**, shows the rule and the dropped connections (as written, like the
  2.0.12 searches). The plan's description says to contain through block ip, and that standard
  changes are applied automatically while the normal change waits for approval. The exploitation
  rule's description, next steps and recommended actions (block ip first) no longer say to block
  by hand.
- ADDED: sourcetype `pseudoco:patchbot:firewall` (block_rule_added, block_rule_removed,
  connection_dropped), macro `patchbot_firewall`, eventtypes `patchbot_firewall_traffic` (CIM
  Network Traffic) and `patchbot_firewall_rule`.
- CHANGED: `tools/postdeploy.py` installs both SOAR apps and assets, binds each plan action to
  its own app, and puts both connectors on "Ask for approval". `tools/soar/build.py` packages
  both apps. Needs the box with the perimeter firewall (DemoBot `/api/perimeter`).

### v2.0.13 (2026-11-30)

- CHANGED: the Exploited Vulnerability Response Plan's wording, to match
  the workshop. **Patch every affected server through PatchBot** and its
  patch servers action now say that standard changes are applied
  automatically and normal changes wait for approval, instead of
  "pre-approved" changes and "production waits". **Review denied and
  refused calls** drops the Cisco AI Defense MCP Scanner refusal (HTTP 409)
  and "scan toolchain": the lab that showed them is archived. It now tells
  the analyst to run the patch again as an operator whose role covers the
  servers' OS. Plan text only: `tools/postdeploy.py` writes it to
  `mc_response_templates`, and the app runtime is unchanged.

### v2.0.12 (2026-11-30)

- FIXED: the Exploited Vulnerability Response Plan's task searches return
  data when clicked. ES runs a task's search exactly as written and fills
  nothing into it (not even its predefined `$investigation_id$` token, tested
  on ES 8.8), so the `<estate_owner>`, `<src>`, `<cve>` and
  `<investigation_id>` placeholders up to 2.0.11 made all nine searches return
  nothing. Each search now names the workshop's values: estate `pseudoco`,
  source `203.0.113.66` (the attack console) and `CVE-2021-41773`; the Close
  search lists every PatchBot event that carries an `ES-*` investigation ID,
  with an `investigation_id` column. Each search also carries
  `earliest=-24h latest=now`, because the investigation's Search tab starts
  on the last 30 minutes, and the per-minute chart uses `cont=false`. Plan
  text only: `tools/postdeploy.py` writes it to `mc_response_templates`. The
  app runtime is unchanged.

### v2.0.10 (2026-11-29)

- CHANGED: the Exploited Vulnerability Response Plan's task text. The
  Remediate task **Patch every affected server through PatchBot** now holds
  the Lab 3 example prompts for the ES Security Assistant, first as
  ravi.patel (a Windows Patch Operator, denied) and then as dana.lee (a
  Linux Patch Operator), so attendees can copy them from the plan. The two
  Contain tasks, which are done outside the lab, are shorter. The block
  task still requires its note and still tells the agent not to report
  containment as done. Plan text only: `tools/postdeploy.py` writes it to
  `mc_response_templates`. The app runtime is unchanged.

### v2.0.8 (2026-11-29)

- ADDED: a progress note on the ES investigation before it resolves. Until
  now the investigation showed nothing between the SOAR run and the
  resolve: **PatchBot - ES - Resolve Verified Investigations** passed a row
  to `| patchbotresolve` only once every server in scope was verified, which
  waits for the normal change's approval. Rows with some servers verified
  now reach the command too (`verified_count>0`, `resolve_step = progress`).
  Such a row changes no status: it adds one note, **PatchBot: progress**,
  naming the servers verified so far, the servers still waiting, and the
  changes with their change model (standard or normal), once per set of
  verified servers. In the labs it lands within a minute or so of the
  standard change verifying web-dev-01 and web-stg-01. The search now
  carries `verified_servers` and `change_models` (`<change id>:standard` or
  `:normal`). The note holds IDs, host names, the CVE and counts only. Its
  title and first words differ from the verified-fix note's, so it never
  reads as "an analyst reopened it". New result statuses: `progress_noted`
  and `progress_unchanged`. A hand-made row without counts resolves as
  before.

### v2.0.7 (2026-11-29)

- CHANGED: the home dashboard finishes the rename: its heading and its
  description now say **Agentic Patch Ops** instead of PatchBot, so the
  home no longer shows two names one above the other. The text that means
  the agent ("what PseudoCo Assistant's PatchBot sends", "Every tool call
  PatchBot made") and the PatchBot index, searches and SOAR connector keep
  their names.

### v2.0.6 (2026-11-29)

- CHANGED: the app's display name is now **Agentic Patch Ops**, after the
  workshop: the Apps menu, the app bar, Uploaded Apps (`app.manifest` title)
  and the home dashboard's title. The app ID stays `TA-patchbot`, so its
  folder, its URLs (`/app/TA-patchbot/...`), its saved searches, the AI SOC
  analyst opt-in key (`<rule>+TA-patchbot`) and the runbook are unchanged.
  The SOAR connector keeps its name, PatchBot.

### v2.0.5 (2026-11-26)

- CHANGED: Initiators and Roles counts every way a session gets its role. A
  new tile, "Duo-directory sessions (Splunk SOAR)", counts session starts with
  `auth_method=duo_directory`: a Splunk SOAR run for a named person, whose role
  comes from that person's groups in Duo's directory without a sign-in. Before,
  a stack where only Splunk SOAR had run PatchBot showed 2 sessions started next
  to 0 Duo-verified and 0 role-map sessions; the six tiles now add up.
- CHANGED: the dashboard's description and header, the subtitles of Sessions by
  role and sign-in method and of Duo groups, and the home card name the
  Duo-directory method. The Duo groups subtitle no longer calls those sessions
  Duo-verified. Both charts give `duo_directory` a fixed colour (#7B56DB, the
  purple it already had by default).
- CHANGED: `docs/data-contract.md` lists `duo_directory` among the
  `auth_method` values.

### v2.0.4 (2026-11-24)

Same app runtime as 2.0.3 (only this README, the runbook and the dev-only tools
changed): a stack on 2.0.3 does not need 2.0.4.

- FIXED: on Mission Control 6.6 and 6.7, `tools/postdeploy.py` step 5 wrote
  the Exploited Vulnerability Response Plan URL-encoded, and Mission Control
  6.6.1 (ES 8.6.1, 2026-11-23) showed that text undecoded: task
  descriptions kept `%3A`, `%2C`, `%3B` and `%3D`, and every suggestion name
  kept its `%20`. Plain text now starts at Mission Control 6.6, and the step
  reports "plain text, actions by name". Actions stay bound by name below 6.8;
  that binding has not been run live on 6.6.
- FIXED: reseeding a stack whose live plan an older TA wrote URL-encoded
  decodes the live plan first, so analyst-attached actions and playbooks still
  match their tasks and are carried over in plain text.
- CHANGED: the runbook (R2) and the 1.x plan's seeding recipe describe the
  three formats.

### v2.0.3 (2026-11-20)

Same app runtime as 2.0.2 (only this README and the dev-only tools changed): a
stack on 2.0.2 does not need 2.0.3.

- CHANGED: `tools/postdeploy.py` step 5 seeds the Exploited Vulnerability
  Response Plan in the shape the stack's Mission Control reads, and reports
  it. On Mission Control 6.8 (ES 8.8) that is the shape the ES UI writes:
  plain text; stable ids, times and working fields on every phase and task
  (without phase ids Start investigation failed); and plan actions bound by
  their SOAR app_action id (`action` = the id, `type` = the action name).
  Earlier Mission Control keeps the URL-encoded, by-name format.
- ADDED: `--soar-action-ids "patch servers=<id>,get change status=<id>"` for an
  ES 8.8 run through the ES pairing proxy, which never returns the action ids;
  without them (or a SOAR credential) the binding is reported, not written.
- CHANGED: the runbook and the 1.x plan's seeding recipe describe both formats;
  the runbook records the 2026-11-20 live run of the whole lab on ES 8.8.

### v2.0.2 (2026-11-20)

- FIXED: ES 8.8 stores a note with an empty title and folds the title into the
  content, so 2.0.1's `| patchbotresolve` did not recognise PatchBot's note on a
  resolved investigation and added another one every minute. It now recognises
  both shapes.
- FIXED: on ES 8.8 an investigation's findings stayed New after the resolve
  (no `inherit_fields`). In the run that resolves the investigation the command
  now sets each included finding (the record's `consolidated_findings.event_id`)
  to the same status and disposition.

### v2.0.1 (2026-11-20)

- FIXED: on ES 8.8 (Mission Control 6.8) `| patchbotresolve` failed with 400
  MC_0215 ("The following fields are not allowed to be updated:
  inherit_fields"). It now sends the update again without `inherit_fields` when
  Mission Control refuses it, and the note no longer claims the findings follow.

### v2.0.0 (2026-11-19)

Splunk-first Agentic Patch Ops: the labs start and end in Enterprise Security,
and PatchBot is the hands.

- ADDED: sourcetype `pseudoco:patchbot:web` (the attack console's requests),
  CIM Web: `src`, `dest`, `http_method`, `uri_path`, `url`, `status`,
  `bytes_out`, `http_user_agent`, plus `uri_query`, `action`, `site` and
  `vendor_product`. Eventtype `patchbot_web` (tag `web`), macros
  `patchbot_web` and `patchbot_cve_2021_41773_traversal`.
- ADDED: **PatchBot - Active Exploitation of Known Vulnerability - Rule**.
  It looks for path-traversal requests for CVE-2021-41773 answered 200 in
  the last 15 minutes, joined (by estate, host and CVE, without `join`) with
  PatchBot's latest scanner report that still shows the CVE open. Finding
  "Active exploitation of CVE-2021-41773 on <dest>", critical, investigation
  type `exploited_vulnerability`. Risk 80 on the host and 60 on the source
  address, which is also the threat object. Next steps and recommended
  actions name the PatchBot connector actions. Attacker-controlled request
  text stays in the index (R-SEC-001). Ships disabled.
- ADDED: **Exploited Vulnerability Response Plan**
  (`patchbot_exploited_vulnerability.json`): Contain (manual source block),
  Remediate (patch every affected server through PatchBot, bound to
  *patch servers*), Verify (bound to *get change status*), Close.
- ADDED: **PatchBot - ES - Resolve Verified Investigations** and
  `| patchbotresolve` (`bin/`, splunklib 2.1.1 in `lib/`). The search
  resolves the ES investigation and its findings, through the ES public API,
  once every server in scope has a verified fix, and adds a note naming the
  changes and servers. It is idempotent and respects analyst reopens. Ships
  disabled, owned by admin; the command is readable by admin and sc_admin
  only.
- ADDED: `soar_apps/patchbot`, the PatchBot SOAR connector 1.0.1 (test
  connectivity, patch servers, get change status, scan toolchain). A toolchain
  server passes when it is `SAFE` or `COMPENSATED` (every scanner finding is on
  a tool a deny Control refuses for every role); the summary names the
  compensating controls. The app is packaged
  reproducibly as `soar_apps/patchbot.tgz` by `tools/soar/build.py`. It is
  standard library only, follows no redirects and refuses unresolved ES
  tokens. Its summary counts patched, awaiting approval and denied servers.
- ADDED: `tools/postdeploy.py` and `tools/es-premier-runbook.md` for an ES
  Premier Splunk Cloud stack. They cover the index, HEC token and default
  search index, the SOAR app and asset, the plan and investigation type,
  enabling both searches, the AI SOC analyst opt-in with the preferred plan,
  and the connector on "Ask for approval".
- CHANGED: data contract: the `pseudoco:patchbot:web` sourcetype, the
  automation fields (`investigation_id`, `es_finding_id`, `requested_by`,
  `requested_via`, `change_model`) and `check_cve_gone` on `verify_patch`
  tool calls.
- CHANGED: `package.sh` ships `bin/` and `lib/` and leaves `soar_apps/` out.

### v1.1.0 (2026-11-18)

- ADDED: sourcetype `pseudoco:patchbot:mcp_scan` for Cisco MCP Scanner
  (`cisco-ai-mcp-scanner`) verdicts on PatchBot's MCP servers and the vendor
  server's connection decisions: macro `patchbot_mcp_scan`, eventtypes
  `patchbot_mcp_finding` (CIM Vulnerabilities: the MCP server is the asset,
  the scanner's threat names the signature) and `patchbot_mcp_scan`.
- ADDED: ES correlation search `PatchBot - Unsafe MCP Server Connected - Rule`
  (finding + risk 50 on the initiator), enabled like the other three.
- ADDED: Agent Tool Calls panels "MCP servers: latest Cisco MCP Scanner
  verdict" and "Vendor server connections".
- CHANGED: the data contract documents the new sourcetype.

### v1.0.0 (2026-11-18)

- ADDED: search-time normalization for the seven PatchBot sourcetypes:
  `KV_MODE = json`, JSON arrays (`hosts`, `servers`, `controls_matched`,
  `control_decisions`, `duo_groups`, `ai_defense_rules`) as multivalue fields,
  CIM Vulnerabilities, Updates, Ticket Management and Authentication
  mappings, eventtypes and tags.
- ADDED: macros `patchbot_index` (change per stack), `patchbot_events` and one
  per sourcetype; lookups `patchbot_bod2604_timelines` and
  `patchbot_cve_catalog`.
- ADDED: ES correlation searches
  `PatchBot - Vulnerability Remediation Required - Rule`,
  `PatchBot - Restricted Tool Attempt - Rule` and
  `PatchBot - Production Patch Without Approval - Rule`. **Exception: all three ship enabled**
  (`disabled = 0`) because the PatchBot workshop needs them live; each is
  read-only and carries its rationale in its stanza.
- ADDED: the PatchBot Vulnerability Remediation Plan (seed asset, not seeded
  by the TA).
- ADDED: the home dashboard and the Exposure and Patch Pipeline, Initiators
  and Roles, Tool-Call Policy, Agent Tool Calls and Change Chain dashboards.
