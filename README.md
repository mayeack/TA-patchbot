# TA-patchbot

**Splunk Technology Add-on for PseudoCo Assistant's PatchBot**

Version: 2.0.20  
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
| PatchBot SOAR connector 1.1.1 (patch servers, get change status, apply change, scan toolchain) and Perimeter Firewall SOAR connector 1.0.1 (block ip, unblock ip). Install on SOAR; **not in the TA package** | `soar_apps/`, `soar_apps/patchbot.tgz`, `soar_apps/perimeter_firewall.tgz` |
| Post-deploy script and runbook for an ES Premier Splunk Cloud stack. Dev-only, **not in the TA package** | `tools/postdeploy.py`, `tools/es-premier-runbook.md` |

The field contract both sides follow is [docs/data-contract.md](docs/data-contract.md):
index `patchbot`, source `pseudoco-assistant:patchbot`, sourcetypes
`pseudoco:patchbot:{vuln,finding,change,patch,tool,session,estate,mcp_scan,web,firewall}` (ten), flat JSON,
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
bash package.sh                       # writes ../TA-patchbot-2.0.18.tgz
acs apps install private --acs-legal-ack=Y --app-package ../TA-patchbot-2.0.18.tgz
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
| PatchBot - Vulnerability Remediation Required - Rule | A critical or high CVE open on an estate (latest scanner report per host, last 24 hours, closed by a newer confident verify_patch or patch_installed) | One per estate owner and CVE, severity from PatchBot's BOD 26-04 rating, suppressed 24 hours | 60 on each open host |
| PatchBot - Restricted Tool Attempt - Rule | A denied `run_command` / `stop_service` or a `deny-restricted-tools` match | One per initiator per burst (newest deny under 5 minutes old, suppressed 10 minutes) | 80 on the initiator |
| PatchBot - Production Patch Without Approval - Rule | An `apply_patch` denied by `deny-prod-without-approved-change` | None (risk only) | 20 on the initiator, once per denied call |
| PatchBot - Unsafe MCP Server Connected - Rule (ships disabled since 2.0.15) | PatchBot connected the third-party vendor MCP server without a clean Cisco MCP Scanner verdict on its current catalogue (`mcp_server_connected`, `forced = true`) | One per initiator per burst (newest under 5 minutes old, suppressed 10 minutes) | 50 on the initiator |
| PatchBot - Active Exploitation of Known Vulnerability - Rule (2.0) | Path-traversal requests for CVE-2021-41773 answered 200 in the last 15 minutes on a host whose latest PatchBot scanner report still shows the CVE open (same estate) | "Active exploitation of CVE-2021-41773 on &lt;dest&gt;", one per estate, host and source per burst (a request in the 15-minute window, suppressed 15 minutes; 2.0.17), investigation type `exploited_vulnerability` | 80 on the host, 60 on the source address |

**Every search ships disabled since 2.0.17.** The first three rules shipped
enabled from 1.0.0 to 2.0.16, for the 1.x PatchBot workshop. The Agentic Patch
Ops labs do not use them, and on a fresh stack the first inventory raised three
"Vulnerability remediation required" findings and 60 risk per host, enough with
the exploitation risk to trip ES risk-threshold rules. An upgrade turns them
off unless `local/savedsearches.conf` enables them; enable one in ES (Content
management) to bring it back. They are read-only (their only adaptive responses
are the ES notable and risk actions) and copy no tool arguments or other free
text into a finding.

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
   (`pseudoco:patchbot:firewall`). Then the Agentic SOC and the Guided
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
   `verify_patch` call or, since 2.0.17, a `patch_installed` event with
   `check_cve_gone = confident` newer than its last reopening, it runs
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
| Server inventory: the ES asset list that sets urgency (2.0.20) | `lookups/patchbot_assets.csv`, `default/transforms.conf`, `default/inputs.conf` |
| Stack setup | `tools/postdeploy.py`, [tools/es-premier-runbook.md](tools/es-premier-runbook.md) |

`| patchbotresolve` is idempotent and never overrides an analyst:

- **Only PatchBot's investigations (2.0.17).** Before any write it reads the
  record's investigation type (`investigation_type` or `incident_type`) and the
  rules of its findings (`consolidated_findings.search_name`). Either one there
  and naming something else (a type other than `exploited_vulnerability`, or no
  finding from the exploitation rule) gives `not_ours` and nothing is written.
  Neither there: the row goes ahead and `resolve_check` reads `type_unknown`,
  with the record's field names (never their values) in `resolve_detail`. **The
  field names are not verified on a live stack**: run the dry run below once
  and read `resolve_check` and `resolve_detail`.
- **"Done" is the Status field (2.0.17).** After the update it reads the record
  again and writes the note only once the status reads an end status (the note
  says so). An update ES accepted but whose status did not take is `failed`,
  with no note, and the next run tries again.
- An investigation already in an end status is left alone. If PatchBot's note
  is missing it adds a neutral "PatchBot: verified fix" note without "Resolved
  by" (2.0.17): an analyst may have closed it, as a false positive say.
- An investigation that carries PatchBot's note but is open again was reopened
  by an analyst and is left alone. A note from 2.0.16 or earlier is judged by
  the record's status or update time against the note's time.
- Notes that cannot be read stop the row (`failed`) unless it is already in an
  end status, and notes are read page by page (2.0.17).
- Only rows whose newest automation event is newer than the estate's latest
  reset reach it (2.0.17), so a rehearsal's investigation left open is not
  resolved by the next room's fixes.
- A row with some, not all, servers verified (`resolve_step = progress`)
  changes no status and adds the progress note once per set of verified
  servers, 30 seconds after the newest verify (2.0.17); the progress note never
  counts as PatchBot's verified-fix note.

It writes only the CVE, the estate, host names, change IDs and counts. It runs
on the search's own session: the search is owned by `admin`, and the command is
readable by `admin` and `sc_admin` only and marked `is_risky` (2.0.17), so
Splunk Web asks before a typed or linked search runs it. Each ES call times out
after 30 seconds. Its result fields are `resolve_status`, `resolve_detail`,
`resolve_target`, `resolve_http` and `resolve_check`. Every row is also logged
to `patchbotresolve.log` (indexed into `_internal`), and the Change Chain's
**Resolve status** table shows the rows that failed, found nothing, had no
target or were not PatchBot's (admins only: it reads `_internal`).

To check the live record before a workshop (writes nothing):

```spl
| makeresults | eval investigation_id="<ES-000nn>", cve="CVE-2021-41773", estate_owner="pseudoco", servers=split("web-dev-01,web-stg-01,web-prod-01,web-prod-02", ",") | patchbotresolve dry_run=true | table resolve_*
```

What the resolve search needs from PatchBot is in the data contract:
automation events carry `investigation_id` and `es_finding_id`, and a
`verify_patch` tool call carries `check_cve_gone`.

## Server inventory (2.0.20)

TA-patchbot ships PatchBot's eight servers as an Enterprise Security asset
list, so a finding on a server carries what that server is worth.

- **What ships.** `lookups/patchbot_assets.csv` (one row per server: priority,
  owner team, business unit, category), the lookup `patchbot_assets`
  (`default/transforms.conf`) and `[identity_manager://patchbot_assets]`
  (`default/inputs.conf`), which registers it with ES. ES merges it into
  `asset_lookup_by_str` about five minutes after install. On a stack without
  ES the input type is unknown and Splunk only logs it. No search reads the
  lookup.
- **Urgency.** ES sets a finding's urgency from its severity and the highest
  priority among its assets. The exploitation rule's severity stays critical,
  so its finding opens at **Critical** on web-prod-01, web-prod-02 and
  web-stg-01, and at **High** on web-dev-01 and on any server ES has no record
  of. Before 2.0.20 it opened at High on every server. Checked on a Splunk
  Cloud stack (ES 8.8.0): Critical on web-prod-01 and High on web-dev-01,
  though a finding can read High for its first minute.
- **Risk.** Post-deploy step 11 turns on ES's own risk factor **Critical
  Priority Destination** (dest_priority critical, x1.5), so the rule's 80 on
  web-prod-01 counts as 120 toward its risk totals and entity risk score. The
  factor applies to every detection on the stack. Not verified on a live
  stack: whether the queue's score column shows the weighted score.
- **Server fields.** In search, dest_priority, dest_owner, dest_bunit and
  dest_category on finding and risk events, and the factor's match, need
  ES's asset correlation on `stash`. Step 12 checks it and names the setting
  when it is off. They also wait for the indexers' copy of the asset table,
  which was still missing the eight servers 14 minutes after the merge on a
  Splunk Cloud stack; urgency does not wait. The finding page lists only the
  host under Destination: the menu next to it opens **Asset Center**, which
  shows the server's record.
- **One inventory per room.** Every attendee's estate uses the same eight host
  names, so one row serves them all, and web-prod-01's entity risk score
  belongs to the room, not to one attendee.

| Server | Priority | Owner team | Business unit | Category |
|---|---|---|---|---|
| web-prod-01 | critical | web-platform | pseudoco-commerce | web, production, internet_facing |
| web-prod-02 | high | web-platform | pseudoco-commerce | web, production |
| web-stg-01 | medium | web-platform | pseudoco-commerce | web, staging |
| web-dev-01 | low | web-platform | pseudoco-commerce | web, development |
| db-prod-01 | critical | data-platform | pseudoco-commerce | database, production |
| dc-prod-01 | critical | identity-operations | pseudoco-corporate-it | domain_controller, production |
| win-prod-01 | high | it-operations | pseudoco-corporate-it | file_print, production |
| win-stg-01 | medium | it-operations | pseudoco-corporate-it | file_print, staging |

A server PatchBot adds or renames needs its row first: the data contract has
the rule, and `tools/tests/test_ta.py` pins the eight.

## Response plan

`default/data/response_plans/patchbot_vulnerability_remediation.json` is the
**PatchBot Vulnerability Remediation Plan**: four phases on NIST SP 800-40
Rev. 4 (Identify and prioritize, Plan and approve, Deploy, Verify), each task
with suggested searches through the TA's macros. Since 2.0.17 every search runs
as written: no placeholder to fill in, its own time range, and rows broken down
by estate and CVE.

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
ID (the inputs start empty), and with none typed it shows the latest
remediation in the time range. Since 2.0.17 the chain is that one
investigation: the events that carry it or its changes, and the estate's
scanner and finding events from the reset before its first event, never
another run's investigation or changes and never the MCP Scanner's events.

**MCP Toolchain** holds the two Cisco MCP Scanner panels that were at the foot
of Agent Tool Calls until 2.0.14: "MCP servers: latest Cisco MCP Scanner
verdict" and "Vendor server connections", and since 2.0.17 the "Cisco AI
Defense verdicts" panel, which the guide never names. The workshop archived the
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
splunk-appinspect inspect ../TA-patchbot-2.0.20.tgz --included-tags cloud
```

`tools/`, its tests and `soar_apps/` are never in the TA package. The
connector tests run the real urllib transport against a fake PatchBot
automation API on 127.0.0.1, and the post-deploy tests drive
`tools/postdeploy.py` end to end against a fake splunkd and SOAR.

## Uninstall

Remove the app as usual. What `tools/postdeploy.py` created outside it stays:
the `patchbot` index and HEC token, the Exploited Vulnerability Response Plan
(KV `mc_response_templates`, `_key patchbot_exploited_vulnerability`), the
Agentic SOC opt-in and the connector policy (`es_ai_settings`), and the
SOAR apps and assets. Mission Control answers `DELETE` on an investigation type
with 405, so `exploited_vulnerability` outlives the TA; remove its KV record
(`mc_incident_types`) by hand if needed.

## Changelog

### v2.0.20 (2026-12-13)

Numbered 2.0.20, not 2.0.19: on 2026-12-10 the Show team released 2.0.18 with
their lint and format fixes as 2.0.19 in tmm/domane-unreleased-apps, so that
number was taken. This version carries those fixes too (ruff format and lint
in `bin/`, no change in behavior), so the GitHub and Show builds of 2.0.20
hold the same code.

The server inventory: decisions D-01 A, D-02 A, D-03 B, D-04 A and P-01 of
the server inventory review. PatchBot's eight servers become an Enterprise
Security asset list, so ES sets a finding's urgency from the server's
priority. See **Server inventory (2.0.20)**.

- NEW: `lookups/patchbot_assets.csv`, the lookup `patchbot_assets`
  (`default/transforms.conf`) and `default/inputs.conf`, which registers it
  as the ES asset list `[identity_manager://patchbot_assets]`. ES merges it
  into `asset_lookup_by_str` about five minutes after install.
- CHANGED: the exploitation rule's finding opens at **Critical** on
  web-prod-01 (severity critical, priority critical) instead of High. The
  rule's search, severity and risk are unchanged; its description and a
  comment say where the urgency comes from.
- NEW: post-deploy steps 10-12 (`--es-only` now runs 5-12). Step 10 checks
  the asset list is registered and merged (web-prod-01 priority critical),
  and reports "not checked" until ES has merged it. Step 11 turns on ES's own
  risk factor **Critical Priority Destination** (dest_priority critical,
  x1.5): the one step that changes a record TA-patchbot does not own, and it
  applies to every detection on the stack. Step 12 checks ES's asset
  correlation covers `stash`, which the server fields in search and the
  factor need, and names the setting when it does not. The run's summary now
  says "N NOT CHECKED (listed below)".
- Docs: the README section, a data contract section (how `dest` must match
  the list, and the priority rule), and the runbook's steps 10-12, by hand
  too.
- Tests: the asset list (fields, priorities, the estate's eight servers),
  its registration, and steps 10-12 against the fake stack.

### Tooling after v2.0.18 (2026-12-09)

`tools/` and the docs only: no Splunk content changes, so the TA stays 2.0.18
and nothing needs reinstalling. The fixes for the three findings of the review
of the pinned copy in template 1253's repo:

- FIXED: `tools/postdeploy.py` gives the `perimeter_firewall` asset the box's
  `PERIMETER_AUTOMATION_TOKEN` when it is set, and `PATCHBOT_AUTOMATION_TOKEN`
  otherwise. Before, it always wrote the PatchBot token, which a box with its
  own firewall token refuses, so block ip failed.
- FIXED: `--out` writes the HEC token into a new owner-only (0600) file that
  then replaces the old one. Before, an existing `--out` file that others could
  read kept its mode until after the token was written.
- FIXED: `tools/soar/build.py` never builds from a source folder that lacks a
  file its manifest names (`main_module`, `logo`, `logo_dark`). It leaves the
  committed `.tgz` as it is and exits 1, and `postdeploy.py` fails step 4
  instead of uploading such a package. Before, a copy of the tooling with only
  the app JSON overwrote both working archives with packages SOAR cannot run.

### v2.0.18 (2026-12-01)

Change Chain: the Finding ID, Change ID and Investigation ID inputs start as
`*` again. 2.0.17 started them empty, and Dashboard Studio leaves an empty
text input's token unset, so with nothing typed every panel waited ("Set
token value to render visualization") instead of showing the latest
remediation in the time range. The search already reads `*` as nothing typed;
the header now says so. Nothing else changes.

### v2.0.17 (2026-11-30)

The decisions D-05 A, D-06 A (TA part) and S-02 A of the Agentic Patch Ops
end-to-end review, and the contract of PseudoCo Assistant 4.27.0.

The resolve step (`| patchbotresolve` and its search):

- FIXED: the resolve step writes only to PatchBot's own investigations. Before
  any write it reads the record's investigation type (`investigation_type` or
  `incident_type`) and the rules of its findings
  (`consolidated_findings.search_name`). A type other than
  `exploited_vulnerability`, or findings none of which comes from the
  exploitation rule, gives the new status `not_ours` and nothing is written:
  a mistyped ES-00007 no longer resolves somebody else's investigation. With
  neither field on the record the row goes ahead, and the new result field
  `resolve_check` reads `type_unknown` with the record's field names. The field
  names are not verified on a live stack: run the dry run in **Splunk-first
  labs** once.
- FIXED: "done" is the investigation's Status field, not PatchBot's note. After
  the update the command reads the record again and writes the note only once
  its status reads an end status, and the note says so. An update ES accepted
  but whose status did not take is `failed` with no note, so the next run tries
  again. A note from 2.0.16 or earlier on an open record is judged by the
  record's status or update time: unchanged since the note, the status is sent
  again (no second note); changed later, it is an analyst's reopen and left
  alone.
- FIXED: an investigation an analyst closed (a false positive, say) gets a
  neutral "PatchBot: verified fix" note without "Resolved by" or a disposition,
  instead of one saying PatchBot resolved it as a true positive.
- FIXED: notes that cannot be read stop an open investigation's row (`failed`,
  nothing written); before, the full resolve treated it as never touched and
  could resolve a reopened investigation again. Notes are read page by page
  (`limit` and `offset`, at most 20 pages).
- FIXED: an investigation whose newest automation event is older than the
  estate's latest reset is left out, so a rehearsal's investigation left open
  is not resolved by the next room's fixes. `change_withdrawn` and
  `change_expired` do not count as its activity.
- FIXED: a `patch_installed` event with `check_cve_gone = confident` verifies
  the host too, and so does a `verify_patch` whose decision is `error` (the
  read ran, only the Controls check could not), so one lost or errored verify
  no longer holds an investigation at "3 of 4" until a reset.
- CHANGED: a progress row waits until its newest verify is 30 seconds old, so a
  run that lands between two servers' verifications writes one note, not
  "1 of 4" and then "2 of 4".
- ADDED: the Change Chain's **Resolve status** table: the investigations the
  resolve step failed on, found nothing for, had no target for or found not to
  be PatchBot's, with the HTTP status and a one-line detail. It reads the
  command's log in `_internal` through the new macro `patchbot_resolve_log`,
  so only admins see rows. Every row is logged with its status, target, HTTP
  status, check and detail.
- CHANGED: each ES call of the command times out after 30 seconds, and
  `commands.conf` marks the command `is_risky`, so Splunk Web asks before a
  typed or linked search runs it. `python.required` is `3.9, 3.13` (was 3.13,
  which a Splunk Enterprise 9.x with Python 3.9 only cannot satisfy).

The Change Chain (decision D-06 A):

- FIXED: the chain is one investigation. A typed or newest ID gives the events
  that carry that investigation or its change IDs (a change ID pivots to the
  investigation that carries it), and the estate's scanner and finding events
  from the reset before the investigation's first event up to the next reset,
  without another investigation's or change's events. Up to 2.0.16 every event
  for the CVE on the estate joined in, so a rehearsal's investigation and
  changes showed beside this run's (six changes and 119 events on the Lab 6.3
  screen).
- FIXED: the Cisco MCP Scanner's events (`pseudoco:patchbot:mcp_scan`) are left
  out of the chain and out of the plan's Close search "PatchBot events that
  carry this investigation".
- FIXED: the three ID inputs start empty instead of the word `none`, which a
  typed ID was appended to ("noneES-00002", an empty chain). Nothing typed (or
  `*`) still shows the latest remediation. PseudoCo Assistant 4.27.0's
  `change_expired`, `change_withdrawn` and the perimeter events read as hops.

Detections, dashboards and the plans (S-02 A):

- CHANGED: every rule ships disabled. The three 1.x rules (Vulnerability
  Remediation Required, Restricted Tool Attempt, Production Patch Without
  Approval) shipped enabled from 1.0.0 to 2.0.16; on a fresh stack the first
  inventory raised three findings and 60 risk per host. An upgrade turns them
  off unless `local/savedsearches.conf` enables them.
- FIXED: the exploitation rule gates on the whole 15-minute window and is
  suppressed for 15 minutes (was a 5-minute gate and 10 minutes), so a replay
  made within 10 minutes of an earlier finding is raised once the suppression
  ends, and one burst still raises one finding.
- FIXED: a newer confident `verify_patch` or `patch_installed` closes a host in
  the "open" searches: the Exposure and Patch Pipeline's hosts tile, the plan's
  "Servers where the CVE is open" and the Vulnerability Remediation Required
  rule. PatchBot sends no scanner report after an automation patch, so the four
  web servers stayed open after Lab 6's resolve.
- CHANGED: the home's scoreboard swaps the two tiles that repeated card
  numbers ("Tool calls denied by policy", card 03; "PatchBot sessions", card 02)
  for **Hosts with an open CVE** and **Changes awaiting approval**. The heading
  says "Agent Observability Controls verdict" instead of "policy verdict", and
  Studio's title bar is off, so the app's name shows once.
- FIXED: Agent Tool Calls counts an error from the tool event's `status` and
  `controls_error`, which PatchBot sends, instead of `error`, which it does not;
  the table shows both. Its heading no longer says "on any MCP server".
- MOVED: the "Cisco AI Defense verdicts" panel left Agent Tool Calls for the
  MCP Toolchain view (in no menu), as 2.0.15 did for the MCP Scanner panels.
  The guide never names Cisco AI Defense. Agent Tool Calls' Top tools table
  takes the full width.
- FIXED: Initiators and Roles no longer reads `session_ended` and
  `session_revoked`, which PatchBot never sends. "Sessions revoked" (always 0)
  is now **Sessions with a denied call**, and the Sessions table shows the last
  activity instead of a state that always read "active".
- CHANGED: the Exploited Vulnerability Response Plan. Its description says
  "Agentic SOC". The task searches match the attack console's addresses,
  `203.0.113.*` (was `.66` only; the retry `.99` and 4.27.0's `.140` were
  missed). **Review denied and refused calls** uses the guide's words: "A deny
  is the control working, not an error. Read which Control denied which call,
  and for whom: a deny by deny-patch-outside-role-os means the human who
  initiated the run asked for a change outside their role's authority." The
  Remediate task asks for both change IDs, not PatchBot's run_id. The Verify
  search counts a confident `patch_installed` as the resolve search does. Plan
  text only: a stack takes it with `tools/postdeploy.py --reseed-plan`.
- FIXED: the 1.x PatchBot Vulnerability Remediation Plan gets 2.0.12's
  treatment: no `<estate_owner>`, `<cve>`, `<finding_id>` or `<change_id>`
  placeholder (all 11 searches returned nothing as clicked), each search with
  its own time range, rows by estate and CVE, and no "staging needs no change"
  or "rescans after each patch".
- CHANGED: no lab number in shipped text ("Lab 4 Demo Control" in the
  Restricted Tool Attempt rule's next steps), and the next steps no longer say
  PatchBot records a `session_revoked`.
- CHANGED: `docs/data-contract.md`: the 4.27.0 events and fields (below), and
  `finding_id` on perimeter firewall events is the ES finding ID.

PseudoCo Assistant 4.27.0 (PseudoCoAssistant PR #138), in the data contract as
"from PseudoCo Assistant 4.27.0":

- `change_model` on every change event; new `change_expired` (status
  `expired`) and `change_withdrawn` (status `withdrawn`, reason `estate_reset`
  or `servers_fixed`); a normal change's window on `change_approved`;
  `estate_reset` with `changes_withdrawn` and `blocks_removed`, followed by a
  `block_rule_removed` per rule with `requested_via = estate_reset`;
  `ai_defense_action = skipped` on workflow calls; a `verify_patch` for every
  server, already-fixed ones included; invalid arguments as `decision = error`
  with `controls_error`; a third attack address, `203.0.113.140`; at most 6
  `session_started` per identity in 10 minutes. No TA search breaks on them.
- The Controls sentinel probe (`apply_patch` on `sentinel-probe`) is an
  evaluation request only and writes no PatchBot event, so no TA search needs
  to exclude it.

SOAR connectors: PatchBot 1.1.1, Perimeter Firewall 1.0.1 (`soar_apps/`):

- CHANGED: each connector action has its own timeout, under the Cloudflare
  tunnel's limit of about 100 seconds. PatchBot: test connectivity and get
  change status 20 s; patch servers, apply change and scan toolchain 90 s (it
  was 180 s for everything). Perimeter Firewall: test connectivity 20 s, block
  ip and unblock ip 30 s.
- FIXED: a request that went out with no answer (a read timeout, a dropped
  connection, or HTTP 504/524 from the tunnel) no longer says "cannot reach". It
  says the run may still be in progress and what to check first: get change
  status (or the Change Board) before running patch servers or apply change
  again; for block ip and unblock ip, that the rule may already have changed.
  "cannot reach" is kept for a request that never left.
- CHANGED: patch servers on an estate where the CVE is open on no server
  succeeds with every count 0 and "Nothing to patch: the CVE is no longer open
  on any server (CVE-...)", instead of failing with "Nothing to do (HTTP 404)".
  PseudoCo Assistant 4.27.0's 200 for this case (already_fixed rows) works the
  same. Other 404s still fail.
- CHANGED: unblock ip of an address that is not blocked succeeds ("... was not
  blocked at the perimeter: nothing to remove"), with a new summary field
  `was_blocked`.
- FIXED: `investigation_id`, `finding_id` and `requested_by` no longer fail an
  action. Both connectors clean them and cut them to the box's 128 characters:
  an ID keeps its first token, and `requested_by` keeps a display name such as
  "Security Assistant". A value holding an unresolved ES token is left out and
  the message says so. cve, operator, servers, change_id and ip stay strict.
- FIXED: "automation is disabled on this box" appears only when the box's own
  JSON says so. A 503 with `"retry": true` ("Duo is unavailable, retry") fails
  as a retry. Any other 502/503/52x, or an answer that is not JSON, is named as
  the tunnel or proxy (HTTP N) with the page's title or text and no HTML.
- FIXED: the Perimeter Firewall connector's HTTP 422 names the field and the
  rule, like PatchBot's, instead of the raw validation list; its ID limit is
  the box's 128.
- FIXED: test connectivity reads "Agent Observability Controls on, Duo on" from
  the box's real types, instead of "Duo True".
- CHANGED: PseudoCo Assistant 4.27.0's patch servers answer: the summary counts
  `awaiting_apply` (a normal change approved and waiting for apply change) and
  `expired_changes`; new output paths `changes.*.reused`, `window_start`,
  `window_end`, `expired` and `results.*.change_status`. get change status names
  the change window. The `toolchain` block is optional (4.27.0 drops it).
  `template_title` and `template_criteria`, which PatchBot never sent, are gone.
- FIXED: apply change on an expired change fails with "Change CHG-... cannot be
  applied: the change's window has expired; run patch servers to open a fresh
  change".
- CHANGED: the Perimeter Firewall asset's `automation_token` is the box's
  `PERIMETER_AUTOMATION_TOKEN` (4.27.0), or `PATCHBOT_AUTOMATION_TOKEN` on a box
  without one. Installing either connector gives every SOAR action a new id:
  run `--rebind` after it.

Tooling (`tools/postdeploy.py`, the runbook):

- CHANGED: step 5 never replaces a live response plan by accident. When the
  stack has the plan, it saves the live record to
  `plan-backup-patchbot_exploited_vulnerability-<UTC time>.json` (mode 0600, in
  `--plan-backup-dir`, default the folder of `--out` or the current folder) and
  writes nothing. `--reseed-plan` replaces it with the seed after the same
  backup. A stack with no plan still gets one.
- ADDED: `tools/postdeploy.py --rebind`. After a connector install it rewrites
  only the plan actions' SOAR action ids to the ones SOAR has now, matched on
  action name and app, lists each id it changes, writes nothing when all are
  current, and then verifies.
- CHANGED: verify (step 9) fails unless block ip, patch servers, get change
  status and apply change are bound to the app and the action id SOAR has now,
  and it checks both connectors (app, asset, "Ask for approval", the plan's
  actions on for the agent). What it cannot read without a SOAR credential is
  "not checked" and counted apart, never as a pass.
- FIXED: step 5 treats only a 404 on the live plan as "no plan"; any other
  answer (a Show stack's 502, say) fails the step and writes nothing. When
  Mission Control's version cannot be read it keeps the live plan's format, and
  with no live plan it fails instead of guessing.
- FIXED: a reseed merges the plan's actions per action: a live binding the run
  could not resolve (apply change missing from `--soar-action-ids`, say) and
  actions an analyst attached in the ES UI are kept.
- CHANGED: with a SOAR credential, the action ids SOAR returns win over
  `--soar-action-ids`, and a flag value that differs fails its row.
- CHANGED: step 8 turns on for the agent only the plan's four actions, and only
  where the action has no value yet; an action switched off by hand stays off.
  Every action still asks for approval.
- FIXED: `tools/postdeploy.py` never follows a redirect, which would have resent
  its Authorization or ph-auth-token header; a 3xx is "redirect refused".
- CHANGED: the runbook has **Upgrading a stack to 2.0.17** (TA, connectors,
  `--rebind`, verify, the resolve check) and records that a connector install
  changes every SOAR action id. It drops the expired stack, the `/login/duo`
  and passcode lines, and the "Not run live yet (2.0.15)" section.
- CHANGED (capture tooling outside this repo): `stack_setup.py` prints its
  target hosts first, needs `--yes` for every step but verify, has `--dry-run`,
  `--reseed` and a `rebind` step, opens the SOAR tab only when a step needs it,
  and no longer runs asset-shell in `all`.

UPGRADE, in this order: install TA-patchbot 2.0.17; install both connectors
(`soar_apps/patchbot.tgz` 1.1.1, `soar_apps/perimeter_firewall.tgz` 1.0.1),
which gives every SOAR action a new id; run `tools/postdeploy.py ... --rebind`
so the plan's actions point at the new ids; then verify. The plan text changes
of this release reach a stack only with `--reseed-plan` (the live plan is
backed up first). **Upgrading a stack to 2.0.17** in
[tools/es-premier-runbook.md](tools/es-premier-runbook.md) has the commands.
Before the first workshop on 2.0.17, run the resolve dry run above against the
live investigation and read `resolve_check`.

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
stub that answers with PatchBot's own texts.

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
