# TA-patchbot

**Splunk Technology Add-on for PseudoCo Assistant's PatchBot**

Version: 1.1.0  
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
| Search-time JSON extraction, arrays as multivalue fields, CIM mappings (Vulnerabilities, Updates, Ticket Management, Authentication) | `default/props.conf` |
| Index and sourcetype macros (`patchbot_index`, `patchbot_events`, one per sourcetype) | `default/macros.conf` |
| Eventtypes and CIM tags | `default/eventtypes.conf`, `default/tags.conf` |
| BOD 26-04 timeline table and CVE catalog lookups | `default/transforms.conf`, `lookups/` |
| Four ES correlation searches (three findings, one risk-only rule) | `default/savedsearches.conf` |
| PatchBot Vulnerability Remediation Plan (NIST SP 800-40 Rev. 4 phases) | `default/data/response_plans/` |
| Home plus five Dashboard Studio dashboards | `default/data/ui/views/` |

The field contract both sides follow is [docs/data-contract.md](docs/data-contract.md):
index `patchbot`, source `pseudoco-assistant:patchbot`, sourcetypes
`pseudoco:patchbot:{vuln,finding,change,patch,tool,session,estate}`, flat JSON,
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
| PatchBot - Unsafe MCP Server Connected - Rule | PatchBot connected the third-party vendor MCP server without a clean Cisco MCP Scanner verdict on its current catalogue (`mcp_server_connected`, `forced = true`) | One per initiator per burst (newest under 5 minutes old, suppressed 10 minutes) | 50 on the initiator |

**All four ship enabled** (`disabled = 0`): the PatchBot workshop needs them
live, so an attendee's session reaches an ES finding with no enablement step.
They are read-only (their only adaptive responses are the ES notable and risk
actions) and copy no tool arguments or other free text into a finding. Turn
any of them off in `local/savedsearches.conf`.

## Response plan

`default/data/response_plans/patchbot_vulnerability_remediation.json` is the
**PatchBot Vulnerability Remediation Plan**: four phases on NIST SP 800-40
Rev. 4 (Identify and prioritize, Plan and approve, Deploy, Verify), each task
with suggested searches through the TA's macros.

The TA does **not** seed it: it ships no command and no seeding search. Seed
it once per stack into Mission Control's `mc_response_templates` KV
collection, as an admin. Mission Control stores every string URL-encoded
(`encodeURIComponent`: parentheses and `!~*'` stay literal), so encode on
write and drop the `_comment` key:

```bash
python3 - <<'EOF' > patchbot_plan.json
import json, time, urllib.parse
def enc(o):
    if isinstance(o, dict):
        return {k: enc(v) for k, v in o.items() if not k.startswith('_comment')}
    if isinstance(o, list):
        return [enc(v) for v in o]
    if isinstance(o, str):
        return urllib.parse.quote(o, safe="!~*'()")
    return o
plan = json.load(open('default/data/response_plans/patchbot_vulnerability_remediation.json'))
plan['create_time'] = plan['update_time'] = int(time.time())
print(json.dumps(enc(plan)))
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

All are Dashboard Studio, dark, absolute layout. The five dashboards have a
time range input (default last 24 hours); the Change Chain also takes a
finding ID, change ID or investigation ID.

## Development

```bash
python3 -I -m unittest discover -s tools/tests     # conf, macro, lookup, dashboard, nav and version checks
bash package.sh                                    # ../TA-patchbot-<version>.tgz
splunk-appinspect inspect ../TA-patchbot-1.1.0.tgz --included-tags cloud
```

`tools/` and its tests are never packaged.

## Changelog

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
