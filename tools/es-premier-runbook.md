# ES Premier runbook: set up a stack for the Splunk-first PatchBot labs

How to take an ES Premier Splunk Cloud stack and its paired SOAR from "TA-patchbot 2.0 installed"
to "an attendee's attack raises a finding, the Agentic SOC patches through PatchBot, and the
investigation resolves itself". `tools/postdeploy.py` does it in one run; every step also has a
Splunk Web path for a stack whose management port you cannot reach.

The stack and its paired SOAR are whatever you pass with `--stack` and `--soar-url`; nothing in the
script or this runbook names a default stack. Check both hosts in the first lines of the script's
output before a run that writes.

## What gets set up

| Step | What | `postdeploy.py` | By hand |
|---|---|---|---|
| 1 | Index `patchbot` | ACS, or the search head index manager | Settings > Indexes > New Index |
| 2 | HEC token `patchbot` (index `patchbot` only) | ACS, or `splunk_httpinput` | Settings > Data inputs > HTTP Event Collector |
| 3 | `patchbot` as a default search index of admin, ess_admin, ess_analyst | yes (never widens allowed indexes) | Settings > Roles > Indexes > Default |
| 4 | SOAR apps **PatchBot** and **Perimeter Firewall**, assets `patchbot` and `perimeter_firewall` | SOAR REST | SOAR > Apps > Install App, then Configure New Asset |
| 5 | Exploited Vulnerability Response Plan, and investigation type `exploited_vulnerability` carrying it | KV + Mission Control API | see R3 |
| 6 | Enable the detection and the resolve search | yes | ES > Content management; Settings > Searches, reports, and alerts |
| 7 | AI SOC analyst on for the detection, with the plan as its preferred plan | `es_ai_settings` `ai_triage_detections` | Configure > AI > AI SOC analyst > Detections |
| 8 | PatchBot and Perimeter Firewall connectors on "Ask for approval", default assets `patchbot` and `perimeter_firewall` | `es_ai_settings` `ai_triage_connectors` | Configure > AI > AI SOC analyst > Connectors |
| 9 | Verify: the detection, the plan's four actions bound to ids SOAR has now, the opt-in, both connectors | read-only | R5 |
| 10 | Asset list: `[identity_manager://patchbot_assets]` on, and merged by ES (web-prod-01 priority critical) (2.0.19) | read-only | see R3 |
| 11 | ES's own risk factor **Critical Priority Destination** on (dest_priority critical, x1.5; applies to every detection) (2.0.19) | ES risk factor endpoint | Security content > Risk factors |
| 12 | Asset correlation covers `stash`, so finding and risk events get the server fields in search and step 11's factor matches (2.0.19) | read-only | Configure > All configurations > Data > Assets and identities > Correlation setup |
| After a connector install | Rebind: only the plan actions' SOAR action ids (2.0.17) | `--rebind` | **Upgrading a stack to 2.0.17** |
| Last | On the box: `PATCHBOT_APPLY_ON_APPROVAL=false`, then restart, then test connectivity (2.0.15) | no: the script never touches the box | **Apply-on-approval: turn it off last** |

The two searches of step 6 ship disabled. The detection names `exploited_vulnerability`, and ES
reports a missing type and opens the finding as the default type (no plan) until step 5 has run.
The resolve search writes to ES. A third search, **PatchBot - Unsafe MCP Server Connected - Rule**,
ships disabled since 2.0.15 and no step enables it: see **Out of sight since 2.0.15** below.

## R0. Before you start

- **TA-patchbot 2.0** is installed: Splunk Web > Apps > Install app from file >
  `TA-patchbot-<version>.tgz` (built by `bash package.sh`; it passes Splunk Cloud vetting, then
  "Acknowledge and Install"; no restart needed).
- **SOAR is paired** (Configure > Splunk SOAR > Pairing shows the paired tenant). The AI SOC
  analyst's Connectors and Detections pages appear only after pairing.
- **The PatchBot box** runs the DemoBot build with the automation API
  (`docs/patchbot-automation-api.md`) and has:
  - `PATCHBOT_AUTOMATION_TOKEN`: a long random value. Without it the automation routes answer 503.
  - Optionally `PERIMETER_AUTOMATION_TOKEN`, the perimeter firewall's own token (PseudoCo
    Assistant 4.27.0). While it is unset the firewall takes `PATCHBOT_AUTOMATION_TOKEN`.
  - `PATCHBOT_AUTOMATION_OWNER`: the shared estate, default `pseudoco`.
  - `PATCHBOT_HEC_URL` = `https://http-inputs-<stack>.splunkcloud.com:443/services/collector/event`,
    `PATCHBOT_HEC_TOKEN` (step 2) and `PATCHBOT_HEC_INDEX = patchbot`.
  - Optionally `PATCHBOT_SPLUNK_MCP_URL`, so PatchBot reads the investigation through the Splunk MCP
    Server; a failed read is reported, never fatal.
  - `PATCHBOT_APPLY_ON_APPROVAL` (2.0.15), in the box's `.env`: what a Change Board approval does to
    a normal change. The default, `true`, is the approval patching by itself. The labs need `false`:
    the approval then only records the decision, and the plan's **apply change** action has
    PatchBot patch under the approved change. **Leave it on while you set the stack up and turn it
    off last**: the order is in **Apply-on-approval: turn it off last** below. A box that does not
    report `apply_on_approval` on `/health` is older than the apply route: apply change answers
    404 there.
- **splunkd :8089 reachable** from where you run the script. On Splunk Cloud that is the
  `search-api` IP allowlist. Changing it is a security setting and your call: ACS
  `ip-allowlist` for the feature `search-api`, or ask the stack owner. Otherwise use R3 for the
  ES side and run only `--soar-only` here.

## R1. Run the post-deploy script

```bash
export SPLUNK_ADMIN_PASSWORD='...'          # or SPLUNK_TOKEN (a Splunk authentication token)
export SPLUNK_ACS_TOKEN='...'               # optional: steps 1-2 through ACS
export SOAR_AUTH_TOKEN='...'                # ph-auth-token of a SOAR admin (or SOAR_PASSWORD + --soar-username)
export PATCHBOT_ACCESS_KEY='...'            # the room access key
export PATCHBOT_AUTOMATION_TOKEN='...'      # the box's PATCHBOT_AUTOMATION_TOKEN
export PERIMETER_AUTOMATION_TOKEN='...'     # only if the box sets one: the perimeter_firewall asset's token
```

```bash
python3 tools/postdeploy.py --stack https://<stack>.splunkcloud.com --soar-url https://<soar>.soar.splunkcloud.com --patchbot-url https://pseudocoassistant.com --out patchbot-stack.json --soar-smoke-test --dry-run
```

Read the per-step report, then run the same command without `--dry-run`. Secrets are read from the
environment only and printed by their last 4 characters; the HEC token goes to `--out` (mode 0600).
Every step is idempotent: a re-run converges and writes only what changed. The plan is the one
exception, on purpose (2.0.17): once a stack has a plan, a re-run saves it to a backup file and
leaves it as it is (R2).

Useful switches:

- `--soar-only` runs step 4 and needs no splunkd.
- `--es-only` runs steps 5-12. With no SOAR credential it finds the PatchBot app and asset through
  the ES pairing proxy, read-only, to bind the plan.
- `--reseed-plan` replaces a live plan with the seed (2.0.17). Without it, step 5 on a stack that
  already has the plan saves the live record to `plan-backup-patchbot_exploited_vulnerability-<UTC
  time>.json` (mode 0600) and writes nothing. With it, the same backup is taken first. A reseed
  restores the seed's text and searches over any hand edit and gives a renamed task a new id.
- `--plan-backup-dir <dir>`: where that backup goes. Default: the folder of `--out`, or the
  current folder.
- `--rebind` runs only the rebind and then verify (2.0.17): it rewrites each plan action's SOAR
  action id to the one SOAR has now and changes nothing else (R2). Run it after every connector
  install.
- `--soar-action-ids "block ip=<id>,patch servers=<id>,get change status=<id>,apply change=<id>"`
  gives the SOAR app_action ids an ES 8.8 plan binds by, for a run through the ES pairing proxy,
  which lists the action names but never their ids. With a SOAR credential the script reads the
  ids itself, and since 2.0.17 SOAR's ids win: a flag value that differs fails its row and is not
  written. In a signed-in SOAR tab the ids are in `/rest/app_action?_filter_app=<app id>`, once
  for the PatchBot app (patch servers, get change status, apply change) and once for the
  Perimeter Firewall app (block ip). **A connector install changes every action id**, even a
  reinstall of the same app, so read them again after one instead of reusing the old ones. A
  binding with no id is reported ("no SOAR action id") and left out; the rest of the plan is still
  written, and a live binding of that action is kept.
- `--skip-index-hec` skips steps 1-2.
- `--insecure` skips splunkd TLS checks. `--patchbot-insecure` writes `verify_ssl = false` on the
  asset.

`--soar-smoke-test` runs only **test connectivity**, on a scratch container that it closes
afterwards. It never runs patch servers, apply change or block ip. PatchBot's answer names the
box's apply-on-approval setting. At this point it still reads "apply on approval ON", which is
right: the setting goes off last (**Apply-on-approval: turn it off last**).

## R2. What each step writes

- **Plan** (step 5): KV `missioncontrol/mc_response_templates`, `_key
  patchbot_exploited_vulnerability`, in the shape the stack's Mission Control reads (the step
  reports it). Since 2.0.17 it is written only on a stack that has no plan yet (the live read
  answers 404), or with `--reseed-plan`. A live plan is first saved to a backup file (mode 0600);
  without `--reseed-plan` the step stops there and reports "not reseeded, nothing written". Any
  answer other than 200 or 404 on that read fails the step with nothing written. When Mission
  Control's version cannot be read, a reseed keeps the format the live plan was written in, and a
  stack with no plan fails the step instead of guessing:
  - **Mission Control 6.8 and later (ES 8.8)**, as the ES UI writes a plan: plain text. Every
    phase and task has an id (stable uuid5s, so a re-run keeps them), create and update times, and
    a task's working fields (`status` Pending, `notes`, `files`, `tag` and the rest). A plan action
    is bound by its SOAR app_action id: `action` = the id, `type` = the action name, `name` =
    `patch servers - PatchBot`. Without phase ids **Start investigation** fails ("Failure when
    ingesting finding"); with encoded text ES shows `%3A` and `%20`.
  - **Mission Control 6.6 and 6.7 (ES 8.6)**: plain text with the same ids, times and working
    fields; actions bound by name. Mission Control 6.6.1 (ES 8.6.1, 2026-11-23) showed the
    URL-encoded plan undecoded: task descriptions kept `%3A`, `%2C`, `%3B` and `%3D`, and every
    suggestion name kept its `%20`. Binding by name is carried over from 6.5 and has not been run
    live on 6.6.
  - **Earlier Mission Control (ES 8.5)**: every string URL-encoded, actions bound by name.
  - A live plan an older TA wrote URL-encoded is decoded before a plain-text reseed, so the
    actions an analyst attached still match their tasks.
  - `soar_binding` becomes real `suggestions.actions[]`: Contain's block task gets Perimeter
    Firewall's **block ip**, Remediate gets **patch servers**, Verify gets **get change status**
    and then **apply change** (2.0.15; on ES 8.8 the task shows them under Respond as
    `get change status - PatchBot` and `apply change - PatchBot`), each with the tenant's app and
    asset IDs. Since 2.0.17 a reseed merges per action: a live action stays on its task unless
    the seed binds the same action of the same app there, so actions an analyst attached in the ES
    UI survive, and so does a live binding the run could not resolve (apply change with no id,
    say).
- **Rebind** (`--rebind`, 2.0.17): reads the live plan and, for each action bound by its SOAR id
  (ES 8.8), writes the id SOAR has now for the same action name (the action's `type`) in the same
  app (its `app_id`). It changes nothing else: no description, search, task id, status or used
  flag, and it adds or removes no action. It reports every id it changes (old -> new) and writes
  nothing when all are current. An action bound to an app id SOAR no longer has fails its row:
  that needs `--reseed-plan`.
- **Investigation type** (step 5): Mission Control `v1/investigationtypes`, read first. It is
  created with the plan, or the plan is added to the type's `response_template_ids` with every
  other plan kept.
- **AI SOC analyst** (step 7): `es_ai_settings/ai_triage_detections`. The script merges
  `enabled["PatchBot - Active Exploitation of Known Vulnerability - Rule+TA-patchbot"] = null`
  and `settings[...].preferred_response_template_id = <plan>`; every other detection is kept.
- **Connectors** (step 8): `es_ai_settings/ai_triage_connectors`, one entry per app (PatchBot,
  Perimeter Firewall), keyed by its SOAR app ID. The script sets `is_ai_triage_enabled = true`,
  every action of the app to `{"prompt": {"required": true}}` in `actions_policy` (the UI's "Ask
  for approval"), and `default_asset_id` to the asset. Since 2.0.17 it turns on for the agent
  (`actions_ai_triage_status`) only the plan's four actions (block ip; patch servers, get change
  status, apply change), and only where the action has no value yet: an action switched off by
  hand stays off, and scan toolchain, unblock ip and test connectivity are left as they are. Other
  connectors are untouched. Installing an app on SOAR adds it to this list on its own, with the
  agent off.
- **Verify** (step 9, read-only; 2.0.17): the detection; each of the plan's four actions bound to
  the app SOAR has now and, on ES 8.8, to an action id SOAR has now for it (a stale id fails with
  "run rebind"); the opt-in; and both connectors (app and asset on SOAR, every action on "Ask for
  approval", the plan's actions on for the agent). What it cannot read is reported **not
  checked**, never passed: the action ids through the ES pairing proxy, and everything on SOAR
  when there is no SOAR at all. The summary counts those rows apart ("N NOT CHECKED ... not a
  pass").
- **Asset list** (step 10, read-only; 2.0.19): the TA registers `lookups/patchbot_assets.csv`
  (PatchBot's eight servers: priority, owner team, business unit, category) as an ES asset list
  in `default/inputs.conf`. The step checks the input is on, then runs
  `| inputlookup asset_lookup_by_str where nt_host="web-prod-01"` and passes on priority
  `critical`. ES merges asset lists about five minutes after install, so an empty answer is **not
  checked** ("not merged yet"); run `--es-only` again. Another priority fails: an asset list that
  ranks above `patchbot_assets` overrides it. With the list merged, the Lab 1 finding on
  web-prod-01 opens at Urgency **Critical** (severity critical x priority critical) instead of
  High.
- **Risk factor** (step 11; 2.0.19, decision D-03 B of the server inventory review): turns on ES's
  own **Critical Priority Destination** (ES ships it off: dest_priority critical, mult 1.5)
  through ES's risk factor endpoint, which also reloads the factors into the Risk data model. Risk
  on a critical server then counts 1.5 times toward risk totals and the entity risk score. It is
  the one step that changes a record TA-patchbot does not own: it applies to every detection on
  the stack. Already on: OK, nothing written.
- **Asset correlation** (step 12, read-only; 2.0.19): findings and risk events are sourcetype
  `stash`, and the server fields on them in search (dest_priority, dest_owner, dest_bunit,
  dest_category) come from ES's asset correlation lookup on `stash`. The finding page itself lists
  only the host; Asset Center, from the menu next to it, shows the server's record. Step 11's factor needs it
  too: it matches `dest_priority` on the risk event, which only asset correlation provides.
  Urgency does not need it (Mission Control reads the asset store itself). When it is off for
  `stash` the step fails and names the setting; it changes nothing.

## R3. By hand in Splunk Web

1. **Index**: Settings > Indexes > New Index > `patchbot`, Events, 90 days.
2. **HEC**: Settings > Data inputs > HTTP Event Collector > New Token > `patchbot`. Set source
   type `pseudoco:patchbot:tool` and the allowed index `patchbot` only. Put the token on the
   PatchBot box.
3. **Roles**: Settings > Roles > admin, ess_admin, ess_analyst > Indexes > tick `patchbot` under
   Default.
4. **SOAR**: Apps > Install App > `soar_apps/patchbot.tgz`. Then Configure New Asset `patchbot`
   with `base_url`, `access_key`, `automation_token` and `verify_ssl`, and run Test
   Connectivity. Do the same with `soar_apps/perimeter_firewall.tgz` and the asset
   `perimeter_firewall`, with the same four values.
5. **Plan and type**: the plan is a KV record, so it has no Splunk Web form. Either run
   `python3 tools/postdeploy.py --es-only ...` from a host that reaches :8089, or build the
   record with `tools/postdeploy_steps.py`: `load_plan()`, then `bind_actions(...)` with the
   format `es88` and the SOAR action ids on ES 8.8, then `mc_shape(plan, now)`. Encode it with
   `encode_plan(...)` only for ES 8.5. Then POST it from a signed-in Splunk Web tab to
   `/en-US/splunkd/__raw/servicesNS/nobody/missioncontrol/storage/collections/data/mc_response_templates`
   (header `X-Splunk-Form-Key` from the `splunkweb_csrf_token_<port>` cookie). After that:
   Configure > Findings and investigations > Investigation types > New, name
   `exploited_vulnerability`, assign **Exploited Vulnerability Response Plan**. In the plan,
   add Perimeter Firewall's block ip to the Contain task **Block the source address**, and the
   PatchBot actions to the Remediate tasks **Patch every affected server through PatchBot** (patch
   servers) and **Get the normal change approved** (get change status, then apply change).
6. **Searches**: ES > Content management > enable **PatchBot - Active Exploitation of Known
   Vulnerability - Rule**. Settings > Searches, reports, and alerts (app TA-patchbot) > enable
   **PatchBot - ES - Resolve Verified Investigations**.
7. **AI SOC analyst**: Configure > AI > AI SOC analyst > Detections. Set the filter "AI triage
   status" to All, then use the rule's pencil: Agent triage On, response plan Exploited
   Vulnerability Response Plan.
8. **Connectors**: Configure > AI > AI SOC analyst > Connectors > PatchBot. Enable it, tick the
   plan's three actions (patch servers, get change status, apply change), set every action to
   **Ask for approval**, and set the default asset `patchbot`. Then the same for Perimeter
   Firewall: tick block ip, every action on **Ask for approval**, default asset
   `perimeter_firewall`.
10. **Asset list** (2.0.19): nothing to do by hand; the TA registers it. Check it in Search:
    `| inputlookup asset_lookup_by_str where nt_host="web-prod-01"` gives priority `critical`
    (about five minutes after install).
11. **Risk factor** (2.0.19): Security content > Risk factors > **Critical Priority
    Destination** > turn it on. Leave its condition and value (x1.5) as they are.
12. **Asset correlation** (2.0.19): Configure > All configurations > Data > Assets and identities > Correlation setup: asset correlation on
    for all sourcetypes, or selectively with `stash` included.

## R4. Permissions

- If ES enforces granular SOAR asset access control, add `es_soar_integration_user_role` to the
  PatchBot app's and asset's access control in SOAR. Otherwise the agent's run is denied.
- The resolve search runs as `admin` (it needs `mc_investigation_write` and
  `edit_notable_events`). `| patchbotresolve` is readable by admin and sc_admin only.
- If the stack restricts status transitions (ES review status transitions), the role must be
  allowed to move an investigation to Resolved. A refused transition comes back as
  `resolve_status = failed` with Mission Control's message.

## Apply-on-approval: turn it off last

`PATCHBOT_APPLY_ON_APPROVAL` is a setting in the PseudoCo Assistant box's `.env`. Its default,
`true`, is what every box did before 2.0.15: a Change Board approval itself runs the production
patches. The labs need `false`: the approval is only recorded, the Change Board shows the change
as "approved, waiting for Splunk SOAR to apply it", and the plan's **apply change** patches.

Follow this order. With the setting off and no apply change action in the plan, an approved
normal change would never be applied:

1. Deploy the PatchBot build that has the apply route, with the setting still on (leave it out of
   `.env`, or keep `true`).
2. Install TA-patchbot 2.0.15, upgrade the PatchBot connector to 1.1.0 and run the post-deploy
   script (R1 on a new stack, **Upgrading a stack to 2.0.15** on an existing one), so the plan's
   approval task carries **apply change** and the connector has it on "Ask for approval". Check the
   report: "bound 4 task action(s)" and no "no SOAR action id".
3. Only then set `PATCHBOT_APPLY_ON_APPROVAL=false` in the box's `.env` and restart the box.
4. Finish with test connectivity on the `patchbot` asset (SOAR > Assets > patchbot > Test
   Connectivity, or the script's `--soar-smoke-test`). It must read "apply on approval off: an
   approved normal change waits for apply change". `GET <box>/api/patchbot/automation/health`
   reports `"apply_on_approval": false`.

With the setting on, nothing breaks: the approval patches, and apply change answers that every
server is already fixed.

## R5. Verify: the lab, end to end (15 min)

1. **Attack**: on the box's `/attack-ui`, replay against `web-prod-01`. Within about 2 minutes ES
   shows **Active exploitation of CVE-2021-41773 on web-prod-01** (critical, type
   `exploited_vulnerability`), with risk on `web-prod-01` (80) and `203.0.113.66` (60). The
   drill-down shows the requests and the scanner reports. Check the data first:

   ```spl
   `patchbot_web` earliest=-30m | stats count by dest, src, status, http_method
   ```

2. **AI SOC analyst**: the finding's AI Analysis appears (True Positive - Suspicious Activity).
   **Start investigation** on the finding opens the investigation with the Exploited Vulnerability
   Response Plan.
3. **Denied operator**: in the investigation's **Security Assistant** (the sparkle icon at the right
   edge of the investigation page), ask *"Using PatchBot, patch servers for CVE-2021-41773 as ravi.patel.
   Reason: <investigation id> active exploitation"*. The assistant prepares **PatchBot - patch
   servers** and shows it for approval (step 8). Before **Run action**, check that
   `investigation_id` holds the ES-000nn ID (the resolve needs it) and fill `requested_by`: the
   assistant has left both blank. The summary shows 0 patched and 4 denied
   (`deny-patch-outside-role-os`).
4. **Linux operator**: the same as `dana.lee`. The summary shows 2 patched (web-dev-01,
   web-stg-01 under the standard change) and 2 awaiting approval (the normal change for
   web-prod-01 and web-prod-02). Within a minute or so the investigation carries the note
   **PatchBot: progress** (2.0.8): 2 of 4 servers verified, web-prod-01 and web-prod-02 not
   verified yet, and the standard and normal changes. Its status does not change.
5. **Change Board**: a Change Approver (`sam.ortiz`) approves the normal change on the Change
   Board, signing in from the PseudoCo Assistant landing page with **Sign in with Duo**. The
   approval only records the decision (2.0.15, with
   `PATCHBOT_APPLY_ON_APPROVAL=false`): nothing is patched yet, and the Change Board shows the
   change as "approved, waiting for Splunk SOAR to apply it". *"Using PatchBot, get change status
   for CHG-..."* reports the change approved with both servers still open.
6. **Apply the change**: *"Using PatchBot, apply change CHG-.... Reason: INVESTIGATION-ID active
   exploitation"*. The assistant prepares **PatchBot - apply change** and shows it for approval;
   check `change_id`. `investigation_id`, `finding_id` and `requested_by` may stay blank: PatchBot
   then uses the ones the change kept from patch servers. The summary shows 2 patched
   (web-prod-01, web-prod-02) and the change closed, with the approver and the operator PatchBot
   acted for (the one who opened the change, dana.lee). Run before the approval, the action fails
   with "Change CHG-... cannot be applied (HTTP 409): its status is awaiting_approval, so PatchBot
   patched nothing" and PatchBot's reason; the other reasons for that failure are in
   `soar_apps/README.md`. Run a second time, it shows 2 already fixed and runs nothing. **Mind the
   change window**: a change's window is the 2 hours after patch servers opened it. An apply
   change run later than that is steered back to the window: the summary shows 2 denied
   (`steer-outside-window`), nothing is patched and the change stays approved. Run patch servers
   and apply change within 2 hours of each other.
7. **Resolve**: within a minute of the last verified fix the investigation is **Resolved**
   (disposition True Positive - Suspicious Activity), its findings are set the same way, and it
   carries the note **PatchBot: verified fix** naming the changes and the four servers. On ES 8.8
   ES shows the note's title as its first line.

To see what the resolve step would do without writing, and whether it takes the investigation
for PatchBot's (`resolve_check`; 2.0.17), run this (add `verified_servers`, `scope_count` and
`verified_count` to see the progress note instead):

```spl
| makeresults | eval investigation_id="<ES-000nn>", cve="CVE-2021-41773", estate_owner="pseudoco", servers=split("web-dev-01,web-stg-01,web-prod-01,web-prod-02", ",") | patchbotresolve dry_run=true | table resolve_*
```

Run the resolve search's own SPL (without the final `| patchbotresolve`) to see which
investigations are ready. A row missing there usually means a server has no confident
`verify_patch` call or `patch_installed` event newer than its last open report, or the
investigation's newest automation event is older than the estate's latest reset. The Change
Chain's **Resolve status** table (admins) lists the rows the command failed on.

## Verified live (2026-11-20)

The whole of R5 ran on `prd-shw-0ac567cc25243a` (Splunk Cloud 10.5, ES 8.8, Mission Control
6.8.0, SOAR 8.8) with TA-patchbot 2.0.2 and the PatchBot SOAR app 1.0.1, investigation ES-00004:

- **Detection.** The finding appeared 23 seconds after the attack replay (critical,
  `exploited_vulnerability`, T1190); the live 15-minute and 5-minute windows hold.
- **AI SOC analyst.** True Positive - Suspicious Activity, Critical, 96% confidence.
- **Plan.** Start investigation needs the ES 8.8 plan shape (R2): the first try, against a plan
  without phase ids, failed and left an empty investigation behind.
- **SOAR from ES.** The Security Assistant ran **patch servers** through the connector on "Ask for
  approval": ravi.patel was denied on all four servers, and dana.lee got the standard change
  patched and verified and the normal change awaiting approval.
- **Change Board.** sam.ortiz's approval ran the production patches; the change closed.
- **Resolve.** `| patchbotresolve` resolved the investigation and added the note. That took
  2.0.1 (ES 8.8 refuses `inherit_fields` with 400 MC_0215) and 2.0.2 (ES 8.8's note shape, so a
  later run adds no second note). `verify_patch` events carry `check_cve_gone = confident`.

Not exercised live yet: 2.0.2 setting an investigation's findings in the run that resolves it
(ES-00004 was resolved by 2.0.1, so its finding stayed New; offline tests cover it), resolving a
standalone finding by its finding ID, and whether ES 8.8 lists the SOAR actions under a finding's
**Recommended actions**.

## Upgrading a stack to 2.0.17

For a stack already set up with 2.0.15 or 2.0.16. Do it in this order, because a connector install
gives every SOAR action a new id and an ES 8.8 plan runs its actions by id:

1. **TA.** Install `TA-patchbot-2.0.17.tgz` over the installed version (Apps > Install app from
   file > Upgrade app). The three 1.x rules (Vulnerability Remediation Required, Restricted Tool
   Attempt, Production Patch Without Approval) turn off with it unless `local/savedsearches.conf`
   enables them: the labs do not use them. The exploitation rule and the resolve search keep the
   state step 6 gave them.
2. **Connectors.** Install the PatchBot connector 1.1.1 and the Perimeter Firewall connector 1.0.1:
   `python3 tools/postdeploy.py --soar-only --soar-url ... --patchbot-url ... --soar-smoke-test`,
   or SOAR > Apps > Install App with `soar_apps/patchbot.tgz` and
   `soar_apps/perimeter_firewall.tgz`. The assets are kept. From here until step 3 the plan's
   actions point at ids SOAR no longer has.
3. **Rebind.** `python3 tools/postdeploy.py --stack ... --soar-url ... --rebind` (a SOAR
   credential, or `--soar-action-ids` read after step 2 through the ES pairing proxy). It
   rewrites only the plan actions' SOAR action ids and lists each old -> new; nothing else in the
   plan changes. The capture's `stack_setup.py --yes rebind` does the same through the signed-in
   tabs.
4. **Verify.** The rebind run ends with verify; or `python3 tools/postdeploy.py --stack ...
   --soar-url ... --es-only` (which also leaves the live plan as it is) or `stack_setup.py verify`.
   It must show the four plan actions on "action id ... of ...", both connectors on "Ask for
   approval", and no "not checked" row.

5. **Resolve check (once per stack).** 2.0.17's resolve step writes only to PatchBot's own
   investigations, and the record's field names it reads are not verified live. Run the dry run
   in R5 against the room's investigation and read `resolve_check`: `ours` (the type or the
   finding's rule names PatchBot) or `type_unknown` (neither field is on the record; the row goes
   ahead and `resolve_detail` lists the record's field names) both resolve. `not_ours` on the
   room's own investigation means the record names its type or rule in a form the TA does not
   expect: Lab 6 would not resolve, so report `resolve_detail` before the workshop.

Plan text a release changes reaches a stack only through `--reseed-plan`, which replaces every
hand edit on the live plan (after a backup). Without it, edit the tasks in the ES UI. Do not
reseed a live workshop plan that was edited by hand unless you mean to. 2.0.17 changes the plan
text in five places: the description says "Agentic SOC"; **Review denied and refused calls** has
the guide's authority wording; the Remediate task asks for both change IDs (no run_id); the
searches match `src="203.0.113.*"`; the Verify search counts a confident `patch_installed`, and the
Close search leaves the MCP Scanner's events out.

## Upgrading a stack to 2.0.15

For a stack already set up with an earlier 2.0.x (2.0.8 for example). Every post-deploy step is
idempotent, so re-running one that has nothing to change is safe. Since 2.0.17 step 5 leaves a
live plan as it is unless `--reseed-plan` is passed, and after a connector install `--rebind`
refreshes the action ids (**Upgrading a stack to 2.0.17**).

1. **Box: the new build, setting still on.** Deploy the PatchBot build with the apply route and
   leave `PATCHBOT_APPLY_ON_APPROVAL` on (its default) for now: approvals keep patching by
   themselves while the stack is upgraded. A stack set up before 2.0.14 also needs the build with
   the perimeter firewall (`/api/perimeter`).
2. **TA.** Install `TA-patchbot-2.0.15.tgz` over the installed version (Apps > Install app from
   file > Upgrade app). **PatchBot - Unsafe MCP Server Connected - Rule** turns off with it unless
   `local/savedsearches.conf` enables it (see **Out of sight since 2.0.15**).
3. **SOAR, step 4.** Upgrade the PatchBot connector to 1.1.0: `python3 tools/postdeploy.py
   --soar-only --soar-url ... --patchbot-url ... --soar-smoke-test` installs
   `soar_apps/patchbot.tgz` over 1.0.1 and keeps the asset, or do it by hand (SOAR > Apps > Install
   App). A stack set up before 2.0.14 gets the Perimeter Firewall app and its `perimeter_firewall`
   asset in the same run. The smoke test's message still ends with "apply on approval ON" here.
4. **Plan, step 5.** Re-run `python3 tools/postdeploy.py --stack ... --es-only --reseed-plan`,
   with a SOAR credential or with `--soar-action-ids "block ip=<id>,patch servers=<id>,get change
   status=<id>,apply change=<id>"` read after step 3. It backs up the live plan and rewrites it:
   the Review task's two paragraphs, the approval task's new description and its two actions
   (apply change is a new binding, which `--rebind` cannot add). The report must not say
   "no SOAR action id" or "action not offered by the PatchBot app" (the second means SOAR still
   runs the connector 1.0.1).
5. **Connectors, step 8** (same run): PatchBot shows "Ask for approval" on five actions, apply
   change among them. Steps 6, 7 and the investigation type are already in place and are left as
   they are.
6. **Verify, step 9** (same run). "bound 4 task action(s)" in step 5 and `5 of 5 action(s) on
   "Ask for approval"` in step 9 mean the approval task carries apply change and the agent may
   propose it.
7. **Box: only now turn the setting off.** Set `PATCHBOT_APPLY_ON_APPROVAL=false` in the box's
   `.env` and restart the box. Not earlier: with it off and no apply change action in the plan,
   an approved normal change would never be applied.
8. **Test connectivity** on the `patchbot` asset must read "apply on approval off". Then run R5
   steps 5 to 7 once with a real change.

Steps 1 to 3 of the script (index, HEC token, default search index) have nothing to do on such a
stack; `--es-only` skips them.

## Before the live run (2026-11-19)

Everything here is covered by offline tests against the Mission Control 6.5.1 (ES 8.5.1) source
and the ES 8.8 `es_ai_settings` shapes read from `prd-shw-0ac567cc25243a` on 2026-11-19.

Checked on real events (2026-11-19), from the live box `pseudocoassistant.com` (PatchBot from
PR #121), whose HEC still pointed at the laptop's Splunk. The laptop ran TA 1.1.0, so the macros
were expanded by hand:

- **Detection.** The 15:16 attack replay against `web-prod-01` gave exactly one row. It named
  `203.0.113.66`, 3 traversal requests answered 200 (GET and POST, 2 paths), production, 2.4.49
  fixed in 2.4.51, publicly exposed, KEV true, EPSS 0.99992, and all four web servers affected.
  The time windows were widened to reach the replay; the live 15-minute and 5-minute freshness
  is still to see.
- **Resolve scope.** The `pseudoco` estate showed 4 servers in scope for CVE-2021-41773 and
  0 verified. The two `verify_patch` calls predate the check fix below, and the 15:17:52
  `estate_reset` reopened every server, as the reset rule intends. No run carried an
  investigation ID, so nothing reached `| patchbotresolve`.

What was still open after this (the resolve on ES 8.8, the SOAR app on SOAR 8.8, and
`check_cve_gone` on `verify_patch` calls) ran live on 2026-11-20: see **Verified live** above. To
check the verify events on a stack:

```spl
`patchbot_tool` tool_name="verify_patch" | stats count by check_cve_gone, decision
```

## Out of sight since 2.0.15: the Cisco MCP Scanner

The workshop archived its poisoned-MCP-server lab, and the guide, deck and demo no longer mention
the Cisco AI Defense MCP Scanner. TA-patchbot 2.0.15 takes it out of an attendee's sight in four
places. PatchBot still scans its MCP servers and sends `pseudoco:patchbot:mcp_scan` events, and
nothing was deleted, so each place is easy to bring back:

| What an attendee no longer sees | Where it is now | Bring it back |
|---|---|---|
| Agent Tool Calls panels "MCP servers: latest Cisco MCP Scanner verdict" and "Vendor server connections" | The view **MCP Toolchain**, `/app/TA-patchbot/patchbot_mcp_toolchain`: in no menu, on no home card, not exported to other apps | Add `<view name="patchbot_mcp_toolchain" label="MCP Toolchain" />` to `default/data/ui/nav/default.xml` and delete `[views/patchbot_mcp_toolchain]` from `metadata/default.meta` |
| Findings of **PatchBot - Unsafe MCP Server Connected - Rule** | The rule ships disabled. An upgrade from 2.0.14 or earlier turns it off unless `local/savedsearches.conf` enables it | ES > Content management > enable the rule |
| The HTTP 409 and scan toolchain sentences of the plan task **Review denied and refused calls** | Gone from the plan text since 2.0.13; 2.0.15 shortens the task to two short paragraphs. Step 5 writes it | Restore the description in `default/data/response_plans/patchbot_exploited_vulnerability.json` and re-run step 5 |
| "run PatchBot -> scan toolchain" in the exploitation finding's next steps, and scan toolchain among its recommended actions | Gone from `default/savedsearches.conf` | Restore both lines of the rule |
| The Agent Tool Calls panel "Cisco AI Defense verdicts" (2.0.17; the guide never names Cisco AI Defense) | The view **MCP Toolchain**, below the two scanner panels | Move the panel and its search back to `patchbot_tool_calls.xml` |
| MCP Scanner events in the Change Chain and in the plan's Close search (2.0.17) | Left out with `NOT sourcetype="pseudoco:patchbot:mcp_scan"` | Remove that term |

Still there, on purpose: the PatchBot connector's **scan toolchain** action (step 8 still puts it
on "Ask for approval" with the connector's other actions; since 2.0.17 it no longer turns it on
for the agent), the macro `patchbot_mcp_scan` and the `mcp_scan` sourcetype. A patch servers
result carries the `toolchain` block only while the box still sends it; the connector does not
need it.

## Rollback

- ES: disable the two searches. In the AI SOC analyst, turn the detection off and set PatchBot's
  connector off. Delete the plan in the ES UI if wanted. Existing findings and investigations are
  unaffected. The investigation type cannot be deleted through Mission Control's API (DELETE
  answers 405).
- SOAR: delete the `patchbot` and `perimeter_firewall` assets and the PatchBot and Perimeter
  Firewall apps.
- Back to the approval patching by itself (before 2.0.15): set `PATCHBOT_APPLY_ON_APPROVAL=true`
  in the box's `.env` (or remove the line) and restart the box. apply change then finds every
  server already fixed, so the plan still reads true.
- Splunk: delete the `patchbot` HEC token. The index can stay.
