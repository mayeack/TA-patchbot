# ES Premier runbook: set up a stack for the Splunk-first PatchBot labs

How to take an ES Premier Splunk Cloud stack and its paired SOAR from "TA-patchbot 2.0 installed"
to "an attendee's attack raises a finding, the AI SOC analyst patches through PatchBot, and the
investigation resolves itself". `tools/postdeploy.py` does it in one run; every step also has a
Splunk Web path for a stack whose management port you cannot reach.

Target as of 2026-11-19: stack `prd-shw-0ac567cc25243a` (Splunk Cloud 10.5, ES 8.8 Premier),
paired SOAR `prd-shw-d070e3c77d469c` (8.8.0), expiring 2026-11-22.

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
| 9 | Verify | read-only | R5 |
| Last | On the box: `PATCHBOT_APPLY_ON_APPROVAL=false`, then restart, then test connectivity (2.0.15) | no: the script never touches the box | **Apply-on-approval: turn it off last** |

The two searches of step 6 ship disabled. The detection names `exploited_vulnerability`, and ES
reports a missing type and opens the finding as the default type (no plan) until step 5 has run.
The resolve search writes to ES. A third search, **PatchBot - Unsafe MCP Server Connected - Rule**,
ships disabled since 2.0.15 and no step enables it: see **Out of sight since 2.0.15** below.

## R0. Before you start

- **TA-patchbot 2.0** is installed: Splunk Web > Apps > Install app from file >
  `TA-patchbot-2.0.0.tgz` (built by `bash package.sh`; it passes Splunk Cloud vetting, then
  "Acknowledge and Install"; no restart needed).
- **SOAR is paired** (Configure > Splunk SOAR > Pairing shows the paired tenant). The AI SOC
  analyst's Connectors and Detections pages appear only after pairing.
- **The PatchBot box** runs the DemoBot build with the automation API
  (`docs/patchbot-automation-api.md`) and has:
  - `PATCHBOT_AUTOMATION_TOKEN`: a long random value. Without it the automation routes answer 503.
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
```

```bash
python3 tools/postdeploy.py --stack https://prd-shw-0ac567cc25243a.splunkcloud.com --soar-url https://prd-shw-d070e3c77d469c.soar.splunkcloud.com --patchbot-url https://pseudocoassistant.com --out patchbot-stack.json --soar-smoke-test --dry-run
```

Read the per-step report, then run the same command without `--dry-run`. Secrets are read from the
environment only and printed by their last 4 characters; the HEC token goes to `--out` (mode 0600).
Every step is idempotent: a re-run converges and writes only what changed.

Useful switches:

- `--soar-only` runs step 4 and needs no splunkd.
- `--es-only` runs steps 5-9. With no SOAR credential it finds the PatchBot app and asset through
  the ES pairing proxy, read-only, to bind the plan.
- `--soar-action-ids "block ip=<id>,patch servers=<id>,get change status=<id>,apply change=<id>"`
  gives the SOAR app_action ids an ES 8.8 plan binds by, for a run through the ES pairing proxy,
  which lists the action names but never their ids. With a SOAR credential the script reads the
  ids itself. In a signed-in SOAR tab they are in `/rest/app_action?_filter_app=<app id>`, once
  for the PatchBot app (patch servers, get change status, apply change) and once for the
  Perimeter Firewall app (block ip). **apply change** is new in the PatchBot connector 1.1.0
  (2.0.15): its id exists only after the connector is upgraded. Read the other PatchBot ids again
  after that upgrade instead of reusing the ones from before it. A binding with no id is reported
  ("no SOAR action id") and left out; the rest of the plan is still written.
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
  reports it):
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
    asset IDs. Actions an analyst attached in the ES UI survive a re-run on a task the seed binds
    nothing to.
- **Investigation type** (step 5): Mission Control `v1/investigationtypes`, read first. It is
  created with the plan, or the plan is added to the type's `response_template_ids` with every
  other plan kept.
- **AI SOC analyst** (step 7): `es_ai_settings/ai_triage_detections`. The script merges
  `enabled["PatchBot - Active Exploitation of Known Vulnerability - Rule+TA-patchbot"] = null`
  and `settings[...].preferred_response_template_id = <plan>`; every other detection is kept.
- **Connectors** (step 8): `es_ai_settings/ai_triage_connectors`, one entry per app (PatchBot,
  Perimeter Firewall), keyed by its SOAR app ID. The script sets `is_ai_triage_enabled = true`, every action of the app to true in
  `actions_ai_triage_status` and to `{"prompt": {"required": true}}` in `actions_policy` (the UI's
  "Ask for approval"), and `default_asset_id` to the asset. Other connectors are untouched.
  Installing an app on SOAR adds it to this list on its own, with the agent off.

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
8. **Connectors**: Configure > AI > AI SOC analyst > Connectors > PatchBot. Enable it, tick its
   five actions (apply change is new in the connector 1.1.0), set each to **Ask for approval**, and
   set the default asset `patchbot`. Then the same for Perimeter Firewall: its three actions,
   default asset `perimeter_firewall`.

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
3. **Denied operator**: in the investigation's **Security Assistant** (the orb at the right edge of
   the investigation page), ask *"Using PatchBot, patch servers for CVE-2021-41773 as ravi.patel.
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
5. **Change Board**: a Change Approver (`sam.ortiz`) signs in at `<box>/login/duo` and approves
   the normal change. The HOTP passcode comes from the AI Trust Console's Passcodes page (Change
   approvers). Get it first: Duo must come back within 5 minutes of **Continue with Duo**, or the
   sign-in fails with `state_mismatch`. The approval only records the decision (2.0.15, with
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

To see what the resolve step would do without writing (add `verified_servers`,
`scope_count` and `verified_count` below the scope to see the progress note instead):

```spl
| makeresults | eval investigation_id="<ES-000nn>", cve="CVE-2021-41773", estate_owner="pseudoco", servers=split("web-dev-01,web-stg-01,web-prod-01,web-prod-02", ",") | patchbotresolve dry_run=true | table resolve_*
```

Run the resolve search's own SPL (without the final `| patchbotresolve`) to see which
investigations are ready. A row missing there usually means a server has no `verify_patch` call
with `check_cve_gone = confident` newer than its last open report.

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

## Not run live yet (2.0.15)

2.0.15 was built and tested offline only. Still to see on a stack:

- **apply change** against a PatchBot box with the apply route. The action follows the route as
  PatchBot built it (`POST /api/patchbot/automation/changes/{change_id}/apply`, PseudoCoAssistant
  branch `feat/patchbot-apply-change`, `docs/patchbot-automation-api.md`): 200 with per-server
  outcomes, 409 with the change's status, 403, 404 and 422. It is tested against a stub that
  answers with PatchBot's own texts, not against a box.
- The order in **Apply-on-approval: turn it off last**, and test connectivity reading "apply on
  approval off" after the restart.
- R5 steps 5 and 6 as written above: the Security Assistant preparing **apply change**, and the
  approval task showing both actions under Respond on ES 8.8.
- The PatchBot connector upgrade from 1.0.1 to 1.1.0 on SOAR: whether SOAR keeps the app id and the
  existing app_action ids. Until that is seen, read the ids again after the upgrade and re-run
  steps 5 and 8 (below).
- The MCP Toolchain view opening by its address while staying off the Dashboards page of other
  apps.

## Upgrading a stack to 2.0.15

For a stack already set up with an earlier 2.0.x (2.0.8 for example). Every post-deploy step is
idempotent, so re-running one that has nothing to change is safe.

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
4. **Plan, step 5.** Re-run `python3 tools/postdeploy.py --stack ... --es-only`, with a SOAR
   credential or with `--soar-action-ids "block ip=<id>,patch servers=<id>,get change
   status=<id>,apply change=<id>"` read after step 3. It rewrites the plan: the Review task's two
   paragraphs, the approval task's new description and its two actions. The report must not say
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

Still there, on purpose: the PatchBot connector's **scan toolchain** action (step 8 still puts it
on "Ask for approval" with the connector's other actions, so the Security Assistant can run it
when asked), the `toolchain` block and the "Toolchain: ... compensated by ..." note in a patch
servers result, the macro `patchbot_mcp_scan` and the `mcp_scan` sourcetype.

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
