# SOAR apps shipped with TA-patchbot

This folder is separate from the add-on on purpose. Splunk SOAR is a different product with its own
connector format, so the apps install on the SOAR instance, not on the Splunk search head.
`package.sh` leaves `soar_apps/` out of the TA package; take the apps from a git checkout.

| File | What it is |
|---|---|
| `patchbot/` | Source of the **PatchBot** connector, 1.1.1 |
| `patchbot.tgz` | The same app, packaged and ready to upload. Rebuild it with `python3 tools/soar/build.py` (reproducible; `--check` fails when it is stale) |
| `perimeter_firewall/` | Source of the **Perimeter Firewall** connector, 1.0.1 |
| `perimeter_firewall.tgz` | The same app, packaged by the same `tools/soar/build.py` |

## PatchBot

The hands of the Splunk-first Agentic Patch Ops labs. Enterprise Security raises *Active
exploitation of CVE-2021-41773 on &lt;host&gt;*. The AI SOC analyst or the Guided Response agent
then runs this connector, naming the operator, and PatchBot does the patching through its
automation API (`docs/patchbot-automation-api.md` in the DemoBot repository).

| Action | Route | What it does |
|---|---|---|
| test connectivity | `GET /health` | Checks the URL and both credentials |
| patch servers | `POST /remediate` | Patches a CVE as the operator. The standard change for the non-production servers is applied automatically, and the normal change for production waits for approval on PatchBot's Change Board. The summary counts patched, awaiting approval, awaiting apply change, denied, failed and already-fixed servers, and expired changes. A deny is an outcome, not an error, and so is an estate where the CVE is open nowhere: "Nothing to patch" (1.1.1) |
| get change status | `GET /changes/{change_id}` | One change: its model, status, approver and per-server outcome. Always a read |
| apply change (1.1.0) | `POST /changes/{change_id}/apply` | Has PatchBot patch the production servers under an approved normal change, each call judged by the Agent Observability Controls. The summary counts patched, denied, failed and already-fixed servers. A change that cannot be applied, such as one that is not approved yet, is an action failure that names its status (HTTP 409) |
| scan toolchain | `POST /toolchain/scan` | Rescans PatchBot's own MCP servers with the Cisco AI Defense MCP Scanner |

### What 1.1.1 changed (TA-patchbot 2.0.17)

PatchBot 1.1.1 and Perimeter Firewall 1.0.1 come from the 2026-11-30 review. A connector install
changes every SOAR action id, so after installing them run the post-deploy `rebind` step and then
`verify` (`tools/es-premier-runbook.md`).

- **Timeouts per action.** 1.1.0 waited 180 s on every call, but the Cloudflare tunnel in front of
  the box gives up at about 100 s (HTTP 524). PatchBot: test connectivity and get change status
  20 s; patch servers, apply change and scan toolchain 90 s. Perimeter Firewall: test connectivity
  20 s, block ip and unblock ip 30 s.
- **No answer is not "cannot reach".** A request that went out with no answer (a read timeout, a
  dropped connection, or a 504 or 524 from the tunnel) fails with "PatchBot did not answer within
  90 s; the run may still be in progress", followed by what to do first: check the Change Board or
  run get change status before running patch servers again, and run get change status for the
  change before running apply change again. For block ip and unblock ip it says the rule may
  already have changed and that both are safe to run again. "cannot reach" is kept for a request
  that never left (DNS, a refused connection, a connect timeout or the TLS handshake).
- **Nothing to patch is a success.** patch servers on an estate where the CVE is open on no server
  (once a room's first apply change has run, for example) answers 404 "... is not open on any
  server" on a box older than PseudoCo Assistant 4.27.0. The action now succeeds with every count
  0 and the message "Nothing to patch: the CVE is no longer open on any server (CVE-...)". 4.27.0
  answers 200 instead, with an `already_fixed` row per server (each verified again) and its own
  summary, which the action shows. unblock ip of an address that is not blocked
  succeeds too: "... was not blocked at the perimeter: nothing to remove" (summary `was_blocked`
  false). Every other 404 is still a failure.
- **Audit fields never fail an action.** `investigation_id`, `finding_id` and `requested_by` are
  cleaned instead of refused, in both connectors: an ID keeps its first token (ES-00002 from
  "ES-00002, ES-00003") and the characters the resolve step accepts; `requested_by` keeps a display
  name ("Security Assistant"). Both are cut to the box's 128 characters. A value that still holds
  an unresolved ES token is left out, and the message ends with a note that says so. cve,
  operator, servers, change_id and ip stay strict.
- **Tunnel and proxy answers are named as such.** "automation is disabled on this box" appears only
  when the box's own JSON answer says so. Any other 502 or 503, and any answer that is not JSON,
  is reported as "did not answer through its tunnel or proxy (HTTP N)", with the page's title or
  text and no HTML. A 200 page that is not the API fails too.
- **Perimeter Firewall 422.** Names the refused field and the rule, as PatchBot's does, never the
  raw validation list or the value.
- **Test connectivity reads on and off.** "Agent Observability Controls on, Duo on" from the box's
  types (`controls_mode` agent_observability or local, `duo_mode` a boolean), not "Duo True".
- **Output paths.** `changes.*.template_title` and `template_criteria` (and their get change status
  pair) are gone: PatchBot never sent them. The `toolchain` block in a patch servers result is
  optional: PseudoCo Assistant 4.27.0 no longer sends it on a 200, and a result without it needs
  nothing.
- **PseudoCo Assistant 4.27.0.**
  - A re-run on the shared estate reports the open normal change as it stands. Its servers are
    `awaiting_apply` once it is approved and waits for apply change, and the summary counts them
    (`awaiting_apply`).
  - A run lists in `expired` the approved changes whose two-hour window closed before they were
    applied, and the summary counts them (`expired_changes`).
  - The `changes` gain `reused`, `window_start` and `window_end`, and a normal change's rows
    `change_status`. A normal change's window opens at its approval, and get change status names it.
  - apply change on an expired change fails with "Change CHG-... cannot be applied: the change's
    window has expired; run patch servers to open a fresh change".
  - A 503 with `"retry": true` ("Duo is unavailable, retry") is a failure to run again in a minute,
    not "automation is disabled".

### apply change (1.1.0)

The Change Board's approval only records the decision. Splunk SOAR then tells PatchBot to apply
the approved change, so the hand-off runs Change Board -> Enterprise Security -> PatchBot and never
from the Change Board straight to PatchBot (the two will likely be different applications). In the
response plan's approval task **Get the normal change approved** (the last Remediate task), get change status reads the
approval and apply change patches under it. PatchBot acts for the change's requester of record,
the operator who opened it through patch servers, and looks that user's role up again.

**Parameters.** `change_id` (required, checked like get change status's), and the optional
`investigation_id`, `finding_id`, `requested_by` and `reason`, with patch servers' rules. With
none of the optional ones the body is an empty JSON object, and PatchBot uses the IDs the change
kept from patch servers.

**Output (HTTP 200).** The data is PatchBot's answer plus `"simulated": false`:

- `run_id`, `change_id`, `model`, `approver`, `decided_at`, `summary` (one sentence, also the
  action's message).
- `status`: the change's status after the run. `closed` once every server is patched; still
  `approved` when a call was denied or failed. Run the action again once the cause is fixed.
- `operator`: `username`, `role`, `role_label` and `source` (`duo_directory` or `role_map` when
  PatchBot looked the requester up for the run).
- `results`, one row per server: `server`, `change_id`, `change_model`, `outcome` (`patched`,
  `denied`, `failed` or `already_fixed`), `verified` and `version_after` (null when nothing was
  installed). A patched row also carries `version_before`. A denied or failed row carries
  `reason`, and a denied row `tool` and `control`.
- `denied`: each denied row again, as `server`, `tool`, `control` and `message`.
- **A change that is already applied** answers `already_fixed` for every server and runs nothing
  (no tool call, no event). `run_id` is then null, and `operator` is the requester as the change
  recorded them, with `"source": "change_record"`: nobody was looked up. That covers a second
  run, a box that still applies on approval, and a standard change. The action succeeds; its
  summary has `already_fixed` counted and `run_id` empty.

The action's summary holds `patched`, `denied`, `failed`, `already_fixed`, `change_id`, `status`,
`approver`, `operator` (the user name), `run_id` and `simulated`.

**Denials.** A deny by a Control is an outcome, not an error: the action succeeds and counts it,
and the change stays `approved`.

- `deny-patch-outside-role-os`: the requester's role no longer covers the servers.
- `steer-outside-window`: the call came after the change window. A change's window is the 2 hours
  after it was opened. An apply run later than that is steered back to the window and reported as
  `denied`, and the change stays approved.

**Failures.**

- HTTP 409: there is nothing to apply. The action fails with "Change CHG-... cannot be applied
  (HTTP 409): its status is ..., so PatchBot patched nothing - " followed by PatchBot's reason,
  and the summary keeps `change_id` and `status`. It is more than "not approved yet": the change
  is awaiting approval, rejected, withdrawn or still a draft; it is approved but was not opened
  through patch servers (its requester applies it in PatchBot); or it is closed and a server is
  vulnerable again after an estate reset or a rollback (run patch servers again, which opens a new
  change).
- HTTP 403: the change's requester of record can no longer be identified.
- HTTP 404: no such change, or a change outside the automation estate. A box whose PatchBot build
  has no apply route answers 404 too.
- HTTP 422: a field is too long or malformed (PatchBot takes IDs up to 128 characters and a reason
  up to 500; since 1.1.1 the connector cuts the IDs to 128 itself). The message names the field,
  never its value. patch servers maps it the same way.

**Apply-on-approval.** `PATCHBOT_APPLY_ON_APPROVAL` in the box's `.env` decides what an approval
does. `true`, the default, is how every box behaved before the apply route: the approval itself
patches, and apply change then finds every server already fixed. The labs need `false`, set in
this order, because with it off and no apply change action in the plan an approved normal change
would never be applied:

1. Deploy the PatchBot build with the setting still on.
2. Install TA-patchbot 2.0.15, upgrade this connector to 1.1.0 and re-run the post-deploy script,
   so the plan's approval task carries apply change.
3. Only then set `PATCHBOT_APPLY_ON_APPROVAL=false` and restart the box.
4. Run test connectivity: it must end with "apply on approval off: an approved normal change
   waits for apply change". (`GET /health` reports `apply_on_approval`; a box that does not report
   it is older than the apply route.)

### Toolchain

A toolchain server passes when its verdict is `SAFE` or `COMPENSATED`. `COMPENSATED` means every
scanner finding is on a tool a deny Control refuses for every role, such as PatchOps `run_command`
and `stop_service` under `deny-restricted-tools`. A severity (`HIGH` and so on) or `UNSCANNED` does
not pass. patch servers and scan toolchain put the compensated servers and their controls in the
summary (`toolchain_compensated` or `compensated_servers`, plus `compensating_controls`) and at the
end of the message. Only an overall `unsafe` or `unscanned` toolchain refuses a job (HTTP 409).
The block is optional in a patch servers result (1.1.1): without it the summary's `toolchain` is
empty and the message has no toolchain note.

Asset fields:

- `base_url`: the box, for example `https://pseudocoassistant.com`. The connector adds
  `/api/patchbot/automation`.
- `access_key`: the room access key, sent as the HTTP Basic password.
- `automation_token`: the box's `PATCHBOT_AUTOMATION_TOKEN`, sent as
  `X-PatchBot-Automation-Token`.
- `verify_ssl`: default on.

**It is not a simulator.** patch servers changes the box's synthetic estate and its Change Board,
apply change patches the estate's production servers, and every result carries
`"simulated": false`. Guard rails, all checked before any HTTP call:

- the parameters that say what to do must match a strict pattern: cve, operator, servers and
  change_id; one that still holds `$` (or `%24`, Mission Control's encoded form) is an unresolved
  ES token and is refused;
- the audit fields investigation_id, finding_id and requested_by are cleaned and cut to 128
  characters, never refused; one that holds an unresolved token is left out and the message says
  so (1.1.1);
- the access key and token are never logged or returned;
- redirects are not followed, so a redirect cannot carry the credentials elsewhere;
- standard library only, Python 3.9 and 3.13.

Pass `investigation_id`, `finding_id` and `requested_by` from the investigation. PatchBot puts
them on every event of the run, and TA-patchbot's resolve search closes the investigation from
them once every server is verified.

## Perimeter Firewall

The containment step. The Exploited Vulnerability Response Plan's Contain task **Block the source
address** runs this connector's block ip on the finding's `src`. PseudoCo Perimeter Firewall is a
synthetic perimeter firewall on the same PseudoCo Assistant box, standing in for a real one such as
Cisco Secure Firewall. It is a separate product from PatchBot and only shares the box
(`docs/patchbot-automation-api.md` in the DemoBot repository, Perimeter firewall).

| Action | Route | What it does |
|---|---|---|
| test connectivity | `GET /api/perimeter/health` | Checks the URL and both credentials, and counts the blocked addresses |
| block ip | `POST /api/perimeter/block` | Adds a deny rule for one IPv4 or IPv6 address (type contain, undo unblock ip). Blocking an address that is already blocked keeps its first rule and succeeds |
| unblock ip | `POST /api/perimeter/unblock` | Removes the rule. An address that is not blocked (the box's HTTP 404) succeeds with "was not blocked" (1.0.1) |

A blocked address's connections are dropped before they reach the estate's web servers: the
attack console's first request from it becomes a `connection_dropped` event and the attacker
retries from another address. Every rule change and dropped connection is a
`pseudoco:patchbot:firewall` event (macro `patchbot_firewall`). The estate reset clears the blocks.

Asset fields are PatchBot's: `base_url` (the connector adds `/api/perimeter`), `access_key`,
`automation_token` and `verify_ssl`. `automation_token` is sent as `X-Perimeter-Automation-Token`.
Since PseudoCo Assistant 4.27.0 the firewall has its own token, `PERIMETER_AUTOMATION_TOKEN`. While
it is unset the routes take `PATCHBOT_AUTOMATION_TOKEN`, so an existing asset keeps working. Once
it is set, the PatchBot token no longer opens the firewall: put the new value in this asset's
`automation_token`. No connector change is needed, since the asset already has its own field. **It is not a simulator**: block ip changes
the box's perimeter and results carry `"simulated": false`. `ip` must be a single address (no
network, no host name), and a `$` token in it and a redirect are refused as in PatchBot. The audit
fields are cleaned, never refused, as in PatchBot 1.1.1.

## Install it

`tools/postdeploy.py` installs both over the SOAR REST API, creates the `patchbot` and
`perimeter_firewall` assets from `$PATCHBOT_ACCESS_KEY` and `$PATCHBOT_AUTOMATION_TOKEN` (the
firewall asset takes `$PERIMETER_AUTOMATION_TOKEN` instead when it is set), and puts
both connectors on "Ask for approval" in the AI SOC analyst (`tools/es-premier-runbook.md`). To do
it by hand in SOAR: Apps > Install App > `patchbot.tgz`, then Configure New Asset `patchbot` and run
Test Connectivity; then the same for `perimeter_firewall.tgz` and the asset `perimeter_firewall`.

## Build and test

```bash
python3 tools/soar/build.py
python3 -I -m unittest discover -s tools/tests -p "test_*connector.py" -v
```

The tests run the connector's real urllib transport against a fake PatchBot automation API on
127.0.0.1. The fake checks both auth layers and answers every status the API documents (401, 403,
404, 409, 422, 503 and a redirect), for apply change too: 409 with the change's status for each
reason there is nothing to apply, `already_fixed` rows with a null `run_id` on a second run, and a
steered call. It answers with PatchBot's own texts and `/health` types, and also with a tunnel's
HTML pages (a 503, a Cloudflare 524, a sign-in page). A raw socket on 127.0.0.1 that accepts and
never answers, or drops the connection, tests the timeouts with shortened values. The SOAR runtime
is the offline `phantom` shim in `tools/tests/phantom_shim`.
