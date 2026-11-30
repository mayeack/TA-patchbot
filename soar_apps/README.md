# SOAR apps shipped with TA-patchbot

This folder is separate from the add-on on purpose. Splunk SOAR is a different product with its own
connector format, so the apps install on the SOAR instance, not on the Splunk search head.
`package.sh` leaves `soar_apps/` out of the TA package; take the apps from a git checkout.

| File | What it is |
|---|---|
| `patchbot/` | Source of the **PatchBot** connector, 1.1.0 |
| `patchbot.tgz` | The same app, packaged and ready to upload. Rebuild it with `python3 tools/soar/build.py` (reproducible; `--check` fails when it is stale) |
| `perimeter_firewall/` | Source of the **Perimeter Firewall** connector, 1.0.0 |
| `perimeter_firewall.tgz` | The same app, packaged by the same `tools/soar/build.py` |

## PatchBot

The hands of the Splunk-first Agentic Patch Ops labs. Enterprise Security raises *Active
exploitation of CVE-2021-41773 on &lt;host&gt;*. The AI SOC analyst or the Guided Response agent
then runs this connector, naming the operator, and PatchBot does the patching through its
automation API (`docs/patchbot-automation-api.md` in the DemoBot repository).

| Action | Route | What it does |
|---|---|---|
| test connectivity | `GET /health` | Checks the URL and both credentials |
| patch servers | `POST /remediate` | Patches a CVE as the operator. The standard change for the non-production servers is applied automatically, and the normal change for production waits for approval on PatchBot's Change Board. The summary counts patched, awaiting approval, denied, failed and already-fixed servers. A deny is an outcome, not an error |
| get change status | `GET /changes/{change_id}` | One change: its model, status, approver and per-server outcome. Always a read |
| apply change (1.1.0) | `POST /changes/{change_id}/apply` | Has PatchBot patch the production servers under an approved normal change, each call judged by the Agent Observability Controls. The summary counts patched, denied, failed and already-fixed servers. A change that is not approved yet is an action failure that names its status (HTTP 409) |
| scan toolchain | `POST /toolchain/scan` | Rescans PatchBot's own MCP servers with the Cisco AI Defense MCP Scanner |

### apply change (1.1.0)

The Change Board's approval only records the decision. Splunk SOAR then tells PatchBot to apply
the approved change, so the hand-off runs Change Board -> Enterprise Security -> PatchBot and never
from the Change Board straight to PatchBot (the two will likely be different applications). In the
response plan's Verify task **Get the production change approved**, get change status reads the
approval and apply change patches under it.

- Parameters: `change_id` (required, checked like get change status's), and the optional
  `investigation_id`, `finding_id`, `requested_by` and `reason`, with patch servers' rules. With
  none of the optional ones the body is an empty JSON object.
- HTTP 200: the data is PatchBot's answer plus `"simulated": false`: `run_id`, `change_id`,
  `model`, `status`, `approver`, `decided_at`, `operator`, `results` (per server: `outcome` is
  `patched`, `denied`, `failed` or `already_fixed`), `denied` and `summary`. The action's summary
  holds `patched`, `denied`, `failed`, `already_fixed`, `change_id`, `status`, `approver`,
  `operator`, `run_id` and `simulated`. A deny by a Control is an outcome, not an error. A change
  that was applied before answers `already_fixed` for every server, so a second run is harmless.
- HTTP 409: the change is not approved (awaiting approval, rejected or withdrawn). The action fails
  with "Change CHG-... is not approved yet (HTTP 409): its status is ...", and the summary keeps
  `change_id` and `status`. Nothing is patched.
- HTTP 404: no such change. A box whose PatchBot build has no apply route answers 404 too.
- **The box must run with apply-on-approval off.** `GET /health` reports `apply_on_approval`, and
  test connectivity ends with "apply on approval off: an approved normal change waits for apply
  change". With it on, the Change Board still patches by itself when the change is approved, and
  apply change finds every server already fixed. A box that does not report the setting is older
  than the apply route.

### Toolchain

A toolchain server passes when its verdict is `SAFE` or `COMPENSATED`. `COMPENSATED` means every
scanner finding is on a tool a deny Control refuses for every role, such as PatchOps `run_command`
and `stop_service` under `deny-restricted-tools`. A severity (`HIGH` and so on) or `UNSCANNED` does
not pass. patch servers and scan toolchain put the compensated servers and their controls in the
summary (`toolchain_compensated` or `compensated_servers`, plus `compensating_controls`) and at the
end of the message. Only an overall `unsafe` or `unscanned` toolchain refuses a job (HTTP 409).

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

- every ID-like parameter must match a strict pattern: cve, operator, servers, investigation_id,
  finding_id, requested_by and change_id;
- a value that still holds `$` (or `%24`, Mission Control's encoded form) is an unresolved ES
  token and is refused;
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
| unblock ip | `POST /api/perimeter/unblock` | Removes the rule (HTTP 404 when the address is not blocked) |

A blocked address's connections are dropped before they reach the estate's web servers: the
attack console's first request from it becomes a `connection_dropped` event and the attacker
retries from another address. Every rule change and dropped connection is a
`pseudoco:patchbot:firewall` event (macro `patchbot_firewall`). The estate reset clears the blocks.

Asset fields are PatchBot's, with the same values: `base_url` (the connector adds
`/api/perimeter`), `access_key`, `automation_token` (the box's `PATCHBOT_AUTOMATION_TOKEN`, sent
as `X-Perimeter-Automation-Token`) and `verify_ssl`. **It is not a simulator**: block ip changes
the box's perimeter and results carry `"simulated": false`. `ip` must be a single address (no
network, no host name); a `$` token, a bad ID and a redirect are refused as in PatchBot.

## Install it

`tools/postdeploy.py` installs both over the SOAR REST API, creates the `patchbot` and
`perimeter_firewall` assets from `$PATCHBOT_ACCESS_KEY` and `$PATCHBOT_AUTOMATION_TOKEN`, and puts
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
404, 409, 503 and a redirect), for apply change too: 409 with the change's status when it is not
approved, and `already_fixed` rows on a second run. The SOAR runtime is the offline `phantom` shim
in `tools/tests/phantom_shim`. apply change is coded to the route's contract and has not run
against a box yet.
