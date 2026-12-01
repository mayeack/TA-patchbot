# encoding=utf-8
"""
patchbot_consts.py - messages and patterns for the PatchBot SOAR connector.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import re

# awaiting_apply (PseudoCo Assistant 4.27.0): the server is on a normal change that is approved and waits for
# apply change. A run on a shared estate reports the open change's real status instead of opening another.
OUTCOMES = ('patched', 'awaiting_approval', 'awaiting_apply', 'denied', 'failed', 'already_fixed')
# apply change runs under a change that is already approved, so no server is left awaiting approval. A change
# that was applied before answers already_fixed for every server (run_id null, and the operator is the
# requester as the change recorded them, source change_record: nothing ran and nobody was looked up).
APPLY_OUTCOMES = ('patched', 'denied', 'failed', 'already_fixed')
# A toolchain server passes when SAFE (no findings) or COMPENSATED (every finding
# is on a tool a deny Control refuses for every role, e.g. PatchOps run_command
# under deny-restricted-tools). A severity (HIGH ...) or UNSCANNED does not.
PASSING_VERDICTS = ('SAFE', 'COMPENSATED')

CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,7}$')
USERNAME_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
SERVER_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
CHANGE_RE = re.compile(r'^[A-Z0-9][A-Z0-9._-]{0,63}$')
# The three audit fields (investigation_id, finding_id, requested_by) never fail an action (1.1.1): PatchBot accepts
# any text up to 128 characters for them, and a display name ("Security Assistant") or two IDs in one field are
# what an agent fills in. They are cleaned instead. An ID keeps its first token (ES-00042, a GUID or
# <uuid>@@notable@@<hash>) and the characters TA-patchbot's resolve step accepts; requested_by keeps letters, digits,
# spaces and . _ : @ + - ,. Both are cut to PatchBot's 128. A value that still holds an unresolved ES token ($...$,
# %24...) is left out and the action's message says so.
AUDIT_LIMIT = 128
ID_UNSAFE_RE = re.compile(r'[^A-Za-z0-9._:@+-]')
NAME_UNSAFE_RE = re.compile(r'[^A-Za-z0-9 ._:@+,-]')
REASON_LIMIT = 200
# The box's 404 when patch servers finds the CVE open nowhere ("CVE-... is not open on any server in this estate."):
# not a failure, there is nothing to patch (1.1.1). A box that answers 200 for it works the same.
NOT_OPEN_RE = re.compile(r'is not open on any server', re.I)
# The box's 503 when its automation is off ("PatchBot automation is turned off on this box."). Any other 503, and
# any answer that is not JSON, comes from the tunnel or proxy in front of the box, not from PatchBot.
DISABLED_RE = re.compile(r'automation is (turned off|disabled)', re.I)
# A tunnel or proxy that gave up waiting for the box (504; Cloudflare 524): the run may still be in progress.
GAVE_UP = (504, 524)
# PseudoCo Assistant 4.27.0 answers 503 {"detail": "Duo is unavailable, retry", "retry": true} when it cannot ask
# Duo about the operator: a passing outage, not automation turned off.
MSG_RETRY = 'PatchBot asks for a retry (HTTP 503): {detail}. Run the action again in a minute'

MSG_CONFIG = 'Asset configuration error: {error}'
MSG_REQUIRED = '{name} is required'
MSG_TOKEN = ("{name} '{value}' looks like an unresolved token - supply the actual value "
             "(for example the finding's {name})")
MSG_INVALID = "{name} '{value}' is not a valid {what}"
MSG_HTTP = {
    401: 'PatchBot refused the asset credentials (HTTP 401): check access_key and automation_token',
    403: 'PatchBot does not know operator {operator} (HTTP 403): it acts only for a user it can identify',
    404: 'PatchBot found nothing to act on (HTTP 404): {detail}',
    409: 'PatchBot refused the job (HTTP 409): its toolchain is not clean - {detail}',
    # The API refuses an over-long or malformed field (IDs over 128 characters, a reason over 500).
    422: 'PatchBot refused the request (HTTP 422): a field is too long or malformed - {detail}',
    503: ('PatchBot automation is disabled on this box (HTTP 503): set PATCHBOT_AUTOMATION_TOKEN '
          'on the PseudoCo Assistant box'),
}
# apply change (1.1.0): the same statuses, read for a change; 401, 422 and 503 are MSG_HTTP's.
#   403  the change's requester of record (the operator who opened it) can no longer be identified
#   404  no such change, or a change outside the automation estate
#   409  nothing to apply, and the answer names the change's status. Not only "not approved yet": the change is
#        awaiting approval, rejected, withdrawn or still a draft; it is approved but was not opened through
#        patch servers; or it is closed and a server is vulnerable again (an estate reset or a rollback: run
#        patch servers again, which opens a new change). So the message says "cannot be applied".
MSG_APPLY_HTTP = {
    403: ('PatchBot did not apply change {change_id} (HTTP 403): its requester of record can no longer be '
          'identified - {detail}'),
    404: ('PatchBot has no change {change_id} in its automation estate (HTTP 404; a box without the apply '
          'route answers 404 too): {detail}'),
    409: ('Change {change_id} cannot be applied (HTTP 409): its status is {change_status}, so PatchBot '
          'patched nothing - {detail}'),
}
MSG_REDIRECT = ('PatchBot answered HTTP {status} (a redirect, not followed so the credentials stay '
                'put): check base_url, for example https:// rather than http://')
MSG_UNEXPECTED = 'PatchBot answered HTTP {status}: {detail}'
MSG_PROXY = ('PatchBot did not answer through its tunnel or proxy (HTTP {status}): {detail}. Check that the box is '
             'up and that base_url points at it')
MSG_NOT_API = ('The box answered HTTP {status} with a page that is not PatchBot\'s automation API: {detail}. Check '
               'base_url')
# A request that went out with no answer (a read timeout, the connection closed, or the tunnel gave up): the box
# may still be working on it. Never "cannot reach", which is kept for a request that never left (1.1.1).
MSG_NO_ANSWER = '{what}; the run may still be in progress. {next}'
MSG_NO_ANSWER_NEXT = {
    'remediate': ('Check the Change Board, or run get change status with the change ID, before running patch '
                  'servers again.'),
    'apply_change': 'Run get change status for {change_id} before running apply change again.',
    'scan_toolchain': 'Run scan toolchain again in a minute.',
    'health': 'Nothing changes on a test connectivity: run it again.',
    'change': 'get change status only reads: run it again.',
}
MSG_GAVE_UP = 'PatchBot\'s tunnel or proxy gave up waiting for the box (HTTP {status})'
MSG_NOTHING_TO_PATCH = 'Nothing to patch: the CVE is no longer open on any server ({cve})'
MSG_TEST_OK = ('Connected to PatchBot {version} at {host}: estate {estate}, Agent Observability '
               'Controls {controls}, Duo {duo}')
# /health sends controls_mode as a string (agent_observability, or local: the same Controls evaluated in-process,
# for development only) and duo_mode as a boolean; test connectivity reads them as on and off (1.1.1).
MSG_CONTROLS_LOCAL = 'off (PatchBot evaluates the same Controls locally, for development only)'
MSG_DROPPED = '{name} {why} and was left out'
# Test connectivity names the box's apply-on-approval setting, PATCHBOT_APPLY_ON_APPROVAL (default true), when
# /health reports it (PatchBot builds with the apply route). Off is what the Splunk-first labs need: the
# approval only records the decision. Turn it off only once the response plan carries apply change.
MSG_APPLY_ON_APPROVAL = {
    False: 'apply on approval off: an approved normal change waits for apply change',
    True: ('apply on approval ON: the Change Board patches a normal change itself when it is approved, so '
           'apply change finds it already fixed'),
}
MSG_CHANGE = 'Change {change_id} ({model}) is {status}: {patched} patched, {waiting} awaiting approval, {open} open'
# A normal change's two-hour window opens at its approval (PseudoCo Assistant 4.27.0); get change status names it.
MSG_WINDOW = '; change window {start} to {end}'
# apply change on a change whose window closed before it was applied (409, status expired; 4.27.0).
MSG_APPLY_EXPIRED = ("Change {change_id} cannot be applied: the change's window has expired; run patch servers to "
                     'open a fresh change')
MSG_APPLIED = ('Applied change {change_id} ({status}): {patched} patched, {denied} denied, {failed} failed, '
               '{already_fixed} already fixed')
MSG_SCAN = 'Toolchain {verdict}: {count} server(s) scanned, {unsafe} not passing.'
