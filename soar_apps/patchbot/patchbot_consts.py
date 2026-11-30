# encoding=utf-8
"""
patchbot_consts.py - messages and patterns for the PatchBot SOAR connector.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import re

OUTCOMES = ('patched', 'awaiting_approval', 'denied', 'failed', 'already_fixed')
# apply change runs under a change that is already approved, so no server is left awaiting approval. A change
# that was applied before answers already_fixed for every server.
APPLY_OUTCOMES = ('patched', 'denied', 'failed', 'already_fixed')
# A toolchain server passes when SAFE (no findings) or COMPENSATED (every finding
# is on a tool a deny Control refuses for every role, e.g. PatchOps run_command
# under deny-restricted-tools). A severity (HIGH ...) or UNSCANNED does not.
PASSING_VERDICTS = ('SAFE', 'COMPENSATED')

CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,7}$')
USERNAME_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
SERVER_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
CHANGE_RE = re.compile(r'^[A-Z0-9][A-Z0-9._-]{0,63}$')
# ES investigation display IDs (ES-00042), GUIDs and finding IDs
# (<uuid>@@notable@@<hash>); the same pattern TA-patchbot's resolve step uses.
ES_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,199}$')
REASON_LIMIT = 200

MSG_CONFIG = 'Asset configuration error: {error}'
MSG_REQUIRED = '{name} is required'
MSG_TOKEN = ("{name} '{value}' looks like an unresolved token - supply the actual value "
             "(for example the finding's {name})")
MSG_INVALID = "{name} '{value}' is not a valid {what}"
MSG_HTTP = {
    401: 'PatchBot refused the asset credentials (HTTP 401): check access_key and automation_token',
    403: 'PatchBot does not know operator {operator} (HTTP 403): it acts only for a user it can identify',
    404: 'Nothing to do (HTTP 404): {detail}',
    409: 'PatchBot refused the job (HTTP 409): its toolchain is not clean - {detail}',
    503: ('PatchBot automation is disabled on this box (HTTP 503): set PATCHBOT_AUTOMATION_TOKEN '
          'on the PseudoCo Assistant box'),
}
# apply change (1.1.0): the same statuses, read for a change. 409 is PatchBot's "this change is not approved"
# (awaiting approval, rejected or withdrawn; the answer names the status); 401 and 503 are MSG_HTTP's.
MSG_APPLY_HTTP = {
    403: ('PatchBot does not know the operator of change {change_id} (HTTP 403): it acts only for a user '
          'it can identify'),
    404: ('PatchBot has no change {change_id} (HTTP 404; a box without the apply route answers 404 too): '
          '{detail}'),
    409: ('Change {change_id} is not approved yet (HTTP 409): its status is {change_status}, so PatchBot '
          'patched nothing - {detail}'),
}
MSG_REDIRECT = ('PatchBot answered HTTP {status} (a redirect, not followed so the credentials stay '
                'put): check base_url, for example https:// rather than http://')
MSG_UNEXPECTED = 'PatchBot answered HTTP {status}: {detail}'
MSG_TEST_OK = ('Connected to PatchBot {version} at {host}: estate {estate}, Agent Observability '
               'Controls {controls}, Duo {duo}')
# Test connectivity names the box's apply-on-approval setting when /health reports it (PatchBot builds with
# the apply route). Off is what the Splunk-first labs need: the approval only records the decision.
MSG_APPLY_ON_APPROVAL = {
    False: 'apply on approval off: an approved normal change waits for apply change',
    True: ('apply on approval ON: the Change Board patches a normal change itself when it is approved, so '
           'apply change finds it already fixed'),
}
MSG_CHANGE = 'Change {change_id} ({model}) is {status}: {patched} patched, {waiting} awaiting approval, {open} open'
MSG_APPLIED = ('Applied change {change_id} ({status}): {patched} patched, {denied} denied, {failed} failed, '
               '{already_fixed} already fixed')
MSG_SCAN = 'Toolchain {verdict}: {count} server(s) scanned, {unsafe} not passing.'
