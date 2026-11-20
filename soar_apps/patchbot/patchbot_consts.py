# encoding=utf-8
"""
patchbot_consts.py - messages and patterns for the PatchBot SOAR connector.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import re

OUTCOMES = ('patched', 'awaiting_approval', 'denied', 'failed', 'already_fixed')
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
MSG_REDIRECT = ('PatchBot answered HTTP {status} (a redirect, not followed so the credentials stay '
                'put): check base_url, for example https:// rather than http://')
MSG_UNEXPECTED = 'PatchBot answered HTTP {status}: {detail}'
MSG_TEST_OK = ('Connected to PatchBot {version} at {host}: estate {estate}, Agent Observability '
               'Controls {controls}, Duo {duo}')
MSG_CHANGE = 'Change {change_id} ({model}) is {status}: {patched} patched, {waiting} awaiting approval, {open} open'
MSG_SCAN = 'Toolchain {verdict}: {count} server(s) scanned, {unsafe} not passing.'
