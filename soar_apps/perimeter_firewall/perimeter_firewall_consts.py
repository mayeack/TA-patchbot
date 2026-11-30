# encoding=utf-8
"""
perimeter_firewall_consts.py - messages and patterns for the Perimeter
Firewall SOAR connector.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import re

# ES investigation display IDs (ES-00042), GUIDs and finding IDs
# (<uuid>@@notable@@<hash>); the same pattern as the PatchBot connector.
ES_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,199}$')
REASON_LIMIT = 200

MSG_CONFIG = 'Asset configuration error: {error}'
MSG_REQUIRED = '{name} is required'
MSG_TOKEN = ("{name} '{value}' looks like an unresolved token - supply the actual value "
             "(for example the finding's src)")
MSG_INVALID = "{name} '{value}' is not a valid {what}"
MSG_HTTP = {
    400: 'The perimeter firewall refused the address (HTTP 400): {detail}',
    401: 'The perimeter firewall refused the asset credentials (HTTP 401): check access_key and automation_token',
    404: 'Nothing to do (HTTP 404): {detail}',
    503: ('The perimeter firewall\'s automation is disabled on this box (HTTP 503): set '
          'PATCHBOT_AUTOMATION_TOKEN on the PseudoCo Assistant box'),
}
MSG_REDIRECT = ('The perimeter firewall answered HTTP {status} (a redirect, not followed so the credentials '
                'stay put): check base_url, for example https:// rather than http://')
MSG_UNEXPECTED = 'The perimeter firewall answered HTTP {status}: {detail}'
MSG_TEST_OK = 'Connected to {firewall} on {host} (box {version}, estate {estate}): {blocked} address(es) blocked'
MSG_BLOCKED = 'Blocked {ip} at the perimeter (rule {rule_id})'
MSG_ALREADY = '{ip} was already blocked at the perimeter (rule {rule_id}, since {since})'
MSG_UNBLOCKED = 'Unblocked {ip} at the perimeter (rule {rule_id} removed)'
