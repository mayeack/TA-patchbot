# encoding=utf-8
"""
perimeter_firewall_consts.py - messages and patterns for the Perimeter
Firewall SOAR connector.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import re

# The audit fields (investigation_id, finding_id, requested_by) never fail an action (1.0.1), as in the PatchBot
# connector 1.1.1: an ID keeps its first token and the characters TA-patchbot's resolve step accepts; requested_by
# keeps letters, digits, spaces and . _ : @ + - ,. Both are cut to the box's 128. A value that still holds an
# unresolved ES token ($...$, %24...) is left out and the action's message says so.
AUDIT_LIMIT = 128
ID_UNSAFE_RE = re.compile(r'[^A-Za-z0-9._:@+-]')
NAME_UNSAFE_RE = re.compile(r'[^A-Za-z0-9 ._:@+,-]')
REASON_LIMIT = 200
# The box's 404 on unblock of an address with no rule ("203.0.113.66 is not blocked at the perimeter."): there is
# nothing to remove, which is the outcome unblock ip asks for, so the action succeeds (1.0.1).
NOT_BLOCKED_RE = re.compile(r'is not blocked at the perimeter', re.I)
# The box's 503 when its automation is off ("The perimeter firewall's automation is turned off on this box.").
# Any other 503, and any answer that is not JSON, comes from the tunnel or proxy in front of the box.
DISABLED_RE = re.compile(r'automation is (turned off|disabled)', re.I)
# A tunnel or proxy that gave up waiting for the box (504; Cloudflare 524): the rule may already have changed.
GAVE_UP = (504, 524)

MSG_CONFIG = 'Asset configuration error: {error}'
MSG_REQUIRED = '{name} is required'
MSG_TOKEN = ("{name} '{value}' looks like an unresolved token - supply the actual value "
             "(for example the finding's src)")
MSG_INVALID = "{name} '{value}' is not a valid {what}"
MSG_HTTP = {
    400: 'The perimeter firewall refused the address (HTTP 400): {detail}',
    401: 'The perimeter firewall refused the asset credentials (HTTP 401): check access_key and automation_token',
    404: 'The perimeter firewall found nothing to act on (HTTP 404): {detail}',
    # The API refuses an over-long or malformed field: name the field and the rule, never the value (1.0.1).
    422: 'The perimeter firewall refused the request (HTTP 422): a field is too long or malformed - {detail}',
    503: ('The perimeter firewall\'s automation is turned off on this box (HTTP 503): set '
          'PERIMETER_AUTOMATION_TOKEN (or PATCHBOT_AUTOMATION_TOKEN) on the PseudoCo Assistant box'),
}
MSG_REDIRECT = ('The perimeter firewall answered HTTP {status} (a redirect, not followed so the credentials '
                'stay put): check base_url, for example https:// rather than http://')
MSG_UNEXPECTED = 'The perimeter firewall answered HTTP {status}: {detail}'
MSG_PROXY = ('The perimeter firewall did not answer through its tunnel or proxy (HTTP {status}): {detail}. Check '
             'that the box is up and that base_url points at it')
MSG_NOT_API = ('The box answered HTTP {status} with a page that is not the perimeter firewall\'s API: {detail}. '
               'Check base_url')
MSG_GAVE_UP = 'The perimeter firewall\'s tunnel or proxy gave up waiting for the box (HTTP {status})'
# A request that went out with no answer: the rule may already have changed. Both rule actions are safe to run
# again (1.0.1).
MSG_NO_ANSWER = {
    'health': '{what}. Nothing changes on a test connectivity: run it again.',
    'block': ('{what}; the block may already be in place. block ip is safe to run again: an address that is '
              'already blocked keeps its first rule.'),
    'unblock': ('{what}; the rule may already be gone. unblock ip is safe to run again: an address that is not '
                'blocked is reported as such.'),
}
MSG_DROPPED = '{name} {why} and was left out'
MSG_TEST_OK = 'Connected to {firewall} on {host} (box {version}, estate {estate}): {blocked} address(es) blocked'
MSG_BLOCKED = 'Blocked {ip} at the perimeter (rule {rule_id})'
MSG_ALREADY = '{ip} was already blocked at the perimeter (rule {rule_id}, since {since})'
MSG_UNBLOCKED = 'Unblocked {ip} at the perimeter (rule {rule_id} removed)'
MSG_NOT_BLOCKED = '{ip} was not blocked at the perimeter: nothing to remove'
