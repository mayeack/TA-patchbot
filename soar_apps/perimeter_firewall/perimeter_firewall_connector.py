# encoding=utf-8
"""
perimeter_firewall_connector.py - Splunk SOAR connector "Perimeter Firewall":
the containment step of the Splunk-first Agentic Patch Ops labs.

Enterprise Security raises "Active exploitation of CVE-2021-41773 on <host>"
from one outside address. The Exploited Vulnerability Response Plan's Contain
task "Block the source address" runs this connector's block ip action on the
finding's src. PseudoCo Perimeter Firewall is a synthetic firewall on the
PseudoCo Assistant box, standing in for a real perimeter firewall such as Cisco
Secure Firewall: a blocked address's connections are dropped before they reach
the estate's web servers, and every rule change and dropped connection is a
pseudoco:patchbot:firewall event in Splunk. It is a separate product from
PatchBot; it only shares the box.

Actions (perimeter_firewall_api.py):
  test connectivity   GET  /api/perimeter/health
  block ip            POST /api/perimeter/block
  unblock ip          POST /api/perimeter/unblock

NOT a simulator: block ip changes the box's synthetic perimeter, and results
carry "simulated": false. Blocking an address that is already blocked keeps
its first rule and succeeds; unblocking an address that is not blocked
succeeds too and says so (1.0.1). Guard rails, all checked before any HTTP
call:
  - ip must be one IPv4 or IPv6 address (no network, no name), and one that
    still holds "$" (or %24, Mission Control's URL-encoded form) is an
    unresolved ES token and is refused;
  - the audit fields (investigation_id, finding_id, requested_by) never fail
    an action (1.0.1): they are cleaned and cut to the box's 128 characters,
    and one that holds an unresolved token is left out, which the action's
    message says;
  - the asset's access key and automation token are never logged or returned;
  - redirects are not followed (perimeter_firewall_api.py).

1.0.1: each route has its own timeout (perimeter_firewall_api.TIMEOUTS), and a
request that went out with no answer says the rule may already have changed
instead of "cannot reach". Only a JSON answer is the firewall's own: a tunnel
or proxy page is named as such, its HTML stripped. A 422 names the field.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import ipaddress
import re

import phantom.app as phantom
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

from perimeter_firewall_api import FirewallClient, FirewallError, FirewallNoAnswer
from perimeter_firewall_consts import (
    AUDIT_LIMIT, DISABLED_RE, GAVE_UP, ID_UNSAFE_RE, MSG_ALREADY, MSG_BLOCKED, MSG_CONFIG, MSG_DROPPED, MSG_GAVE_UP,
    MSG_HTTP, MSG_INVALID, MSG_NO_ANSWER, MSG_NOT_API, MSG_NOT_BLOCKED, MSG_PROXY, MSG_REDIRECT, MSG_REQUIRED,
    MSG_TEST_OK, MSG_TOKEN, MSG_UNBLOCKED, MSG_UNEXPECTED, NAME_UNSAFE_RE, NOT_BLOCKED_RE, REASON_LIMIT,
)


def _truthy(value, default=True):
    if value is None or value == '':
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _unresolved(value):
    return '$' in value or '%24' in value.upper()


def audit_value(name, raw):
    """(value, note) for an audit field (investigation_id, finding_id, requested_by): cleaned, never refused.
    An ID keeps its first token and the characters the resolve step accepts; requested_by keeps a display name.
    Both are cut to AUDIT_LIMIT. A value that holds an unresolved ES token, or nothing usable, becomes '' and the
    note says why."""
    text = ' '.join(str(raw or '').split())
    if not text:
        return '', None
    if _unresolved(text):
        return '', MSG_DROPPED.format(name=name, why='held an unresolved token')
    if name == 'requested_by':
        value = ' '.join(NAME_UNSAFE_RE.sub(' ', text).split())
    else:
        tokens = [t for t in re.split(r'[\s,;|]+', text) if t]
        value = ID_UNSAFE_RE.sub('', tokens[0]) if tokens else ''
    value = value[:AUDIT_LIMIT].strip()
    if not value:
        return '', MSG_DROPPED.format(name=name, why='held no usable characters')
    return value, None


def _detail(data):
    if not isinstance(data, dict):
        return ''
    value = data.get('detail') or data.get('message') or data.get('error') or ''
    if isinstance(value, list):
        # A validation answer (HTTP 422) lists one entry per refused field: name the field and the rule, never
        # the value that was sent (the PatchBot connector's handling, 1.0.1).
        parts = []
        for item in value:
            if isinstance(item, dict) and item.get('msg'):
                where = '.'.join(str(p) for p in (item.get('loc') or []) if p not in ('body', 'query', 'path'))
                parts.append('{}: {}'.format(where, item['msg']) if where else str(item['msg']))
            else:
                parts.append(str(item))
        value = '; '.join(parts)
    elif isinstance(value, dict):
        value = str(value)
    return ' '.join(str(value).split())[:300]


def _not_blocked(status, data):
    """The box's 404 for unblock of an address with no rule: nothing to remove, an outcome, not a failure."""
    return (status == 404 and isinstance(data, dict) and not data.get('not_json')
            and bool(NOT_BLOCKED_RE.search(_detail(data))))


class PerimeterFirewallConnector(BaseConnector):

    def __init__(self):
        super(PerimeterFirewallConnector, self).__init__()
        self._client = None
        self._config_error = None
        self._notes = []

    # -- lifecycle -------------------------------------------------------------

    def initialize(self):
        config = self.get_config() or {}
        try:
            self._client = FirewallClient(config.get('base_url'), config.get('access_key'),
                                          config.get('automation_token'),
                                          verify=_truthy(config.get('verify_ssl'), True))
        except FirewallError as exc:
            self._config_error = str(exc)
        return phantom.APP_SUCCESS

    def finalize(self):
        return phantom.APP_SUCCESS

    def handle_action(self, param):
        action_id = self.get_action_identifier()
        self.debug_print('action_id', action_id)
        handlers = {
            'test_connectivity': self._handle_test_connectivity,
            'block_ip': self._handle_block_ip,
            'unblock_ip': self._handle_unblock_ip,
        }
        handler = handlers.get(action_id)
        if handler is None:
            action_result = self.add_action_result(ActionResult(dict(param)))
            return action_result.set_status(phantom.APP_ERROR, 'Unknown action identifier: {}'.format(action_id))
        return handler(param)

    # -- helpers ---------------------------------------------------------------

    def _ready(self, action_result):
        if self._config_error:
            action_result.set_status(phantom.APP_ERROR, MSG_CONFIG.format(error=self._config_error))
            return False
        return True

    @staticmethod
    def _ip(action_result, param):
        """The address in canonical form, or None after an error."""
        raw = str(param.get('ip') or '').strip()
        if not raw:
            action_result.set_status(phantom.APP_ERROR, MSG_REQUIRED.format(name='ip'))
            return None
        if _unresolved(raw):
            action_result.set_status(phantom.APP_ERROR, MSG_TOKEN.format(name='ip', value=raw[:80]))
            return None
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError:
            action_result.set_status(phantom.APP_ERROR, MSG_INVALID.format(
                name='ip', value=raw[:80], what='single IP address'))
            return None

    def _call(self, action_result, method, *args, **context):
        """(status, data) from the client, or (None, None) after setting an error. context may carry
        accept(status, body), true for a non-200 JSON answer the handler takes as an outcome (no error is set).
        Only a JSON answer is the firewall's own: a page that is not JSON came from the tunnel or proxy in front of
        the box, whatever its status."""
        try:
            status, data = getattr(self._client, method)(*args)
        except FirewallNoAnswer as exc:
            action_result.set_status(phantom.APP_ERROR, MSG_NO_ANSWER[method].format(what=str(exc)))
            return None, None
        except FirewallError as exc:
            action_result.set_status(phantom.APP_ERROR, str(exc))
            return None, None
        body = data if isinstance(data, dict) else {}
        not_json = bool(body.get('not_json'))
        detail = _detail(data) or 'no detail'
        if status == 200 and not not_json:
            return status, data
        accept = context.get('accept')
        if accept and not not_json and accept(status, body):
            return status, data
        if 300 <= status < 400:
            message = MSG_REDIRECT.format(status=status)
        elif status in GAVE_UP:
            message = MSG_NO_ANSWER[method].format(what=MSG_GAVE_UP.format(status=status))
        elif status == 503 and not not_json and DISABLED_RE.search(detail):
            message = MSG_HTTP[503]
        elif not_json and status == 200:
            message = MSG_NOT_API.format(status=status, detail=detail)
        elif not_json or status in (502, 503) or 520 <= status <= 530:
            message = MSG_PROXY.format(status=status, detail=detail)
        elif status in MSG_HTTP:
            message = MSG_HTTP[status].format(detail=detail)
        else:
            message = MSG_UNEXPECTED.format(status=status, detail=detail)
        action_result.set_status(phantom.APP_ERROR, message)
        return (None, None) if status == 200 else (status, data)

    def _body(self, param, ip, names):
        """The request body: the address, the audit fields cleaned by audit_value (never an error: 1.0.1) and
        reason. What was left out is kept in self._notes for the action's message."""
        body = {'ip': ip}
        for name in names:
            value, note = audit_value(name, param.get(name))
            if note:
                self._notes.append(note)
                self.debug_print(note)
            if value:
                body[name] = value
        reason = ' '.join(str(param.get('reason') or '').split())[:REASON_LIMIT]
        if reason:
            body['reason'] = reason
        return body

    def _with_notes(self, message):
        if not self._notes:
            return message
        return '{} Note: {}.'.format(message.rstrip('.') + '.', '; '.join(self._notes))

    # -- actions ---------------------------------------------------------------

    def _handle_test_connectivity(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        if not self._ready(action_result):
            self.save_progress('Test Connectivity Failed')
            return action_result.get_status()
        self.save_progress('Connecting to the perimeter firewall at {}'.format(self._client.host))
        status, data = self._call(action_result, 'health')
        if status != 200:
            self.save_progress('Test Connectivity Failed')
            return action_result.get_status()
        if not data.get('ok'):
            self.save_progress('Test Connectivity Failed')
            return action_result.set_status(phantom.APP_ERROR, 'The perimeter firewall answered /health without '
                                                               'ok: {}'.format(_detail(data) or 'no detail'))
        message = MSG_TEST_OK.format(firewall=data.get('firewall') or 'the perimeter firewall', host=self._client.host,
                                     version=data.get('version') or '?', estate=data.get('estate_owner') or '?',
                                     blocked=data.get('blocked', '?'))
        self.save_progress(message)
        self.save_progress('Test Connectivity Passed')
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_block_ip(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        if not self._ready(action_result):
            return action_result.get_status()
        ip = self._ip(action_result, param)
        if ip is None:
            return action_result.get_status()
        body = self._body(param, ip, ('investigation_id', 'finding_id', 'requested_by'))
        self.save_progress('Blocking {} at the perimeter'.format(ip))
        status, data = self._call(action_result, 'block', body)
        if status != 200:
            return action_result.get_status()
        rule = data.get('rule') if isinstance(data.get('rule'), dict) else {}
        already = bool(data.get('already_blocked'))
        action_result.add_data(dict(rule, already_blocked=already, firewall=data.get('firewall'), simulated=False))
        action_result.update_summary({'ip': rule.get('ip') or ip, 'rule_id': rule.get('rule_id'),
                                      'already_blocked': already, 'blocked_at': rule.get('blocked_at'),
                                      'firewall': data.get('firewall'), 'simulated': False})
        if already:
            return action_result.set_status(phantom.APP_SUCCESS, self._with_notes(MSG_ALREADY.format(
                ip=rule.get('ip') or ip, rule_id=rule.get('rule_id') or '?', since=rule.get('blocked_at') or '?')))
        return action_result.set_status(phantom.APP_SUCCESS, self._with_notes(MSG_BLOCKED.format(
            ip=rule.get('ip') or ip, rule_id=rule.get('rule_id') or '?')))

    def _handle_unblock_ip(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        if not self._ready(action_result):
            return action_result.get_status()
        ip = self._ip(action_result, param)
        if ip is None:
            return action_result.get_status()
        body = self._body(param, ip, ('requested_by',))
        self.save_progress('Unblocking {} at the perimeter'.format(ip))
        status, data = self._call(action_result, 'unblock', body, accept=_not_blocked)
        if status == 404 and _not_blocked(status, data):
            # Not blocked: there is nothing to remove, which is the outcome unblock ip asks for (1.0.1).
            action_result.add_data({'ip': ip, 'rule_id': None, 'firewall': data.get('firewall'), 'simulated': False})
            action_result.update_summary({'ip': ip, 'rule_id': None, 'firewall': data.get('firewall'),
                                          'simulated': False, 'was_blocked': False})
            return action_result.set_status(phantom.APP_SUCCESS, self._with_notes(MSG_NOT_BLOCKED.format(ip=ip)))
        if status != 200:
            return action_result.get_status()
        rule = data.get('rule') if isinstance(data.get('rule'), dict) else {}
        action_result.add_data(dict(rule, firewall=data.get('firewall'), simulated=False))
        action_result.update_summary({'ip': rule.get('ip') or ip, 'rule_id': rule.get('rule_id'),
                                      'firewall': data.get('firewall'), 'simulated': False, 'was_blocked': True})
        return action_result.set_status(phantom.APP_SUCCESS, self._with_notes(MSG_UNBLOCKED.format(
            ip=rule.get('ip') or ip, rule_id=rule.get('rule_id') or '?')))


if __name__ == '__main__':
    import json
    import sys
    # Local smoke run against a REAL box - block ip really blocks:
    #   python3 perimeter_firewall_connector.py <action_id> '<param json>' '<config json>'
    # (needs the phantom package on sys.path; see tools/tests/phantom_shim)
    connector = PerimeterFirewallConnector()
    action = sys.argv[1] if len(sys.argv) > 1 else 'test_connectivity'
    params = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
    config = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
    connector._shim_prepare(config, action)
    connector.initialize()
    connector.handle_action(params)
    for result in connector.get_action_results():
        print(json.dumps({'status': result.get_status(), 'message': result.get_message(),
                          'summary': result.get_summary(), 'data': result.get_data()},
                         indent=2, default=str))
