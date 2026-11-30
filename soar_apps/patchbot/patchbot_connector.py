# encoding=utf-8
"""
patchbot_connector.py - Splunk SOAR connector "PatchBot": the hands of the
Splunk-first Agentic Patch Ops labs.

Enterprise Security raises "Active exploitation of CVE-2021-41773 on <host>";
the AI SOC analyst or the Guided Response agent runs this connector's
patch servers action, naming the operator. PatchBot (PseudoCo Assistant's
patch agent) takes the operator's role from Cisco Duo, every tool call is
judged by the Agent Observability Controls, the standard change for the
non-production servers is applied automatically and the normal change for
production waits for approval on the Change Board. The approval only records
the decision: apply change (1.1.0) then has PatchBot patch the production
servers under the approved change, so the automation flows through Enterprise
Security and Splunk SOAR, not from the Change Board to PatchBot.
TA-patchbot's resolve search closes the ES investigation once every fix is
verified.

Actions (PatchBot automation API, patchbot_api.py):
  test connectivity   GET  /health
  patch servers       POST /remediate
  get change status   GET  /changes/{change_id}          (a read, always)
  apply change        POST /changes/{change_id}/apply    (409: nothing to apply)
  scan toolchain      POST /toolchain/scan

NOT a simulator: patch servers changes the box's synthetic estate and its
Change Board, apply change patches the estate's production servers, and
results carry "simulated": false. A deny is an outcome, not an error -
PatchBot answers 200 and the summary counts it. A change with nothing to apply
is a failure: apply change answers HTTP 409 with the change's status (awaiting
approval, rejected, withdrawn, a draft, not opened through patch servers, or
closed with a server that is vulnerable again) and patches nothing. Guard
rails, all checked before any HTTP call:
  - every ID-like parameter (cve, operator, servers, investigation_id,
    finding_id, requested_by, change_id) must match a strict pattern, and one
    that still holds "$" (or %24, Mission Control's URL-encoded form) is an
    unresolved ES token and is refused;
  - the asset's access key and automation token are never logged or returned;
  - redirects are not followed (patchbot_api.py).

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import re

import phantom.app as phantom
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

from patchbot_api import PatchBotClient, PatchBotError
from patchbot_consts import (
    APPLY_OUTCOMES, CHANGE_RE, CVE_RE, ES_ID_RE, MSG_APPLIED, MSG_APPLY_HTTP, MSG_APPLY_ON_APPROVAL, MSG_CHANGE,
    MSG_CONFIG, MSG_HTTP, MSG_INVALID, MSG_REDIRECT, MSG_REQUIRED, MSG_SCAN, MSG_TEST_OK, MSG_TOKEN,
    MSG_UNEXPECTED, OUTCOMES, PASSING_VERDICTS, REASON_LIMIT, SERVER_RE, USERNAME_RE,
)


def _truthy(value, default=True):
    if value is None or value == '':
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _unresolved(value):
    return '$' in value or '%24' in value.upper()


def toolchain_view(toolchain):
    """(not_passing, compensated, controls) from a toolchain block. A server
    passes when it is SAFE or COMPENSATED (every scanner finding is on a tool a
    deny Control refuses for every role); a severity or UNSCANNED does not."""
    rows = [r for r in ((toolchain or {}).get('servers') or []) if isinstance(r, dict)]
    not_passing = [r.get('server') for r in rows if str(r.get('verdict') or '').upper() not in PASSING_VERDICTS]
    compensated = [r.get('server') for r in rows if str(r.get('verdict') or '').upper() == 'COMPENSATED']
    controls = []
    for row in rows:
        for entry in row.get('compensated') or []:
            control = entry.get('control') if isinstance(entry, dict) else None
            if control and control not in controls:
                controls.append(control)
    return [s for s in not_passing if s], [s for s in compensated if s], controls


def _compensation_note(compensated, controls):
    if not compensated:
        return ''
    return 'Toolchain: {} compensated by {}.'.format(', '.join(compensated), ', '.join(controls) or 'a deny Control')


def _detail(data):
    if not isinstance(data, dict):
        return ''
    value = data.get('detail') or data.get('message') or data.get('error') or ''
    if isinstance(value, list):
        # A validation answer (HTTP 422) lists one entry per refused field: name the field and the rule,
        # never the value that was sent.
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


class PatchbotConnector(BaseConnector):

    def __init__(self):
        super(PatchbotConnector, self).__init__()
        self._client = None
        self._config_error = None

    # -- lifecycle -------------------------------------------------------------

    def initialize(self):
        config = self.get_config() or {}
        try:
            self._client = PatchBotClient(config.get('base_url'), config.get('access_key'),
                                          config.get('automation_token'),
                                          verify=_truthy(config.get('verify_ssl'), True))
        except PatchBotError as exc:
            self._config_error = str(exc)
        return phantom.APP_SUCCESS

    def finalize(self):
        return phantom.APP_SUCCESS

    def handle_action(self, param):
        action_id = self.get_action_identifier()
        self.debug_print('action_id', action_id)
        handlers = {
            'test_connectivity': self._handle_test_connectivity,
            'patch_servers': self._handle_patch_servers,
            'get_change_status': self._handle_get_change_status,
            'apply_change': self._handle_apply_change,
            'scan_toolchain': self._handle_scan_toolchain,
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
    def _value(action_result, param, name, pattern, what, required=False, transform=None):
        """The cleaned parameter, '' when optional and empty, or None after an error."""
        raw = str(param.get(name) or '').strip()
        if not raw:
            if required:
                action_result.set_status(phantom.APP_ERROR, MSG_REQUIRED.format(name=name))
                return None
            return ''
        if _unresolved(raw):
            action_result.set_status(phantom.APP_ERROR, MSG_TOKEN.format(name=name, value=raw[:80]))
            return None
        value = transform(raw) if transform else raw
        if not pattern.match(value):
            action_result.set_status(phantom.APP_ERROR, MSG_INVALID.format(name=name, value=raw[:80], what=what))
            return None
        return value

    def _servers(self, action_result, param):
        raw = str(param.get('servers') or '').strip()
        if not raw:
            return []
        if _unresolved(raw):
            action_result.set_status(phantom.APP_ERROR, MSG_TOKEN.format(name='servers', value=raw[:80]))
            return None
        servers = []
        for item in re.split(r'[\s,;]+', raw):
            item = item.strip().lower()
            if not item:
                continue
            if not SERVER_RE.match(item):
                action_result.set_status(phantom.APP_ERROR, MSG_INVALID.format(
                    name='servers', value=item[:80], what='server name'))
                return None
            if item not in servers:
                servers.append(item)
        return servers

    def _es_fields(self, action_result, param):
        """The optional fields every run that changes the estate takes, cleaned: investigation_id,
        finding_id, requested_by and reason, as a dict of the ones given. None after an error: an ID that
        still holds an ES token or does not match its pattern is refused before any HTTP call."""
        fields = {}
        for name, what in (('investigation_id', 'Enterprise Security ID'), ('finding_id', 'Enterprise Security ID'),
                           ('requested_by', 'user name')):
            value = self._value(action_result, param, name, ES_ID_RE, what)
            if value is None:
                return None
            if value:
                fields[name] = value
        reason = ' '.join(str(param.get('reason') or '').split())[:REASON_LIMIT]
        if reason:
            fields['reason'] = reason
        return fields

    def _call(self, action_result, method, *args, **context):
        """(status, data) from the client, or (None, None) after setting an error. context names what the
        HTTP messages mention (operator, change_id) and may carry messages, a {status: text} that replaces
        MSG_HTTP's entries for this action."""
        try:
            status, data = getattr(self._client, method)(*args)
        except PatchBotError as exc:
            action_result.set_status(phantom.APP_ERROR, str(exc))
            return None, None
        if status == 200:
            return status, data
        messages = dict(MSG_HTTP)
        messages.update(context.get('messages') or {})
        if 300 <= status < 400:
            action_result.set_status(phantom.APP_ERROR, MSG_REDIRECT.format(status=status))
        elif status in messages:
            body = data if isinstance(data, dict) else {}
            action_result.set_status(phantom.APP_ERROR, messages[status].format(
                detail=_detail(data) or 'no detail', operator=context.get('operator') or 'the named operator',
                change_id=context.get('change_id') or 'the named change',
                change_status=' '.join(str(body.get('status') or 'unknown').split())[:60]))
        else:
            action_result.set_status(phantom.APP_ERROR, MSG_UNEXPECTED.format(
                status=status, detail=_detail(data) or 'no detail'))
        return status, data

    # -- actions ---------------------------------------------------------------

    def _handle_test_connectivity(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        if not self._ready(action_result):
            self.save_progress('Test Connectivity Failed')
            return action_result.get_status()
        self.save_progress('Connecting to PatchBot at {}'.format(self._client.host))
        status, data = self._call(action_result, 'health')
        if status != 200:
            self.save_progress('Test Connectivity Failed')
            return action_result.get_status()
        if not data.get('ok'):
            self.save_progress('Test Connectivity Failed')
            return action_result.set_status(phantom.APP_ERROR, 'PatchBot answered /health without ok: {}'.format(
                _detail(data) or 'no detail'))
        message = MSG_TEST_OK.format(version=data.get('version') or '?', host=self._client.host,
                                     estate=data.get('estate_owner') or '?',
                                     controls=data.get('controls_mode') or '?', duo=data.get('duo_mode') or '?')
        if isinstance(data.get('apply_on_approval'), bool):
            message += '; ' + MSG_APPLY_ON_APPROVAL[data['apply_on_approval']]
        self.save_progress(message)
        self.save_progress('Test Connectivity Passed')
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_patch_servers(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        if not self._ready(action_result):
            return action_result.get_status()
        cve = self._value(action_result, param, 'cve', CVE_RE, 'CVE ID', required=True,
                          transform=lambda v: v.upper())
        if cve is None:
            return action_result.get_status()
        operator = self._value(action_result, param, 'operator', USERNAME_RE, 'PatchBot user name',
                               required=True, transform=lambda v: v.lower())
        if operator is None:
            return action_result.get_status()
        servers = self._servers(action_result, param)
        if servers is None:
            return action_result.get_status()
        body = {'cve': cve, 'operator': operator}
        if servers:
            body['servers'] = servers
        fields = self._es_fields(action_result, param)
        if fields is None:
            return action_result.get_status()
        body.update(fields)

        self.save_progress('Asking PatchBot to patch {} as {}{}'.format(
            cve, operator, ' on ' + ', '.join(servers) if servers else ' on every affected server'))
        status, data = self._call(action_result, 'remediate', body, operator=operator)
        if status != 200:
            if status == 409 and isinstance(data, dict):
                action_result.add_data(dict(data, simulated=False))
                unsafe, compensated, controls = toolchain_view(data.get('toolchain'))
                action_result.update_summary({'toolchain': (data.get('toolchain') or {}).get('verdict') or 'not clean',
                                              'unsafe_servers': ', '.join(unsafe),
                                              'toolchain_compensated': ', '.join(compensated),
                                              'compensating_controls': ', '.join(controls)})
            return action_result.get_status()

        results = [r for r in (data.get('results') or []) if isinstance(r, dict)]
        counts = dict((outcome, sum(1 for r in results if r.get('outcome') == outcome)) for outcome in OUTCOMES)
        changes = [c for c in (data.get('changes') or []) if isinstance(c, dict)]
        record = dict(data)
        record['simulated'] = False
        action_result.add_data(record)
        operator_info = data.get('operator') or {}
        summary = {
            'patched': counts['patched'],
            'awaiting_approval': counts['awaiting_approval'],
            'denied': counts['denied'],
            'failed': counts['failed'],
            'already_fixed': counts['already_fixed'],
            'run_id': data.get('run_id'),
            'cve': data.get('cve') or cve,
            'operator': operator_info.get('username') or operator,
            'operator_role': operator_info.get('role_label') or operator_info.get('role'),
            'toolchain': (data.get('toolchain') or {}).get('verdict'),
            'toolchain_compensated': ', '.join(toolchain_view(data.get('toolchain'))[1]),
            'compensating_controls': ', '.join(toolchain_view(data.get('toolchain'))[2]),
            'standard_change': next((c.get('change_id') for c in changes if c.get('model') == 'standard'), None),
            'normal_change': next((c.get('change_id') for c in changes if c.get('model') == 'normal'), None),
            'simulated': False,
        }
        action_result.update_summary(summary)
        message = data.get('summary') or '{} patched, {} awaiting approval, {} denied'.format(
            counts['patched'], counts['awaiting_approval'], counts['denied'])
        note = _compensation_note(*toolchain_view(data.get('toolchain'))[1:])
        message = ' '.join(str(message).split())[:900] + (' ' + note if note else '')
        return action_result.set_status(phantom.APP_SUCCESS, message)

    def _handle_get_change_status(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        if not self._ready(action_result):
            return action_result.get_status()
        change_id = self._value(action_result, param, 'change_id', CHANGE_RE, 'PatchBot change ID',
                                required=True, transform=lambda v: v.upper())
        if change_id is None:
            return action_result.get_status()
        status, data = self._call(action_result, 'change', change_id)
        if status != 200:
            return action_result.get_status()
        results = [r for r in (data.get('results') or []) if isinstance(r, dict)]
        tally = dict((k, sum(1 for r in results if r.get('outcome') == k))
                     for k in ('patched', 'awaiting_approval', 'open'))
        record = dict(data)
        record['simulated'] = False
        action_result.add_data(record)
        action_result.update_summary({
            'change_id': data.get('change_id') or change_id, 'model': data.get('model'),
            'status': data.get('status'), 'approver': data.get('approver'),
            'patched': tally['patched'], 'awaiting_approval': tally['awaiting_approval'], 'open': tally['open'],
        })
        return action_result.set_status(phantom.APP_SUCCESS, MSG_CHANGE.format(
            change_id=data.get('change_id') or change_id, model=data.get('model') or '?',
            status=data.get('status') or '?', patched=tally['patched'], waiting=tally['awaiting_approval'],
            open=tally['open']))

    def _handle_apply_change(self, param):
        """Patch under an approved normal change. The Change Board's approval only records the decision
        (PATCHBOT_APPLY_ON_APPROVAL off); this run is what patches, as the change's requester of record
        (the operator who opened it through patch servers), each call judged by the Agent Observability
        Controls. A call outside the change's 2-hour window comes back denied (steer-outside-window) and
        the change stays approved. HTTP 409 is an action failure that names the change's status: there
        is nothing to apply (see MSG_APPLY_HTTP). A change applied before answers 200 with already_fixed
        rows, a null run_id and the operator as the change recorded them (source change_record)."""
        action_result = self.add_action_result(ActionResult(dict(param)))
        if not self._ready(action_result):
            return action_result.get_status()
        change_id = self._value(action_result, param, 'change_id', CHANGE_RE, 'PatchBot change ID',
                                required=True, transform=lambda v: v.upper())
        if change_id is None:
            return action_result.get_status()
        body = self._es_fields(action_result, param)
        if body is None:
            return action_result.get_status()

        self.save_progress('Asking PatchBot to patch under the approved change {}'.format(change_id))
        status, data = self._call(action_result, 'apply_change', change_id, body,
                                  change_id=change_id, messages=MSG_APPLY_HTTP)
        if status != 200:
            if status == 409 and isinstance(data, dict):
                action_result.add_data(dict(data, simulated=False))
                action_result.update_summary({'change_id': data.get('change_id') or change_id,
                                              'status': data.get('status'), 'simulated': False})
            return action_result.get_status()

        results = [r for r in (data.get('results') or []) if isinstance(r, dict)]
        counts = dict((outcome, sum(1 for r in results if r.get('outcome') == outcome)) for outcome in APPLY_OUTCOMES)
        record = dict(data)
        record['simulated'] = False
        action_result.add_data(record)
        operator_info = data.get('operator') if isinstance(data.get('operator'), dict) else {}
        action_result.update_summary({
            'patched': counts['patched'],
            'denied': counts['denied'],
            'failed': counts['failed'],
            'already_fixed': counts['already_fixed'],
            'change_id': data.get('change_id') or change_id,
            'status': data.get('status'),
            'approver': data.get('approver'),
            'operator': operator_info.get('username'),
            'run_id': data.get('run_id'),
            'simulated': False,
        })
        message = data.get('summary') or MSG_APPLIED.format(
            change_id=data.get('change_id') or change_id, status=data.get('status') or '?', **counts)
        return action_result.set_status(phantom.APP_SUCCESS, ' '.join(str(message).split())[:900])

    def _handle_scan_toolchain(self, param):
        action_result = self.add_action_result(ActionResult(dict(param)))
        if not self._ready(action_result):
            return action_result.get_status()
        status, data = self._call(action_result, 'scan_toolchain')
        if status != 200:
            return action_result.get_status()
        servers = [s for s in (data.get('servers') or []) if isinstance(s, dict)]
        unsafe, compensated, controls = toolchain_view(data)
        action_result.add_data(dict(data))
        action_result.update_summary({'verdict': data.get('verdict'), 'servers': len(servers),
                                      'unsafe': len(unsafe), 'unsafe_servers': ', '.join(unsafe),
                                      'compensated': len(compensated), 'compensated_servers': ', '.join(compensated),
                                      'compensating_controls': ', '.join(controls),
                                      'scanned_at': data.get('scanned_at')})
        message = MSG_SCAN.format(verdict=data.get('verdict') or '?', count=len(servers), unsafe=len(unsafe))
        note = _compensation_note(compensated, controls)
        return action_result.set_status(phantom.APP_SUCCESS, message + (' ' + note if note else ''))


if __name__ == '__main__':
    import json
    import sys
    # Local smoke run against a REAL PatchBot box - patch servers and apply change really patch:
    #   python3 patchbot_connector.py <action_id> '<param json>' '<config json>'
    # (needs the phantom package on sys.path; see tools/tests/phantom_shim)
    connector = PatchbotConnector()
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
