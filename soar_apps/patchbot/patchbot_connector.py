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
  - the parameters that say what to do (cve, operator, servers, change_id)
    must match a strict pattern, and one that still holds "$" (or %24,
    Mission Control's URL-encoded form) is an unresolved ES token and is
    refused;
  - the audit fields (investigation_id, finding_id, requested_by) never fail
    an action (1.1.1): they are cleaned and cut to PatchBot's 128 characters,
    and one that holds an unresolved token is left out, which the action's
    message says;
  - the asset's access key and automation token are never logged or returned;
  - redirects are not followed (patchbot_api.py).

1.1.1: each route has its own timeout (patchbot_api.TIMEOUTS, under the box's
tunnel limit), and a request that went out with no answer says the run may
still be in progress instead of "cannot reach". patch servers on an estate
where the CVE is open nowhere succeeds with "Nothing to patch". Only a JSON
answer from PatchBot is read as PatchBot's: a tunnel or proxy page is named as
such, its HTML stripped. PseudoCo Assistant 4.27.0: the awaiting_apply outcome
(an approved normal change waiting for apply change) and the expired changes
are counted, a 503 with "retry": true (Duo unavailable) is a retry, apply
change on an expired change says to run patch servers again, and get change
status names the change window.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import re

import phantom.app as phantom
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

from patchbot_api import PatchBotClient, PatchBotError, PatchBotNoAnswer
from patchbot_consts import (
    APPLY_OUTCOMES, AUDIT_LIMIT, CHANGE_RE, CVE_RE, DISABLED_RE, GAVE_UP, ID_UNSAFE_RE, MSG_APPLIED, MSG_APPLY_HTTP,
    MSG_APPLY_EXPIRED, MSG_APPLY_ON_APPROVAL, MSG_CHANGE, MSG_CONFIG, MSG_CONTROLS_LOCAL, MSG_DROPPED, MSG_GAVE_UP,
    MSG_HTTP, MSG_INVALID, MSG_NO_ANSWER, MSG_NO_ANSWER_NEXT, MSG_NOT_API, MSG_NOTHING_TO_PATCH, MSG_PROXY,
    MSG_REDIRECT, MSG_REQUIRED, MSG_RETRY, MSG_SCAN, MSG_TEST_OK, MSG_TOKEN, MSG_UNEXPECTED, MSG_WINDOW,
    NAME_UNSAFE_RE, NOT_OPEN_RE, OUTCOMES, PASSING_VERDICTS, REASON_LIMIT, SERVER_RE, USERNAME_RE,
)

AUDIT_FIELDS = ('investigation_id', 'finding_id', 'requested_by')
READS = ('health', 'change')   # client methods that change nothing on the box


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


def _not_open(status, data):
    """The box's 404 for patch servers on an estate where the CVE is open nowhere: an outcome, not a failure."""
    return (status == 404 and isinstance(data, dict) and not data.get('not_json')
            and bool(NOT_OPEN_RE.search(_detail(data))))


def on_off(value):
    """A /health flag as on or off: the box sends duo_mode as a boolean."""
    if isinstance(value, bool):
        return 'on' if value else 'off'
    text = str(value if value is not None else '').strip().lower()
    if text in ('true', 'on', 'yes', '1'):
        return 'on'
    if text in ('false', 'off', 'no', '0'):
        return 'off'
    return 'unknown'


def controls_state(mode):
    """/health's controls_mode as on or off: agent_observability is the Agent Observability Controls deciding;
    local is the same Controls evaluated in-process (development only)."""
    if isinstance(mode, bool):
        return on_off(mode)
    text = str(mode or '').strip().lower()
    if text == 'agent_observability':
        return 'on'
    if text == 'local':
        return MSG_CONTROLS_LOCAL
    return on_off(text)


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
        self._notes = []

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

    def _es_fields(self, param):
        """The optional fields every run that changes the estate takes, as a dict of the ones given:
        investigation_id, finding_id and requested_by cleaned by audit_value (never an error: 1.1.1), and reason.
        What was left out is kept in self._notes for the action's message."""
        fields = {}
        for name in AUDIT_FIELDS:
            value, note = audit_value(name, param.get(name))
            if note:
                self._notes.append(note)
                self.debug_print(note)
            if value:
                fields[name] = value
        reason = ' '.join(str(param.get('reason') or '').split())[:REASON_LIMIT]
        if reason:
            fields['reason'] = reason
        return fields

    def _with_notes(self, message):
        if not self._notes:
            return message
        return '{} Note: {}.'.format(message.rstrip('.') + '.', '; '.join(self._notes))

    def _no_answer(self, what, method, context):
        """A request that went out with no answer: what happened, then what to do before running again."""
        follow = MSG_NO_ANSWER_NEXT.get(method, '').format(change_id=context.get('change_id') or 'the change')
        if method in READS:
            return '{}. {}'.format(what, follow).strip()
        return MSG_NO_ANSWER.format(what=what, next=follow).strip()

    def _call(self, action_result, method, *args, **context):
        """(status, data) from the client, or (None, None) after setting an error. context names what the
        HTTP messages mention (operator, change_id) and may carry messages, a {status: text} that replaces
        MSG_HTTP's entries for this action, and accept(status, body), true for a non-200 JSON answer the handler
        takes as an outcome (no error is set). Only a JSON answer is PatchBot's own: a page that is not JSON came
        from the tunnel or proxy in front of the box, whatever its status."""
        try:
            status, data = getattr(self._client, method)(*args)
        except PatchBotNoAnswer as exc:
            action_result.set_status(phantom.APP_ERROR, self._no_answer(str(exc), method, context))
            return None, None
        except PatchBotError as exc:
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
        messages = dict(MSG_HTTP)
        messages.update(context.get('messages') or {})
        if 300 <= status < 400:
            message = MSG_REDIRECT.format(status=status)
        elif status in GAVE_UP:
            message = self._no_answer(MSG_GAVE_UP.format(status=status), method, context)
        elif status == 503 and not not_json and body.get('retry') is True:
            message = MSG_RETRY.format(detail=detail.rstrip('.'))
        elif status == 503 and not not_json and DISABLED_RE.search(detail):
            message = MSG_HTTP[503]
        elif not_json and status == 200:
            message = MSG_NOT_API.format(status=status, detail=detail)
        elif not_json or status in (502, 503) or 520 <= status <= 530:
            message = MSG_PROXY.format(status=status, detail=detail)
        elif status in messages:
            message = messages[status].format(
                detail=detail, operator=context.get('operator') or 'the named operator',
                change_id=context.get('change_id') or 'the named change',
                change_status=' '.join(str(body.get('status') or 'unknown').split())[:60])
        else:
            message = MSG_UNEXPECTED.format(status=status, detail=detail)
        action_result.set_status(phantom.APP_ERROR, message)
        return (None, None) if status == 200 else (status, data)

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
                                     controls=controls_state(data.get('controls_mode')),
                                     duo=on_off(data.get('duo_mode')))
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
        body.update(self._es_fields(param))

        self.save_progress('Asking PatchBot to patch {} as {}{}'.format(
            cve, operator, ' on ' + ', '.join(servers) if servers else ' on every affected server'))
        status, data = self._call(action_result, 'remediate', body, operator=operator, accept=_not_open)
        if status == 404 and _not_open(status, data):
            return self._nothing_to_patch(action_result, cve, operator, data)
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
        # 4.27.0: the changes whose window closed before they were applied, by ID; the next run opens a new one.
        expired = [c for c in (data.get('expired') or []) if isinstance(c, str)]
        summary = {
            'patched': counts['patched'],
            'awaiting_approval': counts['awaiting_approval'],
            'awaiting_apply': counts['awaiting_apply'],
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
            'expired_changes': len(expired),
            'simulated': False,
        }
        action_result.update_summary(summary)
        nothing = not any(counts[k] for k in ('patched', 'awaiting_approval', 'awaiting_apply', 'denied', 'failed'))
        tally = '{} patched, {} awaiting approval, {} awaiting apply change, {} denied'.format(
            counts['patched'], counts['awaiting_approval'], counts['awaiting_apply'], counts['denied'])
        message = data.get('summary') or (MSG_NOTHING_TO_PATCH.format(cve=summary['cve']) if nothing else tally)
        # The toolchain block is optional: PatchBot builds that drop it from the result need no note.
        note = _compensation_note(*toolchain_view(data.get('toolchain'))[1:])
        message = ' '.join(str(message).split())[:900] + (' ' + note if note else '')
        return action_result.set_status(phantom.APP_SUCCESS, self._with_notes(message))

    def _nothing_to_patch(self, action_result, cve, operator, data):
        """The box's 404 "<cve> is not open on any server in this estate": the estate is already patched (for
        example once a room's first apply change has run). An outcome, not a failure: success, every count 0."""
        detail = _detail(data)
        action_result.add_data({'cve': cve, 'results': [], 'changes': [], 'denied': [], 'detail': detail,
                                'summary': MSG_NOTHING_TO_PATCH.format(cve=cve), 'simulated': False})
        action_result.update_summary({
            'patched': 0, 'awaiting_approval': 0, 'awaiting_apply': 0, 'denied': 0, 'failed': 0, 'already_fixed': 0,
            'run_id': None, 'cve': cve, 'operator': operator, 'operator_role': None, 'toolchain': None,
            'toolchain_compensated': '', 'compensating_controls': '', 'standard_change': None, 'normal_change': None,
            'expired_changes': 0, 'simulated': False})
        return action_result.set_status(phantom.APP_SUCCESS,
                                        self._with_notes(MSG_NOTHING_TO_PATCH.format(cve=cve)))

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
        message = MSG_CHANGE.format(
            change_id=data.get('change_id') or change_id, model=data.get('model') or '?',
            status=data.get('status') or '?', patched=tally['patched'], waiting=tally['awaiting_approval'],
            open=tally['open'])
        if data.get('window_start') and data.get('window_end'):
            # 4.27.0: a normal change's two-hour window opens at its approval; apply change runs inside it.
            message += MSG_WINDOW.format(start=data['window_start'], end=data['window_end'])
        return action_result.set_status(phantom.APP_SUCCESS, message)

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
        body = self._es_fields(param)

        self.save_progress('Asking PatchBot to patch under the approved change {}'.format(change_id))
        status, data = self._call(action_result, 'apply_change', change_id, body,
                                  change_id=change_id, messages=MSG_APPLY_HTTP)
        if status != 200:
            if status == 409 and isinstance(data, dict):
                action_result.add_data(dict(data, simulated=False))
                action_result.update_summary({'change_id': data.get('change_id') or change_id,
                                              'status': data.get('status'), 'simulated': False})
                if str(data.get('status') or '').lower() == 'expired':
                    # 4.27.0: the window closed before the change was applied; it is never renewed.
                    action_result.set_status(phantom.APP_ERROR, MSG_APPLY_EXPIRED.format(
                        change_id=data.get('change_id') or change_id))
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
        return action_result.set_status(phantom.APP_SUCCESS, self._with_notes(' '.join(str(message).split())[:900]))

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
