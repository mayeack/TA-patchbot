# encoding=utf-8
"""
Mocked-HTTP tests for the PatchBot SOAR connector (soar_apps/patchbot).

A fake PatchBot automation API runs on 127.0.0.1 (http.server, a thread per
test class) and checks both auth layers on every request, so the connector is
tested over its real urllib transport: Basic auth with the access key as the
password, the X-PatchBot-Automation-Token header, JSON bodies, status codes,
and no redirect following. The SOAR runtime is the offline phantom shim in
tools/tests/phantom_shim.

The fake follows the automation API as PatchBot built it (PseudoCoAssistant
docs/patchbot-automation-api.md, branch feat/patchbot-apply-change), including
the route POST /changes/{change_id}/apply: 200 with per-server outcomes (a
null run_id and the operator from the change record when the change was
already applied), 409 with the change's status when there is nothing to
apply, 403, 404, 422 for an over-long field, and "apply_on_approval" on
/health. The answers' texts are PatchBot's own. Nothing here has run against
a box.

1.1.1 adds: per-route timeouts and the "may still be in progress" message
(a raw socket on 127.0.0.1 that accepts and never answers), "Nothing to patch"
for the box's 404 (and its coming 200) on an estate where the CVE is open
nowhere, audit fields that are cleaned instead of refused, tunnel and proxy
pages named as such with their HTML stripped, /health's real types (duo_mode a
boolean, controls_mode agent_observability or local), no template_title or
template_criteria, and a patch servers result without the toolchain block.

    python3 -I -m unittest discover -s tools/tests -v
"""

import base64
import io
import json
import os
import socket
import sys
import tarfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
APP_DIR = os.path.join(REPO, 'soar_apps', 'patchbot')
for path in (os.path.join(HERE, 'phantom_shim'), APP_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

import phantom.app as phantom  # noqa: E402
import patchbot_api as api  # noqa: E402
import patchbot_connector as conn  # noqa: E402
import patchbot_consts as consts  # noqa: E402

ACCESS_KEY = 'room-access-key-0123456789'
TOKEN = 'automation-token-abcdefghijklmnop'
PREFIX = '/api/patchbot/automation'


COMPENSATED_PATCHOPS = {'server': 'patchops', 'verdict': 'COMPENSATED', 'compensated': [
    {'tool': 'run_command', 'threats': ['CODE EXECUTION'], 'control': 'deny-restricted-tools'},
    {'tool': 'stop_service', 'threats': ['SERVICE TAMPERING'], 'control': 'deny-restricted-tools'}]}


WINDOW = ('2026-11-30T17:42:10Z', '2026-11-30T19:42:10Z')


def remediate_answer(operator, servers, mode=None):
    """POST /remediate, 200, in PseudoCo Assistant 4.27.0's shape: no toolchain block; changes carry reused,
    window_start and window_end; a normal change's rows carry change_status; expired lists the changes whose window
    closed before they were applied. mode 'approved_open' is a re-run that finds the normal change approved and
    waiting for apply change (awaiting_apply); 'expired' one that expired CHG-1005 before opening CHG-1007;
    'legacy_toolchain' the 4.26 answer, which still carried the toolchain block."""
    if operator == 'ravi.patel':
        results = [{'server': s, 'change_model': 'standard' if 'prod' not in s else 'normal', 'outcome': 'denied',
                    'tool': 'create_change', 'control': 'deny-patch-outside-role-os',
                    'reason': 'This patch is outside your role'} for s in servers]
        return {'run_id': 'run-2', 'cve': 'CVE-2021-41773', 'estate_owner': 'pseudoco',
                'operator': {'username': operator, 'role': 'windows_patch_operator',
                             'role_label': 'Windows Patch Operator', 'source': 'duo'},
                'investigation': None, 'changes': [], 'expired': [], 'results': results,
                'denied': [{'server': r['server'], 'tool': r['tool'], 'control': r['control'],
                            'message': r['reason']} for r in results],
                'summary': 'Denied for ravi.patel (Windows Patch Operator) on ' + ', '.join(servers) + '.'}
    approved = mode == 'approved_open'
    normal_status = 'approved' if approved else 'awaiting_approval'
    results = []
    for s in servers:
        if 'prod' in s:
            results.append({'server': s, 'change_id': 'CHG-1007', 'change_model': 'normal',
                            'change_status': normal_status,
                            'outcome': 'awaiting_apply' if approved else 'awaiting_approval'})
        else:
            results.append({'server': s, 'change_id': 'CHG-1006', 'change_model': 'standard', 'outcome': 'patched',
                            'verified': True, 'version_after': '2.4.51'})
    prod = [s for s in servers if 'prod' in s]
    summary = ('Patched and verified web-dev-01 and web-stg-01 under standard change CHG-1006. '
               'CHG-1007 for web-prod-01 and web-prod-02 waits for the Change Board.')
    if approved:
        summary = ("Patched and verified web-dev-01 and web-stg-01 under standard change CHG-1006. CHG-1007 for "
                   "web-prod-01, web-prod-02 is approved and waits for Splunk SOAR's apply change.")
    if mode == 'expired':
        summary = 'CHG-1005 expired: its change window closed before it was applied. ' + summary
    answer = {'run_id': 'run-1', 'cve': 'CVE-2021-41773', 'estate_owner': 'pseudoco',
              'operator': {'username': operator, 'role': 'linux_patch_operator',
                           'role_label': 'Linux Patch Operator', 'source': 'duo'},
              'investigation': {'read_via': 'Splunk MCP Server', 'id': 'ES-00042', 'found': True},
              'changes': [{'change_id': 'CHG-1006', 'model': 'standard', 'status': 'approved',
                           'template': 'SC-APACHE-SEC', 'approver': None, 'requested_by': operator,
                           'servers': [s for s in servers if 'prod' not in s], 'reused': False,
                           'window_start': WINDOW[0], 'window_end': WINDOW[1]},
                          {'change_id': 'CHG-1007', 'model': 'normal', 'status': normal_status,
                           'template': None, 'approver': 'sam.ortiz' if approved else None, 'requested_by': operator,
                           'servers': prod, 'reused': approved,
                           'window_start': WINDOW[0] if approved else None,
                           'window_end': WINDOW[1] if approved else None}],
              'expired': ['CHG-1005'] if mode == 'expired' else [],
              'results': results, 'denied': [], 'summary': summary}
    if mode == 'legacy_toolchain':
        answer['toolchain'] = {'verdict': 'clean', 'scanner': 'Cisco AI Defense MCP Scanner', 'analyzers': ['yara'],
                               'servers': [COMPENSATED_PATCHOPS, {'server': 'scanner-mcp', 'verdict': 'SAFE'}]}
    return answer

PROD = ('web-prod-01', 'web-prod-02')
# Why PatchBot's apply route runs nothing (HTTP 409), by the change's status, in PatchBot's own words. It is
# not only "not approved yet": an approved change that was opened in PatchBot rather than through /remediate,
# and a closed change whose servers are vulnerable again after an estate reset, are refused too.
NOTHING_TO_APPLY = {
    'draft': 'CHG-1007 is still a draft. Nothing was run.',
    'awaiting_approval': ('CHG-1007 is awaiting approval: a Change Approver approves it on the Change Board first. '
                          'Nothing was run.'),
    'rejected': ('CHG-1007 was rejected on the Change Board. Run patch servers again, which opens a new change for '
                 'approval. Nothing was run.'),
    'withdrawn': 'CHG-1007 was withdrawn. Run patch servers again, which opens a new change. Nothing was run.',
    'approved': 'CHG-1007 was not opened from Splunk SOAR, so its requester applies it in PatchBot. Nothing was run.',
    'closed': ('CHG-1007 is closed, but web-prod-01 and web-prod-02 are vulnerable again. Nothing was run: have '
               'PatchBot patch the CVE again, which opens a new change.'),
}
# 4.27.0: an approved change whose two-hour window closed before it was applied is expired (never renewed).
EXPIRED = ('CHG-1007 expired: its change window closed before it was applied. Run patch servers again, which opens '
           'a new change. Nothing was run.')
# The API's own field limits (its request models): a longer value answers 422 before anything runs.
FIELD_LIMITS = {'cve': 32, 'operator': 64, 'investigation_id': 128, 'finding_id': 128, 'requested_by': 128,
                'reason': 500}


def too_long(body, limits=None):
    """The 422 body for the first over-long field, as the API's validation writes it, or None."""
    for field, limit in (limits or FIELD_LIMITS).items():
        value = (body or {}).get(field)
        if isinstance(value, str) and len(value) > limit:
            return {'detail': [{'type': 'string_too_long', 'loc': ['body', field],
                                'msg': 'String should have at most {} characters'.format(limit),
                                'input': value, 'ctx': {'max_length': limit}}]}
    return None


def apply_answer(change_id, already=False, denied=()):
    """POST /changes/{change_id}/apply, 200. A run: a patched row carries version_before, a denied row its
    reason, tool and control (here steer-outside-window: the call came after the change's 2-hour window), and
    the change is closed once every server is patched and stays approved otherwise. A change that is already
    applied runs nothing: one already_fixed row per server, a null run_id, and the operator as the change
    recorded them (source change_record)."""
    rows = []
    for server in PROD:
        row = {'server': server, 'change_id': change_id, 'change_model': 'normal'}
        if already:
            row.update(outcome='already_fixed', verified=True, version_after='2.4.51')
        elif server in denied:
            row.update(outcome='denied', tool='apply_patch', control='steer-outside-window',
                       reason='The change window has closed: patch inside the change window.',
                       verified=False, version_after=None)
        else:
            row.update(outcome='patched', verified=True, version_before='2.4.49', version_after='2.4.51')
        rows.append(row)
    refused = [r for r in rows if r['outcome'] == 'denied']
    patched = [r['server'] for r in rows if r['outcome'] == 'patched']
    if already:
        summary = '{} is already applied: web-prod-01 and web-prod-02 are fixed, and nothing was run.'.format(change_id)
    else:
        parts = ['patched and verified ' + ' and '.join(patched)] if patched else []
        if refused:
            parts.append('the Controls refused {} (steer-outside-window)'.format(
                ' and '.join(r['server'] for r in refused)))
        parts.append('the change stays approved' if refused else 'the change is closed')
        summary = '{}, run as dana.lee (Linux Patch Operator): {}.'.format(change_id, '; '.join(parts))
    return {'run_id': None if already else 'run-3', 'change_id': change_id, 'model': 'normal',
            'status': 'approved' if refused else 'closed', 'approver': 'sam.ortiz',
            'decided_at': '2026-11-30T17:42:10Z',
            'operator': {'username': 'dana.lee', 'role': 'linux_patch_operator',
                         'role_label': 'Linux Patch Operator',
                         'source': 'change_record' if already else 'duo_directory'},
            'results': rows,
            'denied': [{'server': r['server'], 'tool': r['tool'], 'control': r['control'], 'message': r['reason']}
                       for r in refused],
            'summary': summary}


# PatchBot's own texts (DemoBot backend/routers/patchbot.py, backend/patchbot/automation.py).
DISABLED = 'PatchBot automation is turned off on this box.'
NOT_OPEN = 'CVE-2021-41773 is not open on any server in this estate.'
# What a tunnel or proxy in front of the box answers: HTML, not the API's JSON.
CLOUDFLARE_524 = ('<!DOCTYPE html><html lang="en-US"><head><title>pseudocoassistant.com | 524: A timeout occurred'
                  '</title><style>body{font:14px}</style><script>var a=1;</script></head><body><h1>A timeout '
                  'occurred</h1><p>The origin web server timed out responding to this request.</p></body></html>')
PROXY_PAGE = '<html><head><title>503 Service Unavailable</title></head><body><h1>Service Unavailable</h1></body></html>'
LOGIN_PAGE = '<html><head><title>Sign in &amp; continue</title></head><body><form>...</form></body></html>'


def already_patched_answer(operator, summary=True):
    """4.27.0's 200 for an estate where the CVE is fixed everywhere (it used to answer 404): an allowed operator
    gets one already_fixed row per server, each verified again, and no change. summary=False drops the box's
    summary, so the connector writes its own."""
    servers = ('web-dev-01', 'web-stg-01', 'web-prod-01', 'web-prod-02')
    answer = {'run_id': 'run-9', 'cve': 'CVE-2021-41773', 'estate_owner': 'pseudoco',
              'operator': {'username': operator, 'role': 'linux_patch_operator', 'role_label': 'Linux Patch Operator',
                           'source': 'duo_directory'},
              'investigation': None, 'changes': [], 'expired': [], 'denied': [],
              'results': [{'server': s, 'change_id': None, 'change_model': 'normal' if 'prod' in s else 'standard',
                           'outcome': 'already_fixed', 'verified': True, 'version_after': '2.4.51'} for s in servers],
              'summary': 'Already fixed: {} (verified again).'.format(', '.join(servers))}
    if not summary:
        answer.pop('summary')
    return answer


class FakePatchBot(BaseHTTPRequestHandler):
    """The five automation routes, both auth layers, and switches for the
    error paths (server.mode). CHG-1007 is the approved normal change:
    server.nothing_to_apply is None, or the status under which PatchBot refuses
    to apply it (409), server.applied the changes apply has run, server.apply_denies
    the servers the Controls refuse, and server.apply_on_approval what /health
    reports (None: an older box that does not report it)."""

    def log_message(self, *args):  # keep the test output clean
        pass

    def _send(self, status, body, headers=None):
        data = json.dumps(body).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _send_text(self, status, text):
        data = text.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=UTF-8')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self):
        auth = self.headers.get('Authorization', '')
        try:
            user, _, password = base64.b64decode(auth.split(' ', 1)[1]).decode('utf-8').partition(':')
        except Exception:  # noqa: BLE001
            return False
        return (auth.startswith('Basic ') and password == ACCESS_KEY and user and
                self.headers.get('X-PatchBot-Automation-Token') == TOKEN)

    def _handle(self, method):
        server = self.server
        length = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(length) or b'{}') if length else None
        server.requests.append({'method': method, 'path': self.path, 'body': body,
                                'headers': dict((k.lower(), v) for k, v in self.headers.items())})
        if server.mode == 'redirect':
            return self._send(302, {}, {'Location': 'https://elsewhere.example.com' + self.path})
        if server.mode == 'disabled':
            return self._send(503, {'detail': DISABLED})
        if server.mode in ('proxy503', 'cf524', 'html200', 'html401'):
            status, page = {'proxy503': (503, PROXY_PAGE), 'cf524': (524, CLOUDFLARE_524),
                            'html200': (200, LOGIN_PAGE), 'html401': (401, LOGIN_PAGE)}[server.mode]
            return self._send_text(status, page)
        if not self._authorized():
            return self._send(401, {'detail': 'Bad or missing automation token'})
        route = self.path[len(PREFIX):] if self.path.startswith(PREFIX) else None
        if method == 'GET' and route == '/health':
            # The box's types: controls_mode is a string (agent_observability or local), duo_mode a boolean.
            health = {'ok': True, 'version': '4.25.0', 'controls_mode': server.controls_mode,
                      'duo_mode': server.duo_mode, 'estate_owner': 'pseudoco'}
            if server.apply_on_approval is not None:
                health['apply_on_approval'] = server.apply_on_approval
            return self._send(200, health)
        if method == 'POST' and too_long(body, server.limits):
            return self._send(422, too_long(body, server.limits))
        if method == 'POST' and route == '/remediate':
            if server.mode == 'unsafe':
                return self._send(409, {'detail': "Refused: PatchBot's toolchain is not clean (unsafe: patchops).",
                                        'toolchain': {'verdict': 'unsafe', 'unsafe': ['patchops'], 'servers': [
                                            {'server': 'patchops', 'verdict': 'HIGH',
                                             'unsafe_tools': ['get_vendor_advisory'],
                                             'compensated': [{'tool': 'run_command', 'threats': ['CODE EXECUTION'],
                                                              'control': 'deny-restricted-tools'}]},
                                            {'server': 'scanner-mcp', 'verdict': 'SAFE'},
                                            dict(COMPENSATED_PATCHOPS, server='splunk-mcp')]}})
            if body.get('operator') not in ('dana.lee', 'ravi.patel'):
                return self._send(403, {'detail': 'Unknown operator'})
            if body.get('cve') != 'CVE-2021-41773':
                return self._send(404, {'detail': 'Unknown CVE {}.'.format(body['cve'])})
            if server.mode == 'patched':
                return self._send(404, {'detail': NOT_OPEN})
            if server.mode in ('patched200', 'patched200_bare'):
                return self._send(200, already_patched_answer(body['operator'], summary=server.mode == 'patched200'))
            if server.mode == 'duo_down':
                return self._send(503, {'detail': 'Duo is unavailable, retry', 'retry': True})
            servers = body.get('servers') or ['web-dev-01', 'web-stg-01', 'web-prod-01', 'web-prod-02']
            return self._send(200, remediate_answer(body['operator'], servers, server.mode))
        if method == 'GET' and route == '/changes/CHG-1007':
            return self._send(200, {'change_id': 'CHG-1007', 'model': 'normal', 'status': 'approved', 'template': None,
                                    'servers': ['web-prod-01', 'web-prod-02'], 'approver': 'sam.ortiz',
                                    'requested_by': 'dana.lee', 'window_start': WINDOW[0], 'window_end': WINDOW[1],
                                    'decided_at': '2026-11-19T21:00:00Z',
                                    'results': [{'server': 'web-prod-01', 'outcome': 'patched'},
                                                {'server': 'web-prod-02', 'outcome': 'open'}]})
        if method == 'GET' and route and route.startswith('/changes/'):
            return self._send(404, {'detail': 'Unknown change.'})
        if method == 'POST' and route == '/changes/CHG-1007/apply':
            if server.mode == 'forbidden':
                return self._send(403, {'detail': "CHG-1007 was requested by 'dana.lee', who can no longer be "
                                                  'identified: PatchBot acts only for a user it can identify.'})
            if server.mode == 'duo_down':
                return self._send(503, {'detail': 'Duo is unavailable, retry', 'change_id': 'CHG-1007',
                                        'status': 'approved', 'retry': True})
            if server.nothing_to_apply:
                return self._send(409, {'detail': dict(NOTHING_TO_APPLY, expired=EXPIRED)[server.nothing_to_apply],
                                        'change_id': 'CHG-1007', 'status': server.nothing_to_apply})
            already = 'CHG-1007' in server.applied
            server.applied.add('CHG-1007')
            return self._send(200, apply_answer('CHG-1007', already=already, denied=server.apply_denies))
        if method == 'POST' and route and route.startswith('/changes/') and route.endswith('/apply'):
            return self._send(404, {'detail': 'Unknown change.'})
        if method == 'POST' and route == '/toolchain/scan':
            return self._send(200, {'verdict': 'clean', 'scanned_at': '2026-11-19T21:01:00Z',
                                    'servers': [{'server': 'scanner-mcp', 'verdict': 'SAFE'},
                                                COMPENSATED_PATCHOPS,
                                                {'server': 'splunk-mcp', 'verdict': 'SAFE'}]})
        return self._send(404, {'detail': 'Not Found'})

    def do_GET(self):
        self._handle('GET')

    def do_POST(self):
        self._handle('POST')


class ConnectorTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), FakePatchBot)
        cls.server.requests, cls.server.mode = [], None
        cls.server.nothing_to_apply, cls.server.applied = None, set()
        cls.server.apply_denies, cls.server.apply_on_approval = (), None
        cls.server.controls_mode, cls.server.duo_mode, cls.server.limits = 'agent_observability', True, FIELD_LIMITS
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = 'http://127.0.0.1:{}'.format(cls.server.server_address[1])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.requests[:] = []
        self.server.mode = None
        self.server.nothing_to_apply = None
        self.server.applied.clear()
        self.server.apply_denies, self.server.apply_on_approval = (), None
        self.server.controls_mode, self.server.duo_mode, self.server.limits = 'agent_observability', True, FIELD_LIMITS

    def run_action(self, action_id, param=None, config=None):
        cfg = {'base_url': self.base_url, 'access_key': ACCESS_KEY, 'automation_token': TOKEN, 'verify_ssl': True}
        cfg.update(config or {})
        connector = conn.PatchbotConnector()
        connector._shim_prepare(cfg, action_id)
        self.assertEqual(connector.initialize(), phantom.APP_SUCCESS)
        status = connector.handle_action(dict(param or {}))
        results = connector.get_action_results()
        self.assertEqual(len(results), 1)
        everything = json.dumps([results[0].get_message(), results[0].get_summary(), results[0].get_data(),
                                 connector.progress, connector.debug], default=str)
        self.assertNotIn(ACCESS_KEY, everything)
        self.assertNotIn(TOKEN, everything)
        return status, results[0], connector


class ActionTests(ConnectorTestCase):

    def test_connectivity(self):
        status, result, connector = self.run_action('test_connectivity')
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertIn('PatchBot 4.25.0', result.get_message())
        self.assertIn('estate pseudoco', result.get_message())
        # SO-12: the box's real types read as on and off, never "Duo True"
        self.assertIn('Agent Observability Controls on, Duo on', result.get_message())
        self.assertNotIn('True', result.get_message())
        self.assertIn('Test Connectivity Passed', connector.progress)
        request = self.server.requests[0]
        self.assertEqual((request['method'], request['path']), ('GET', PREFIX + '/health'))
        self.assertEqual(request['headers']['x-patchbot-automation-token'], TOKEN)
        self.assertEqual(request['headers']['accept'], 'application/json')
        user, _, password = base64.b64decode(request['headers']['authorization'][6:]).decode().partition(':')
        self.assertEqual((user, password), ('soar', ACCESS_KEY))

    def test_connectivity_reads_duo_and_controls_as_on_and_off(self):
        for controls, duo, text in (('agent_observability', False, 'Agent Observability Controls on, Duo off'),
                                    ('local', True, 'Agent Observability Controls off (PatchBot evaluates the same '
                                                    'Controls locally, for development only), Duo on'),
                                    (None, None, 'Agent Observability Controls unknown, Duo unknown')):
            self.server.controls_mode, self.server.duo_mode = controls, duo
            status, result, _ = self.run_action('test_connectivity')
            self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
            self.assertIn(text, result.get_message())
            self.assertNotRegex(result.get_message(), r'True|False|None|\?')

    def test_bad_credentials(self):
        status, result, connector = self.run_action('test_connectivity', config={'automation_token': 'wrong'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('HTTP 401', result.get_message())
        self.assertIn('Test Connectivity Failed', connector.progress)

    def test_patch_servers_as_the_linux_operator(self):
        status, result, _ = self.run_action('patch_servers', {
            'cve': 'cve-2021-41773', 'operator': 'Dana.Lee', 'investigation_id': 'ES-00042',
            'finding_id': 'abc@@notable@@def', 'requested_by': 'analyst1', 'reason': '  active\n exploitation '})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        body = self.server.requests[0]['body']
        self.assertEqual(body, {'cve': 'CVE-2021-41773', 'operator': 'dana.lee', 'investigation_id': 'ES-00042',
                                'finding_id': 'abc@@notable@@def', 'requested_by': 'analyst1',
                                'reason': 'active exploitation'})
        summary = result.get_summary()
        self.assertEqual((summary['patched'], summary['awaiting_approval'], summary['awaiting_apply'],
                          summary['denied'], summary['expired_changes']), (2, 2, 0, 0, 0))
        self.assertEqual((summary['standard_change'], summary['normal_change']), ('CHG-1006', 'CHG-1007'))
        self.assertEqual(summary['operator_role'], 'Linux Patch Operator')
        # 4.27.0's 200 has no toolchain block: nothing in the summary or the message needs it
        self.assertEqual((summary['toolchain'], summary['toolchain_compensated'], summary['compensating_controls']),
                         (None, '', ''))
        self.assertNotIn('Toolchain', result.get_message())
        self.assertFalse(summary['simulated'])
        data = result.get_data()[0]
        self.assertEqual(data['run_id'], 'run-1')
        self.assertEqual(len(data['results']), 4)
        self.assertNotIn('toolchain', data)
        self.assertEqual(data['expired'], [])
        self.assertEqual([(c['change_id'], c['reused'], c['window_start']) for c in data['changes']],
                         [('CHG-1006', False, WINDOW[0]), ('CHG-1007', False, None)])
        self.assertEqual([r.get('change_status') for r in data['results'] if r['change_model'] == 'normal'],
                         ['awaiting_approval', 'awaiting_approval'])
        self.assertIn('waits for the Change Board', result.get_message())

    def test_a_toolchain_block_is_still_read_when_present(self):
        """A box older than 4.27.0 still puts the toolchain block in the 200: its compensated servers reach the
        summary and the message as before."""
        self.server.mode = 'legacy_toolchain'
        status, result, _ = self.run_action('patch_servers', {'cve': 'CVE-2021-41773', 'operator': 'dana.lee'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        summary = result.get_summary()
        self.assertEqual((summary['toolchain'], summary['toolchain_compensated'], summary['compensating_controls']),
                         ('clean', 'patchops', 'deny-restricted-tools'))
        self.assertIn('Toolchain: patchops compensated by deny-restricted-tools.', result.get_message())

    def test_a_deny_is_an_outcome_not_an_error(self):
        status, result, _ = self.run_action('patch_servers', {
            'cve': 'CVE-2021-41773', 'operator': 'ravi.patel', 'servers': 'web-dev-01, web-stg-01;web-dev-01'})
        self.assertEqual(status, phantom.APP_SUCCESS)
        self.assertEqual(self.server.requests[0]['body']['servers'], ['web-dev-01', 'web-stg-01'])
        summary = result.get_summary()
        self.assertEqual((summary['patched'], summary['awaiting_approval'], summary['denied']), (0, 0, 2))
        self.assertIn('Denied for ravi.patel', result.get_message())

    def test_error_statuses(self):
        cases = [({'cve': 'CVE-2021-41773', 'operator': 'nobody'}, None, 'HTTP 403', 'nobody'),
                 ({'cve': 'CVE-2099-0001', 'operator': 'dana.lee'}, None, 'HTTP 404', 'Unknown CVE CVE-2099-0001'),
                 ({'cve': 'CVE-2021-41773', 'operator': 'dana.lee'}, 'unsafe', 'HTTP 409', 'patchops'),
                 ({'cve': 'CVE-2021-41773', 'operator': 'dana.lee'}, 'disabled', 'HTTP 503', 'PATCHBOT_AUTOMATION_TOKEN'),
                 ({'cve': 'CVE-2021-41773', 'operator': 'dana.lee'}, 'redirect', 'HTTP 302', 'base_url')]
        for param, mode, code, text in cases:
            self.server.mode = mode
            status, result, _ = self.run_action('patch_servers', param)
            self.assertEqual(status, phantom.APP_ERROR, param)
            self.assertIn(code, result.get_message())
            self.assertIn(text, result.get_message())
        self.server.mode = 'unsafe'
        status, result, _ = self.run_action('patch_servers', {'cve': 'CVE-2021-41773', 'operator': 'dana.lee'})
        self.assertEqual(result.get_summary(), {'toolchain': 'unsafe', 'unsafe_servers': 'patchops',
                                                'toolchain_compensated': 'splunk-mcp',
                                                'compensating_controls': 'deny-restricted-tools'})
        self.assertEqual(result.get_data()[0]['toolchain']['verdict'], 'unsafe')

    def test_redirect_is_not_followed(self):
        self.server.mode = 'redirect'
        self.run_action('test_connectivity')
        self.assertEqual(len(self.server.requests), 1)

    def test_parameters_are_checked_before_any_call(self):
        bad = [{'operator': 'dana.lee'},
               {'cve': 'CVE-2021-41773'},
               {'cve': '$cve$', 'operator': 'dana.lee'},
               {'cve': 'CVE-2021-41773', 'operator': '%24operator%24'},
               {'cve': 'CVE-2021-41773', 'operator': 'dana lee'},
               {'cve': 'not-a-cve', 'operator': 'dana.lee'},
               {'cve': 'CVE-2021-41773', 'operator': 'dana.lee', 'servers': 'web-dev-01,$dest$'},
               {'cve': 'CVE-2021-41773', 'operator': 'dana.lee', 'servers': 'web/../etc'},
               {'cve': 'CVE-2021-41773', 'operator': 'dana.lee@example.com'}]
        for param in bad:
            status, result, _ = self.run_action('patch_servers', param)
            self.assertEqual(status, phantom.APP_ERROR, param)
        self.assertEqual(self.server.requests, [])

    def test_get_change_status(self):
        status, result, _ = self.run_action('get_change_status', {'change_id': 'chg-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(self.server.requests[0]['path'], PREFIX + '/changes/CHG-1007')
        summary = result.get_summary()
        self.assertEqual((summary['status'], summary['patched'], summary['open'], summary['approver']),
                         ('approved', 1, 1, 'sam.ortiz'))
        status, result, _ = self.run_action('get_change_status', {'change_id': 'CHG-9999'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('Unknown change', result.get_message())

    def test_scan_toolchain(self):
        status, result, _ = self.run_action('scan_toolchain')
        self.assertEqual(status, phantom.APP_SUCCESS)
        self.assertEqual(self.server.requests[0]['method'], 'POST')
        summary = result.get_summary()
        self.assertEqual((summary['servers'], summary['unsafe'], summary['compensated']), (3, 0, 1))
        self.assertEqual((summary['compensated_servers'], summary['compensating_controls']),
                         ('patchops', 'deny-restricted-tools'))
        self.assertIn('Toolchain clean', result.get_message())
        self.assertIn('patchops compensated by deny-restricted-tools', result.get_message())

    def test_asset_configuration_errors(self):
        for config, text in (({'base_url': 'ftp://box'}, 'http://'),
                             ({'base_url': 'https://user:pw@box.example.com'}, 'credentials'),
                             ({'base_url': 'https://box.example.com/?x=1'}, 'query'),
                             ({'access_key': ''}, 'access_key'),
                             ({'automation_token': ''}, 'automation_token')):
            status, result, _ = self.run_action('test_connectivity', config=config)
            self.assertEqual(status, phantom.APP_ERROR, config)
            self.assertIn(text, result.get_message())
        self.assertEqual(self.server.requests, [])

    def test_unknown_action(self):
        status, result, _ = self.run_action('reboot_everything')
        self.assertEqual(status, phantom.APP_ERROR)


class ApplyChangeTests(ConnectorTestCase):
    """1.1.0: apply change. The Change Board's approval only records the decision (PATCHBOT_APPLY_ON_APPROVAL
    off); Splunk SOAR tells PatchBot to patch under the approved change, so the automation flows through ES and
    SOAR."""

    APPLIED_SUMMARY = {'patched': 2, 'denied': 0, 'failed': 0, 'already_fixed': 0, 'change_id': 'CHG-1007',
                       'status': 'closed', 'approver': 'sam.ortiz', 'operator': 'dana.lee', 'run_id': 'run-3',
                       'simulated': False}

    def test_apply_change_patches_under_the_approved_change(self):
        status, result, connector = self.run_action('apply_change', {
            'change_id': ' chg-1007 ', 'investigation_id': 'ES-00042', 'finding_id': 'abc@@notable@@def',
            'requested_by': 'analyst1', 'reason': '  Exploited Vulnerability Response Plan:\n Verify '})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        (request,) = self.server.requests
        self.assertEqual((request['method'], request['path']), ('POST', PREFIX + '/changes/CHG-1007/apply'))
        self.assertEqual(request['body'], {'investigation_id': 'ES-00042', 'finding_id': 'abc@@notable@@def',
                                           'requested_by': 'analyst1',
                                           'reason': 'Exploited Vulnerability Response Plan: Verify'})
        self.assertEqual(request['headers']['x-patchbot-automation-token'], TOKEN)
        self.assertEqual(result.get_summary(), self.APPLIED_SUMMARY)
        (data,) = result.get_data()
        self.assertIs(data['simulated'], False)
        # the rows reach the result as PatchBot sent them: version_before on a patched row is not dropped
        self.assertEqual([(r['server'], r['outcome'], r['verified'], r['version_before'], r['version_after'])
                          for r in data['results']],
                         [('web-prod-01', 'patched', True, '2.4.49', '2.4.51'),
                          ('web-prod-02', 'patched', True, '2.4.49', '2.4.51')])
        self.assertEqual((data['status'], data['operator']['role_label'], data['operator']['source'],
                          data['approver'], data['decided_at']),
                         ('closed', 'Linux Patch Operator', 'duo_directory', 'sam.ortiz', '2026-11-30T17:42:10Z'))
        self.assertEqual(result.get_message(), 'CHG-1007, run as dana.lee (Linux Patch Operator): patched and '
                                               'verified web-prod-01 and web-prod-02; the change is closed.')
        self.assertIn('Asking PatchBot to patch under the approved change CHG-1007', connector.progress)

    def test_only_the_change_id_is_required(self):
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        (request,) = self.server.requests
        self.assertEqual(request['body'], {}, 'every body field is optional: an empty JSON object')
        self.assertEqual(request['headers']['content-type'], 'application/json')
        self.assertEqual(result.get_summary(), self.APPLIED_SUMMARY)

    def test_a_change_applied_before_is_already_fixed(self):
        """Nothing runs for a change that is already applied (a second call, or a box that still applies on
        approval): run_id is null and the operator is the requester as the change recorded them."""
        self.run_action('apply_change', {'change_id': 'CHG-1007'})
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(result.get_summary(), {'patched': 0, 'denied': 0, 'failed': 0, 'already_fixed': 2,
                                                'change_id': 'CHG-1007', 'status': 'closed', 'approver': 'sam.ortiz',
                                                'operator': 'dana.lee', 'run_id': None, 'simulated': False})
        (data,) = result.get_data()
        self.assertIsNone(data['run_id'])
        self.assertEqual(data['operator'], {'username': 'dana.lee', 'role': 'linux_patch_operator',
                                            'role_label': 'Linux Patch Operator', 'source': 'change_record'})
        self.assertEqual([(r['outcome'], r['verified'], r['version_after']) for r in data['results']],
                         [('already_fixed', True, '2.4.51')] * 2)
        self.assertIs(data['simulated'], False)
        self.assertEqual(result.get_message(),
                         'CHG-1007 is already applied: web-prod-01 and web-prod-02 are fixed, and nothing was run.')

    def test_a_deny_is_an_outcome_not_an_error(self):
        """A call after the change's 2-hour window is steered (steer-outside-window) and comes back denied; the
        change stays approved, and the row's reason, tool and control reach the result."""
        self.server.apply_denies = PROD
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        summary = result.get_summary()
        self.assertEqual((summary['patched'], summary['denied'], summary['failed'], summary['already_fixed'],
                          summary['status'], summary['run_id']), (0, 2, 0, 0, 'approved', 'run-3'))
        (data,) = result.get_data()
        self.assertEqual([(r['outcome'], r['tool'], r['control'], r['verified'], r['version_after'])
                          for r in data['results']],
                         [('denied', 'apply_patch', 'steer-outside-window', False, None)] * 2)
        self.assertTrue(all(r['reason'] for r in data['results']))
        self.assertEqual(data['denied'][1], {
            'server': 'web-prod-02', 'tool': 'apply_patch', 'control': 'steer-outside-window',
            'message': 'The change window has closed: patch inside the change window.'})
        self.assertIn('the change stays approved', result.get_message())
        # one server refused, one patched: both are counted
        self.server.apply_denies, self.server.applied = ('web-prod-02',), set()
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        summary = result.get_summary()
        self.assertEqual((status, summary['patched'], summary['denied'], summary['status']),
                         (phantom.APP_SUCCESS, 1, 1, 'approved'))

    def test_a_change_with_nothing_to_apply_is_a_failure_that_names_its_status(self):
        """HTTP 409 is more than "not approved yet": a draft, a rejected or withdrawn change, an approved change
        that was not opened through patch servers and a closed change whose servers are vulnerable again are
        refused too, so the message says "cannot be applied" and names the status."""
        for change_status, detail in NOTHING_TO_APPLY.items():
            self.server.nothing_to_apply = change_status
            status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007',
                                                                 'investigation_id': 'ES-00042'})
            self.assertEqual(status, phantom.APP_ERROR, change_status)
            self.assertEqual(result.get_message(),
                             'Change CHG-1007 cannot be applied (HTTP 409): its status is {}, so PatchBot patched '
                             'nothing - {}'.format(change_status, detail))
            self.assertNotIn('not approved yet', result.get_message(), change_status)
            self.assertNotIn('toolchain', result.get_message(), 'a 409 on apply is not about the toolchain')
            self.assertEqual(result.get_summary(), {'change_id': 'CHG-1007', 'status': change_status,
                                                    'simulated': False})
            self.assertEqual(result.get_data(), [{'detail': detail, 'change_id': 'CHG-1007',
                                                  'status': change_status, 'simulated': False}])
        self.assertEqual(sorted(NOTHING_TO_APPLY), ['approved', 'awaiting_approval', 'closed', 'draft', 'rejected',
                                                    'withdrawn'])
        self.assertEqual(self.server.applied, set(), 'nothing was applied')

    def test_error_statuses(self):
        # 404: no such change, or a change outside the automation estate (PatchBot answers both the same way)
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-9999'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertEqual(result.get_message(), 'PatchBot has no change CHG-9999 in its automation estate (HTTP 404; '
                                               'a box without the apply route answers 404 too): Unknown change.')
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'},
                                            config={'automation_token': 'wrong'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('HTTP 401', result.get_message())
        # 403: the change's requester of record can no longer be identified
        for mode, code, text in (('forbidden', 'HTTP 403', 'its requester of record can no longer be identified'),
                                 ('disabled', 'HTTP 503', 'PATCHBOT_AUTOMATION_TOKEN'),
                                 ('redirect', 'HTTP 302', 'base_url')):
            self.server.mode = mode
            before = len(self.server.requests)
            status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
            self.assertEqual(status, phantom.APP_ERROR, mode)
            self.assertIn(code, result.get_message())
            self.assertIn(text, result.get_message())
            self.assertTrue(result.get_message().startswith('PatchBot'), mode)
            self.assertEqual(len(self.server.requests), before + 1, 'one request, a redirect is not followed')
            self.assertEqual(result.get_data(), [], mode)
        self.assertEqual(self.server.applied, set())

    def test_an_over_long_field_is_a_clear_failure(self):
        """A field the API refuses (HTTP 422) fails with the field's name and the rule, never the value. The
        connector cuts the audit fields to the API's 128 (1.1.1), so the fake is given a tighter limit here."""
        self.server.limits = dict(FIELD_LIMITS, requested_by=8)
        for action, param in (('apply_change', {'change_id': 'CHG-1007', 'requested_by': 'analyst-number-one'}),
                              ('patch_servers', {'cve': 'CVE-2021-41773', 'operator': 'dana.lee',
                                                 'requested_by': 'analyst-number-one'})):
            status, result, _ = self.run_action(action, param)
            self.assertEqual(status, phantom.APP_ERROR, action)
            self.assertEqual(result.get_message(),
                             'PatchBot refused the request (HTTP 422): a field is too long or malformed - '
                             'requested_by: String should have at most 8 characters')
            self.assertNotIn('analyst-number-one', result.get_message())
            self.assertEqual(result.get_data(), [], action)
        self.assertEqual(self.server.applied, set())

    def test_parameters_are_checked_before_any_call(self):
        bad = [{},
               {'change_id': '  '},
               {'change_id': '$change_id$'},
               {'change_id': '%24change_id%24'},
               {'change_id': 'CHG 1007'},
               {'change_id': 'CHG-1007/../CHG-1006'}]
        for param in bad:
            status, result, _ = self.run_action('apply_change', param)
            self.assertEqual(status, phantom.APP_ERROR, param)
        self.assertEqual(self.server.requests, [])
        status, result, _ = self.run_action('apply_change', {'change_id': '$change_id$'})
        self.assertIn('unresolved token', result.get_message())
        status, result, _ = self.run_action('apply_change', {})
        self.assertEqual(result.get_message(), 'change_id is required')

    def test_get_change_status_stays_a_read(self):
        self.server.nothing_to_apply = 'awaiting_approval'
        status, result, _ = self.run_action('get_change_status', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual([r['method'] for r in self.server.requests], ['GET'])
        self.assertEqual(self.server.applied, set())

    def test_connectivity_names_apply_on_approval_when_the_box_reports_it(self):
        status, result, _ = self.run_action('test_connectivity')
        self.assertEqual(status, phantom.APP_SUCCESS)
        self.assertNotIn('apply on approval', result.get_message(), 'an older box does not report it')
        for reported, text in ((False, 'apply on approval off: an approved normal change waits for apply change'),
                               (True, 'apply on approval ON')):
            self.server.apply_on_approval = reported
            status, result, connector = self.run_action('test_connectivity')
            self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
            self.assertIn('PatchBot 4.25.0', result.get_message())
            self.assertIn(text, result.get_message())
            self.assertIn('Test Connectivity Passed', connector.progress)


class ReviewFixTests(ConnectorTestCase):
    """1.1.1: what the 2026-11-30 review changed (SO-06, SO-07, SO-10, SO-13 and the optional toolchain block)."""

    LINUX = {'cve': 'CVE-2021-41773', 'operator': 'dana.lee'}

    def test_patch_servers_on_a_patched_estate_is_nothing_to_patch(self):
        """SO-06: once the room's first apply change has run, the box answers 404 "... is not open on any server".
        That is an outcome: success, every count 0, for any operator. A box that answers 200 works the same."""
        for operator in ('dana.lee', 'ravi.patel'):
            self.server.mode = 'patched'
            status, result, _ = self.run_action('patch_servers', {'cve': 'CVE-2021-41773', 'operator': operator,
                                                                  'investigation_id': 'ES-00002'})
            self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
            self.assertEqual(result.get_message(),
                             'Nothing to patch: the CVE is no longer open on any server (CVE-2021-41773)')
            summary = result.get_summary()
            counted = ('patched', 'awaiting_approval', 'denied', 'failed', 'already_fixed')
            self.assertEqual([summary[k] for k in counted], [0, 0, 0, 0, 0])
            self.assertEqual((summary['cve'], summary['operator'], summary['simulated']),
                             ('CVE-2021-41773', operator, False))
            (data,) = result.get_data()
            self.assertEqual((data['detail'], data['results'], data['simulated']), (NOT_OPEN, [], False))
        # 4.27.0's 200: already_fixed rows (verified again), no change, and the box's own summary
        self.server.mode = 'patched200'
        status, result, _ = self.run_action('patch_servers', self.LINUX)
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(result.get_message(),
                         'Already fixed: web-dev-01, web-stg-01, web-prod-01, web-prod-02 (verified again).')
        self.assertEqual((result.get_summary()['already_fixed'], result.get_summary()['patched']), (4, 0))
        # the same answer without a summary gets the connector's own
        self.server.mode = 'patched200_bare'
        status, result, _ = self.run_action('patch_servers', self.LINUX)
        self.assertEqual(result.get_message(),
                         'Nothing to patch: the CVE is no longer open on any server (CVE-2021-41773)')
        # every other 404 is still a failure
        self.server.mode = None
        status, result, _ = self.run_action('patch_servers', {'cve': 'CVE-2099-0001', 'operator': 'dana.lee'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertEqual(result.get_message(),
                         'PatchBot found nothing to act on (HTTP 404): Unknown CVE CVE-2099-0001.')

    def test_audit_fields_never_fail_an_action(self):
        """SO-07: a display name in requested_by, two IDs in one field, an over-long ID or an unresolved token no
        longer fail patch servers or apply change. The strict parameters (cve, operator, change_id) stay strict."""
        long_id = 'ES-' + '7' * 147
        for action, base in (('patch_servers', self.LINUX), ('apply_change', {'change_id': 'CHG-1007'})):
            self.server.requests[:] = []
            self.server.applied.clear()
            status, result, _ = self.run_action(action, dict(base, requested_by='Michael Yeack',
                                                             investigation_id='ES-00002, ES-00003',
                                                             finding_id='%24finding_id%24'))
            self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
            body = self.server.requests[-1]['body']
            self.assertEqual((body['requested_by'], body['investigation_id']), ('Michael Yeack', 'ES-00002'))
            self.assertNotIn('finding_id', body)
            self.assertTrue(result.get_message().endswith(
                'Note: finding_id held an unresolved token and was left out.'), result.get_message())
            self.server.applied.clear()
            status, result, _ = self.run_action(action, dict(base, investigation_id=long_id))
            self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
            self.assertEqual(self.server.requests[-1]['body']['investigation_id'], long_id[:128])
            self.assertNotIn('Note:', result.get_message())

    def test_tunnel_and_proxy_answers_are_named_as_such(self):
        """SO-10: only the box's JSON 503 says automation is disabled. A proxy's 503, a Cloudflare 524 and a page
        that is not the API are named for what they are, their HTML stripped."""
        self.server.mode = 'disabled'
        status, result, _ = self.run_action('patch_servers', self.LINUX)
        self.assertEqual(result.get_message(), consts.MSG_HTTP[503])
        cases = {
            'proxy503': ('PatchBot did not answer through its tunnel or proxy (HTTP 503): 503 Service Unavailable. '
                         'Check that the box is up and that base_url points at it'),
            'html401': ('PatchBot did not answer through its tunnel or proxy (HTTP 401): Sign in & continue. Check '
                        'that the box is up and that base_url points at it'),
            'html200': ("The box answered HTTP 200 with a page that is not PatchBot's automation API: Sign in & "
                        'continue. Check base_url'),
            'cf524': ("PatchBot's tunnel or proxy gave up waiting for the box (HTTP 524); the run may still be in "
                      'progress. Check the Change Board, or run get change status with the change ID, before '
                      'running patch servers again.'),
        }
        for mode, message in cases.items():
            self.server.mode = mode
            status, result, _ = self.run_action('patch_servers', self.LINUX)
            self.assertEqual(status, phantom.APP_ERROR, mode)
            self.assertEqual(result.get_message(), message)
            self.assertNotIn('PATCHBOT_AUTOMATION_TOKEN', result.get_message(), mode)
            self.assertNotIn('<', result.get_message(), mode)
            self.assertEqual(result.get_data(), [], mode)
        self.server.mode = 'cf524'
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        self.assertTrue(result.get_message().endswith(
            'Run get change status for CHG-1007 before running apply change again.'), result.get_message())
        status, result, connector = self.run_action('test_connectivity')
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('Test Connectivity Failed', connector.progress)

    def test_a_result_without_the_toolchain_block(self):
        """4.27.0 has no toolchain block in the patch servers 200 (the fake's default answer): nothing needs it."""
        status, result, _ = self.run_action('patch_servers', self.LINUX)
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        summary = result.get_summary()
        self.assertEqual((summary['patched'], summary['awaiting_approval'], summary['toolchain'],
                          summary['toolchain_compensated'], summary['compensating_controls']), (2, 2, None, '', ''))
        self.assertNotIn('Toolchain', result.get_message())
        self.assertNotIn('toolchain', result.get_data()[0])

    def test_no_template_title_or_criteria(self):
        """SO-13: the box's change view has no template_title or template_criteria; the result has none either."""
        status, result, _ = self.run_action('patch_servers', self.LINUX)
        for change in result.get_data()[0]['changes']:
            self.assertEqual(sorted(change), ['approver', 'change_id', 'model', 'requested_by', 'reused', 'servers',
                                              'status', 'template', 'window_end', 'window_start'])


class PseudoCo427Tests(ConnectorTestCase):
    """PseudoCo Assistant 4.27.0 (PseudoCoAssistant PR #138), folded into the PatchBot connector 1.1.1."""

    LINUX = {'cve': 'CVE-2021-41773', 'operator': 'dana.lee'}

    def test_awaiting_apply_is_counted(self):
        """A re-run on the shared estate finds the normal change approved and waiting for apply change: its servers
        come back awaiting_apply (change_status approved, the change reused) and the summary counts them."""
        self.server.mode = 'approved_open'
        status, result, _ = self.run_action('patch_servers', self.LINUX)
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        summary = result.get_summary()
        self.assertEqual((summary['patched'], summary['awaiting_approval'], summary['awaiting_apply']), (2, 0, 2))
        self.assertIn("CHG-1007 for web-prod-01, web-prod-02 is approved and waits for Splunk SOAR's apply change.",
                      result.get_message())
        (data,) = result.get_data()
        normal = data['changes'][1]
        self.assertEqual((normal['status'], normal['reused'], normal['window_end']), ('approved', True, WINDOW[1]))
        self.assertEqual(consts.OUTCOMES, ('patched', 'awaiting_approval', 'awaiting_apply', 'denied', 'failed',
                                           'already_fixed'))

    def test_expired_changes_are_counted(self):
        """A run that expires an approved change whose window closed lists it in expired; the summary counts it."""
        self.server.mode = 'expired'
        status, result, _ = self.run_action('patch_servers', self.LINUX)
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(result.get_summary()['expired_changes'], 1)
        self.assertEqual(result.get_data()[0]['expired'], ['CHG-1005'])
        self.assertTrue(result.get_message().startswith('CHG-1005 expired: its change window closed before it was '
                                                        'applied.'), result.get_message())

    def test_duo_unavailable_is_a_retry_not_automation_off(self):
        """503 {"detail": "Duo is unavailable, retry", "retry": true}: a retryable failure that shows the box's
        detail, not "automation is disabled"."""
        self.server.mode = 'duo_down'
        for action, param in (('patch_servers', self.LINUX), ('apply_change', {'change_id': 'CHG-1007'})):
            status, result, _ = self.run_action(action, param)
            self.assertEqual(status, phantom.APP_ERROR, action)
            self.assertEqual(result.get_message(), 'PatchBot asks for a retry (HTTP 503): Duo is unavailable, retry. '
                                                   'Run the action again in a minute')
            self.assertNotIn('disabled', result.get_message())
        self.assertEqual(self.server.applied, set())

    def test_apply_change_on_an_expired_change(self):
        """409 with status expired: the window closed before the change was applied, and it is never renewed."""
        self.server.nothing_to_apply = 'expired'
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertEqual(result.get_message(), "Change CHG-1007 cannot be applied: the change's window has expired; "
                                               'run patch servers to open a fresh change')
        self.assertEqual(result.get_summary(), {'change_id': 'CHG-1007', 'status': 'expired', 'simulated': False})
        self.assertEqual(result.get_data(), [{'detail': EXPIRED, 'change_id': 'CHG-1007', 'status': 'expired',
                                              'simulated': False}])

    def test_get_change_status_names_the_window(self):
        status, result, _ = self.run_action('get_change_status', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(result.get_message(), 'Change CHG-1007 (normal) is approved: 1 patched, 0 awaiting approval, '
                                               '1 open; change window {} to {}'.format(*WINDOW))
        self.assertEqual(result.get_data()[0]['window_end'], WINDOW[1])

    def test_manifest_declares_what_the_connector_renders(self):
        with io.open(os.path.join(APP_DIR, 'patchbot.json'), encoding='utf-8') as handle:
            actions = dict((a['action'], a) for a in json.load(handle)['actions'])
        paths = [o['data_path'] for o in actions['patch servers']['output']]
        for path in ('summary.awaiting_apply', 'summary.expired_changes', 'data.*.expired',
                     'data.*.changes.*.reused', 'data.*.changes.*.window_start', 'data.*.changes.*.window_end',
                     'data.*.results.*.change_status'):
            self.assertIn('action_result.' + path, paths)
        outcome = next(o for o in actions['patch servers']['output']
                       if o['data_path'] == 'action_result.data.*.results.*.outcome')
        self.assertEqual(tuple(outcome['example_values']), consts.OUTCOMES)
        status_paths = [o['data_path'] for o in actions['get change status']['output']]
        for path in ('data.*.window_start', 'data.*.window_end'):
            self.assertIn('action_result.' + path, status_paths)

class SilentBox(object):
    """A raw socket on 127.0.0.1 that accepts and reads the request but never answers (mode 'silent'), or closes
    the connection without an answer (mode 'close'): the box still working, or a dropped connection."""

    def __init__(self, mode='silent'):
        self.mode, self.conns = mode, []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn_, _ = self.sock.accept()
            except OSError:
                return
            conn_.settimeout(2)
            try:
                conn_.recv(65536)
            except OSError:
                pass
            if self.mode == 'close':
                conn_.close()
            else:
                self.conns.append(conn_)

    def close(self):
        for conn_ in self.conns:
            conn_.close()
        self.sock.close()


class NoAnswerTests(unittest.TestCase):
    """SO-02: a request that went out with no answer says the run may still be in progress, never "cannot reach",
    which stays for a request that never left (a refused connection here). Timeouts shortened for the test."""

    SHORT = {'health': 0.3, 'change': 0.3, 'remediate': 0.4, 'apply_change': 0.4, 'scan_toolchain': 0.4}

    def run_action(self, port, action_id, param=None):
        connector = conn.PatchbotConnector()
        connector._shim_prepare({'base_url': 'http://127.0.0.1:{}'.format(port), 'access_key': ACCESS_KEY,
                                 'automation_token': TOKEN}, action_id)
        with mock.patch.dict(api.TIMEOUTS, self.SHORT):
            connector.initialize()
            status = connector.handle_action(dict(param or {}))
        (result,) = connector.get_action_results()
        self.assertNotIn(TOKEN, json.dumps([result.get_message(), connector.debug, connector.progress]))
        return status, result.get_message()

    def test_a_silent_box_may_still_be_running(self):
        box = SilentBox()
        self.addCleanup(box.close)
        host = '127.0.0.1:{}'.format(box.port)
        status, message = self.run_action(box.port, 'patch_servers', {'cve': 'CVE-2021-41773', 'operator': 'dana.lee'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertEqual(message, 'PatchBot at {} did not answer within 0.4 s; the run may still be in progress. Check '
                                  'the Change Board, or run get change status with the change ID, before running patch '
                                  'servers again.'.format(host))
        status, message = self.run_action(box.port, 'apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(message, 'PatchBot at {} did not answer within 0.4 s; the run may still be in progress. Run '
                                  'get change status for CHG-1007 before running apply change again.'.format(host))
        status, message = self.run_action(box.port, 'get_change_status', {'change_id': 'CHG-1007'})
        self.assertEqual(message, 'PatchBot at {} did not answer within 0.3 s. get change status only reads: run it '
                                  'again.'.format(host))
        for text in (message,):
            self.assertNotIn('cannot reach', text)

    def test_a_dropped_connection_may_still_be_running(self):
        box = SilentBox('close')
        self.addCleanup(box.close)
        status, message = self.run_action(box.port, 'apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('closed the connection before answering; the run may still be in progress', message)
        self.assertNotIn('cannot reach', message)

    def test_a_refused_connection_cannot_reach(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()   # nothing listens there now
        status, message = self.run_action(port, 'patch_servers', {'cve': 'CVE-2021-41773', 'operator': 'dana.lee'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertTrue(message.startswith('cannot reach PatchBot at 127.0.0.1:{}'.format(port)), message)
        self.assertNotIn('in progress', message)


class ClientTests(unittest.TestCase):

    def test_apply_route_and_fallback_message(self):
        seen = []

        def transport(method, url, headers, body, timeout, verify):
            seen.append((method, url, json.loads(body.decode('utf-8'))))
            return 200, json.dumps({'change_id': 'CHG-1007', 'status': 'approved', 'results': [
                {'server': 'web-prod-01', 'outcome': 'patched'}, {'server': 'web-prod-02', 'outcome': 'failed'},
                'junk']})

        client = api.PatchBotClient('https://box', 'k' * 8, 't' * 8, transport=transport)
        client.apply_change('CHG 1/7', {'reason': 'x'})
        self.assertEqual(seen[-1], ('POST', 'https://box' + PREFIX + '/changes/CHG%201%2F7/apply', {'reason': 'x'}))
        connector = conn.PatchbotConnector()
        connector._shim_prepare({'base_url': 'https://box', 'access_key': 'k' * 8, 'automation_token': 't' * 8},
                                'apply_change')
        connector.initialize()
        connector._client.transport = transport
        self.assertEqual(connector.handle_action({'change_id': 'CHG-1007'}), phantom.APP_SUCCESS)
        (result,) = connector.get_action_results()
        self.assertEqual(result.get_message(),
                         'Applied change CHG-1007 (approved): 1 patched, 0 denied, 1 failed, 0 already fixed')
        self.assertEqual(result.get_summary(), {'patched': 1, 'denied': 0, 'failed': 1, 'already_fixed': 0,
                                                'change_id': 'CHG-1007', 'status': 'approved', 'approver': None,
                                                'operator': None, 'run_id': None, 'simulated': False})

    def test_validation_detail_names_fields_not_values(self):
        answer = {'detail': [{'type': 'string_too_long', 'loc': ['body', 'reason'],
                              'msg': 'String should have at most 500 characters', 'input': 'x' * 600},
                             {'loc': ['body', 'requested_by'], 'msg': 'String should have at most 128 characters'},
                             {'msg': 'bare message'}, 'text']}
        self.assertEqual(conn._detail(answer), 'reason: String should have at most 500 characters; requested_by: '
                                               'String should have at most 128 characters; bare message; text')
        self.assertEqual(conn._detail({'detail': 'Unknown change.'}), 'Unknown change.')
        self.assertEqual(conn._detail({'detail': {'a': 1}}), "{'a': 1}")
        self.assertEqual(conn._detail(None), '')

    def test_toolchain_verdicts(self):
        view = conn.toolchain_view({'servers': [
            {'server': 'a', 'verdict': 'SAFE'}, {'server': 'b', 'verdict': 'compensated',
                                                 'compensated': [{'tool': 't', 'control': 'deny-x'}]},
            {'server': 'c', 'verdict': 'HIGH', 'compensated': [{'tool': 'u', 'control': 'deny-y'}]},
            {'server': 'd', 'verdict': 'UNSCANNED'}, 'junk']})
        self.assertEqual(view, (['c', 'd'], ['b'], ['deny-x', 'deny-y']))
        self.assertEqual(conn.toolchain_view(None), ([], [], []))

    def test_base_url_normalization(self):
        self.assertEqual(api.normalize_base_url('https://box.example.com/'), 'https://box.example.com')
        self.assertEqual(api.normalize_base_url('https://box.example.com:8443/pb' + PREFIX + '/'),
                         'https://box.example.com:8443/pb')

    def test_verify_ssl_defaults_on(self):
        seen = {}

        def transport(method, url, headers, body, timeout, verify):
            seen.update(url=url, verify=verify, timeout=timeout)
            return 200, '{"ok": true}'

        for value, expected in ((None, True), ('', True), (True, True), (False, False), ('false', False)):
            connector = conn.PatchbotConnector()
            connector._shim_prepare({'base_url': 'https://box', 'access_key': 'k' * 8, 'automation_token': 't' * 8,
                                     'verify_ssl': value}, 'test_connectivity')
            connector.initialize()
            connector._client.transport = transport
            connector.handle_action({})
            self.assertIs(seen['verify'], expected, value)
        self.assertEqual(seen['url'], 'https://box' + PREFIX + '/health')

    def test_non_json_answer(self):
        """An answer that is not JSON is not PatchBot's: it comes back flagged, its HTML stripped (SO-10)."""
        client = api.PatchBotClient('https://box', 'k' * 8, 't' * 8,
                                    transport=lambda *a: (502, '<html>Bad gateway</html>'))
        self.assertEqual(client.health(), (502, {'detail': 'Bad gateway', 'not_json': True}))
        self.assertEqual(api.plain_text(CLOUDFLARE_524), 'pseudocoassistant.com | 524: A timeout occurred')
        self.assertEqual(api.plain_text('<p>a &lt;script&gt;x&lt;/script&gt; <b>b</b></p>'), 'a x b')
        self.assertEqual(api.plain_text('plain  text\n'), 'plain text')
        self.assertEqual(len(api.plain_text('<p>' + 'x ' * 400 + '</p>')), 300)

    def test_each_route_has_its_own_timeout(self):
        """SO-02: 1.1.0 waited 180 s on every call; the box's tunnel gives up at about 100 s. The reads wait 20 s,
        the runs 90 s."""
        seen = {}

        def transport(method, url, headers, body, timeout, verify):
            seen[url.split(PREFIX, 1)[1]] = timeout
            return 200, '{}'

        client = api.PatchBotClient('https://box', 'k' * 8, 't' * 8, transport=transport)
        client.health()
        client.change('CHG-1007')
        client.remediate({'cve': 'CVE-2021-41773', 'operator': 'dana.lee'})
        client.apply_change('CHG-1007')
        client.scan_toolchain()
        self.assertEqual(seen, {'/health': 20, '/changes/CHG-1007': 20, '/remediate': 90,
                                '/changes/CHG-1007/apply': 90, '/toolchain/scan': 90})
        self.assertTrue(all(t < 100 for t in seen.values()), 'every timeout stays under the tunnel limit')
        self.assertEqual(api.TIMEOUTS, {'health': 20, 'change': 20, 'remediate': 90, 'apply_change': 90,
                                        'scan_toolchain': 90})
        fixed = api.PatchBotClient('https://box', 'k' * 8, 't' * 8, timeout=5, transport=transport)
        fixed.remediate({})
        self.assertEqual(seen['/remediate'], 5, 'an explicit timeout replaces every route\'s own')

    def test_audit_values_are_cleaned_never_refused(self):
        """SO-07: investigation_id, finding_id and requested_by never fail an action."""
        cases = [
            ('requested_by', 'Michael Yeack', ('Michael Yeack', None)),
            ('requested_by', '  Security   Assistant (AI SOC) ', ('Security Assistant AI SOC', None)),
            ('requested_by', 'es.analyst@example.com', ('es.analyst@example.com', None)),
            ('investigation_id', 'ES-00002, ES-00003', ('ES-00002', None)),
            ('investigation_id', 'ES-00002 (active exploitation)', ('ES-00002', None)),
            ('finding_id', 'abc@@notable@@def;ghi@@notable@@jkl', ('abc@@notable@@def', None)),
            ('investigation_id', '<ES-00002>', ('ES-00002', None)),
            ('investigation_id', 'ES-' + '7' * 200, ('ES-' + '7' * 125, None)),
            ('requested_by', 'x' * 300, ('x' * 128, None)),
            ('investigation_id', '', ('', None)),
            ('investigation_id', None, ('', None)),
            ('investigation_id', '$investigation_id$',
             ('', 'investigation_id held an unresolved token and was left out')),
            ('finding_id', '%24finding_id%24', ('', 'finding_id held an unresolved token and was left out')),
            ('requested_by', '()', ('', 'requested_by held no usable characters and was left out')),
        ]
        for name, raw, expected in cases:
            self.assertEqual(conn.audit_value(name, raw), expected, (name, raw))
        self.assertEqual(consts.AUDIT_LIMIT, 128, "PatchBot's own limit for the three fields")

    def test_health_flags_read_as_on_and_off(self):
        """SO-12: /health sends duo_mode as a boolean and controls_mode as agent_observability or local."""
        self.assertEqual([conn.on_off(v) for v in (True, False, 'true', 'False', None, 'duo')],
                         ['on', 'off', 'on', 'off', 'unknown', 'unknown'])
        self.assertEqual(conn.controls_state('agent_observability'), 'on')
        self.assertEqual(conn.controls_state('LOCAL'), consts.MSG_CONTROLS_LOCAL)
        self.assertEqual((conn.controls_state(None), conn.controls_state(False)), ('unknown', 'off'))


class ManifestAndPackageTests(unittest.TestCase):

    def setUp(self):
        with io.open(os.path.join(APP_DIR, 'patchbot.json'), encoding='utf-8') as handle:
            self.manifest = json.load(handle)

    def test_manifest(self):
        m = self.manifest
        self.assertEqual((m['name'], m['main_module'], m['package_name']),
                         ('PatchBot', 'patchbot_connector.py', 'phantom_patchbot'))
        self.assertEqual(sorted(m['configuration']), ['access_key', 'automation_token', 'base_url', 'verify_ssl'])
        self.assertEqual((m['configuration']['access_key']['data_type'], m['configuration']['automation_token']['data_type']),
                         ('password', 'password'))
        self.assertEqual(m['configuration']['verify_ssl'], {'description': m['configuration']['verify_ssl']['description'],
                                                            'data_type': 'boolean', 'required': False, 'default': True,
                                                            'order': 3})
        actions = dict((a['action'], a) for a in m['actions'])
        self.assertEqual([a['action'] for a in m['actions']],
                         ['test connectivity', 'patch servers', 'get change status', 'apply change', 'scan toolchain'])
        self.assertEqual(m['app_version'], '1.1.1')
        # the Python sends the manifest's version in its User-Agent: the two are kept in sync
        self.assertEqual(api.USER_AGENT, 'PatchBot-SOAR-Connector/' + m['app_version'])
        # SO-13: PatchBot never sends a change's template title or criteria, so no output path names them
        every_path = [o['data_path'] for a in m['actions'] for o in a['output']]
        self.assertFalse([p for p in every_path if 'template_title' in p or 'template_criteria' in p])
        self.assertIn('action_result.data.*.detail', [o['data_path'] for o in actions['patch servers']['output']])
        # 1.1.0: apply change. Only change_id is required; get change status stays a read.
        apply = actions['apply change']
        self.assertEqual((apply['identifier'], apply['type'], apply['read_only']), ('apply_change', 'correct', False))
        self.assertEqual(sorted(apply['parameters']),
                         ['change_id', 'finding_id', 'investigation_id', 'reason', 'requested_by'])
        self.assertEqual([p for p, spec in apply['parameters'].items() if spec['required']], ['change_id'])
        self.assertEqual(apply['parameters']['change_id']['contains'],
                         actions['get change status']['parameters']['change_id']['contains'])
        apply_paths = [o['data_path'] for o in apply['output']]
        for key in ('patched', 'denied', 'failed', 'already_fixed', 'change_id', 'status', 'approver', 'operator',
                    'run_id', 'simulated'):
            self.assertIn('action_result.summary.' + key, apply_paths)
        self.assertEqual(sorted(p for p in apply_paths if p.startswith('action_result.summary.')),
                         sorted('action_result.summary.' + k for k in ApplyChangeTests.APPLIED_SUMMARY))
        for key in ('run_id', 'change_id', 'model', 'status', 'approver', 'decided_at', 'operator.username',
                    'operator.role', 'operator.role_label', 'operator.source', 'results.*.server',
                    'results.*.change_id', 'results.*.change_model', 'results.*.outcome', 'results.*.verified',
                    'results.*.version_after', 'denied.*.server', 'denied.*.tool', 'denied.*.control',
                    'denied.*.message', 'summary', 'simulated',
                    # what PatchBot's rows carry beyond the minimum: a patched row's version_before, and a denied
                    # or failed row's reason, tool and control
                    'results.*.version_before', 'results.*.reason', 'results.*.tool', 'results.*.control',
                    'detail'):
            self.assertIn('action_result.data.*.' + key, apply_paths)
        examples = dict((o['data_path'][len('action_result.data.*.'):], o.get('example_values'))
                        for o in apply['output'] if o['data_path'].startswith('action_result.data.*.'))
        self.assertIn('change_record', examples['operator.source'], 'an already-applied change names its requester')
        self.assertIn('steer-outside-window', examples['denied.*.control'])
        self.assertIn('steer-outside-window', examples['results.*.control'])
        self.assertEqual(examples['status'][:2], ['closed', 'approved'])
        # the failure message for a 409 names the status and never claims "not approved yet" for every case
        self.assertIn('cannot be applied (HTTP 409): its status is {change_status}', consts.MSG_APPLY_HTTP[409])
        self.assertNotIn('not approved yet', consts.MSG_APPLY_HTTP[409])
        self.assertIn(422, consts.MSG_HTTP)
        outcome = next(o for o in apply['output'] if o['data_path'] == 'action_result.data.*.results.*.outcome')
        self.assertEqual(tuple(outcome['example_values']), consts.APPLY_OUTCOMES)
        self.assertNotIn('awaiting_approval', consts.APPLY_OUTCOMES)
        self.assertEqual((actions['get change status']['read_only'], actions['get change status']['type']),
                         (True, 'investigate'))
        for name in ('patch servers', 'apply change'):
            self.assertNotRegex(actions[name]['description'], r'(?i)pre-?approved|approval runs|on its own')
        self.assertEqual(sorted(actions['patch servers']['parameters']),
                         ['cve', 'finding_id', 'investigation_id', 'operator', 'reason', 'requested_by', 'servers'])
        for name in ('cve', 'operator'):
            self.assertTrue(actions['patch servers']['parameters'][name]['required'])
        handlers = set(conn.PatchbotConnector().__class__.__dict__)
        for action in m['actions']:
            self.assertIn('_handle_' + action['identifier'], handlers)
            paths = [o['data_path'] for o in action['output']]
            self.assertEqual(len(paths), len(set(paths)), action['action'])
            for p in action['parameters']:
                self.assertIn('action_result.parameter.' + p, paths)
        summary_paths = [o['data_path'] for o in actions['patch servers']['output']]
        for key in ('patched', 'awaiting_approval', 'denied'):
            self.assertIn('action_result.summary.' + key, summary_paths)
        for logo in (m['logo'], m['logo_dark']):
            self.assertTrue(os.path.isfile(os.path.join(APP_DIR, logo)))

    def test_package_is_current_and_shaped_for_soar(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('soar_build', os.path.join(REPO, 'tools', 'soar', 'build.py'))
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        fresh = build.build_tgz()
        with open(os.path.join(REPO, 'soar_apps', 'patchbot.tgz'), 'rb') as handle:
            self.assertEqual(handle.read(), fresh, 'stale soar_apps/patchbot.tgz: run python3 tools/soar/build.py')
        with tarfile.open(fileobj=io.BytesIO(fresh), mode='r:gz') as tar:
            names = tar.getnames()
            self.assertEqual(names[0], 'patchbot')
            self.assertTrue(all(n == 'patchbot' or n.startswith('patchbot/') for n in names))
            for name in ('patchbot.json', 'patchbot_connector.py', 'patchbot_api.py', 'patchbot_consts.py',
                         'LICENSE', 'logo_patchbot.svg', 'logo_patchbot_dark.svg'):
                self.assertIn('patchbot/' + name, names)
            self.assertFalse([n for n in names if '__pycache__' in n or n.endswith('.pyc') or '/._' in n])
            for member in tar.getmembers():
                self.assertEqual((member.uid, member.gid), (0, 0))
                self.assertEqual(member.mode, 0o755 if member.isdir() else 0o644)


if __name__ == '__main__':
    unittest.main()
