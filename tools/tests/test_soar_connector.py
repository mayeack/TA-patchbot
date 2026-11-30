# encoding=utf-8
"""
Mocked-HTTP tests for the PatchBot SOAR connector (soar_apps/patchbot).

A fake PatchBot automation API runs on 127.0.0.1 (http.server, a thread per
test class) and checks both auth layers on every request, so the connector is
tested over its real urllib transport: Basic auth with the access key as the
password, the X-PatchBot-Automation-Token header, JSON bodies, status codes,
and no redirect following. The SOAR runtime is the offline phantom shim in
tools/tests/phantom_shim.

The fake follows the automation API's contract, including the 1.1.0 route
POST /changes/{change_id}/apply (200 with per-server outcomes, 409 with the
change's status when it is not approved, 404 for an unknown change) and
"apply_on_approval" on /health. The real route is PatchBot's; nothing here
has run against a box.

    python3 -I -m unittest discover -s tools/tests -v
"""

import base64
import io
import json
import os
import sys
import tarfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


def remediate_answer(operator, servers):
    if operator == 'ravi.patel':
        results = [{'server': s, 'change_model': 'standard' if 'prod' not in s else 'normal', 'outcome': 'denied',
                    'tool': 'create_change', 'control': 'deny-patch-outside-role-os',
                    'reason': 'This patch is outside your role'} for s in servers]
        return {'run_id': 'run-2', 'cve': 'CVE-2021-41773', 'estate_owner': 'pseudoco',
                'operator': {'username': operator, 'role': 'windows_patch_operator',
                             'role_label': 'Windows Patch Operator', 'source': 'duo'},
                'toolchain': {'verdict': 'clean', 'servers': []}, 'investigation': None, 'changes': [],
                'results': results,
                'denied': [{'server': r['server'], 'tool': r['tool'], 'control': r['control'],
                            'message': r['reason']} for r in results],
                'summary': 'Denied for ravi.patel (Windows Patch Operator) on ' + ', '.join(servers) + '.'}
    results = []
    for s in servers:
        if 'prod' in s:
            results.append({'server': s, 'change_id': 'CHG-1007', 'change_model': 'normal',
                            'outcome': 'awaiting_approval'})
        else:
            results.append({'server': s, 'change_id': 'CHG-1006', 'change_model': 'standard', 'outcome': 'patched',
                            'verified': True, 'version_after': '2.4.51'})
    return {'run_id': 'run-1', 'cve': 'CVE-2021-41773', 'estate_owner': 'pseudoco',
            'operator': {'username': operator, 'role': 'linux_patch_operator',
                         'role_label': 'Linux Patch Operator', 'source': 'duo'},
            'toolchain': {'verdict': 'clean', 'scanner': 'Cisco AI Defense MCP Scanner', 'analyzers': ['yara'],
                          'servers': [COMPENSATED_PATCHOPS, {'server': 'scanner-mcp', 'verdict': 'SAFE'}]},
            'investigation': {'read_via': 'Splunk MCP Server', 'id': 'ES-00042', 'found': True},
            'changes': [{'change_id': 'CHG-1006', 'model': 'standard', 'status': 'approved',
                         'template': 'SC-APACHE-SEC', 'template_title': 'Apache httpd security update',
                         'template_criteria': 'same package, tested fix, documented rollback',
                         'servers': [s for s in servers if 'prod' not in s]},
                        {'change_id': 'CHG-1007', 'model': 'normal', 'status': 'awaiting_approval',
                         'servers': [s for s in servers if 'prod' in s]}],
            'results': results, 'denied': [],
            'summary': 'Patched and verified web-dev-01 and web-stg-01 under standard change CHG-1006. '
                       'CHG-1007 for web-prod-01 and web-prod-02 waits for the Change Board.'}


PROD = ('web-prod-01', 'web-prod-02')


def apply_answer(change_id, already=False, denied=()):
    """POST /changes/{change_id}/apply, 200: the approved normal change's production servers. A change that
    was applied before answers already_fixed rows; a server the Controls refuse is a denied row."""
    results, refused = [], []
    for server in PROD:
        row = {'server': server, 'change_id': change_id, 'change_model': 'normal'}
        if already:
            row.update(outcome='already_fixed', verified=True, version_after='2.4.51')
        elif server in denied:
            row.update(outcome='denied', verified=False, version_after=None)
            refused.append({'server': server, 'tool': 'apply_patch', 'control': 'deny-patch-outside-role-os',
                            'message': 'This patch is outside your role'})
        else:
            row.update(outcome='patched', verified=True, version_after='2.4.51')
        results.append(row)
    patched = [r['server'] for r in results if r['outcome'] == 'patched']
    if already:
        summary = '{} was already applied: web-prod-01 and web-prod-02 are already fixed.'.format(change_id)
    else:
        summary = 'Patched and verified {} under the approved normal change {}.'.format(' and '.join(patched), change_id)
    return {'run_id': 'run-3', 'change_id': change_id, 'model': 'normal', 'status': 'approved',
            'approver': 'sam.ortiz', 'decided_at': '2026-11-30T17:00:00Z',
            'operator': {'username': 'dana.lee', 'role': 'linux_patch_operator',
                         'role_label': 'Linux Patch Operator', 'source': 'duo_directory'},
            'results': results, 'denied': refused, 'summary': summary}


class FakePatchBot(BaseHTTPRequestHandler):
    """The five automation routes, both auth layers, and switches for the
    error paths (server.mode). CHG-1007 is the normal change: server.change_status
    is its status, server.applied the changes apply has run, server.apply_denies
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
            return self._send(503, {'detail': 'PatchBot automation is disabled'})
        if not self._authorized():
            return self._send(401, {'detail': 'Bad or missing automation token'})
        route = self.path[len(PREFIX):] if self.path.startswith(PREFIX) else None
        if method == 'GET' and route == '/health':
            health = {'ok': True, 'version': '4.25.0', 'controls_mode': 'enforce', 'duo_mode': 'duo',
                      'estate_owner': 'pseudoco'}
            if server.apply_on_approval is not None:
                health['apply_on_approval'] = server.apply_on_approval
            return self._send(200, health)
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
                return self._send(404, {'detail': '{} is not open on any server in this estate.'.format(body['cve'])})
            servers = body.get('servers') or ['web-dev-01', 'web-stg-01', 'web-prod-01', 'web-prod-02']
            return self._send(200, remediate_answer(body['operator'], servers))
        if method == 'GET' and route == '/changes/CHG-1007':
            return self._send(200, {'change_id': 'CHG-1007', 'model': 'normal', 'status': 'approved', 'template': None,
                                    'servers': ['web-prod-01', 'web-prod-02'], 'approver': 'sam.ortiz',
                                    'decided_at': '2026-11-19T21:00:00Z',
                                    'results': [{'server': 'web-prod-01', 'outcome': 'patched'},
                                                {'server': 'web-prod-02', 'outcome': 'open'}]})
        if method == 'GET' and route and route.startswith('/changes/'):
            return self._send(404, {'detail': 'Unknown change.'})
        if method == 'POST' and route == '/changes/CHG-1007/apply':
            if server.mode == 'forbidden':
                return self._send(403, {'detail': 'Unknown operator'})
            if server.change_status != 'approved':
                return self._send(409, {'detail': 'Change CHG-1007 is {}: only an approved change can be '
                                                  'applied.'.format(server.change_status.replace('_', ' ')),
                                        'change_id': 'CHG-1007', 'status': server.change_status})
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
        cls.server.change_status, cls.server.applied = 'approved', set()
        cls.server.apply_denies, cls.server.apply_on_approval = (), None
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
        self.server.change_status = 'approved'
        self.server.applied.clear()
        self.server.apply_denies, self.server.apply_on_approval = (), None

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
        self.assertIn('Test Connectivity Passed', connector.progress)
        request = self.server.requests[0]
        self.assertEqual((request['method'], request['path']), ('GET', PREFIX + '/health'))
        self.assertEqual(request['headers']['x-patchbot-automation-token'], TOKEN)
        self.assertEqual(request['headers']['accept'], 'application/json')
        user, _, password = base64.b64decode(request['headers']['authorization'][6:]).decode().partition(':')
        self.assertEqual((user, password), ('soar', ACCESS_KEY))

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
        self.assertEqual((summary['patched'], summary['awaiting_approval'], summary['denied']), (2, 2, 0))
        self.assertEqual((summary['standard_change'], summary['normal_change']), ('CHG-1006', 'CHG-1007'))
        self.assertEqual(summary['operator_role'], 'Linux Patch Operator')
        self.assertEqual((summary['toolchain'], summary['toolchain_compensated'], summary['compensating_controls']),
                         ('clean', 'patchops', 'deny-restricted-tools'))
        self.assertIn('Toolchain: patchops compensated by deny-restricted-tools.', result.get_message())
        self.assertFalse(summary['simulated'])
        data = result.get_data()[0]
        self.assertEqual(data['run_id'], 'run-1')
        self.assertEqual(len(data['results']), 4)
        self.assertIn('waits for the Change Board', result.get_message())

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
                 ({'cve': 'CVE-2099-0001', 'operator': 'dana.lee'}, None, 'HTTP 404', 'not open'),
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
               {'cve': 'CVE-2021-41773', 'operator': 'dana.lee', 'investigation_id': '$investigation_id$'}]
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
    """1.1.0: apply change. The Change Board's approval only records the decision; Splunk SOAR tells PatchBot
    to patch under the approved change, so the automation flows through ES and SOAR."""

    APPROVED_SUMMARY = {'patched': 2, 'denied': 0, 'failed': 0, 'already_fixed': 0, 'change_id': 'CHG-1007',
                        'status': 'approved', 'approver': 'sam.ortiz', 'operator': 'dana.lee', 'run_id': 'run-3',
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
        self.assertEqual(result.get_summary(), self.APPROVED_SUMMARY)
        (data,) = result.get_data()
        self.assertIs(data['simulated'], False)
        self.assertEqual([(r['server'], r['outcome'], r['verified']) for r in data['results']],
                         [('web-prod-01', 'patched', True), ('web-prod-02', 'patched', True)])
        self.assertEqual((data['operator']['role_label'], data['approver'], data['decided_at']),
                         ('Linux Patch Operator', 'sam.ortiz', '2026-11-30T17:00:00Z'))
        self.assertEqual(result.get_message(),
                         'Patched and verified web-prod-01 and web-prod-02 under the approved normal change CHG-1007.')
        self.assertIn('Asking PatchBot to patch under the approved change CHG-1007', connector.progress)

    def test_only_the_change_id_is_required(self):
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        (request,) = self.server.requests
        self.assertEqual(request['body'], {}, 'every body field is optional: an empty JSON object')
        self.assertEqual(request['headers']['content-type'], 'application/json')
        self.assertEqual(result.get_summary(), self.APPROVED_SUMMARY)

    def test_a_change_applied_before_is_already_fixed(self):
        self.run_action('apply_change', {'change_id': 'CHG-1007'})
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        summary = result.get_summary()
        self.assertEqual((summary['patched'], summary['already_fixed'], summary['denied'], summary['failed']),
                         (0, 2, 0, 0))
        self.assertIn('already', result.get_message())

    def test_a_deny_is_an_outcome_not_an_error(self):
        self.server.apply_denies = ('web-prod-02',)
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        summary = result.get_summary()
        self.assertEqual((summary['patched'], summary['denied'], summary['failed'], summary['already_fixed']),
                         (1, 1, 0, 0))
        self.assertEqual(result.get_data()[0]['denied'], [{
            'server': 'web-prod-02', 'tool': 'apply_patch', 'control': 'deny-patch-outside-role-os',
            'message': 'This patch is outside your role'}])

    def test_a_change_that_is_not_approved_is_a_failure_that_names_its_status(self):
        for change_status in ('awaiting_approval', 'rejected', 'withdrawn'):
            self.server.change_status = change_status
            status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007',
                                                                 'investigation_id': 'ES-00042'})
            self.assertEqual(status, phantom.APP_ERROR, change_status)
            message = result.get_message()
            for text in ('Change CHG-1007 is not approved yet', 'HTTP 409', 'its status is ' + change_status,
                         'patched nothing', 'only an approved change can be applied'):
                self.assertIn(text, message)
            self.assertNotIn('toolchain', message, 'a 409 on apply is about the approval, not the toolchain')
            self.assertEqual(result.get_summary(), {'change_id': 'CHG-1007', 'status': change_status,
                                                    'simulated': False})
            self.assertEqual(result.get_data(), [{'detail': result.get_data()[0]['detail'], 'change_id': 'CHG-1007',
                                                  'status': change_status, 'simulated': False}])
        self.assertEqual(self.server.applied, set(), 'nothing was applied')

    def test_error_statuses(self):
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-9999'})
        self.assertEqual(status, phantom.APP_ERROR)
        for text in ('PatchBot has no change CHG-9999', 'HTTP 404', 'Unknown change'):
            self.assertIn(text, result.get_message())
        status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'},
                                            config={'automation_token': 'wrong'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('HTTP 401', result.get_message())
        for mode, code, text in (('forbidden', 'HTTP 403', 'does not know the operator of change CHG-1007'),
                                 ('disabled', 'HTTP 503', 'PATCHBOT_AUTOMATION_TOKEN'),
                                 ('redirect', 'HTTP 302', 'base_url')):
            self.server.mode = mode
            before = len(self.server.requests)
            status, result, _ = self.run_action('apply_change', {'change_id': 'CHG-1007'})
            self.assertEqual(status, phantom.APP_ERROR, mode)
            self.assertIn(code, result.get_message())
            self.assertIn(text, result.get_message())
            self.assertEqual(len(self.server.requests), before + 1, 'one request, a redirect is not followed')
            self.assertEqual(result.get_data(), [], mode)
        self.assertEqual(self.server.applied, set())

    def test_parameters_are_checked_before_any_call(self):
        bad = [{},
               {'change_id': '  '},
               {'change_id': '$change_id$'},
               {'change_id': '%24change_id%24'},
               {'change_id': 'CHG 1007'},
               {'change_id': 'CHG-1007/../CHG-1006'},
               {'change_id': 'CHG-1007', 'investigation_id': '$investigation_id$'},
               {'change_id': 'CHG-1007', 'finding_id': '%24finding_id%24'},
               {'change_id': 'CHG-1007', 'requested_by': 'es analyst'}]
        for param in bad:
            status, result, _ = self.run_action('apply_change', param)
            self.assertEqual(status, phantom.APP_ERROR, param)
        self.assertEqual(self.server.requests, [])
        status, result, _ = self.run_action('apply_change', {'change_id': '$change_id$'})
        self.assertIn('unresolved token', result.get_message())
        status, result, _ = self.run_action('apply_change', {})
        self.assertEqual(result.get_message(), 'change_id is required')

    def test_get_change_status_stays_a_read(self):
        self.server.change_status = 'awaiting_approval'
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
        client = api.PatchBotClient('https://box', 'k' * 8, 't' * 8,
                                    transport=lambda *a: (502, '<html>Bad gateway</html>'))
        self.assertEqual(client.health(), (502, {'detail': '<html>Bad gateway</html>'}))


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
        self.assertEqual(m['app_version'], '1.1.0')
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
                         sorted('action_result.summary.' + k for k in ApplyChangeTests.APPROVED_SUMMARY))
        for key in ('run_id', 'change_id', 'model', 'status', 'approver', 'decided_at', 'operator.username',
                    'operator.role', 'operator.role_label', 'operator.source', 'results.*.server',
                    'results.*.change_id', 'results.*.change_model', 'results.*.outcome', 'results.*.verified',
                    'results.*.version_after', 'denied.*.server', 'denied.*.tool', 'denied.*.control',
                    'denied.*.message', 'summary', 'simulated'):
            self.assertIn('action_result.data.*.' + key, apply_paths)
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
