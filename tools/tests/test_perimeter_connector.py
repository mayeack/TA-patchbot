# encoding=utf-8
"""
Mocked-HTTP tests for the Perimeter Firewall SOAR connector
(soar_apps/perimeter_firewall).

A fake perimeter firewall API runs on 127.0.0.1 (http.server, a thread per
test class) and checks both auth layers on every request, so the connector is
tested over its real urllib transport: Basic auth with the access key as the
password, the X-Perimeter-Automation-Token header, JSON bodies, status codes,
and no redirect following. The SOAR runtime is the offline phantom shim in
tools/tests/phantom_shim.

1.0.1 adds: per-route timeouts and the "may already have changed" message (a
raw socket on 127.0.0.1 that accepts and never answers), unblock of an address
that is not blocked as success, audit fields that are cleaned instead of
refused, a 422 that names the field, and tunnel and proxy pages named as such
with their HTML stripped.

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
APP_DIR = os.path.join(REPO, 'soar_apps', 'perimeter_firewall')
for path in (os.path.join(HERE, 'phantom_shim'), APP_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

import phantom.app as phantom  # noqa: E402
import perimeter_firewall_api as api  # noqa: E402
import perimeter_firewall_connector as conn  # noqa: E402
import perimeter_firewall_consts as consts  # noqa: E402

ACCESS_KEY = 'room-access-key-0123456789'
TOKEN = 'automation-token-abcdefghijklmnop'
PREFIX = '/api/perimeter'
ATTACKER = '203.0.113.66'
# The box's own texts and limits (DemoBot backend/routers/patchbot.py: BlockBody, UnblockBody).
DISABLED = "The perimeter firewall's automation is turned off on this box."
FIELD_LIMITS = {'ip': 64, 'reason': 500, 'investigation_id': 128, 'finding_id': 256, 'requested_by': 128}
PROXY_PAGE = '<html><head><title>502 Bad Gateway</title></head><body><center>nginx</center></body></html>'


def too_long(body, limits):
    for field, limit in limits.items():
        value = (body or {}).get(field)
        if isinstance(value, str) and len(value) > limit:
            return {'detail': [{'type': 'string_too_long', 'loc': ['body', field],
                                'msg': 'String should have at most {} characters'.format(limit),
                                'input': value, 'ctx': {'max_length': limit}}]}
    return None


class FakeFirewall(BaseHTTPRequestHandler):
    """The three routes, both auth layers, a rule table, and switches for the
    error paths (server.mode)."""

    def log_message(self, *args):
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
                self.headers.get('X-Perimeter-Automation-Token') == TOKEN)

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
        if server.mode in ('proxy502', 'proxy503'):
            data = PROXY_PAGE.encode('utf-8')
            self.send_response(502 if server.mode == 'proxy502' else 503)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if not self._authorized():
            return self._send(401, {'detail': 'Missing or wrong perimeter firewall automation token.'})
        route = self.path[len(PREFIX):] if self.path.startswith(PREFIX) else None
        if method == 'GET' and route == '/health':
            return self._send(200, {'ok': True, 'version': '4.26.0', 'firewall': 'PseudoCo Perimeter Firewall',
                                    'device': 'pseudoco-perimeter-fw', 'estate_owner': 'pseudoco',
                                    'blocked': len(server.rules)})
        if method == 'POST' and too_long(body, server.limits):
            return self._send(422, too_long(body, server.limits))
        if method == 'POST' and route == '/block':
            if body.get('ip') == '10.0.0.0':
                return self._send(400, {'detail': '10.0.0.0 cannot be blocked at the perimeter.'})
            rule = server.rules.get(body['ip'])
            if rule:
                return self._send(200, {'blocked': True, 'already_blocked': True, 'rule': rule,
                                        'firewall': 'PseudoCo Perimeter Firewall'})
            rule = dict({'rule_id': 'BLK-{:03d}-{}'.format(len(server.rules) + 1, body['ip']),
                         'blocked_at': '2026-11-30T16:05:00Z', 'requested_by': '', 'reason': '',
                         'investigation_id': '', 'finding_id': ''}, **body)
            server.rules[body['ip']] = rule
            return self._send(200, {'blocked': True, 'already_blocked': False, 'rule': rule,
                                    'firewall': 'PseudoCo Perimeter Firewall'})
        if method == 'POST' and route == '/unblock':
            rule = server.rules.pop(body['ip'], None)
            if not rule:
                return self._send(404, {'detail': '{} is not blocked at the perimeter.'.format(body['ip'])})
            return self._send(200, {'blocked': False, 'rule': rule, 'firewall': 'PseudoCo Perimeter Firewall'})
        return self._send(404, {'detail': 'Not Found'})

    def do_GET(self):
        self._handle('GET')

    def do_POST(self):
        self._handle('POST')


class ConnectorTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), FakeFirewall)
        cls.server.requests, cls.server.mode, cls.server.rules = [], None, {}
        cls.server.limits = FIELD_LIMITS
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
        self.server.rules.clear()
        self.server.limits = FIELD_LIMITS

    def run_action(self, action_id, param=None, config=None):
        cfg = {'base_url': self.base_url, 'access_key': ACCESS_KEY, 'automation_token': TOKEN, 'verify_ssl': True}
        cfg.update(config or {})
        connector = conn.PerimeterFirewallConnector()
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
        self.assertIn('PseudoCo Perimeter Firewall', result.get_message())
        self.assertIn('Test Connectivity Passed', connector.progress)
        req = self.server.requests[0]
        self.assertEqual((req['method'], req['path']), ('GET', PREFIX + '/health'))
        self.assertEqual(req['headers']['x-perimeter-automation-token'], TOKEN)
        self.assertNotIn('x-patchbot-automation-token', req['headers'])

    def test_bad_credentials(self):
        status, result, _ = self.run_action('test_connectivity', config={'automation_token': 'wrong-token-0000'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('HTTP 401', result.get_message())

    def test_block_ip_with_the_es_ids(self):
        status, result, _ = self.run_action('block_ip', {
            'ip': ' ' + ATTACKER + ' ', 'investigation_id': 'ES-00001', 'finding_id': 'a1b2@@notable@@c3d4',
            'requested_by': 'es.analyst', 'reason': 'Contain:   active exploitation'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(self.server.requests[0]['body'], {
            'ip': ATTACKER, 'investigation_id': 'ES-00001', 'finding_id': 'a1b2@@notable@@c3d4',
            'requested_by': 'es.analyst', 'reason': 'Contain: active exploitation'})
        self.assertEqual(result.get_message(), 'Blocked 203.0.113.66 at the perimeter (rule BLK-001-203.0.113.66)')
        summary = result.get_summary()
        self.assertEqual((summary['ip'], summary['rule_id'], summary['already_blocked'], summary['simulated']),
                         (ATTACKER, 'BLK-001-203.0.113.66', False, False))
        self.assertEqual(result.get_data()[0]['investigation_id'], 'ES-00001')

    def test_block_twice_keeps_the_rule(self):
        self.run_action('block_ip', {'ip': ATTACKER})
        status, result, _ = self.run_action('block_ip', {'ip': ATTACKER})
        self.assertEqual(status, phantom.APP_SUCCESS)
        self.assertTrue(result.get_summary()['already_blocked'])
        self.assertIn('already blocked', result.get_message())
        self.assertIn('BLK-001-203.0.113.66', result.get_message())

    def test_ipv6_is_canonical(self):
        status, result, _ = self.run_action('block_ip', {'ip': '2001:DB8:0:0::66'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(self.server.requests[0]['body']['ip'], '2001:db8::66')

    def test_bad_ip_never_calls_the_box(self):
        for value in ('203.0.113.0/24', 'attacker.example.com', '203.0.113.666', ''):
            status, result, _ = self.run_action('block_ip', {'ip': value})
            self.assertEqual(status, phantom.APP_ERROR, value)
            self.assertIn('ip', result.get_message())
        self.assertEqual(self.server.requests, [])

    def test_unresolved_tokens_are_refused(self):
        for param in ({'ip': '$src'}, {'ip': '%24src'}):
            status, _, _ = self.run_action('block_ip', param)
            self.assertEqual(status, phantom.APP_ERROR, param)
        self.assertEqual(self.server.requests, [])

    def test_audit_fields_never_fail_an_action(self):
        """SO-07 (1.0.1): a display name in requested_by, two IDs in one field, an over-long ID or an unresolved
        token no longer fail block ip; ip stays strict. The values are cleaned and cut to the box's 128."""
        status, result, _ = self.run_action('block_ip', {
            'ip': ATTACKER, 'requested_by': 'Security Assistant (AI SOC)', 'investigation_id': '$investigation_id',
            'finding_id': 'a1b2@@notable@@c3d4, e5f6@@notable@@a7b8'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(self.server.requests[-1]['body'], {'ip': ATTACKER, 'requested_by': 'Security Assistant AI SOC',
                                                            'finding_id': 'a1b2@@notable@@c3d4'})
        self.assertEqual(result.get_message(), 'Blocked 203.0.113.66 at the perimeter (rule BLK-001-203.0.113.66). '
                                               'Note: investigation_id held an unresolved token and was left out.')
        status, result, _ = self.run_action('unblock_ip', {'ip': ATTACKER, 'requested_by': 'x' * 300})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(self.server.requests[-1]['body']['requested_by'], 'x' * 128)
        self.assertEqual(conn.audit_value('investigation_id', 'ES-' + '7' * 200), ('ES-' + '7' * 125, None))
        self.assertEqual(consts.AUDIT_LIMIT, 128)

    def test_a_validation_answer_names_the_field(self):
        """SO-11 (1.0.1): a 422 names the field and the rule, never the raw list or the value sent."""
        self.server.limits = dict(FIELD_LIMITS, requested_by=8)
        status, result, _ = self.run_action('block_ip', {'ip': ATTACKER, 'requested_by': 'analyst-number-one'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertEqual(result.get_message(), 'The perimeter firewall refused the request (HTTP 422): a field is too '
                                               'long or malformed - requested_by: String should have at most 8 '
                                               'characters')
        self.assertNotIn('analyst-number-one', result.get_message())
        self.assertNotIn("'loc'", result.get_message())

    def test_box_refusal_is_an_error(self):
        status, result, _ = self.run_action('block_ip', {'ip': '10.0.0.0'})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('HTTP 400', result.get_message())

    def test_unblock(self):
        self.run_action('block_ip', {'ip': ATTACKER})
        status, result, _ = self.run_action('unblock_ip', {'ip': ATTACKER, 'requested_by': 'es.analyst'})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(self.server.requests[-1]['body'], {'ip': ATTACKER, 'requested_by': 'es.analyst'})
        self.assertEqual(result.get_message(),
                         'Unblocked 203.0.113.66 at the perimeter (rule BLK-001-203.0.113.66 removed)')
        self.assertTrue(result.get_summary()['was_blocked'])
        # SO-06 (1.0.1): a second unblock finds no rule. The box answers 404; there is nothing to remove, which is
        # what unblock ip asks for, so it succeeds and says so.
        status, result, _ = self.run_action('unblock_ip', {'ip': ATTACKER})
        self.assertEqual(status, phantom.APP_SUCCESS, result.get_message())
        self.assertEqual(result.get_message(), '203.0.113.66 was not blocked at the perimeter: nothing to remove')
        self.assertEqual(result.get_summary(), {'ip': ATTACKER, 'rule_id': None, 'firewall': None,
                                                'simulated': False, 'was_blocked': False})

    def test_redirect_is_not_followed(self):
        self.server.mode = 'redirect'
        status, result, _ = self.run_action('block_ip', {'ip': ATTACKER})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('redirect', result.get_message())
        self.assertEqual(len(self.server.requests), 1)

    def test_disabled_box(self):
        self.server.mode = 'disabled'
        status, result, _ = self.run_action('block_ip', {'ip': ATTACKER})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('PATCHBOT_AUTOMATION_TOKEN', result.get_message())

    def test_the_firewall_has_its_own_token(self):
        """PseudoCo Assistant 4.27.0: the firewall's routes take PERIMETER_AUTOMATION_TOKEN, falling back to
        PATCHBOT_AUTOMATION_TOKEN while it is unset. The asset's own automation_token field carries whichever the box
        uses; the connector sends it as X-Perimeter-Automation-Token and never the PatchBot header."""
        with io.open(os.path.join(APP_DIR, 'perimeter_firewall.json'), encoding='utf-8') as handle:
            field = json.load(handle)['configuration']['automation_token']
        self.assertEqual((field['data_type'], field['required']), ('password', True))
        for name in ('PERIMETER_AUTOMATION_TOKEN', 'PATCHBOT_AUTOMATION_TOKEN', 'X-Perimeter-Automation-Token'):
            self.assertIn(name, field['description'])
        self.server.mode = 'disabled'
        status, result, _ = self.run_action('block_ip', {'ip': ATTACKER})
        self.assertIn('set PERIMETER_AUTOMATION_TOKEN (or PATCHBOT_AUTOMATION_TOKEN)', result.get_message())
        status, result, _ = self.run_action('block_ip', {'ip': ATTACKER}, config={'automation_token': ''})
        self.assertIn("PERIMETER_AUTOMATION_TOKEN", result.get_message())
        self.server.mode = None
        self.run_action('test_connectivity', config={'automation_token': 'firewall-own-token-0000'})
        self.assertEqual(self.server.requests[-1]['headers']['x-perimeter-automation-token'], 'firewall-own-token-0000')
        self.assertNotIn('x-patchbot-automation-token', self.server.requests[-1]['headers'])

    def test_tunnel_and_proxy_answers_are_named_as_such(self):
        """SO-10 (1.0.1): only the box's JSON 503 says automation is disabled; a proxy page is named as one, its
        HTML stripped."""
        for mode, code in (('proxy502', 502), ('proxy503', 503)):
            self.server.mode = mode
            status, result, _ = self.run_action('block_ip', {'ip': ATTACKER})
            self.assertEqual(status, phantom.APP_ERROR, mode)
            self.assertEqual(result.get_message(),
                             'The perimeter firewall did not answer through its tunnel or proxy (HTTP {}): 502 Bad '
                             'Gateway. Check that the box is up and that base_url points at it'.format(code))
            self.assertNotIn('PATCHBOT_AUTOMATION_TOKEN', result.get_message())

    def test_config_errors(self):
        for config in ({'base_url': ''}, {'base_url': 'ftp://box'}, {'base_url': 'https://u:p@box'},
                       {'access_key': ''}, {'automation_token': ' '}):
            status, result, _ = self.run_action('block_ip', {'ip': ATTACKER}, config=config)
            self.assertEqual(status, phantom.APP_ERROR, config)
            self.assertIn('Asset configuration error', result.get_message())
        self.assertEqual(self.server.requests, [])

    def test_unknown_action(self):
        status, result, _ = self.run_action('patch_servers', {})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertIn('Unknown action', result.get_message())


class ClientTests(unittest.TestCase):

    def test_base_url_normalization(self):
        self.assertEqual(api.normalize_base_url('https://box.example.com/'), 'https://box.example.com')
        self.assertEqual(api.normalize_base_url('https://box.example.com' + PREFIX + '/'), 'https://box.example.com')

    def test_non_json_answer(self):
        client = api.FirewallClient('https://box', 'k' * 8, 't' * 8,
                                    transport=lambda *a: (502, '<html>Bad gateway</html>'))
        self.assertEqual(client.health(), (502, {'detail': 'Bad gateway', 'not_json': True}))

    def test_each_route_has_its_own_timeout(self):
        seen = {}

        def transport(method, url, headers, body, timeout, verify):
            seen[url.split(PREFIX, 1)[1]] = timeout
            return 200, '{}'

        client = api.FirewallClient('https://box', 'k' * 8, 't' * 8, transport=transport)
        client.health()
        client.block({'ip': ATTACKER})
        client.unblock({'ip': ATTACKER})
        self.assertEqual(seen, {'/health': 20, '/block': 30, '/unblock': 30})


class SilentBox(object):
    """A raw socket on 127.0.0.1 that accepts and reads a request but never answers (test_soar_connector has the
    same, with a mode that closes the connection)."""

    def __init__(self):
        self.conns = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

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
            self.conns.append(conn_)

    def close(self):
        for conn_ in self.conns:
            conn_.close()
        self.sock.close()


class NoAnswerTests(unittest.TestCase):
    """SO-02 (1.0.1): a request that went out with no answer says the rule may already have changed and that the
    action is safe to run again; "cannot reach" stays for a request that never left."""

    def run_action(self, port, action_id, param):
        connector = conn.PerimeterFirewallConnector()
        connector._shim_prepare({'base_url': 'http://127.0.0.1:{}'.format(port), 'access_key': ACCESS_KEY,
                                 'automation_token': TOKEN}, action_id)
        with mock.patch.dict(api.TIMEOUTS, {'health': 0.3, 'block': 0.3, 'unblock': 0.3}):
            connector.initialize()
            status = connector.handle_action(dict(param))
        (result,) = connector.get_action_results()
        return status, result.get_message()

    def test_a_silent_box_may_have_blocked(self):
        box = SilentBox()
        self.addCleanup(box.close)
        status, message = self.run_action(box.port, 'block_ip', {'ip': ATTACKER})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertEqual(message, 'The perimeter firewall at 127.0.0.1:{} did not answer within 0.3 s; the block may '
                                  'already be in place. block ip is safe to run again: an address that is already '
                                  'blocked keeps its first rule.'.format(box.port))
        status, message = self.run_action(box.port, 'unblock_ip', {'ip': ATTACKER})
        self.assertIn('the rule may already be gone. unblock ip is safe to run again', message)

    def test_a_refused_connection_cannot_reach(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        status, message = self.run_action(port, 'block_ip', {'ip': ATTACKER})
        self.assertEqual(status, phantom.APP_ERROR)
        self.assertTrue(message.startswith('cannot reach the perimeter firewall at 127.0.0.1:{}'.format(port)), message)


class ManifestAndPackageTests(unittest.TestCase):

    def setUp(self):
        with io.open(os.path.join(APP_DIR, 'perimeter_firewall.json'), encoding='utf-8') as handle:
            self.manifest = json.load(handle)

    def test_manifest(self):
        m = self.manifest
        self.assertEqual((m['name'], m['type'], m['main_module'], m['package_name']),
                         ('Perimeter Firewall', 'firewall', 'perimeter_firewall_connector.py',
                          'phantom_perimeter_firewall'))
        with io.open(os.path.join(REPO, 'soar_apps', 'patchbot', 'patchbot.json'), encoding='utf-8') as handle:
            self.assertNotEqual(m['appid'], json.load(handle)['appid'])
        self.assertEqual(sorted(m['configuration']), ['access_key', 'automation_token', 'base_url', 'verify_ssl'])
        actions = dict((a['action'], a) for a in m['actions'])
        self.assertEqual(sorted(actions), ['block ip', 'test connectivity', 'unblock ip'])
        self.assertEqual(m['app_version'], '1.0.1')
        self.assertEqual(api.USER_AGENT, 'PerimeterFirewall-SOAR-Connector/' + m['app_version'])
        self.assertIn('action_result.summary.was_blocked', [o['data_path'] for o in actions['unblock ip']['output']])
        self.assertEqual((actions['block ip']['type'], actions['block ip']['undo']), ('contain', 'unblock ip'))
        self.assertEqual(sorted(actions['block ip']['parameters']),
                         ['finding_id', 'investigation_id', 'ip', 'reason', 'requested_by'])
        self.assertEqual(actions['block ip']['parameters']['ip']['contains'], ['ip'])
        self.assertTrue(actions['block ip']['parameters']['ip']['required'])
        handlers = set(conn.PerimeterFirewallConnector.__dict__)
        for action in m['actions']:
            self.assertIn('_handle_' + action['identifier'], handlers)
            paths = [o['data_path'] for o in action['output']]
            self.assertEqual(len(paths), len(set(paths)), action['action'])
            for p in action['parameters']:
                self.assertIn('action_result.parameter.' + p, paths)
        for logo in (m['logo'], m['logo_dark']):
            self.assertTrue(os.path.isfile(os.path.join(APP_DIR, logo)))

    def test_package_is_current_and_shaped_for_soar(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('soar_build', os.path.join(REPO, 'tools', 'soar', 'build.py'))
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        fresh = build.build_tgz(APP_DIR)
        with open(os.path.join(REPO, 'soar_apps', 'perimeter_firewall.tgz'), 'rb') as handle:
            self.assertEqual(handle.read(), fresh,
                             'stale soar_apps/perimeter_firewall.tgz: run python3 tools/soar/build.py')
        with tarfile.open(fileobj=io.BytesIO(fresh), mode='r:gz') as tar:
            names = tar.getnames()
            self.assertEqual(names[0], 'perimeter_firewall')
            for name in ('perimeter_firewall.json', 'perimeter_firewall_connector.py', 'perimeter_firewall_api.py',
                         'perimeter_firewall_consts.py', 'LICENSE', 'logo_perimeter_firewall.svg',
                         'logo_perimeter_firewall_dark.svg'):
                self.assertIn('perimeter_firewall/' + name, names)
            self.assertFalse([n for n in names if '__pycache__' in n or n.endswith('.pyc') or '/._' in n])


if __name__ == '__main__':
    unittest.main()
