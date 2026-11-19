# encoding=utf-8
"""
Offline tests for tools/postdeploy.py: main() end to end with the HTTP layer
(postdeploy_steps.http_request) replaced by a fake splunkd, Mission Control,
SOAR and nothing else, so the tests pin every URL, body and merge rule without
a stack. Also: dry runs write nothing, and no secret is ever printed.

    python3 -I -m unittest discover -s tools/tests -v
"""

import contextlib
import io
import json
import os
import sys
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOLS = os.path.join(REPO, 'tools')
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import postdeploy  # noqa: E402
import postdeploy_steps as steps  # noqa: E402

SECRETS = {'SPLUNK_ADMIN_PASSWORD': 'splunk-pass-0001', 'SOAR_AUTH_TOKEN': 'soar-token-0002',
           'PATCHBOT_ACCESS_KEY': 'access-key-0003', 'PATCHBOT_AUTOMATION_TOKEN': 'automation-0004'}
MC = '/servicesNS/nobody/missioncontrol'
PLAN_KEY = 'patchbot_exploited_vulnerability'
OTHER_DETECTION = 'AI Governance - Prompt Injection Attack Correlation - Rule+TA-gen_ai_cim'


def entry(content):
    return json.dumps({'entry': [{'name': 'x', 'content': content}]})


class FakeStack(object):
    """splunkd (:8089) and SOAR behind one http_request double."""

    def __init__(self, type_exists=False):
        self.calls = []
        self.kv = {}
        self.index = False
        self.hec = None
        self.roles = {'admin': {'srchIndexesDefault': ['main'], 'srchIndexesAllowed': ['*']},
                      'ess_analyst': {'srchIndexesDefault': 'main', 'srchIndexesAllowed': ['main', 'notable']}}
        self.types = {'exploited_vulnerability': ['other-plan-id']} if type_exists else {}
        self.searches = {}
        self.triage = {'enabled': json.dumps({OTHER_DETECTION: None}),
                       'settings': json.dumps({OTHER_DETECTION: {'preferred_response_template_id': 'c3c7'}})}
        self.connectors = {'117': {'is_ai_triage_enabled': True, 'actions_ai_triage_status': {'disable user': True}}}
        self.soar_app = None
        self.soar_asset = None

    def __call__(self, context, url, method='GET', body=None, headers=None, timeout=120):
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        path = urllib.parse.unquote(parts.path)
        text = body.decode('utf-8') if body else ''
        self.calls.append((method, parts.netloc, path, query, text, dict(headers or {})))
        if parts.netloc.endswith(':8089'):
            return self.splunkd(method, path, text, headers or {})
        return self.soar(method, path, query, text)

    def splunkd(self, method, path, text, headers):
        form = dict(urllib.parse.parse_qsl(text)) if headers.get('Content-Type', '').startswith('application/x-www') else {}
        if path == '/services/server/info':
            return 200, entry({'version': '10.5.2605'})
        if path == '/services/data/indexes/patchbot':
            return (200, entry({})) if self.index else (404, '{}')
        if path == '/services/cluster_blaster_indexes/sh_indexes_manager' and method == 'POST':
            self.index = form
            return 201, entry({'name': form['name']})
        if path.startswith('/servicesNS/nobody/splunk_httpinput/data/inputs/http'):
            if method == 'GET':
                return (200, entry({'token': self.hec})) if self.hec else (404, '{}')
            self.hec = '11111111-2222-3333-4444-555566667777'
            return 201, entry({'token': self.hec, 'index': form.get('index')})
        if path.startswith('/services/authorization/roles/'):
            role = path.rsplit('/', 1)[1]
            if role not in self.roles:
                return 404, '{}'
            if method == 'POST':
                self.roles[role]['srchIndexesDefault'] = urllib.parse.parse_qs(text)['srchIndexesDefault']
                return 200, '{}'
            return 200, entry(self.roles[role])
        if path.startswith(MC + '/storage/collections/data/mc_response_templates'):
            key = path.rsplit('/', 1)[1]
            if method == 'GET':
                return (200, json.dumps(self.kv[key])) if key in self.kv else (404, '{}')
            record = json.loads(text)
            if key == 'mc_response_templates':
                self.kv[record['_key']] = record
                return 201, json.dumps({'_key': record['_key']})
            if key not in self.kv:
                return 404, '{}'
            self.kv[key] = record
            return 200, '{}'
        if path.startswith(MC + '/v1/investigationtypes'):
            name = path[len(MC + '/v1/investigationtypes'):].strip('/')
            body = json.loads(text) if text else {}
            if method == 'POST' and not name:
                if body['incident_type'] in self.types:
                    return 409, '{"message": "already exists"}'
                self.types[body['incident_type']] = body['response_template_ids']
                return 201, json.dumps(body)
            if method == 'GET':
                if name not in self.types:
                    return 404, '{"messages": [{"text": "not found"}]}'
                return 200, json.dumps({'incident_type': name, 'description': 'd',
                                        'response_template_ids': self.types[name]})
            if method == 'PUT':
                self.types[name] = body['response_template_ids']
                return 200, json.dumps(body)
        if path.startswith('/servicesNS/nobody/TA-patchbot/saved/searches/'):
            name = path.rsplit('/', 1)[1]
            if method == 'POST':
                self.searches[name] = form
                return 200, '{}'
            return 200, entry({'disabled': self.searches.get(name, {}).get('disabled', '1'),
                               'action.notable.param.investigation_type': 'exploited_vulnerability'})
        if path == MC + '/configs/conf-es_ai_settings/ai_triage_detections':
            if method == 'POST':
                self.triage = form
                return 200, '{}'
            return 200, entry(self.triage)
        if path == MC + '/configs/conf-es_ai_settings/ai_triage_connectors':
            if method == 'POST':
                self.connectors = json.loads(form['connectors'])
                return 200, '{}'
            return 200, entry({'connectors': json.dumps(self.connectors)})
        return 404, '{"unexpected": "%s %s"}' % (method, path)

    def soar(self, method, path, query, text):
        if path == '/rest/version':
            return 200, '{"version": "8.8.0.282"}'
        if path == '/rest/app' and method == 'GET':
            return 200, json.dumps({'data': [self.soar_app] if self.soar_app else []})
        if path == '/rest/app' and method == 'POST':
            self.soar_app = {'id': 301, 'name': 'PatchBot', 'app_version': steps.soar_app_version()}
            return 200, '{"success": true, "id": 301}'
        if path == '/rest/asset' and method == 'GET':
            return 200, json.dumps({'data': [self.soar_asset] if self.soar_asset else []})
        if path.startswith('/rest/asset') and method == 'POST':
            body = json.loads(text)
            self.soar_asset = {'id': 41, 'name': body['name'], 'app': body['app']}
            self.asset_config = body['configuration']
            return 200, '{"success": true, "id": 41}'
        if path == '/rest/app_action':
            return 200, json.dumps({'data': [{'action': a, 'type': t} for a, t in (
                ('test connectivity', 'test'), ('patch servers', 'correct'), ('get change status', 'investigate'),
                ('scan toolchain', 'investigate'))]})
        return 404, '{}'

    def writes(self):
        return [c for c in self.calls if c[0] in ('POST', 'PUT', 'DELETE')]


def run_main(fake, *argv, env=None):
    out = io.StringIO()
    environ = dict(SECRETS, **(env or {}))
    with mock.patch.object(steps, 'http_request', fake), contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(out):
        code = postdeploy.main(list(argv), env=environ)
    return code, out.getvalue()


ARGS = ('--stack', 'https://prd-shw-0ac567cc25243a.splunkcloud.com',
        '--soar-url', 'https://prd-shw-d070e3c77d469c.soar.splunkcloud.com',
        '--patchbot-url', 'https://pseudocoassistant.com')


class PostdeployTests(unittest.TestCase):

    def test_full_run(self):
        fake = FakeStack()
        code, output = run_main(fake, *ARGS)
        self.assertEqual(code, 1, output)          # ess_analyst cannot search patchbot: reported, never granted
        self.assertIn('FAIL: 3. default search index for ess_analyst', output)
        self.assertEqual(output.count('FAIL:'), 1, output)
        # 1-3: index, HEC, roles
        self.assertEqual(fake.index['name'], 'patchbot')
        self.assertEqual(fake.index['maxGlobalRawDataSizeMB'], '0')
        self.assertEqual(fake.roles['admin']['srchIndexesDefault'], ['main', 'patchbot'])
        self.assertEqual(fake.roles['ess_analyst']['srchIndexesDefault'], 'main')
        # 4: SOAR app and asset
        self.assertEqual(fake.soar_app['name'], 'PatchBot')
        self.assertEqual(fake.asset_config, {'base_url': 'https://pseudocoassistant.com',
                                             'access_key': SECRETS['PATCHBOT_ACCESS_KEY'],
                                             'automation_token': SECRETS['PATCHBOT_AUTOMATION_TOKEN'],
                                             'verify_ssl': True})
        # 5: plan, bound and encoded; soar_binding never written
        plan = steps.decode_plan(fake.kv[PLAN_KEY])
        self.assertNotIn('soar_binding', json.dumps(plan))
        self.assertNotIn('_comment', fake.kv[PLAN_KEY])
        remediate = plan['phases'][1]['tasks'][0]['suggestions']['actions']
        self.assertEqual(remediate, [{
            'last_job_id': None, 'name': 'Patch servers (PatchBot)', 'description': remediate[0]['description'],
            'action': 'patch servers', 'type': 'correct', 'app_id': 301, 'asset': 41,
            'parameters': [{'reason': 'Exploited Vulnerability Response Plan: Remediate'}]}])
        self.assertEqual(plan['phases'][2]['tasks'][0]['suggestions']['actions'][0]['action'], 'get change status')
        self.assertIn('Contain', fake.kv[PLAN_KEY]['phases'][0]['name'])
        self.assertIn('%20', fake.kv[PLAN_KEY]['phases'][0]['tasks'][0]['name'], 'strings are URL-encoded')
        template_id = plan['template_id']
        self.assertEqual(fake.types['exploited_vulnerability'], [template_id])
        # 6: both searches enabled
        self.assertEqual(fake.searches, {steps.DETECTION: {'disabled': '0'}, steps.RESOLVE_SEARCH: {'disabled': '0'}})
        # 7: triage opt-in merged, other detection kept
        enabled, settings = json.loads(fake.triage['enabled']), json.loads(fake.triage['settings'])
        self.assertEqual(set(enabled), {OTHER_DETECTION, steps.TRIAGE_KEY})
        self.assertEqual(settings[steps.TRIAGE_KEY], {'preferred_response_template_id': template_id})
        self.assertEqual(settings[OTHER_DETECTION], {'preferred_response_template_id': 'c3c7'})
        # 8: connector on Ask for approval, other connector untouched
        self.assertEqual(fake.connectors['117'], {'is_ai_triage_enabled': True,
                                                  'actions_ai_triage_status': {'disable user': True}})
        mine = fake.connectors['301']
        self.assertTrue(mine['is_ai_triage_enabled'])
        self.assertEqual(mine['default_asset_id'], '41')
        self.assertEqual(sorted(mine['actions_policy']), sorted(steps.SOAR_ACTIONS))
        self.assertTrue(all(p == {'prompt': {'required': True}} for p in mine['actions_policy'].values()))
        self.assertTrue(all(mine['actions_ai_triage_status'][a] for a in steps.SOAR_ACTIONS))
        # secrets: sent where they belong, printed nowhere
        for secret in SECRETS.values():
            self.assertNotIn(secret, output)
        self.assertNotIn(fake.hec, output)
        self.assertIn('...7777', output)
        auth = [c[5].get('Authorization', '') for c in fake.calls if c[1].endswith(':8089')]
        self.assertTrue(all(a.startswith('Basic ') for a in auth))
        soar_auth = [c[5].get('ph-auth-token') for c in fake.calls if 'soar' in c[1]]
        self.assertTrue(all(t == SECRETS['SOAR_AUTH_TOKEN'] for t in soar_auth))

    def test_rerun_is_idempotent_and_merges_an_existing_type(self):
        fake = FakeStack(type_exists=True)
        run_main(fake, *ARGS)
        template_id = steps.load_plan()['template_id']
        self.assertEqual(fake.types['exploited_vulnerability'], ['other-plan-id', template_id])
        before = (json.dumps(fake.connectors, sort_keys=True), fake.triage, dict(fake.types))
        fake.calls[:] = []
        run_main(fake, *ARGS)
        self.assertEqual((json.dumps(fake.connectors, sort_keys=True), fake.triage, dict(fake.types)), before)
        writes = [(c[0], c[2]) for c in fake.writes()]
        self.assertNotIn(('POST', '/rest/app'), writes, 'the same app version is not reinstalled')
        self.assertFalse([w for w in writes if 'ai_triage' in w[1] or 'investigationtypes' in w[1]], writes)

    def test_dry_run_writes_nothing(self):
        fake = FakeStack()
        code, output = run_main(fake, *(ARGS + ('--dry-run',)))
        self.assertEqual(fake.writes(), [])
        self.assertIn('DRY-RUN POST', output)
        for secret in SECRETS.values():
            self.assertNotIn(secret, output)

    def test_live_actions_survive_a_reseed_without_soar(self):
        fake = FakeStack()
        run_main(fake, *ARGS)
        bound = steps.decode_plan(fake.kv[PLAN_KEY])['phases'][1]['tasks'][0]['suggestions']['actions']
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only')
        again = steps.decode_plan(fake.kv[PLAN_KEY])['phases'][1]['tasks'][0]['suggestions']['actions']
        self.assertEqual(again, bound)

    def test_refuses_without_credentials(self):
        code, output = run_main(FakeStack(), *ARGS, env={'SPLUNK_ADMIN_PASSWORD': ''})
        self.assertEqual(code, 2)
        self.assertIn('SPLUNK_ADMIN_PASSWORD', output)
        code, output = run_main(FakeStack(), '--soar-only')
        self.assertEqual(code, 2)

    def test_connector_record_keeps_unknown_keys(self):
        record = steps.connector_record({'is_ai_triage_enabled': False, 'extra': 1,
                                         'actions_policy': {'patch servers': {'prompt': {'required': False, 'x': 2}}}},
                                        35)
        self.assertEqual(record['extra'], 1)
        self.assertEqual(record['actions_policy']['patch servers'], {'prompt': {'required': True, 'x': 2}})
        self.assertEqual(record['default_asset_id'], '35')


if __name__ == '__main__':
    unittest.main()
