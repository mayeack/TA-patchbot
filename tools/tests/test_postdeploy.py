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
import shutil
import stat
import sys
import tempfile
import threading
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


def without_times(obj):
    """A plan with every create_time and update_time dropped: two seeding runs differ only there."""
    if isinstance(obj, dict):
        return dict((k, without_times(v)) for k, v in obj.items() if k not in ('create_time', 'update_time'))
    if isinstance(obj, list):
        return [without_times(v) for v in obj]
    return obj


class FakeStack(object):
    """splunkd (:8089) and SOAR behind one http_request double."""

    def __init__(self, type_exists=False, mc_version=None, proxy=False, old_connector=False):
        self.mc_version = mc_version   # Mission Control version; None: not readable (2.0.17: keep the live format)
        self.proxy = proxy             # serve Mission Control's SOAR pairing proxy (v1/soar/...)
        self.old_connector = old_connector   # SOAR still runs the PatchBot connector 1.0.1: no apply change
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
        self.soar_apps = {}            # name -> app record (PatchBot 301, Perimeter Firewall 302)
        self.soar_assets = {}          # name -> asset record (patchbot 41, perimeter_firewall 42)
        self.asset_configs = {}
        self.id_shift = 0              # a connector install gives every SOAR action a new id (2.0.17: rebind)
        self.plan_read_code = None     # answer the live plan read with this status instead (2.0.17)
        # 2.0.19: the server inventory, ES's Critical Priority Destination factor, asset correlation
        self.asset_input = True        # [identity_manager://patchbot_assets] is registered
        self.asset_priority = 'critical'   # what ES's merged asset list gives web-prod-01; None: not merged yet
        self.factor_disabled = '1'     # ES ships Critical Priority Destination off
        self.correlation = ['default']     # props stanzas carrying ES's dest asset lookup (SA-IdentityManagement)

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
        if path == '/services/apps/local/missioncontrol':
            return (200, entry({'version': self.mc_version})) if self.mc_version else (404, '{}')
        if self.proxy and path.startswith(MC + '/v1/soar/'):
            route = path[len(MC + '/v1/soar/'):]
            if route == 'version':
                return 200, '{"version": "8.8.0.282"}'
            if route == 'app':
                return 200, json.dumps({'data': [{'id': 301, 'name': 'PatchBot'},
                                                 {'id': 302, 'name': 'Perimeter Firewall'}]})
            if route == 'asset':
                return 200, json.dumps({'data': [{'id': 41, 'name': 'patchbot'},
                                                 {'id': 42, 'name': 'perimeter_firewall'}]})
            if route in ('app/301', 'app/302'):   # ES 8.8: names only, never the app_action ids
                names = steps.SOAR_ACTIONS if route == 'app/301' else steps.FIREWALL_ACTIONS
                if self.old_connector:
                    names = [a for a in names if a != 'apply change']
                return 200, json.dumps({'_pretty_actions': [{'name': a, 'description': '', 'display_name': a}
                                                            for a in names]})
            return 404, '{}'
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
                if self.plan_read_code:
                    return self.plan_read_code, '<html>Bad Gateway</html>'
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
        if path == '/servicesNS/nobody/TA-patchbot/data/inputs/identity_manager/patchbot_assets':
            return (200, entry({'url': 'lookup://patchbot_assets', 'target': 'asset', 'disabled': False})
                    ) if self.asset_input else (404, '{}')
        if path == '/services/search/jobs/export' and method == 'GET':
            if self.asset_priority is None:
                return 200, json.dumps({'preview': False, 'lastrow': True}) + '\n'
            return 200, json.dumps({'preview': False, 'offset': 0, 'result': {
                'nt_host': 'web-prod-01', 'priority': self.asset_priority, 'owner': 'web-platform',
                'bunit': 'pseudoco-commerce', 'category': ['web', 'production', 'internet_facing']}}) + '\n'
        if path == '/servicesNS/nobody/SA-ThreatIntelligence/alerts/risk_factors/Critical Priority Destination':
            if method == 'POST':
                self.factor_disabled = form.get('disabled', self.factor_disabled)
                return 200, '{}'
            return 200, entry({'disabled': self.factor_disabled, 'condition_type': 'basic', 'operation_group': 'mult',
                               'value': '1.5', 'conditions': json.dumps([{
                                   'comparator': 'equal', 'field': 'dest_priority', 'value': 'critical',
                                   'value_type': 'value'}])})
        if path == '/servicesNS/nobody/SA-IdentityManagement/data/props/lookups' and method == 'GET':
            return 200, json.dumps({'entry': [{
                'name': '{} : LOOKUP-zu-asset_lookup_by_str-dest'.format(stanza),
                'acl': {'app': 'SA-IdentityManagement'}, 'content': {'stanza': stanza, 'disabled': False}}
                for stanza in self.correlation]})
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
            return 200, json.dumps({'data': list(self.soar_apps.values())})
        if path == '/rest/app' and method == 'POST':
            import base64
            import tarfile
            tgz = base64.b64decode(json.loads(text)['app'])
            with tarfile.open(fileobj=io.BytesIO(tgz), mode='r:gz') as tar:
                top = tar.getnames()[0]
            spec = steps.FIREWALL_SPEC if top == 'perimeter_firewall' else steps.PATCHBOT_SPEC
            app_id = 302 if spec is steps.FIREWALL_SPEC else 301
            self.soar_apps[spec['name']] = {'id': app_id, 'name': spec['name'],
                                            'app_version': steps.soar_app_version(spec)}
            return 200, json.dumps({'success': True, 'id': app_id})
        if path == '/rest/asset' and method == 'GET':
            return 200, json.dumps({'data': list(self.soar_assets.values())})
        if path.startswith('/rest/asset') and method == 'POST':
            body = json.loads(text)
            asset_id = 42 if body['name'] == steps.FIREWALL_ASSET_NAME else 41
            self.soar_assets[body['name']] = {'id': asset_id, 'name': body['name'], 'app': body['app']}
            self.asset_configs[body['name']] = body['configuration']
            return 200, json.dumps({'success': True, 'id': asset_id})
        if path == '/rest/app_action':
            if str(query.get('_filter_app')) == '302':
                rows = ((2801, 'test connectivity', 'test'), (2802, 'block ip', 'contain'),
                        (2803, 'unblock ip', 'correct'))
            else:
                rows = ((2793, 'test connectivity', 'test'), (2794, 'patch servers', 'correct'),
                        (2795, 'get change status', 'investigate'), (2796, 'scan toolchain', 'investigate'),
                        (2797, 'apply change', 'correct'))
                if self.old_connector:
                    rows = rows[:4]
            return 200, json.dumps({'data': [{'id': i + self.id_shift, 'action': a, 'type': t} for i, a, t in rows]})
        return 404, '{}'

    def writes(self):
        return [c for c in self.calls if c[0] in ('POST', 'PUT', 'DELETE')]


BACKUPS = None   # a scratch folder per test run for step 5's plan backups (setUpModule)


def setUpModule():
    global BACKUPS
    BACKUPS = tempfile.mkdtemp(prefix='patchbot-plan-backups-')


def tearDownModule():
    shutil.rmtree(BACKUPS, ignore_errors=True)


def run_main(fake, *argv, env=None):
    out = io.StringIO()
    environ = dict(SECRETS, **(env or {}))
    if '--plan-backup-dir' not in argv:
        argv = argv + ('--plan-backup-dir', BACKUPS)
    with mock.patch.object(steps, 'http_request', fake), contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(out):
        code = postdeploy.main(list(argv), env=environ)
    return code, out.getvalue()


ARGS = ('--stack', 'https://prd-shw-0ac567cc25243a.splunkcloud.com',
        '--soar-url', 'https://prd-shw-d070e3c77d469c.soar.splunkcloud.com',
        '--patchbot-url', 'https://pseudocoassistant.com')


class PostdeployTests(unittest.TestCase):

    def test_full_run(self):
        fake = FakeStack(mc_version='6.5.1')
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
        self.assertEqual(sorted(fake.soar_apps), ['PatchBot', 'Perimeter Firewall'])
        for asset_name in ('patchbot', 'perimeter_firewall'):
            self.assertEqual(fake.asset_configs[asset_name], {'base_url': 'https://pseudocoassistant.com',
                                                              'access_key': SECRETS['PATCHBOT_ACCESS_KEY'],
                                                              'automation_token': SECRETS['PATCHBOT_AUTOMATION_TOKEN'],
                                                              'verify_ssl': True})
        self.assertEqual(fake.soar_assets['perimeter_firewall']['app'], 302)
        # 5: plan, bound and encoded; soar_binding never written
        plan = steps.decode_plan(fake.kv[PLAN_KEY])
        self.assertNotIn('soar_binding', json.dumps(plan))
        self.assertNotIn('_comment', fake.kv[PLAN_KEY])
        remediate = plan['phases'][1]['tasks'][0]['suggestions']['actions']
        self.assertEqual(len(remediate), 1)
        self.assertEqual({k: remediate[0][k] for k in ('last_job_id', 'name', 'action', 'type', 'app_id', 'asset',
                                                       'parameters')}, {
            'last_job_id': None, 'name': 'Patch servers (PatchBot)', 'action': 'patch servers', 'type': 'correct',
            'app_id': 301, 'asset': 41, 'parameters': [{'reason': 'Exploited Vulnerability Response Plan: Remediate'}]})
        self.assertTrue(remediate[0]['id'] and remediate[0]['create_time'], 'actions carry an id and times too')
        self.assertTrue(all(p['id'] for p in plan['phases']), 'every phase has an id (ES 8.8 needs it)')
        self.assertTrue(all(t['id'] and t['status'] == 'Pending' for _, t in steps.iter_tasks(plan)))
        self.assertIn('format - URL-encoded, actions by name (Mission Control 6.5.1)', output)
        # The approval task (Remediate's third since 2.0.16): get change status reads the approval, then apply
        # change patches under it (2.0.15)
        verify = plan['phases'][1]['tasks'][2]
        self.assertEqual(verify['name'], 'Get the normal change approved')
        self.assertEqual([(a['name'], a['action'], a['type'], a['app_id'], a['asset'], a['parameters'])
                          for a in verify['suggestions']['actions']],
                         [('Get change status (PatchBot)', 'get change status', 'investigate', 301, 41, [{}]),
                          ('Apply change (PatchBot)', 'apply change', 'correct', 301, 41,
                           [{'reason': 'Exploited Vulnerability Response Plan: Remediate'}])])
        self.assertIn('bound 4 task action(s)', output)
        block = plan['phases'][0]['tasks'][1]['suggestions']['actions']
        self.assertEqual([(a['name'], a['action'], a['type'], a['app_id'], a['asset'], a['parameters']) for a in block],
                         [('Block IP (Perimeter Firewall)', 'block ip', 'contain', 302, 42,
                           [{'reason': 'Exploited Vulnerability Response Plan: Contain'}])])
        self.assertEqual(plan['phases'][0]['tasks'][0]['suggestions']['actions'], [], 'the scope task stays a read')
        # The plan text has one home, the seed JSON: what step 5 writes is that text, task for task (no Cisco MCP
        # Scanner refusal and no scan toolchain since 2.0.15).
        seed = steps.load_plan()
        self.assertEqual([(t['name'], t['description']) for _, t in steps.iter_tasks(plan)],
                         [(t['name'], t['description']) for _, t in steps.iter_tasks(seed)])
        review = plan['phases'][1]['tasks'][1]
        self.assertEqual(review['name'], 'Review denied and refused calls')
        # 2.0.17 (GT-07): the guide's authority framing
        self.assertTrue(review['description'].endswith("asked for a change outside their role's authority."),
                        review['description'])
        self.assertNotRegex(json.dumps(plan), r'(?i)toolchain|HTTP 409')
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
        # 2.0.17: only the plan's actions are turned on for the agent; scan toolchain and test connectivity are not
        self.assertEqual(mine['actions_ai_triage_status'],
                         {'patch servers': True, 'get change status': True, 'apply change': True})
        # apply change asks for approval like the others: it patches production (2.0.15)
        self.assertIn('apply change', steps.SOAR_ACTIONS)
        self.assertEqual(mine['actions_policy']['apply change'], {'prompt': {'required': True}})
        self.assertIn('5 of 5 action(s) on "Ask for approval"', output)
        firewall = fake.connectors['302']
        self.assertEqual((firewall['is_ai_triage_enabled'], firewall['default_asset_id']), (True, '42'))
        self.assertEqual(sorted(firewall['actions_policy']), sorted(steps.FIREWALL_ACTIONS))
        self.assertTrue(all(p == {'prompt': {'required': True}} for p in firewall['actions_policy'].values()))
        self.assertEqual(firewall['actions_ai_triage_status'], {'block ip': True})
        # 9: verify reads the four plan actions and both connectors
        for name in ('block ip', 'patch servers', 'get change status', 'apply change'):
            self.assertIn('[  OK] 9. verify plan action {} - bound by name'.format(name), output)
        self.assertIn('[  OK] 9. verify connector approval Perimeter Firewall - 3 of 3 action(s)', output)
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
        fake = FakeStack(type_exists=True, mc_version='6.8.0')
        run_main(fake, *ARGS)
        template_id = steps.load_plan()['template_id']
        self.assertEqual(fake.types['exploited_vulnerability'], ['other-plan-id', template_id])
        before = (json.dumps(fake.connectors, sort_keys=True), fake.triage, dict(fake.types))
        fake.calls[:] = []
        run_main(fake, *ARGS)
        self.assertEqual((json.dumps(fake.connectors, sort_keys=True), fake.triage, dict(fake.types)), before)
        writes = [(c[0], c[2]) for c in fake.writes()]
        self.assertNotIn(('POST', '/rest/app'), writes, 'the same app version is not reinstalled')
        self.assertFalse([w for w in writes if 'mc_response_templates' in w[1]], 'the live plan is not reseeded')
        self.assertFalse([w for w in writes if 'ai_triage' in w[1] or 'investigationtypes' in w[1]], writes)

    def test_dry_run_writes_nothing(self):
        fake = FakeStack()
        code, output = run_main(fake, *(ARGS + ('--dry-run',)))
        self.assertEqual(fake.writes(), [])
        self.assertIn('DRY-RUN POST', output)
        for secret in SECRETS.values():
            self.assertNotIn(secret, output)

    def test_live_actions_survive_a_reseed_without_soar(self):
        fake = FakeStack(mc_version='6.5.1')
        run_main(fake, *ARGS)
        bound = steps.decode_plan(fake.kv[PLAN_KEY])['phases'][1]['tasks'][0]['suggestions']['actions']
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--reseed-plan')
        self.assertIn('reseeded (template_id', output)
        again = steps.decode_plan(fake.kv[PLAN_KEY])['phases'][1]['tasks'][0]['suggestions']['actions']
        self.assertEqual(again, bound)

    def test_es88_plan_is_plain_with_ids_and_actions_by_soar_id(self):
        """ES 8.8 (Mission Control 6.8), as the ES UI writes a plan (prd-shw-0ac567cc25243a, 2026-11-20):
        plain text, phase and task ids, task working fields, and actions bound by SOAR app_action id."""
        fake = FakeStack(mc_version='6.8.0')
        code, output = run_main(fake, *ARGS)
        self.assertIn('format - plain text, actions by SOAR id (Mission Control 6.8.0)', output)
        plan = fake.kv[PLAN_KEY]
        self.assertNotIn('%20', json.dumps(plan))
        self.assertEqual(plan['phases'][0]['tasks'][0]['name'], 'Confirm the exploitation and its scope')
        for phase in plan['phases']:
            self.assertTrue(phase['id'] and phase['create_time'])
            for task in phase['tasks']:
                self.assertTrue(task['id'] and task['tag'])
                self.assertEqual((task['status'], task['notes'], task['files'], task['ai_executed']),
                                 ('Pending', [], [], False))
                self.assertEqual(set(task['suggestions']), {'actions', 'searches', 'playbooks'})
        remediate = plan['phases'][1]['tasks'][0]['suggestions']['actions'][0]
        self.assertEqual({k: remediate[k] for k in ('action', 'type', 'name', 'app_id', 'asset', 'last_job_id')},
                         {'action': '2794', 'type': 'patch servers', 'name': 'patch servers - PatchBot',
                          'app_id': 301, 'asset': 41, 'last_job_id': 0})
        verify = plan['phases'][1]['tasks'][2]['suggestions']['actions']
        self.assertEqual([(a['action'], a['type'], a['name'], a['app_id'], a['asset'], a['last_job_id']) for a in verify],
                         [('2795', 'get change status', 'get change status - PatchBot', 301, 41, 0),
                          ('2797', 'apply change', 'apply change - PatchBot', 301, 41, 0)])
        self.assertEqual(verify[1]['parameters'], [{'reason': 'Exploited Vulnerability Response Plan: Remediate'}])
        self.assertEqual(len(set(a['id'] for a in verify)), 2, 'each action has its own stable id')
        ids = [p['id'] for p in plan['phases']] + [t['id'] for _, t in steps.iter_tasks(plan)]
        run_main(fake, *(ARGS + ('--reseed-plan',)))
        again = fake.kv[PLAN_KEY]
        self.assertEqual([p['id'] for p in again['phases']] + [t['id'] for _, t in steps.iter_tasks(again)], ids,
                         'a re-run keeps every id')

    def test_es88_through_the_pairing_proxy_needs_action_ids(self):
        """The ES pairing proxy lists PatchBot's action names but never their app_action ids, so an ES 8.8
        plan cannot be bound through it alone: the binding is reported, not written in a broken shape."""
        fake, no_soar = FakeStack(mc_version='6.8.0', proxy=True), {'SOAR_AUTH_TOKEN': ''}
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', env=no_soar)
        self.assertIn('SOAR    : via the ES pairing proxy', output)
        self.assertIn('no SOAR action id', output)
        self.assertEqual(fake.kv[PLAN_KEY]['phases'][1]['tasks'][0]['suggestions']['actions'], [])
        # Without apply change's id the approval task keeps get change status only, and the gap is reported.
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--reseed-plan', '--soar-action-ids',
                                'patch servers=2794, get change status=2795, block ip=2802', env=no_soar)
        self.assertEqual(output.count('no SOAR action id'), 2, 'the row, and again in the summary')
        self.assertIn('-> apply change - no SOAR action id', output)
        self.assertIn('--soar-action-ids "apply change=<id>"', output)
        self.assertEqual([a['type'] for a in fake.kv[PLAN_KEY]['phases'][1]['tasks'][2]['suggestions']['actions']],
                         ['get change status'])
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--reseed-plan', '--soar-action-ids',
                                'patch servers=2794, get change status=2795, block ip=2802, apply change=2797',
                                env=no_soar)
        self.assertNotIn('no SOAR action id', output)
        verify = fake.kv[PLAN_KEY]['phases'][1]['tasks'][2]['suggestions']['actions']
        self.assertEqual([(a['action'], a['type'], a['name']) for a in verify],
                         [('2795', 'get change status', 'get change status - PatchBot'),
                          ('2797', 'apply change', 'apply change - PatchBot')])
        remediate = fake.kv[PLAN_KEY]['phases'][1]['tasks'][0]['suggestions']['actions'][0]
        self.assertEqual((remediate['action'], remediate['type'], remediate['app_id'], remediate['asset']),
                         ('2794', 'patch servers', 301, 41))
        block = fake.kv[PLAN_KEY]['phases'][0]['tasks'][1]['suggestions']['actions'][0]
        self.assertEqual((block['action'], block['type'], block['name'], block['app_id'], block['asset']),
                         ('2802', 'block ip', 'block ip - Perimeter Firewall', 302, 42))
        # 2.0.17 (SO-05): a reseed that cannot resolve apply change keeps the live apply change binding instead of
        # dropping it, so an approved normal change can still be applied from the plan.
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--reseed-plan', '--soar-action-ids',
                                'patch servers=2794, get change status=2795, block ip=2802', env=no_soar)
        self.assertIn('-> apply change - no SOAR action id', output)
        verify = fake.kv[PLAN_KEY]['phases'][1]['tasks'][2]['suggestions']['actions']
        self.assertEqual([(a['action'], a['type']) for a in verify],
                         [('2795', 'get change status'), ('2797', 'apply change')])

    def test_a_stack_on_the_1_0_1_connector_cannot_bind_apply_change(self):
        """A stack set up before 2.0.15 runs the PatchBot connector 1.0.1, which has no apply change. Reseeding
        the plan there says so and leaves the approval task with get change status only; after the connector
        upgrade (1.1.0) the same run binds both."""
        fake, no_soar = FakeStack(mc_version='6.8.0', proxy=True, old_connector=True), {'SOAR_AUTH_TOKEN': ''}
        ids = 'patch servers=2794, get change status=2795, block ip=2802, apply change=2797'
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--soar-action-ids', ids, env=no_soar)
        self.assertEqual(code, 1, output)
        self.assertIn('"Get the normal change approved" -> apply change - action not offered by the PatchBot app',
                      output)
        verify = fake.kv[PLAN_KEY]['phases'][1]['tasks'][2]
        self.assertEqual([a['type'] for a in verify['suggestions']['actions']], ['get change status'])
        self.assertIn('apply change', verify['description'], 'the plan text is 2.0.15 either way')
        fake.old_connector = False
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--reseed-plan', '--soar-action-ids', ids,
                                env=no_soar)
        self.assertNotIn('not offered', output)
        self.assertEqual([a['type'] for a in fake.kv[PLAN_KEY]['phases'][1]['tasks'][2]['suggestions']['actions']],
                         ['get change status', 'apply change'])

    def test_a_1_0_1_connector_is_upgraded_over_soar_rest(self):
        """With a SOAR credential step 4 installs the committed package (1.1.0 and later) over an older app, so
        apply change is there before step 5 binds it and step 8 puts it on "Ask for approval"."""
        fake = FakeStack(mc_version='6.8.0')
        fake.soar_apps['PatchBot'] = {'id': 301, 'name': 'PatchBot', 'app_version': '1.0.1'}
        code, output = run_main(fake, *ARGS)
        wanted = steps.soar_app_version()
        self.assertIn('4. SOAR app PatchBot - installed v{} (id 301)'.format(wanted), output)
        self.assertIn(('POST', '/rest/app'), [(c[0], c[2]) for c in fake.writes()])
        self.assertEqual(fake.soar_apps['PatchBot']['app_version'], wanted)
        self.assertEqual([a['type'] for a in fake.kv[PLAN_KEY]['phases'][1]['tasks'][2]['suggestions']['actions']],
                         ['get change status', 'apply change'])

    def test_es86_plan_is_plain_text_with_actions_by_name(self):
        """ES 8.6.1 (Mission Control 6.6.1, stg-shw-624c43e19acd01, 2026-11-23) shows URL-encoded plan text
        undecoded (%3A, %2C, %3B, %3D, every %20), so from Mission Control 6.6 the plan is plain text.
        Actions stay bound by name, as before 6.8. The plan is the legacy plan decoded: what the capture's
        plan_plain.py made of the 2.0.3 plan by hand on that stack."""
        es86, legacy = FakeStack(mc_version='6.6.1'), FakeStack(mc_version='6.5.1')
        code, output = run_main(es86, *ARGS)
        self.assertIn('format - plain text, actions by name (Mission Control 6.6.1)', output)
        code, legacy_output = run_main(legacy, *ARGS)
        self.assertIn('format - URL-encoded, actions by name (Mission Control 6.5.1)', legacy_output)
        plan = es86.kv[PLAN_KEY]
        self.assertNotRegex(json.dumps(plan), r'%[0-9A-Fa-f]{2}', 'no string is URL-encoded')
        self.assertEqual(plan['phases'][0]['tasks'][0]['name'], 'Confirm the exploitation and its scope')
        remediate = plan['phases'][1]['tasks'][0]['suggestions']['actions'][0]
        self.assertEqual({k: remediate[k] for k in ('action', 'type', 'name', 'app_id', 'asset', 'last_job_id')},
                         {'action': 'patch servers', 'type': 'correct', 'name': 'Patch servers (PatchBot)',
                          'app_id': 301, 'asset': 41, 'last_job_id': None})
        self.assertEqual([a['action'] for a in plan['phases'][1]['tasks'][2]['suggestions']['actions']],
                         ['get change status', 'apply change'])
        self.assertTrue(all(p['id'] for p in plan['phases']) and all(t['id'] for _, t in steps.iter_tasks(plan)))
        self.assertEqual(without_times(plan), without_times(steps.decode_plan(legacy.kv[PLAN_KEY])))

    def test_an_encoded_live_plan_is_decoded_when_reseeded_in_plain_text(self):
        """TA 2.0.3 seeded Mission Control 6.6 with the URL-encoded plan. Reseeding that stack in plain text
        decodes the live plan first, so the actions and playbooks on it still match their tasks and are
        written in plain text, never with their %20s."""
        fake = FakeStack(mc_version='6.5.1')              # what 2.0.3 wrote on 6.6: the legacy plan
        run_main(fake, *ARGS)
        live = fake.kv[PLAN_KEY]
        live['phases'][0]['tasks'][1]['suggestions']['playbooks'] = [steps.encode_plan(
            {'name': 'Block the source address', 'playbook': 'local/block source ip', 'scm': 'local'})]
        bound = steps.decode_plan(live)['phases'][1]['tasks'][0]['suggestions']['actions']
        fake.mc_version = '6.6.1'
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--reseed-plan')
        self.assertIn('format - plain text, actions by name (Mission Control 6.6.1)', output)
        plan = fake.kv[PLAN_KEY]
        self.assertNotRegex(json.dumps(plan), r'%[0-9A-Fa-f]{2}')
        self.assertEqual(plan['phases'][1]['tasks'][0]['suggestions']['actions'], bound)
        self.assertEqual(plan['phases'][0]['tasks'][1]['suggestions']['playbooks'][0]['playbook'],
                         'local/block source ip')

    def test_plan_format_and_action_id_parsing(self):
        self.assertEqual(steps.plan_format((6, 8, 0)), steps.PLAN_ES88)
        self.assertEqual(steps.plan_format((7, 0)), steps.PLAN_ES88)
        self.assertEqual(steps.plan_format((6, 7, 2)), steps.PLAN_ES86)
        self.assertEqual(steps.plan_format((6, 6, 1)), steps.PLAN_ES86)
        self.assertEqual(steps.plan_format((6, 6)), steps.PLAN_ES86)
        self.assertEqual(steps.plan_format((6, 5, 1)), steps.PLAN_LEGACY)
        self.assertEqual(steps.plan_format(None), steps.PLAN_LEGACY)
        self.assertFalse(steps.names_encoded(steps.load_plan()))
        self.assertTrue(steps.names_encoded(steps.encode_plan(steps.load_plan())))
        self.assertEqual(steps.parse_action_ids('patch servers=2794,get change status = 2795,bad,x=y'),
                         {'patch servers': '2794', 'get change status': '2795'})
        self.assertEqual(steps.parse_action_ids('apply change=2797, block ip=2802'),
                         {'apply change': '2797', 'block ip': '2802'})

    def test_a_live_plan_is_backed_up_and_never_reseeded_by_accident(self):
        """2.0.17 (SO-01): a stack that already has the plan keeps it. Step 5 saves the live record to a 0600
        backup file and writes nothing, unless --reseed-plan is passed; a fresh stack still gets the plan."""
        fake = FakeStack(mc_version='6.8.0')
        code, output = run_main(fake, *ARGS)
        self.assertIn('5. response plan "Exploited Vulnerability Response Plan" - created (template_id', output)
        live = fake.kv[PLAN_KEY]
        live['phases'][1]['tasks'][1]['description'] = 'Edited by hand on the stack.'
        live['used'] = True
        snapshot = json.dumps(live, sort_keys=True)
        backups = tempfile.mkdtemp(dir=BACKUPS)
        fake.calls[:] = []
        code, output = run_main(fake, *(ARGS + ('--plan-backup-dir', backups)))
        self.assertFalse([c for c in fake.writes() if 'mc_response_templates' in c[2]], 'nothing written')
        self.assertEqual(json.dumps(fake.kv[PLAN_KEY], sort_keys=True), snapshot)
        template_id = steps.load_plan()['template_id']
        self.assertIn('[SKIP] 5. response plan "Exploited Vulnerability Response Plan" - a live plan exists '
                      '(template_id {}): not reseeded, nothing written; backed up to {}'.format(template_id, backups),
                      output)
        self.assertIn('Pass --reseed-plan to replace it with the seed, or run --rebind', output)
        (name,) = os.listdir(backups)
        path = os.path.join(backups, name)
        self.assertRegex(name, r'^plan-backup-patchbot_exploited_vulnerability-\d{8}T\d{6}Z(-\d+)?\.json$')
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with io.open(path, encoding='utf-8') as handle:
            self.assertEqual(json.dumps(json.load(handle), sort_keys=True), snapshot)
        self.assertEqual(fake.types['exploited_vulnerability'], [template_id], 'the type still carries the plan')
        # a dry run backs nothing up and writes nothing
        fake.calls[:] = []
        run_main(fake, *(ARGS + ('--plan-backup-dir', backups, '--reseed-plan', '--dry-run')))
        self.assertEqual((fake.writes(), len(os.listdir(backups))), ([], 1))
        # --reseed-plan: backed up again, then replaced with the seed
        code, output = run_main(fake, *(ARGS + ('--plan-backup-dir', backups, '--reseed-plan')))
        self.assertEqual(len(os.listdir(backups)), 2)
        self.assertIn('response plan "Exploited Vulnerability Response Plan" - reseeded (template_id', output)
        self.assertEqual(fake.kv[PLAN_KEY]['phases'][1]['tasks'][1]['description'],
                         steps.load_plan()['phases'][1]['tasks'][1]['description'])

    def test_an_unknown_mission_control_version_keeps_the_live_format(self):
        """2.0.17 (SO-04): when Mission Control's version cannot be read, a reseed keeps the format the live plan
        was written in, instead of assuming the URL-encoded one; with no live plan the step fails, writing
        nothing."""
        es88 = FakeStack(mc_version='6.8.0')
        run_main(es88, *ARGS)
        es88.mc_version = None
        code, output = run_main(es88, *(ARGS + ('--reseed-plan',)))
        self.assertIn('format - plain text, actions by SOAR id (Mission Control version unknown: kept from the live '
                      'plan)', output)
        self.assertNotIn('%20', json.dumps(es88.kv[PLAN_KEY]))
        self.assertEqual(es88.kv[PLAN_KEY]['phases'][1]['tasks'][0]['suggestions']['actions'][0]['action'], '2794')
        legacy = FakeStack(mc_version='6.5.1')
        run_main(legacy, *ARGS)
        legacy.mc_version = None
        code, output = run_main(legacy, *(ARGS + ('--reseed-plan',)))
        self.assertIn('format - URL-encoded, actions by name (Mission Control version unknown: kept from the live '
                      'plan)', output)
        fresh = FakeStack()
        code, output = run_main(fresh, *ARGS)
        self.assertEqual(code, 1)
        self.assertIn('FAIL: 5. response plan format - Mission Control version unknown and no live plan to take the '
                      'format from: nothing written', output)
        self.assertNotIn(PLAN_KEY, fresh.kv)
        self.assertEqual(fresh.types, {}, 'no type without a plan')
        self.assertEqual(steps.live_format(steps.encode_plan(steps.load_plan())), steps.PLAN_LEGACY)
        self.assertIsNone(steps.live_format(steps.load_plan()), 'a plain plan with no action: unknown')

    def test_a_failed_live_plan_read_writes_nothing(self):
        """2.0.17 (SO-04): only a 404 means "no plan". A Show stack answering 502 for a few minutes after setup no
        longer looks like an empty stack."""
        fake = FakeStack(mc_version='6.8.0')
        run_main(fake, *ARGS)
        before = json.dumps(fake.kv, sort_keys=True)
        fake.plan_read_code = 502
        fake.calls[:] = []
        code, output = run_main(fake, *(ARGS + ('--reseed-plan',)))
        self.assertEqual(code, 1)
        self.assertIn('could not read the live plan (HTTP 502): nothing written', output)
        self.assertFalse([c for c in fake.writes() if 'mc_response_templates' in c[2]])
        self.assertEqual(json.dumps(fake.kv, sort_keys=True), before)

    def test_rebind_rewrites_only_the_action_ids_and_verify_catches_stale_ones(self):
        """2.0.17 (SO-03): a connector install gives every SOAR action a new id, and an ES 8.8 plan runs its
        actions by id. verify fails on the stale ids; --rebind rewrites those ids and nothing else in the plan,
        and a second --rebind writes nothing."""
        fake = FakeStack(mc_version='6.8.0')
        run_main(fake, *ARGS)
        live = fake.kv[PLAN_KEY]
        live['description'] = 'Edited by hand on the stack.'
        live['used'] = True
        before = json.loads(json.dumps(live))
        fake.id_shift = 10                     # 2794 -> 2804, 2802 -> 2812, ...
        code, output = run_main(fake, *ARGS)
        self.assertEqual(code, 1)
        for name, old, new in (('block ip', 2802, 2812), ('patch servers', 2794, 2804),
                               ('get change status', 2795, 2805), ('apply change', 2797, 2807)):
            self.assertIn('[FAIL] 9. verify plan action {} - bound to action id {}, SOAR has {} now (a connector '
                          'install changes every id): run rebind'.format(name, old, new), output)
        fake.calls[:] = []
        code, output = run_main(fake, '--stack', ARGS[1], '--soar-url', ARGS[3], '--rebind')
        self.assertEqual(code, 0, output)
        writes = [(c[0], c[2]) for c in fake.writes()]
        self.assertEqual(writes, [('POST', MC + '/storage/collections/data/mc_response_templates/' + PLAN_KEY)],
                         'one write: the plan, and no other step runs')
        self.assertIn('-> patch servers - action id 2794 -> 2804', output)
        self.assertIn('5. rebind plan action ids - rewrote 4 action id(s), 0 already current; nothing else in the '
                      'plan changed', output)
        after = json.loads(json.dumps(fake.kv[PLAN_KEY]))
        for _, _, action in steps.plan_actions(after):
            action['action'] = str(int(action['action']) - 10)
        self.assertEqual(after, before, 'only the action ids changed')
        for name in ('block ip', 'patch servers', 'get change status', 'apply change'):
            self.assertRegex(output, r'\[  OK\] 9\. verify plan action {} - action id \d+ of'.format(name))
        fake.calls[:] = []
        code, output = run_main(fake, '--stack', ARGS[1], '--soar-url', ARGS[3], '--rebind')
        self.assertEqual(fake.writes(), [])
        self.assertIn('4 action(s) already bound to the ids SOAR has now; nothing written', output)
        # SOAR's id wins over a flag that disagrees (SO-08), and the row says so
        code, output = run_main(fake, '--stack', ARGS[1], '--soar-url', ARGS[3], '--rebind',
                                '--soar-action-ids', 'patch servers=2794')
        self.assertIn('[FAIL] 5. rebind patch servers ids - SOAR has action id 2804, --soar-action-ids says 2794',
                      output)
        self.assertEqual(fake.kv[PLAN_KEY]['phases'][1]['tasks'][0]['suggestions']['actions'][0]['action'], '2804')

    def test_rebind_needs_soar_ids_and_skips_a_plan_bound_by_name(self):
        es86 = FakeStack(mc_version='6.6.1')
        run_main(es86, *ARGS)
        es86.calls[:] = []
        code, output = run_main(es86, '--stack', ARGS[1], '--soar-url', ARGS[3], '--rebind')
        self.assertIn('binds no action by SOAR id (before ES 8.8 actions are bound by name): nothing to rebind',
                      output)
        self.assertEqual(es86.writes(), [])
        es88 = FakeStack(mc_version='6.8.0')
        run_main(es88, *ARGS)
        es88.calls[:] = []
        code, output = run_main(es88, '--stack', ARGS[1], '--rebind')       # no --soar-url, no proxy
        self.assertEqual(code, 1)
        self.assertIn("SOAR's apps were not read, so there is nothing to rebind to", output)
        self.assertEqual(es88.writes(), [])
        code, output = run_main(es88, '--soar-only', '--soar-url', ARGS[3], '--rebind')
        self.assertEqual(code, 2)

    def test_verify_checks_both_connectors_and_says_not_checked_without_soar(self):
        """2.0.17 (SO-03): verify reads both connectors, and what it cannot read is "not checked", never a pass:
        through the ES pairing proxy SOAR's action ids are unknown, and with no SOAR nothing of SOAR is."""
        fake = FakeStack(mc_version='6.8.0')
        run_main(fake, *ARGS)
        splunkd = steps.Splunkd('https://prd-shw-0ac567cc25243a.splunkcloud.com:8089', username='admin',
                                password=SECRETS['SPLUNK_ADMIN_PASSWORD'])
        soar = steps.SoarDirect(ARGS[3], token=SECRETS['SOAR_AUTH_TOKEN'])
        with mock.patch.object(steps, 'http_request', fake):
            apps = dict((spec['name'], (soar.find_one('app', spec['name']), soar.find_one('asset', spec['asset']),
                                        soar.app_actions(soar.find_one('app', spec['name'])['id'])))
                        for spec in steps.SOAR_APPS)
            rep = steps.Reporter()
            steps.step_verify(splunkd, rep, apps=apps, soar_seen=True)
            self.assertEqual((rep.failures(), rep.not_checked()), (0, 0), rep.rows)
            # the Perimeter Firewall asset gone, and apply change switched off for the agent
            del fake.soar_assets['perimeter_firewall']
            fake.connectors['301']['actions_ai_triage_status']['apply change'] = False
            apps['Perimeter Firewall'] = (apps['Perimeter Firewall'][0], None, apps['Perimeter Firewall'][2])
            rep = steps.Reporter()
            steps.step_verify(splunkd, rep, apps=apps, soar_seen=True)
            failed = dict((step, detail) for status, step, detail in rep.rows if status == 'FAIL')
            self.assertEqual(sorted(failed), ['9. verify connector Perimeter Firewall asset',
                                              '9. verify connector approval PatchBot'])
            self.assertIn('off for the agent: apply change', failed['9. verify connector approval PatchBot'])
            # no SOAR at all: every SOAR row is "not checked", none passes
            rep = steps.Reporter()
            steps.step_verify(splunkd, rep, apps={}, soar_seen=False)
            self.assertEqual(rep.not_checked(), 6, rep.rows)
            self.assertFalse([r for r in rep.rows if r[0] == 'OK' and ('plan action' in r[1] or 'connector' in r[1])])
        # through the pairing proxy (no SOAR credential): the four action ids are not checked, and the summary
        # says so instead of reading as a clean pass
        proxy = FakeStack(mc_version='6.8.0', proxy=True)
        run_main(proxy, *ARGS)
        code, output = run_main(proxy, '--stack', ARGS[1], '--es-only', env={'SOAR_AUTH_TOKEN': ''})
        self.assertEqual(output.count("[SKIP] 9. verify plan action"), 4)
        self.assertIn("not checked: bound to action id 2794 on \"Patch every affected server through PatchBot\"; "
                      "SOAR's action ids were not read", output)
        self.assertIn('4 NOT CHECKED (listed below): not a pass', output)

    def test_step_8_turns_on_only_the_plan_actions_and_keeps_a_hand_set_off(self):
        """2.0.17 (SO-14): the agent gets the four plan actions, and an action switched off by hand stays off.
        Every action still asks for approval."""
        fake = FakeStack(mc_version='6.8.0')
        fake.connectors['301'] = {'is_ai_triage_enabled': True, 'actions_ai_triage_status': {
            'apply change': False, 'scan toolchain': False, 'test connectivity': True}}
        code, output = run_main(fake, *ARGS)
        mine = fake.connectors['301']
        self.assertEqual(mine['actions_ai_triage_status'], {'apply change': False, 'scan toolchain': False,
                                                            'test connectivity': True, 'patch servers': True,
                                                            'get change status': True})
        self.assertEqual(mine['actions_policy'], dict((a, {'prompt': {'required': True}}) for a in steps.SOAR_ACTIONS))
        self.assertIn('on for the agent: patch servers, get change status; left off by hand: apply change', output)
        self.assertIn('[FAIL] 9. verify connector approval PatchBot - 5 of 5 action(s) on "Ask for approval", enabled '
                      'True; off for the agent: apply change', output)
        self.assertEqual(fake.connectors['302']['actions_ai_triage_status'], {'block ip': True})
        self.assertEqual(steps.connector_record({}, 1, steps.FIREWALL_ACTIONS)['actions_ai_triage_status'],
                         {'block ip': True})

    def test_soar_ids_win_over_soar_action_ids(self):
        """2.0.17 (SO-08): with a SOAR credential the ids SOAR returns are bound; a --soar-action-ids value that
        differs fails its row and is not written."""
        fake = FakeStack(mc_version='6.8.0')
        code, output = run_main(fake, *(ARGS + ('--soar-action-ids', 'patch servers=2782,apply change=2797')))
        self.assertEqual(code, 1)
        self.assertIn('-> patch servers - SOAR has action id 2794 for patch servers, --soar-action-ids says 2782: '
                      "bound to SOAR's id", output)
        self.assertNotIn('says 2797', output, 'an agreeing flag is fine')
        self.assertEqual(fake.kv[PLAN_KEY]['phases'][1]['tasks'][0]['suggestions']['actions'][0]['action'], '2794')

    def test_redirects_are_refused(self):
        """2.0.17 (SO-17): postdeploy never follows a redirect, which would send its Authorization or
        ph-auth-token header on to the new location."""
        import http.server
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                if self.path.startswith('/start'):
                    self.send_response(302)
                    self.send_header('Location', 'http://127.0.0.1:{}/landing?token=abc'.format(
                        self.server.server_port))
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{}')

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        no_proxy = dict((k, v) for k, v in os.environ.items() if 'proxy' not in k.lower())
        try:
            with mock.patch.dict(os.environ, no_proxy, clear=True):
                code, text = steps.http_request(steps.ssl_context(True), 'http://127.0.0.1:{}/start'.format(
                    server.server_port), headers={'Authorization': 'Basic c2VjcmV0'})
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(code, 302)
        self.assertIn('redirect refused (HTTP 302) to http://127.0.0.1:', text)
        self.assertNotIn('token=abc', text)
        self.assertEqual(hits, ['/start'], 'the redirect target is never requested')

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


    def test_the_firewall_asset_takes_its_own_token_when_the_box_has_one(self):
        fake = FakeStack(mc_version='6.5.1')
        code, output = run_main(fake, *ARGS, env={'PERIMETER_AUTOMATION_TOKEN': 'perimeter-0005'})
        self.assertEqual(fake.asset_configs['perimeter_firewall']['automation_token'], 'perimeter-0005')
        self.assertEqual(fake.asset_configs['patchbot']['automation_token'], SECRETS['PATCHBOT_AUTOMATION_TOKEN'])
        self.assertNotIn('perimeter-0005', output)
        self.assertIn('...0005', output)
        # unset or empty: the firewall asset falls back to the PatchBot token, which the box then accepts
        for env in ({}, {'PERIMETER_AUTOMATION_TOKEN': ''}):
            self.assertEqual(steps.asset_automation_token(dict(SECRETS, **env), steps.FIREWALL_SPEC),
                             SECRETS['PATCHBOT_AUTOMATION_TOKEN'])
        self.assertEqual(steps.asset_automation_token(dict(SECRETS, PERIMETER_AUTOMATION_TOKEN='p'),
                                                      steps.PATCHBOT_SPEC), SECRETS['PATCHBOT_AUTOMATION_TOKEN'])

    def test_out_file_is_owner_only_before_the_token_is_written(self):
        folder = tempfile.mkdtemp(prefix='patchbot-out-')
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        path = os.path.join(folder, 'stack.json')
        with open(path, 'w') as handle:
            handle.write('old')
        os.chmod(path, 0o644)
        modes = []
        real_dump = json.dump

        def dump(data, handle, **kwargs):
            modes.append(stat.S_IMODE(os.fstat(handle.fileno()).st_mode))
            return real_dump(data, handle, **kwargs)

        with mock.patch.object(postdeploy.json, 'dump', dump):
            postdeploy.write_out(path, {'hec_token': 'hec-0006'})
        self.assertEqual(modes, [0o600], 'the token is only written into an owner-only file')
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path) as handle:
            self.assertEqual(json.load(handle), {'hec_token': 'hec-0006'})
        self.assertEqual(os.listdir(folder), ['stack.json'], 'no temporary file is left behind')
        # a failed write leaves the old file and no temporary file
        with mock.patch.object(postdeploy.json, 'dump', side_effect=RuntimeError('disk full')):
            with self.assertRaises(RuntimeError):
                postdeploy.write_out(path, {'hec_token': 'hec-0007'})
        self.assertEqual(os.listdir(folder), ['stack.json'])
        with open(path) as handle:
            self.assertEqual(json.load(handle), {'hec_token': 'hec-0006'})

    def test_a_partial_connector_folder_is_never_built_or_uploaded(self):
        """A copy of the tooling with only the app JSON (a pinned snapshot) must not
        overwrite the committed .tgz with a package that has no main_module."""
        import importlib.util
        module_spec = importlib.util.spec_from_file_location('soar_build_partial',
                                                             os.path.join(TOOLS, 'soar', 'build.py'))
        build = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(build)
        folder = tempfile.mkdtemp(prefix='patchbot-partial-')
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        for spec in steps.SOAR_APPS:
            os.makedirs(os.path.join(folder, spec['key']))
            shutil.copy(os.path.join(spec['src'], spec['key'] + '.json'), os.path.join(folder, spec['key']))
            shutil.copy(spec['tgz'], os.path.join(folder, spec['key'] + '.tgz'))
        # the real source folders build
        self.assertEqual(build.missing_files(steps.PATCHBOT_SPEC['src']), [])
        self.assertEqual(build.missing_files(steps.FIREWALL_SPEC['src']), [])
        # a partial one is refused, and build.py leaves the committed .tgz as it is
        with self.assertRaises(build.IncompleteSource) as caught:
            build.build_tgz(os.path.join(folder, 'patchbot'))
        self.assertIn('patchbot_connector.py', str(caught.exception))
        before = {}
        for spec in steps.SOAR_APPS:
            with open(os.path.join(folder, spec['key'] + '.tgz'), 'rb') as handle:
                before[spec['key']] = handle.read()
        out = io.StringIO()
        with mock.patch.object(build, 'app_paths', lambda name: (os.path.join(folder, name),
                                                                  os.path.join(folder, name + '.tgz'))), \
                contextlib.redirect_stdout(out):
            self.assertEqual(build.main([]), 1)
            self.assertEqual(build.main(['--check']), 1)
        self.assertEqual(out.getvalue().count('not built: '), 4, out.getvalue())
        for key, data in before.items():
            with open(os.path.join(folder, key + '.tgz'), 'rb') as handle:
                self.assertEqual(handle.read(), data, '{}.tgz was overwritten'.format(key))
        # postdeploy: with no .tgz and a partial folder, step 4 fails instead of uploading a broken package
        os.unlink(os.path.join(folder, 'patchbot.tgz'))
        spec = dict(steps.PATCHBOT_SPEC, src=os.path.join(folder, 'patchbot'),
                    tgz=os.path.join(folder, 'patchbot.tgz'))
        soar = mock.Mock(can_write=True, dry_run=False)
        soar.find_one.return_value = None
        rep = steps.Reporter()
        steps.step_soar_app(soar, rep, spec=spec)
        soar.install_app.assert_not_called()
        self.assertEqual(rep.rows[-1][0], 'FAIL')
        self.assertIn('patchbot_connector.py', rep.rows[-1][2])



class ServerInventoryTests(unittest.TestCase):
    """2.0.19: step 10 reads the asset list (registered, merged), step 11 turns on ES's Critical Priority
    Destination risk factor (decision D-03 B), step 12 reads ES's asset correlation for stash."""

    FACTOR = '/servicesNS/nobody/SA-ThreatIntelligence/alerts/risk_factors/Critical Priority Destination'

    def test_full_run_checks_the_inventory_and_turns_on_the_factor(self):
        fake = FakeStack(mc_version='6.8.0')
        code, output = run_main(fake, *ARGS)
        self.assertEqual(output.count('FAIL:'), 1, output)     # only the ess_analyst index row, as before
        self.assertIn('[  OK] 10. asset list registered - lookup://patchbot_assets as asset', output)
        self.assertIn('[  OK] 10. asset list merged - web-prod-01 priority critical, owner web-platform, '
                      'bunit pseudoco-commerce', output)
        self.assertIn('[  OK] 11. risk factor - turned on "Critical Priority Destination" '
                      '(dest_priority equal critical, mult 1.5)', output)
        self.assertIn('[  OK] 12. asset correlation - on for all sourcetypes', output)
        self.assertEqual(fake.factor_disabled, '0')
        posts = [c for c in fake.writes() if c[2] == self.FACTOR]
        self.assertEqual([urllib.parse.parse_qs(c[4]) for c in posts], [{'disabled': ['0']}],
                         'only disabled is sent: the condition and value stay ES\'s')
        searches = [c[3].get('search') for c in fake.calls if c[2] == '/services/search/jobs/export']
        self.assertEqual(searches, ['| inputlookup asset_lookup_by_str where nt_host="web-prod-01" | head 1 '
                                    '| fields nt_host priority owner bunit category'])
        self.assertFalse([c for c in fake.writes() if 'SA-IdentityManagement' in c[2] or 'identity_manager' in c[2]],
                         'steps 10 and 12 write nothing')

    def test_rerun_leaves_the_factor_alone(self):
        fake = FakeStack(mc_version='6.8.0')
        run_main(fake, *ARGS)
        fake.calls[:] = []
        code, output = run_main(fake, *ARGS)
        self.assertIn('[  OK] 11. risk factor - "Critical Priority Destination" already on', output)
        self.assertFalse([c for c in fake.writes() if c[2] == self.FACTOR])

    def test_dry_run_reads_but_does_not_turn_on_the_factor(self):
        fake = FakeStack(mc_version='6.8.0')
        code, output = run_main(fake, *(ARGS + ('--dry-run',)))
        self.assertEqual(fake.writes(), [])
        self.assertEqual(fake.factor_disabled, '1')
        self.assertIn('11. risk factor - dry-run: would turn on "Critical Priority Destination"', output)
        self.assertIn('[  OK] 10. asset list merged - web-prod-01 priority critical', output)

    def test_a_list_not_merged_yet_is_not_checked_not_failed(self):
        fake = FakeStack(mc_version='6.8.0')
        fake.asset_priority = None
        code, output = run_main(fake, *ARGS)
        self.assertEqual(output.count('FAIL:'), 1, output)
        self.assertIn('10. asset list merged - not checked: not merged yet', output)
        self.assertIn('1 NOT CHECKED (listed below): not a pass', output)

    def test_another_list_ranking_above_fails(self):
        fake = FakeStack(mc_version='6.8.0')
        fake.asset_priority = 'medium'
        code, output = run_main(fake, *ARGS)
        self.assertIn('FAIL: 10. asset list merged - web-prod-01 priority medium', output)
        self.assertIn('another asset list ranks above patchbot_assets', output)

    def test_a_missing_input_fails(self):
        fake = FakeStack(mc_version='6.8.0')
        fake.asset_input = False
        code, output = run_main(fake, *ARGS)
        self.assertIn('FAIL: 10. asset list registered - HTTP 404: not found: is TA-patchbot 2.0.19 installed', output)
        self.assertNotIn('10. asset list merged', output)

    def test_correlation_off_for_stash_fails_and_names_the_setting(self):
        fake = FakeStack(mc_version='6.8.0')
        fake.correlation = ['pan:traffic']
        code, output = run_main(fake, *ARGS)
        self.assertIn('FAIL: 12. asset correlation - off for stash; on for pan:traffic', output)
        self.assertIn('Correlation setup', output)
        fake.correlation = []
        code, output = run_main(fake, *ARGS)
        self.assertIn('FAIL: 12. asset correlation - off for stash: findings get their urgency', output)

    def test_correlation_on_for_stash_only_passes(self):
        fake = FakeStack(mc_version='6.8.0')
        fake.correlation = ['pan:traffic', 'stash']
        code, output = run_main(fake, *ARGS)
        self.assertIn('[  OK] 12. asset correlation - on for stash', output)

    def test_search_rows_reads_one_result_per_line(self):
        lines = '\n'.join([json.dumps({'preview': False, 'result': {'priority': ['critical', 'high']}}),
                           '', 'not json', json.dumps({'preview': False, 'lastrow': True})])
        splunkd = steps.Splunkd('https://stack:8089', username='u', password='p')
        with mock.patch.object(steps, 'http_request', lambda *a, **k: (200, lines)):
            code, rows = steps.search_rows(splunkd, '| makeresults')
        self.assertEqual((code, rows), (200, [{'priority': ['critical', 'high']}]))
        self.assertEqual(steps.first_value(rows[0]['priority']), 'critical')


if __name__ == '__main__':
    unittest.main()
