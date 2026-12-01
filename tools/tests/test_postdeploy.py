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
        self.mc_version = mc_version   # Mission Control version; None: not readable (the legacy plan format)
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
            return 200, json.dumps({'data': [{'id': i, 'action': a, 'type': t} for i, a, t in rows]})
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
        self.assertIn('format - URL-encoded, actions by name (Mission Control version unknown)', output)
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
        # The plan text has one home, the seed JSON: what step 5 writes is that text, task for task (2.0.15: the
        # Review task's two short paragraphs, with no Cisco MCP Scanner refusal and no scan toolchain).
        seed = steps.load_plan()
        self.assertEqual([(t['name'], t['description']) for _, t in steps.iter_tasks(plan)],
                         [(t['name'], t['description']) for _, t in steps.iter_tasks(seed)])
        review = plan['phases'][1]['tasks'][1]
        self.assertEqual(review['name'], 'Review denied and refused calls')
        self.assertTrue(review['description'].endswith('means the wrong operator was named.'), review['description'])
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
        self.assertTrue(all(mine['actions_ai_triage_status'][a] for a in steps.SOAR_ACTIONS))
        # apply change asks for approval like the others: it patches production (2.0.15)
        self.assertIn('apply change', steps.SOAR_ACTIONS)
        self.assertEqual(mine['actions_policy']['apply change'], {'prompt': {'required': True}})
        self.assertIn('5 of 5 action(s) on "Ask for approval"', output)
        firewall = fake.connectors['302']
        self.assertEqual((firewall['is_ai_triage_enabled'], firewall['default_asset_id']), (True, '42'))
        self.assertEqual(sorted(firewall['actions_policy']), sorted(steps.FIREWALL_ACTIONS))
        self.assertTrue(all(p == {'prompt': {'required': True}} for p in firewall['actions_policy'].values()))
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
        run_main(fake, *ARGS)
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
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--soar-action-ids',
                                'patch servers=2794, get change status=2795, block ip=2802', env=no_soar)
        self.assertEqual(output.count('no SOAR action id'), 2, 'the row, and again in the summary')
        self.assertIn('-> apply change - no SOAR action id', output)
        self.assertIn('--soar-action-ids "apply change=<id>"', output)
        self.assertEqual([a['type'] for a in fake.kv[PLAN_KEY]['phases'][1]['tasks'][2]['suggestions']['actions']],
                         ['get change status'])
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--soar-action-ids',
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
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only', '--soar-action-ids', ids, env=no_soar)
        self.assertNotIn('not offered', output)
        self.assertEqual([a['type'] for a in fake.kv[PLAN_KEY]['phases'][1]['tasks'][2]['suggestions']['actions']],
                         ['get change status', 'apply change'])

    def test_a_1_0_1_connector_is_upgraded_over_soar_rest(self):
        """With a SOAR credential step 4 installs the committed 1.1.0 package over an older app, so apply change
        is there before step 5 binds it and step 8 puts it on "Ask for approval"."""
        fake = FakeStack(mc_version='6.8.0')
        fake.soar_apps['PatchBot'] = {'id': 301, 'name': 'PatchBot', 'app_version': '1.0.1'}
        code, output = run_main(fake, *ARGS)
        self.assertIn('4. SOAR app PatchBot - installed v1.1.0 (id 301)', output)
        self.assertEqual(steps.soar_app_version(), '1.1.0')
        self.assertIn(('POST', '/rest/app'), [(c[0], c[2]) for c in fake.writes()])
        self.assertEqual(fake.soar_apps['PatchBot']['app_version'], '1.1.0')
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
        fake = FakeStack()                                # what 2.0.3 wrote on 6.6: the legacy plan
        run_main(fake, *ARGS)
        live = fake.kv[PLAN_KEY]
        live['phases'][0]['tasks'][1]['suggestions']['playbooks'] = [steps.encode_plan(
            {'name': 'Block the source address', 'playbook': 'local/block source ip', 'scm': 'local'})]
        bound = steps.decode_plan(live)['phases'][1]['tasks'][0]['suggestions']['actions']
        fake.mc_version = '6.6.1'
        code, output = run_main(fake, '--stack', ARGS[1], '--es-only')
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
