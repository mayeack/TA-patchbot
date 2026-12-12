# encoding=utf-8
"""
Offline checks for TA-patchbot (dev-only; tools/ is never packaged).

    python3 -I -m unittest discover -s tools/tests -v

What they pin: every .conf parses with no duplicate stanza or key; every
macro and lookup a search names exists; every lookup file ships; every
dashboard definition is valid JSON whose visualizations, inputs and chains
resolve, laid out on its canvas with card rectangles drawn first; the home
follows the card and scoreboard layout; the nav lists every view but the
hidden MCP Toolchain; the Cisco MCP Scanner is out of an attendee's sight; the
correlation searches follow the ES conventions of TA-gen_ai_cim (R-CONF-006,
R-SEC-002); the response plan has the reference shape; and the version agrees
in app.conf, app.manifest and README.md. None of it runs SPL.
"""

import csv
import io
import json
import os
import re
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
DEFAULT = os.path.join(REPO, 'default')
VIEWS = os.path.join(DEFAULT, 'data', 'ui', 'views')
NAV = os.path.join(DEFAULT, 'data', 'ui', 'nav', 'default.xml')
PLAN = os.path.join(DEFAULT, 'data', 'response_plans', 'patchbot_vulnerability_remediation.json')
EXPLOIT_PLAN = os.path.join(DEFAULT, 'data', 'response_plans', 'patchbot_exploited_vulnerability.json')
PLANS = (PLAN, EXPLOIT_PLAN)

HOME = 'TA-patchbot_home'
# Menu order; the home has one numbered card per entry.
DASHBOARDS = [('patchbot_exposure_pipeline', 'Exposure and Patch Pipeline'),
              ('patchbot_initiators_roles', 'Initiators and Roles'),
              ('patchbot_tool_policy', 'Tool-Call Policy'),
              ('patchbot_tool_calls', 'Agent Tool Calls'),
              ('patchbot_change_chain', 'Change Chain')]
# Views that ship but are in no menu and on no home card: they open only by their address (2.0.15).
HIDDEN_VIEWS = [('patchbot_mcp_toolchain', 'MCP Toolchain')]
SOURCETYPES = ['vuln', 'finding', 'change', 'patch', 'tool', 'session', 'estate', 'mcp_scan', 'web', 'firewall']
# Every rule ships disabled since 2.0.17. The three 1.x rules shipped enabled up to 2.0.16; Unsafe MCP Server
# Connected ships disabled since 2.0.15 (the workshop archived its lab), and the 2.0 exploitation rule ships
# disabled too (tools/postdeploy.py enables it once its investigation type exists).
V1_RULES = ['PatchBot - Vulnerability Remediation Required - Rule',
            'PatchBot - Restricted Tool Attempt - Rule',
            'PatchBot - Production Patch Without Approval - Rule']
ENABLED_RULES = []
MCP_RULE = 'PatchBot - Unsafe MCP Server Connected - Rule'
EXPLOIT_RULE = 'PatchBot - Active Exploitation of Known Vulnerability - Rule'
RULES = V1_RULES + [MCP_RULE, EXPLOIT_RULE]
RESOLVE_SEARCH = 'PatchBot - ES - Resolve Verified Investigations'
# Index-time keys a search-time TA must not set (TRUNCATE is the one documented
# exception, see default/props.conf).
INDEX_TIME_KEYS = ('INDEXED_EXTRACTIONS', 'TIME_FORMAT', 'TIME_PREFIX', 'LINE_BREAKER', 'SHOULD_LINEMERGE',
                   'TIMESTAMP_FIELDS', 'MAX_TIMESTAMP_LOOKAHEAD', 'TRANSFORMS-', 'SEDCMD-', 'DATETIME_CONFIG')
MACRO_RE = re.compile(r'`([A-Za-z_][\w]*)(?:\([^`]*\))?`')
LOOKUP_RE = re.compile(r'\|\s*(?:input)?lookup\s+(?:[a-z_]+=\S+\s+)*([A-Za-z_][\w.]*)')
TOKEN_RE = re.compile(r'\$([^$\s]*)\$')


def read_text(*parts):
    with io.open(os.path.join(*parts), encoding='utf-8') as handle:
        return handle.read()


def read_json(*parts):
    return json.loads(read_text(*parts))


def conf_files():
    return sorted(f for f in os.listdir(DEFAULT) if f.endswith('.conf'))


def parse_conf(path):
    """[(stanza, [(key, value)])] in file order, continuations joined. Raises on
    a key outside a stanza; duplicates are reported by the tests, not here."""
    stanzas, current, pending = [], None, None
    with io.open(path, encoding='utf-8') as handle:
        lines = handle.read().split('\n')
    for number, line in enumerate(lines, 1):
        if pending is not None:
            key, value = pending
            value = value[:-1] + '\n' + line.strip()
            pending = (key, value) if value.endswith('\\') else None
            current[1][-1] = (key, value)
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        m = re.match(r'^\[(.*)\]\s*$', line)
        if m:
            current = (m.group(1), [])
            stanzas.append(current)
            continue
        if '=' not in line:
            raise AssertionError('%s:%d is neither a stanza, a comment nor key = value' % (path, number))
        key, value = line.split('=', 1)
        if current is None:
            current = ('', [])
            stanzas.append(current)
        value = value.strip()
        current[1].append((key.strip(), value))
        if value.endswith('\\'):
            pending = (key.strip(), value)
    return stanzas


def read_conf(name):
    return dict((s, dict(kv)) for s, kv in parse_conf(os.path.join(DEFAULT, name)))


def asset_lists():
    """The lookups ES reads as asset or identity lists: inputs.conf [identity_manager://...] url = lookup://<name>."""
    return set(st['url'][len('lookup://'):] for name, st in read_conf('inputs.conf').items()
               if name.startswith('identity_manager://') and st.get('url', '').startswith('lookup://'))


def studio(view):
    root = ET.parse(os.path.join(VIEWS, view + '.xml')).getroot()
    return root, json.loads(root.find('definition').text)


def views():
    return sorted(f[:-4] for f in os.listdir(VIEWS) if f.endswith('.xml'))


def positions(definition):
    return dict((b['item'], b['position']) for b in definition['layout']['structure'])


def overlap(a, b):
    return not (a['x'] + a['w'] <= b['x'] or b['x'] + b['w'] <= a['x'] or
                a['y'] + a['h'] <= b['y'] or b['y'] + b['h'] <= a['y'])


def all_spl():
    """(where, text) for every SPL the TA ships."""
    out = []
    for name, st in read_conf('savedsearches.conf').items():
        for key in ('search', 'action.notable.param.drilldown_search'):
            if key in st:
                out.append(('savedsearches [%s] %s' % (name, key), st[key]))
    for view in views():
        for key, ds in studio(view)[1]['dataSources'].items():
            out.append(('%s %s' % (view, key), ds['options']['query']))
    for path in PLANS:
        plan = read_json(path)
        for phase in plan['phases']:
            for task in phase['tasks']:
                for s in (task.get('suggestions') or {}).get('searches', []):
                    out.append(('plan task %r' % task['name'], s['spl']))
    for name, st in read_conf('macros.conf').items():
        out.append(('macro %s' % name, st['definition']))
    return out


class ConfTests(unittest.TestCase):

    def test_every_conf_parses_without_duplicates(self):
        files = conf_files() + [os.path.join('..', 'metadata', 'default.meta')]
        self.assertIn('props.conf', files)
        for name in files:
            stanzas = parse_conf(os.path.join(DEFAULT, name))
            names = [s for s, _ in stanzas]
            self.assertEqual(len(names), len(set(names)), '%s has a duplicate stanza' % name)
            for stanza, pairs in stanzas:
                keys = [k for k, _ in pairs]
                self.assertEqual(len(keys), len(set(keys)), '%s [%s] has a duplicate key' % (name, stanza))

    def test_every_conf_has_the_header_block(self):
        for name in conf_files():
            text = read_text(os.path.join(DEFAULT, name))
            self.assertIn('TA-patchbot', text[:400], name)
            self.assertIn('Compatible with: Splunk Enterprise 9.0+, Splunk Cloud', text, name)
            self.assertIn('#####', text, name)

    def test_props_is_search_time_and_keyed_on_sourcetypes(self):
        props = read_conf('props.conf')
        self.assertEqual(sorted(props), sorted('pseudoco:patchbot:' + s for s in SOURCETYPES))
        for stanza, keys in props.items():
            self.assertEqual(keys.get('KV_MODE'), 'json', stanza)
            self.assertIn('TRUNCATE', keys, stanza)
            for key in keys:
                self.assertFalse(key.startswith(INDEX_TIME_KEYS), '%s sets index-time %s' % (stanza, key))

    def test_arrays_are_braced_evals_with_a_bare_fallback(self):
        props = read_conf('props.conf')
        arrays = {'finding': ['hosts'], 'change': ['servers'], 'session': ['duo_groups'],
                  'tool': ['controls_matched', 'control_decisions', 'ai_defense_rules']}
        for short, fields in arrays.items():
            st = props['pseudoco:patchbot:' + short]
            for field in fields:
                value = st.get('EVAL-' + field, '')
                self.assertIn("'%s{}'" % field, value, field)
                self.assertIn('isnotnull(%s)' % field, value, field)
            for key, value in st.items():
                if key.startswith('FIELDALIAS'):
                    self.assertNotIn('{}', value, 'array through a FIELDALIAS: %s' % key)

    def test_web_is_cim_web(self):
        st = read_conf('props.conf')['pseudoco:patchbot:web']
        for field in ('src', 'http_method', 'status', 'uri_path', 'url', 'uri_query', 'action', 'vendor_product'):
            self.assertIn('EVAL-' + field, st)
        self.assertIn('src_ip', st['EVAL-src'])
        self.assertIn('upper(http_method)', st['EVAL-http_method'])
        self.assertIn('tonumber(status)', st['EVAL-status'])
        # Each EVAL that fills a CIM field keeps the value PatchBot sent.
        for field in ('src', 'uri_path', 'url', 'uri_query', 'action', 'vendor_product'):
            self.assertTrue(st['EVAL-' + field].startswith('coalesce(%s,' % field), field)
        self.assertFalse(any(k.startswith('FIELDALIAS') for k in st), 'web fields arrive under their CIM names')

    def test_cim_mappings(self):
        props = read_conf('props.conf')
        change = props['pseudoco:patchbot:change']['FIELDALIAS-patchbot_change_cim']
        for pair in ('change_id AS ticket_id', 'requested_by AS src_user', 'approver AS user', 'plan AS description'):
            self.assertIn(pair, change)
        session = props['pseudoco:patchbot:session']
        self.assertIn('initiator AS user', session['FIELDALIAS-patchbot_session_cim'])
        self.assertIn('auth_method AS authentication_method', session['FIELDALIAS-patchbot_session_cim'])
        self.assertIn('"success"', session['EVAL-action'])
        self.assertIn('"pseudoco-assistant:patchbot"', session['EVAL-app'])
        self.assertEqual(props['pseudoco:patchbot:vuln']['FIELDALIAS-patchbot_vuln_dvc'], 'dest AS dvc')
        for field in ('signature', 'signature_id', 'status', 'vendor_product'):
            self.assertIn('EVAL-' + field, props['pseudoco:patchbot:patch'])

    def test_macros(self):
        macros = read_conf('macros.conf')
        self.assertEqual(macros['patchbot_index']['definition'], 'index=patchbot')
        expected = ['patchbot_index', 'patchbot_events', 'patchbot_cve_2021_41773_traversal', 'patchbot_resolve_log'] + \
            ['patchbot_' + s for s in SOURCETYPES]
        self.assertEqual(sorted(macros), sorted(expected))
        text = read_text(os.path.join(DEFAULT, 'macros.conf'))
        for name, st in macros.items():
            self.assertEqual(st.get('iseval'), '0', name)
            self.assertNotIn('|', st['definition'], '%s must stay pipe-free' % name)
            self.assertRegex(text, r'# %s\n# =+\n# \S' % re.escape(name), '%s has no doc comment' % name)
        for s in SOURCETYPES:
            self.assertIn('sourcetype="pseudoco:patchbot:%s"' % s, macros['patchbot_' + s]['definition'])
        # 2.0.17: the resolve command's own log, for the Change Chain's Resolve status table
        self.assertEqual(macros['patchbot_resolve_log']['definition'],
                         'index=_internal source="*patchbotresolve.log*" "patchbotresolve status="')
        self.assertIn('all ten pseudoco:patchbot:* sourcetypes', text)
        traversal = macros['patchbot_cve_2021_41773_traversal']['definition']
        for pattern in ('.%2e/', '%2e./', '%2e%2e'):
            self.assertIn('uri_path="*%s*"' % pattern, traversal)
        self.assertTrue(traversal.startswith('(') and traversal.endswith(')'), 'OR terms must be parenthesized')

    def test_eventtypes_and_tags(self):
        eventtypes, tags = read_conf('eventtypes.conf'), read_conf('tags.conf')
        expected = {'patchbot_vuln': {'report', 'vulnerability'}, 'patchbot_patch': {'update', 'status'},
                    'patchbot_change': {'ticketing', 'change'}, 'patchbot_session_start': {'authentication'},
                    'patchbot_tool_call': set(), 'patchbot_tool_denied': set(),
                    'patchbot_finding_lifecycle': set(), 'patchbot_estate_change': set(),
                    'patchbot_mcp_finding': {'report', 'vulnerability'}, 'patchbot_mcp_scan': set(),
                    'patchbot_web': {'web'}, 'patchbot_firewall_traffic': {'network', 'communicate'},
                    'patchbot_firewall_rule': set()}
        self.assertEqual(sorted(eventtypes), sorted(expected))
        self.assertIn('decision="deny"', eventtypes['patchbot_tool_denied']['search'])
        for name, cim in expected.items():
            self.assertNotIn('index=', eventtypes[name]['search'])
            self.assertNotIn('|', eventtypes[name]['search'])
            enabled = set(k for k, v in tags.get('eventtype=' + name, {}).items() if v == 'enabled')
            self.assertTrue(cim <= enabled, name)
        self.assertEqual(sorted(t[len('eventtype='):] for t in tags), sorted(expected))

    def test_lookup_files_exist(self):
        transforms = read_conf('transforms.conf')
        self.assertEqual(sorted(transforms), ['patchbot_assets', 'patchbot_bod2604_timelines', 'patchbot_cve_catalog'])
        for name, st in transforms.items():
            self.assertEqual(st.get('case_sensitive_match'), 'false', name)
            self.assertTrue(os.path.isfile(os.path.join(REPO, 'lookups', st['filename'])), st['filename'])



# ES's asset list fields, in the documented order (Format an asset or identity list as a lookup)
ASSET_FIELDS = ['ip', 'mac', 'nt_host', 'dns', 'owner', 'priority', 'lat', 'long', 'city', 'country', 'bunit',
                'category', 'pci_domain', 'is_expected', 'should_timesync', 'should_update', 'requires_av',
                'cim_entity_zone']
# PatchBot's synthetic estate (PseudoCo Assistant backend/patchbot/estate.py) and the priority rule of the server
# inventory review (P-01): internet-facing production and crown jewels critical, other production high, staging
# medium, development low. A host DemoBot adds or renames fails here until the CSV has its row.
ESTATE_PRIORITY = {'web-prod-01': 'critical', 'web-prod-02': 'high', 'web-stg-01': 'medium', 'web-dev-01': 'low',
                   'db-prod-01': 'critical', 'dc-prod-01': 'critical', 'win-prod-01': 'high', 'win-stg-01': 'medium'}


class AssetListTests(unittest.TestCase):
    """2.0.19: PatchBot's server inventory as an ES asset list."""

    def setUp(self):
        with io.open(os.path.join(REPO, 'lookups', 'patchbot_assets.csv'), encoding='utf-8', newline='') as handle:
            self.rows = list(csv.reader(handle))

    def test_the_csv_is_an_es_asset_list(self):
        self.assertEqual(self.rows[0], ASSET_FIELDS)
        body = [dict(zip(ASSET_FIELDS, r)) for r in self.rows[1:]]
        self.assertTrue(body)
        for row, raw in zip(body, self.rows[1:]):
            self.assertEqual(len(raw), len(ASSET_FIELDS), raw)
            self.assertTrue(row['nt_host'], 'every row has a key field')
            self.assertIn(row['priority'], ('unknown', 'low', 'medium', 'high', 'critical'), row['nt_host'])
            for flag in ('is_expected', 'should_timesync', 'should_update', 'requires_av'):
                self.assertIn(row[flag], ('true', 'false'), (row['nt_host'], flag))
            self.assertEqual(row['should_update'], 'true', 'every server is watched for its patches')
            for field in ASSET_FIELDS:
                self.assertTrue(all(len(v) <= 975 for v in row[field].split('|')), (row['nt_host'], field))
        hosts = [r['nt_host'] for r in body]
        self.assertEqual(len(hosts), len(set(hosts)), 'one row per server')

    def test_the_inventory_is_the_estate_with_its_priorities(self):
        body = dict((r[2], dict(zip(ASSET_FIELDS, r))) for r in self.rows[1:])
        self.assertEqual(dict((h, r['priority']) for h, r in body.items()), ESTATE_PRIORITY)
        self.assertIn('internet_facing', body['web-prod-01']['category'].split('|'))
        self.assertEqual([h for h, r in body.items() if 'internet_facing' in r['category'].split('|')], ['web-prod-01'])
        for host in ('web-dev-01', 'web-stg-01', 'web-prod-01', 'web-prod-02'):   # CVE-2021-41773's four servers
            self.assertEqual(body[host]['owner'], 'web-platform')

    def test_inputs_conf_registers_only_the_asset_list(self):
        inputs = read_conf('inputs.conf')
        self.assertEqual(list(inputs), ['identity_manager://patchbot_assets'])
        st = inputs['identity_manager://patchbot_assets']
        self.assertEqual((st['target'], st['url'], st['disabled']), ('asset', 'lookup://patchbot_assets', 'false'))
        self.assertTrue(st['category'] and st['description'])
        self.assertEqual(asset_lists(), {'patchbot_assets'})
        self.assertEqual(read_conf('transforms.conf')['patchbot_assets']['filename'], 'patchbot_assets.csv')

    def test_the_detection_explains_its_urgency(self):
        st = read_conf('savedsearches.conf')['PatchBot - Active Exploitation of Known Vulnerability - Rule']
        self.assertEqual(st['action.notable.param.severity'], 'critical')
        self.assertIn('patchbot_assets.csv', st['description'])
        self.assertIn('Critical on web-prod-01', st['description'])


class SplReferenceTests(unittest.TestCase):

    def test_every_macro_referenced_exists(self):
        macros = set(read_conf('macros.conf'))
        for where, spl in all_spl():
            for name in MACRO_RE.findall(spl):
                self.assertIn(name, macros, '%s names macro %s' % (where, name))

    def test_every_lookup_referenced_exists(self):
        transforms = set(read_conf('transforms.conf'))
        seen = set()
        for where, spl in all_spl():
            for name in LOOKUP_RE.findall(spl):
                seen.add(name)
                self.assertIn(name, transforms, '%s names lookup %s' % (where, name))
        # 2.0.19: ES, not a search, reads the asset list (inputs.conf identity_manager)
        self.assertEqual(seen, transforms - asset_lists(), 'a shipped lookup no search uses')

    def test_no_hard_coded_index_outside_the_macro(self):
        for where, spl in all_spl():
            if where not in ('macro patchbot_index', 'macro patchbot_resolve_log'):
                self.assertNotIn('index=', spl.replace('_index=', ''), where)


class SavedSearchTests(unittest.TestCase):

    def setUp(self):
        self.ss = read_conf('savedsearches.conf')
        self.text = read_text(os.path.join(DEFAULT, 'savedsearches.conf'))

    def test_the_rules(self):
        self.assertEqual(sorted(self.ss), sorted(RULES + [RESOLVE_SEARCH]))
        for name in RULES:
            st = self.ss[name]
            self.assertEqual(st['disabled'], '1', '%s: every rule ships disabled (2.0.17)' % name)
            self.assertEqual(st['cron_schedule'], '*/1 * * * *', name)
            self.assertEqual(st['dispatch.earliest_time'], '-7d' if name == EXPLOIT_RULE else '-24h', name)
            self.assertEqual(st['alert.suppress'], '1', name)
            self.assertEqual(st['action.correlationsearch.enabled'], '1', name)
            self.assertEqual(st['action.risk'], '1', name)
            for key in ('action.correlationsearch.metadata', 'action.correlationsearch.annotations',
                        'action.risk.param._risk'):
                json.loads(st[key])
        a, b, c = (self.ss[n] for n in V1_RULES)
        # 2.0.15: the MCP rule ships disabled and is otherwise as it was, so enabling it brings it back.
        d = self.ss[MCP_RULE]
        self.assertEqual((d['disabled'], d['enableSched'], d['action.notable']), ('1', '1', '1'))
        self.assertIn('forced="true"', d['search'])
        self.assertEqual(d['alert.suppress.fields'], 'initiator')
        self.assertEqual(json.loads(d['action.risk.param._risk']),
                         [{'risk_object_field': 'initiator', 'risk_object_type': 'user', 'risk_score': 50}])
        self.assertEqual(json.loads(d['action.correlationsearch.annotations'])['analytic_story'],
                         ['PatchBot MCP Supply Chain'])
        self.assertEqual(a['action.correlationsearch.label'], 'PatchBot - Vulnerability Remediation Required')
        self.assertEqual(a['alert.suppress.fields'], 'estate_owner,cve')
        self.assertEqual(a['alert.suppress.period'], '86400s')
        self.assertEqual(a['action.notable.param.security_domain'], 'endpoint')
        self.assertEqual(a['action.notable.param.rule_title'],
                         "Vulnerability remediation required: $cve$ on $estate_owner$'s estate ($severity$)")
        self.assertEqual(json.loads(a['action.risk.param._risk']),
                         [{'risk_object_field': 'dest', 'risk_object_type': 'system', 'risk_score': 60}])
        self.assertEqual(json.loads(a['action.correlationsearch.annotations'])['analytic_story'],
                         ['PatchBot Vulnerability Remediation'])
        self.assertEqual(b['action.notable.param.rule_title'], 'PatchBot restricted tool attempt for $initiator$ ($severity$)')
        self.assertEqual(b['action.notable.param.security_domain'], 'threat')
        ann = json.loads(b['action.correlationsearch.annotations'])
        self.assertEqual((ann['owasp_agentic'], ann['atlas']), (['ASI02', 'ASI01'], ['AML.T0051']))
        self.assertEqual(json.loads(b['action.risk.param._risk'])[0]['risk_score'], 80)
        self.assertEqual(c['action.notable'], '0')
        self.assertEqual(json.loads(c['action.risk.param._risk']),
                         [{'risk_object_field': 'initiator', 'risk_object_type': 'user', 'risk_score': 20}])

    def test_findings_name_their_entity_and_never_emit_risk_object(self):
        """R-CONF-006: no result-level risk_object; a finding rule names _entities."""
        for name in RULES:
            st = self.ss[name]
            self.assertNotRegex(st['search'], r'(?i)(\beval\b[^|]*\brisk_object(_type)?\s*=|\bas\s+risk_object)')
            for field in ('status', 'owner', 'urgency', 'priority', 'risk_score'):
                self.assertNotRegex(st['search'], r'\bas %s\b|\beval %s\s*=' % (field, field), (name, field))
            if st['action.notable'] == '1':
                entities = json.loads(st['action.notable.param._entities'])
                self.assertEqual(len(entities), 1, name)
                json.loads(st['action.notable.param.next_steps'])
                json.loads(st['action.notable.param.extract_artifacts'])

    def test_tokens_in_findings_name_fields_the_search_produces(self):
        for name in RULES:
            st = self.ss[name]
            produced = set(re.findall(r'\b(?:as|AS)\s+(\w+)', st['search']))
            produced |= set(re.findall(r'(?:eval|,)\s*(\w+)\s*=(?!=)', st['search']))
            produced |= set(re.findall(r'\bby\s+([\w, ]+)', st['search'])[0].replace(',', ' ').split()
                            if re.search(r'\bby\s+', st['search']) else [])
            produced |= set(re.findall(r'\|\s*table\s+([\w, ]+)', st['search'])[0].replace(',', ' ').split()
                            if '| table' in st['search'] else [])
            produced.add('count')
            for key in ('action.notable.param.rule_title', 'action.notable.param.rule_description',
                        'action.risk.param._risk_message', 'action.notable.param.drilldown_search'):
                for token in TOKEN_RE.findall(st.get(key, '')):
                    self.assertIn(token, produced, '%s %s names $%s$' % (name, key, token))

    def test_enabled_rules_carry_a_rationale_and_stay_indented(self):
        for block in re.split(r'\n(?=\[)', self.text):
            if block.startswith('[') and 'disabled = 0' in block:
                before = block.split('disabled = 0')[0].rstrip().split('\n')
                self.assertTrue(before[-1].startswith('#'), 'no rationale comment above disabled = 0')
        for line in self.text.split('\n'):
            if line.startswith('[') and line != '[%s]' % RESOLVE_SEARCH:
                self.assertRegex(line, r'^\[PatchBot - .+ - Rule\]$')

    def test_no_raw_content_in_findings(self):
        """R-SEC-001: arguments, steer text and notes never leave the index."""
        for name in RULES:
            st = self.ss[name]
            for key in ('action.notable.param.rule_title', 'action.notable.param.rule_description',
                        'action.risk.param._risk_message'):
                for raw in ('args_redacted', 'steer_message', 'note', 'reason', 'plan'):
                    self.assertNotIn('$%s$' % raw, st.get(key, ''), (name, key))
            self.assertNotIn('args_redacted', st['search'], name)


class DashboardTests(unittest.TestCase):

    def test_every_view_is_studio_json_and_wired(self):
        self.assertEqual(sorted(views()), sorted([HOME] + [v for v, _ in DASHBOARDS + HIDDEN_VIEWS]))
        for view in views():
            root, d = studio(view)
            self.assertEqual((root.get('version'), root.get('theme')), ('2', 'dark'), view)
            viz, ds = d['visualizations'], d['dataSources']
            placed = [b['item'] for b in d['layout']['structure']]
            self.assertEqual(len(placed), len(set(placed)), view)
            self.assertEqual(set(placed), set(viz), view)
            used = set()
            for name, v in viz.items():
                for ref in (v.get('dataSources') or {}).values():
                    self.assertIn(ref, ds, '%s %s' % (view, name))
                    used.add(ref)
            for name, control in (d.get('inputs') or {}).items():
                for ref in (control.get('dataSources') or {}).values():
                    self.assertIn(ref, ds, '%s %s' % (view, name))
                    used.add(ref)
            for name, source in ds.items():
                self.assertIn(source['type'], ('ds.search', 'ds.chain'), name)
                if source['type'] == 'ds.chain':
                    self.assertEqual(ds[source['options']['extend']]['type'], 'ds.search', '%s %s' % (view, name))
                    used.add(source['options']['extend'])
            self.assertEqual(used, set(ds), '%s: a data source feeds nothing' % view)

    def test_layout_canvas_and_draw_order(self):
        for view in views():
            d = studio(view)[1]
            opts = d['layout']['options']
            self.assertEqual((d['layout']['type'], opts['width'], opts['backgroundColor']),
                             ('absolute', 1440, '#171D21'), view)
            pos, viz = positions(d), d['visualizations']
            for item, p in pos.items():
                self.assertTrue(p['x'] >= 0 and p['y'] >= 0, item)
                self.assertLessEqual(p['x'] + p['w'], opts['width'], '%s %s' % (view, item))
                self.assertLessEqual(p['y'] + p['h'], opts['height'], '%s %s' % (view, item))
            order = [b['item'] for b in d['layout']['structure']]
            for card in (v for v in order if viz[v]['type'] == 'splunk.rectangle'):
                self.assertEqual(viz[card]['options']['fillOpacity'], 1)
                for earlier in order[:order.index(card)]:
                    if viz[earlier]['type'] != 'splunk.rectangle':
                        self.assertFalse(overlap(pos[earlier], pos[card]), '%s hides %s' % (card, earlier))

    def test_queries_use_macros_tokens_and_counts(self):
        for view in views():
            d = studio(view)[1]
            tokens = set(c['options']['token'] for c in (d.get('inputs') or {}).values())
            for key, ds in d['dataSources'].items():
                q = ds['options']['query']
                self.assertEqual(q.count('$') % 2, 0, '%s %s: unpaired $' % (view, key))
                for token in TOKEN_RE.findall(q):
                    base = token.split('|')[0].split('.')[0]
                    self.assertIn(base, tokens, '%s %s: $%s$' % (view, key, token))
                    if base != 'time':
                        self.assertTrue(token.endswith('|s'), 'unquoted token $%s$' % token)
                if ds['type'] == 'ds.search':
                    self.assertTrue(MACRO_RE.search(q) or q.lstrip().startswith('| inputlookup'),
                                    '%s %s reads no macro' % (view, key))
            for name, v in d['visualizations'].items():
                if v['type'] == 'splunk.singlevalue':
                    q = self._query(d, v['dataSources']['primary'])
                    last = q.rsplit('| stats', 1)[-1]
                    self.assertRegex(last, r'\bcount\b|\bdc\(', '%s %s: a KPI needs a count' % (view, name))

    def test_time_input_on_the_five_dashboards(self):
        # ... and on the hidden MCP Toolchain view (2.0.15), which is a dashboard like the five.
        for view, _ in DASHBOARDS + HIDDEN_VIEWS:
            d = studio(view)[1]
            self.assertEqual(d['inputs']['input_time']['options'], {'token': 'time', 'defaultValue': '-24h,now'})
            self.assertIn('input_time', d['layout']['globalInputs'])
            self.assertEqual(d['defaults']['dataSources']['ds.search']['options']['queryParameters'],
                             {'earliest': '$time.earliest$', 'latest': '$time.latest$'})
        chain = studio('patchbot_change_chain')[1]
        self.assertEqual(set(c['options']['token'] for c in chain['inputs'].values()),
                         {'time', 'finding_id', 'change_id', 'investigation_id'})

    def test_home_cards_and_scoreboard(self):
        # 2.0.11: the scoreboard sits above the cards (header, Scoreboard title, five tiles, five cards).
        d = studio(HOME)[1]
        viz, pos = d['visualizations'], positions(d)
        self.assertEqual(pos['viz_header'], {'x': 0, 'y': 0, 'w': 1440, 'h': 80})
        self.assertEqual(pos['viz_score_title'], {'x': 0, 'y': 90, 'w': 1440, 'h': 50})
        for n, (view, title) in enumerate(DASHBOARDS, 1):
            key, y = '%02d' % n, 290 + 130 * (n - 1)
            self.assertEqual(pos['viz_rect_' + key], {'x': 0, 'y': y, 'w': 1440, 'h': 120})
            self.assertEqual(pos['viz_md_' + key], {'x': 24, 'y': y + 8, 'w': 1000, 'h': 104})
            self.assertEqual(pos['viz_count_' + key], {'x': 1100, 'y': y + 10, 'w': 320, 'h': 100})
            self.assertEqual(viz['viz_rect_' + key]['options']['fillColor'], '#31373E')
            self.assertEqual(viz['viz_rect_' + key]['options']['rx'], 8)
            md = viz['viz_md_' + key]['options']['markdown']
            self.assertTrue(md.startswith('## %s %s\n' % (key, title)), md)
            self.assertIn('[Open %s](/app/TA-patchbot/%s)' % (title, view), md)
            self.assertIn('last 24h', viz['viz_count_' + key]['options']['underLabel'])
        self.assertFalse(any(k.startswith('viz_rect_%02d' % (len(DASHBOARDS) + 1)) for k in viz))
        self.assertEqual(viz['viz_score_title']['options']['markdown'], '## Scoreboard, last 24h')
        scores = sorted(k for k in viz if re.match(r'viz_score_\d$', k))
        self.assertEqual(len(scores), 5)
        titles = [viz[k]['title'] for k in scores]
        # 2.0.17: the two tiles that repeated cards 03 and 02 (tool calls denied, sessions) became KPIs no card has.
        self.assertEqual(titles, ['Open KEV findings', 'Median hours to remediate', 'Hosts with an open CVE',
                                  'Prod patches with approval', 'Changes awaiting approval'])
        cards = set(d['dataSources']['ds_card_%02d' % n]['options']['query'] for n in range(1, len(DASHBOARDS) + 1))
        for k in scores:
            self.assertNotIn(d['dataSources'][viz[k]['dataSources']['primary']]['options']['query'], cards, k)
        self.assertNotRegex(json.dumps(viz), r'(?i)\bby policy\b|policy verdict')
        # one title at the top: the canvas heading, not Studio's title bar as well
        self.assertIs(d['layout']['options']['showTitleAndDescription'], False)
        self.assertEqual([(pos[k]['x'], pos[k]['y'], pos[k]['w'], pos[k]['h']) for k in scores],
                         [(288 * i, 150, 280, 130) for i in range(5)])
        # 10 px between the header, the Scoreboard title, the tiles and each card; 20 px below the last card.
        rows = [pos['viz_header'], pos['viz_score_title'], pos['viz_score_1']] + \
               [pos['viz_rect_%02d' % n] for n in range(1, len(DASHBOARDS) + 1)]
        for above, below in zip(rows, rows[1:]):
            self.assertEqual(below['y'] - (above['y'] + above['h']), 10)
        self.assertEqual(d['layout']['options']['height'], rows[-1]['y'] + rows[-1]['h'] + 20)

    def test_home_names_the_app(self):
        # 2.0.6 renamed the app (label, manifest title, home title); 2.0.7 the home's heading; 2.0.11 shortened
        # the description and the text under the heading.
        root, d = studio(HOME)
        self.assertEqual(root.find('label').text, 'Agentic Patch Ops')
        self.assertEqual(d['title'], 'Agentic Patch Ops')
        for text in (root.find('description').text, d['description']):
            self.assertEqual(text, 'Scoreboard and one card per dashboard')
        headings = [v['options']['markdown'] for v in d['visualizations'].values()
                    if v.get('type') == 'splunk.markdown' and v['options'].get('markdown', '').startswith('# ')]
        self.assertEqual(len(headings), 1, headings)
        self.assertTrue(headings[0].startswith('# Agentic Patch Ops\n'), headings[0][:40])

    def test_text_is_concise(self):
        # 2.0.11: a description is at most 12 words and the text under a dashboard's heading at most 25. The
        # text says "human" (never person or people) and never "pre-approved" or "production waits".
        def words(text):
            return [w for w in text.split() if re.search(r'\w', w)]

        for view in views():
            root, d = studio(view)
            self.assertEqual(root.find('description').text, d['description'], view)
            self.assertLessEqual(len(words(d['description'])), 12, view)
            texts = [d['description']]
            for name, v in d['visualizations'].items():
                if 'description' in v:
                    self.assertTrue(v.get('title'), '%s %s' % (view, name))
                    self.assertLessEqual(len(words(v['description'])), 12, '%s %s' % (view, name))
                    texts.append(v['description'])
                if v['type'] == 'splunk.markdown':
                    texts.append(v['options']['markdown'])
            for text in texts:
                self.assertNotRegex(text, r'(?i)\b(person|people|pre-?approved)\b|production waits', view)
        for view, title in DASHBOARDS + HIDDEN_VIEWS:
            header = studio(view)[1]['visualizations']['viz_header']['options']['markdown']
            self.assertTrue(header.startswith('## %s\n' % title), header)
            self.assertLessEqual(len(words(header.split('\n', 1)[1])), 25, view)

    def test_change_chain_seeds_the_latest_remediation(self):
        # 2.0.11: with no ID typed the chain is the newest remediation in the time range: the events of the latest
        # investigation_id or, on an event without one, change_id. 2.0.17: "*" means nothing typed. 2.0.18: the inputs
        # start as "*", because Dashboard Studio leaves an empty text input's token unset and every panel then waits
        # ("Set token value to render visualization"); 2.0.16's "none" had a typed ID appended to it.
        d = studio('patchbot_change_chain')[1]
        for control in ('input_finding', 'input_change', 'input_investigation'):
            self.assertEqual(d['inputs'][control]['options']['defaultValue'], '*')
        q = d['dataSources']['ds_chain']['options']['query']
        sub = q[q.index('[ search'):q.index('| fields search ]')]
        for needle in ('t_f=trim($finding_id|s$), t_c=trim($change_id|s$), t_i=trim($investigation_id|s$)',
                       't_f=if(t_f=="*", "", t_f)', 'typed=if(t_f=="" AND t_c=="" AND t_i=="", 0, 1)',
                       'seed=coalesce(nullif(investigation_id, ""), nullif(change_id, ""))',
                       # a typed ID keeps wildcards and any case
                       '(t_i!="" AND like(lower(investigation_id), lower(replace(t_i, "[*]", "%"))))',
                       '(typed==0 AND isnotnull(seed))',
                       '| eventstats latest(mseed) as newest_seed', '| stats values(k) as k',
                       '"(finding_id=\\"no-match\\")"'):
            self.assertIn(needle, sub)
        for token in ('finding_id', 'change_id', 'investigation_id'):
            self.assertEqual(q.count('$%s|s$' % token), 1, token)
            self.assertEqual(q.count('$%s' % token), 1, token)
        self.assertNotIn('"none"', q)
        self.assertIn('With * in every box, the latest one in the time range shows.',
                      d['visualizations']['viz_header']['options']['markdown'])

    def test_change_chain_is_one_investigation(self):
        # 2.0.17 (TA-09, decision D-06 A): a typed or newest ID is one remediation. The chain is the events that carry
        # its investigation or its changes, plus the estate's scanner and finding events from the reset before its
        # first event up to the next reset, and none that carries another investigation or change. Up to 2.0.16 every
        # event for the CVE on the estate joined it, so a rehearsal's investigation and changes showed beside this run's.
        d = studio('patchbot_change_chain')[1]
        q = d['dataSources']['ds_chain']['options']['query']
        sub = q[q.index('[ search'):q.index('| fields search ]')]
        # a change pivots to the investigation that carries it
        for needle in ('| eventstats latest(sinv) as pivot_inv', '| eval chain_id=coalesce(pivot_inv, newest_seed)',
                       '| where (isnotnull(chain_id) AND (investigation_id==chain_id OR change_id==chain_id))'
                       ' OR (isnull(chain_id) AND m==1)',
                       # the estate and CVE term reaches only scanner and finding events, and the finding ID term only
                       # a chain with no investigation or change
                       '(sourcetype=\\"pseudoco:patchbot:vuln\\" OR sourcetype=\\"pseudoco:patchbot:finding\\")',
                       'if(isnull(chain_id) AND finding_id!="", "finding_id=',
                       'event_type=\\"estate_reset\\"'):
            self.assertIn(needle, sub)
        outer = q[q.index('| fields search ]'):q.index('| eval c=coalesce(cve, signature_id), who=')]
        for needle in ('anchor=if(in(sourcetype, "pseudoco:patchbot:vuln", "pseudoco:patchbot:finding", '
                       '"pseudoco:patchbot:estate"), 0, 1)',
                       '| eventstats max(anchor) as inv_ok by inv_key', '| eventstats max(anchor) as chg_ok by chg_key',
                       '| eventstats max(r_time) as chain_from, min(n_time) as chain_to',
                       '(isnull(chain_to) OR _time<chain_to)', '(isnull(inv_key) OR inv_ok==1)',
                       '(isnull(chg_key) OR chg_ok==1)'):
            self.assertIn(needle, outer)
        # the Cisco MCP Scanner's events stay out of the chain (2.0.15 took the scanner out of sight)
        self.assertTrue(q.startswith('`patchbot_events` NOT sourcetype="pseudoco:patchbot:mcp_scan" [ search '
                                     '`patchbot_events` NOT sourcetype="pseudoco:patchbot:mcp_scan"'), q[:160])
        # PseudoCo Assistant 4.27.0's change and perimeter events read as hops
        for hop in ('"change expired"', '"change withdrawn"', '"perimeter: ".replace(event_type, "_", " ")'):
            self.assertIn(hop, q)

    def test_change_chain_resolve_status(self):
        # 2.0.17 (TA-04): what the resolve step could not do is on screen, from its own log in _internal.
        d = studio('patchbot_change_chain')[1]
        viz, pos = d['visualizations'], positions(d)
        table = viz['viz_resolve_status']
        self.assertEqual((table['type'], table['title'], table['dataSources']),
                         ('splunk.table', 'Resolve status', {'primary': 'ds_resolve_status'}))
        q = d['dataSources']['ds_resolve_status']['options']['query']
        self.assertTrue(q.startswith('`patchbot_resolve_log`'))
        self.assertIn('| where in(status, "failed", "not_found", "no_target", "not_ours")', q)
        self.assertIn('dry_run!="True"', q)
        self.assertNotIn('\\', q, 'no regex escapes: [^ ]+ instead of \\S+')
        rect, inner = pos['viz_rect_resolve_status'], pos['viz_resolve_status']
        self.assertEqual((inner['x'], inner['y'], inner['w'], inner['h']),
                         (rect['x'] + 8, rect['y'] + 8, rect['w'] - 16, rect['h'] - 16))
        self.assertEqual(rect['y'], pos['viz_rect_timeline']['y'] + pos['viz_rect_timeline']['h'] + 16)
        self.assertEqual(d['layout']['options']['height'], rect['y'] + rect['h'] + 14)
        # the command logs what the table reads
        src = read_text(REPO, 'bin', 'patchbotresolve.py')
        self.assertIn("'patchbotresolve status={} target={} http={} check={} dry_run={} detail=\"{}\"'", src)

    def test_mcp_scanner_panels_are_on_the_hidden_view(self):
        # 2.0.15: the workshop archived the poisoned-MCP-server lab. The two Cisco MCP Scanner panels left Agent
        # Tool Calls for MCP Toolchain, a view that is in no menu and on no home card and is not exported to
        # other apps, so it opens only by its address. Nothing was deleted: the panels and searches are whole.
        calls, toolchain = studio('patchbot_tool_calls')[1], studio('patchbot_mcp_toolchain')
        root, d = toolchain
        self.assertEqual((root.find('label').text, d['title']), ('MCP Toolchain', 'MCP Toolchain'))
        header = d['visualizations']['viz_header']['options']['markdown']
        self.assertTrue(header.startswith('## MCP Toolchain\n'), header)
        self.assertEqual(len(re.findall(r'[.!?](?=\s|$)', header.split('\n', 1)[1])), 1, 'the header is one sentence')
        for name in list(calls['dataSources']) + list(calls['visualizations']):
            self.assertNotIn('mcp_', name, 'still on Agent Tool Calls')
        shown = json.dumps([calls['title'], calls['description']] + [
            [v.get('title'), v.get('description'), v['options'].get('markdown'), v['options'].get('underLabel')]
            for v in calls['visualizations'].values()])
        self.assertNotRegex(shown, r'(?i)scanner|vendor server|toolchain|AI Defense|MCP server')
        # 2.0.17 (GT-08): the Cisco AI Defense verdicts panel left Agent Tool Calls for this view too
        self.assertEqual(sorted(d['dataSources']), ['ds_ai_defense', 'ds_mcp_connects', 'ds_mcp_scans'])
        self.assertEqual(sorted(d['visualizations']), ['viz_ai_defense', 'viz_header', 'viz_mcp_connects', 'viz_mcp_scans',
                                                       'viz_rect_ai_defense', 'viz_rect_mcp_connects',
                                                       'viz_rect_mcp_scans'])
        self.assertEqual(d['visualizations']['viz_ai_defense']['title'], 'Cisco AI Defense verdicts')
        self.assertTrue(d['dataSources']['ds_ai_defense']['options']['query'].startswith('`patchbot_tool` '))
        self.assertFalse(any('ai_defense' in k for k in list(calls['dataSources']) + list(calls['visualizations'])))
        viz, pos = d['visualizations'], positions(d)
        self.assertEqual((viz['viz_mcp_scans']['title'], viz['viz_mcp_connects']['title']),
                         ('MCP servers: latest Cisco MCP Scanner verdict', 'Vendor server connections'))
        self.assertEqual((viz['viz_mcp_scans']['dataSources'], viz['viz_mcp_connects']['dataSources']),
                         ({'primary': 'ds_mcp_scans'}, {'primary': 'ds_mcp_connects'}))
        for key, event in (('ds_mcp_scans', 'event_type="mcp_server_scanned"'),
                           ('ds_mcp_connects', 'event_type="mcp_server_connect_refused"')):
            self.assertEqual(d['dataSources'][key]['type'], 'ds.search')
            self.assertTrue(d['dataSources'][key]['options']['query'].startswith('`patchbot_mcp_scan` '))
            self.assertIn(event, d['dataSources'][key]['options']['query'])
        # each card is its rectangle with the table 8 px inside it, side by side under the header, AI Defense below
        for name in ('mcp_scans', 'mcp_connects', 'ai_defense'):
            rect, table = pos['viz_rect_' + name], pos['viz_' + name]
            self.assertEqual((table['x'], table['y'], table['w'], table['h']),
                             (rect['x'] + 8, rect['y'] + 8, rect['w'] - 16, rect['h'] - 16))
            if name != 'ai_defense':
                self.assertEqual(rect['y'], pos['viz_header']['y'] + pos['viz_header']['h'] + 10)
        self.assertEqual(pos['viz_rect_ai_defense']['y'], pos['viz_rect_mcp_scans']['y'] + pos['viz_rect_mcp_scans']['h'] + 16)
        self.assertFalse(overlap(pos['viz_rect_mcp_scans'], pos['viz_rect_mcp_connects']))
        # both canvases end 26 px below their last card: Agent Tool Calls shrank to what is left on it
        for definition in (calls, d):
            bottom = max(p['y'] + p['h'] for p in positions(definition).values())
            self.assertEqual(definition['layout']['options']['height'], bottom + 26)
        self.assertEqual(calls['layout']['options']['height'], 1344)
        # out of sight: no menu entry, no link from any other view, and not exported like the other views
        self.assertNotIn('patchbot_mcp_toolchain', read_text(NAV))
        for view in views():
            if view != 'patchbot_mcp_toolchain':
                self.assertNotIn('patchbot_mcp_toolchain', read_text(VIEWS, view + '.xml'), view)
        meta = dict((s, dict(kv)) for s, kv in parse_conf(os.path.join(REPO, 'metadata', 'default.meta')))
        self.assertEqual(meta['views']['export'], 'system')
        self.assertEqual(meta['views/patchbot_mcp_toolchain'], {'export': 'none'})

    @staticmethod
    def _query(d, key):
        ds = d['dataSources'][key]
        if ds['type'] == 'ds.chain':
            return d['dataSources'][ds['options']['extend']]['options']['query'] + '\n' + ds['options']['query']
        return ds['options']['query']


class NavAndPackagingTests(unittest.TestCase):

    def test_nav_lists_every_view_home_first(self):
        root = ET.parse(NAV).getroot()
        listed = [v.get('name') for v in root.iter('view')]
        self.assertEqual(listed, [HOME] + [v for v, _ in DASHBOARDS])
        # every view is in the menu except the hidden ones, which open only by their address (2.0.15)
        self.assertEqual(set(views()) - set(listed), set(v for v, _ in HIDDEN_VIEWS))
        self.assertFalse(set(listed) - set(views()))
        self.assertEqual([v.get('default') for v in root.iter('view')][0], 'true')
        self.assertEqual([c.tag for c in root][-1], 'a')
        self.assertEqual([c.text for c in root][-1], 'Search')

    def test_versions_agree(self):
        app = read_conf('app.conf')
        manifest = read_json(os.path.join(REPO, 'app.manifest'))
        readme = read_text(os.path.join(REPO, 'README.md'))
        version = app['id']['version']
        self.assertRegex(version, r'^\d+\.\d+\.\d+$')
        self.assertEqual(app['launcher']['version'], version)
        self.assertEqual(manifest['info']['id']['version'], version)
        self.assertEqual(manifest['schemaVersion'], '2.0.0')
        self.assertEqual(re.search(r'^Version: (\S+)', readme, re.M).group(1), version)
        self.assertIn('### v%s (' % version, readme)
        self.assertEqual((app['id']['name'], app['ui']['label'], app['install']['build']),
                         ('TA-patchbot', 'Agentic Patch Ops', '1'))

    def test_package_excludes_dev_files(self):
        text = read_text(os.path.join(REPO, 'package.sh'))
        for pattern in ("--exclude='tools'", "--exclude='local'", "--exclude='.git'", "--exclude='*.pyc'",
                        "--exclude='soar_apps'",
                        "--exclude='metadata/local.meta'", "--exclude='._*'", '--no-xattrs', 'COPYFILE_DISABLE=1'):
            self.assertIn(pattern, text)

    def test_every_markdown_doc_has_its_html(self):
        for md in ('README.md', os.path.join('docs', 'data-contract.md'), os.path.join('soar_apps', 'README.md'),
                   os.path.join('tools', 'es-premier-runbook.md')):
            html = os.path.join(REPO, md[:-3] + '.html')
            self.assertTrue(os.path.isfile(html), html)
            page = read_text(html)
            self.assertNotRegex(page, r'<(link|script)\b|src="http', 'external asset in %s' % html)

    def test_html_is_current(self):
        try:
            import markdown  # noqa: F401  (absent under python3 -I without a system install)
        except ImportError:
            self.skipTest('Python-Markdown is not importable here: run tools/render_docs.py --check')
        import importlib.util
        spec = importlib.util.spec_from_file_location('render_docs', os.path.join(REPO, 'tools', 'render_docs.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.main(['--check']), 0)


class ResponsePlanTests(unittest.TestCase):

    def test_reference_shape(self):
        plan = read_json(PLAN)
        for key in ('_key', 'id', 'template_id', 'name', 'description', 'phases', 'origin', 'template_status'):
            self.assertIn(key, plan)
        self.assertEqual(plan['origin'], {'id': 'TA-patchbot', 'name': 'TA-patchbot', 'version': 1})
        self.assertEqual([p['name'] for p in plan['phases']],
                         ['Identify and prioritize', 'Plan and approve', 'Deploy', 'Verify'])
        self.assertEqual([p['order'] for p in plan['phases']], [0, 1, 2, 3])
        for phase in plan['phases']:
            self.assertTrue(2 <= len(phase['tasks']) <= 3, phase['name'])
            self.assertEqual([t['order'] for t in phase['tasks']], list(range(len(phase['tasks']))))
            for task in phase['tasks']:
                self.assertLessEqual(len(task['name']), 250)
                self.assertLessEqual(len(task['description']), 7000)
                searches = task['suggestions']['searches']
                self.assertTrue(searches, task['name'])
                for s in searches:
                    self.assertEqual(set(s), {'name', 'description', 'spl'})
                    self.assertTrue(MACRO_RE.search(s['spl']) or 'inputlookup patchbot_' in s['spl'], s['name'])
                self.assertEqual((task['suggestions']['actions'], task['suggestions']['playbooks']), ([], []))


class ExploitAndResolveTests(unittest.TestCase):
    """The 2.0 Splunk-first content: the exploitation rule, the resolve search,
    its command and the Exploited Vulnerability Response Plan."""

    def setUp(self):
        self.ss = read_conf('savedsearches.conf')
        self.rule = self.ss[EXPLOIT_RULE]
        self.resolve = self.ss[RESOLVE_SEARCH]

    def test_exploit_rule_finding(self):
        st = self.rule
        self.assertEqual(st['action.notable.param.rule_title'], 'Active exploitation of $cve$ on $dest$')
        self.assertEqual(st['action.notable.param.investigation_type'], 'exploited_vulnerability')
        self.assertEqual(st['action.notable.param.severity'], 'critical')
        self.assertEqual(st['alert.suppress.fields'], 'estate_owner,dest,src,cve')
        # 2.0.17 (TA-05): suppression is as long as the 15-minute window the rule gates on
        self.assertEqual(st['alert.suppress.period'], '900s')
        self.assertEqual(json.loads(st['action.risk.param._risk']), [
            {'risk_object_field': 'dest', 'risk_object_type': 'system', 'risk_score': 80},
            {'risk_object_field': 'src', 'risk_object_type': 'system', 'risk_score': 60},
            {'threat_object_field': 'src', 'threat_object_type': 'ip_address'}])
        self.assertEqual(json.loads(st['action.notable.param._entities']),
                         [{'risk_object_field': 'dest', 'risk_object_type': 'system', 'risk_score': 80}])
        ann = json.loads(st['action.correlationsearch.annotations'])
        self.assertEqual((ann['cve'], ann['mitre_attack']), (['CVE-2021-41773'], ['T1190']))
        steps = json.loads(st['action.notable.param.next_steps'])['data']
        for name in ('patch servers', 'get change status', 'apply change', 'operator', 'investigation_id',
                     'finding_id', 'requested_by', 'block the source address'):
            self.assertIn(name, steps)
        # 2.0.15: the approval only records the decision; get change status reads it and apply change patches.
        verify = steps.split('\n4. Get the normal change approved: ')[1].split('\n5. Verify and close: ')[0]
        self.assertLess(verify.index('get change status'), verify.index('apply change'))
        self.assertIn('nobody approves their own request', verify)
        self.assertNotRegex(steps, r'(?i)pre-?approved|approval runs|on its own|production waits|\bperson\b')
        self.assertEqual(re.findall(r'\n(\d+)\. ', steps), ['1', '2', '3', '4', '5'])
        # 2.0.15: the Cisco MCP Scanner is out of an attendee's sight. The steps no longer send the analyst to
        # scan toolchain on an HTTP 409, and the recommended actions no longer list it (the connector keeps it).
        self.assertNotRegex(steps, r'(?i)toolchain|409|\bMCP\b')
        self.assertEqual(st['action.notable.param.recommended_actions'],
                         'block ip,patch servers,get change status,apply change')
        self.assertNotIn('by hand', st['action.notable.param.rule_description'])
        self.assertIn('Perimeter Firewall -> block ip', steps)

    def test_exploit_rule_search(self):
        search = self.rule['search']
        self.assertIn('`patchbot_web` `patchbot_cve_2021_41773_traversal` status=200 earliest=-15m', search)
        self.assertIn('`patchbot_vuln` event_type="vulnerability_report" cve="CVE-2021-41773" earliest=-7d', search)
        self.assertIn('by estate_owner, dest, cve, src', search)
        self.assertIn('lastTime>=relative_time(now(), "-15m")', search)
        self.assertNotIn('"-5m"', search)
        self.assertNotIn(' join ', search)
        self.assertNotIn('\\', search.replace('\\\n', ''), 'no regex escapes in the search')
        # R-SEC-001: attacker-controlled request text never leaves the index.
        produced = search.rsplit('| fields', 1)[1]
        for raw in ('uri_path,', 'http_user_agent', 'uri_query'):
            self.assertNotIn(raw, produced)
        for key in ('action.notable.param.rule_title', 'action.notable.param.rule_description',
                    'action.risk.param._risk_message'):
            for raw in ('uri_path', 'http_user_agent', 'url'):
                self.assertNotIn('$%s$' % raw, self.rule[key])

    def test_console_paths_match_the_traversal_signature(self):
        """The attack console's requests (GET /icons/..., POST /cgi-bin/.../bin/sh) match both
        the search terms (Splunk wildcards, case-insensitive) and the where-clause regex; the
        plain requests around them do not."""
        import fnmatch
        terms = re.findall(r'uri_path="([^"]+)"', read_conf('macros.conf')['patchbot_cve_2021_41773_traversal']['definition'])
        regex = re.search(r'match\(lower\(uri_path\), "([^"]+)"\)', self.rule['search']).group(1)
        hits = ['/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd', '/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh',
                '/ICONS/.%2E/%2E%2E/etc/passwd']
        misses = ['/', '/cgi-bin/', '/icons/apache_pb.gif', '/a/../b']
        for path in hits + misses:
            by_terms = any(fnmatch.fnmatchcase(path.lower(), term.lower()) for term in terms)
            by_regex = bool(re.search(regex, path.lower()))
            self.assertEqual((by_terms, by_regex), (path in hits, path in hits), path)
        self.assertIn('status=200', self.rule['search'].split(' OR ')[0], 'a patched server answers 403/400')

    def test_resolve_search(self):
        st = self.resolve
        self.assertEqual(st['disabled'], '1')
        self.assertEqual(st['dispatch.earliest_time'], '-7d')
        self.assertTrue(st['search'].rstrip().endswith('| patchbotresolve'))
        for needle in ('tool_name=="verify_patch"', 'lower(check_cve_gone)=="confident"', 'd_gone>d_open',
                       'verified_count>=scope_count', 'verified_at>=relative_time(now(), "-24h")',
                       'es_finding_id', 'investigation_id', 'event_type="estate_reset"',
                       'event_type="package_rolled_back"', 'max(d_open, d_reset)',
                       # 2.0.8: partly verified rows reach the command for the progress note
                       'verified_count>0', 'values(ok_dest) as verified_servers',
                       'values(verified_servers) as verified_servers', 'values(chgm) as change_models',
                       'chg.":".lower(change_model)'):
            self.assertIn(needle, st['search'])
        self.assertNotIn('action.notable', ' '.join(st))
        self.assertEqual(st['alert.track'], '0')
        meta = dict(parse_conf(os.path.join(REPO, 'metadata', 'default.meta')))
        self.assertEqual(dict(meta['savedsearches/PatchBot%20-%20ES%20-%20Resolve%20Verified%20Investigations']),
                         {'owner': 'admin'})

    def test_command_registration(self):
        commands = read_conf('commands.conf')
        self.assertEqual(sorted(commands), ['patchbotresolve'])
        st = commands['patchbotresolve']
        self.assertEqual((st['filename'], st['chunked'], st['python.version']),
                         ('patchbotresolve.py', 'true', 'python3'))
        # 2.0.17: 3.9 keeps Splunk Enterprise 9.x (TA-15), and Splunk Web asks before a link runs the command (TA-08)
        self.assertEqual(st['python.required'], '3.9, 3.13')
        self.assertEqual(st['is_risky'], 'true')
        for status in ('progress_noted', 'progress_unchanged', 'not_ours', 'resolve_check'):
            self.assertIn(status, read_text(DEFAULT, 'commands.conf'))
        self.assertTrue(os.path.isfile(os.path.join(REPO, 'bin', st['filename'])))
        self.assertTrue(os.path.isfile(os.path.join(REPO, 'lib', 'splunklib', 'searchcommands', '__init__.py')))
        bnf = read_conf('searchbnf.conf')['patchbotresolve-command']
        self.assertTrue(bnf['syntax'].startswith('patchbotresolve'))
        for key in ('example1', 'example2'):
            self.assertNotIn('savedsearch', bnf[key], 'an example must not run the writing search')
        meta = dict(parse_conf(os.path.join(REPO, 'metadata', 'default.meta')))
        self.assertEqual(dict(meta['commands/patchbotresolve'])['access'],
                         'read : [ admin, sc_admin ], write : [ admin, sc_admin ]')

    def test_exploit_plan_searches_run_as_written(self):
        # ES runs a task's search as written: no placeholder or $token$ is filled in (2.0.12), and the
        # investigation's Search tab starts on the last 30 minutes, so each search names its values and time.
        plan = read_json(EXPLOIT_PLAN)
        for phase in plan['phases']:
            for task in phase['tasks']:
                for s in task['suggestions']['searches']:
                    self.assertNotRegex(s['spl'], r'<[a-z_]+>|\$[a-z_]+\$', s['name'])
                    self.assertIn('earliest=-24h latest=now', s['spl'], s['name'])
                    if 'estate_owner=' in s['spl']:
                        self.assertNotRegex(s['spl'], r'estate_owner="(?!pseudoco")', s['name'])

    def test_exploit_plan(self):
        plan = read_json(EXPLOIT_PLAN)
        other = read_json(PLAN)
        self.assertEqual([p['name'] for p in plan['phases']], ['Contain', 'Remediate', 'Verify', 'Close'])
        self.assertEqual([p['order'] for p in plan['phases']], [0, 1, 2, 3])
        # Task names are what mc_shape's stable ids and preserve_live_actions match on: they change only on purpose.
        # 2.0.16: the approval task is Remediate's third, "Get the normal change approved"; Verify keeps one task.
        self.assertEqual([[t['name'] for t in p['tasks']] for p in plan['phases']], [
            ['Confirm the exploitation and its scope', 'Block the source address'],
            ['Patch every affected server through PatchBot', 'Review denied and refused calls',
             'Get the normal change approved'],
            ['Confirm every server has a verified fix'],
            ['Confirm the automatic resolution', 'Record the time to remediate']])
        self.assertEqual(plan['origin'], {'id': 'TA-patchbot', 'name': 'TA-patchbot', 'version': 1})
        self.assertNotEqual(plan['template_id'], other['template_id'])
        self.assertRegex(plan['template_id'], r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
        offered = {}
        for key, app_name in (('patchbot', 'PatchBot'), ('perimeter_firewall', 'Perimeter Firewall')):
            manifest = read_json(os.path.join(REPO, 'soar_apps', key, key + '.json'))
            self.assertEqual(manifest['name'], app_name)
            offered[(app_name, key)] = dict((a['action'], a) for a in manifest['actions'])
        bindings = {}
        for phase in plan['phases']:
            self.assertTrue(1 <= len(phase['tasks']) <= 3, phase['name'])
            self.assertEqual([t['order'] for t in phase['tasks']], list(range(len(phase['tasks']))))
            for task in phase['tasks']:
                self.assertLessEqual(len(task['name']), 250)
                self.assertLessEqual(len(task['description']), 7000)
                sugg = task['suggestions']
                self.assertTrue(sugg['searches'], task['name'])
                self.assertEqual((sugg['actions'], sugg['playbooks']), ([], []), 'actions are bound at seed time')
                for s in sugg['searches']:
                    self.assertEqual(set(s), {'name', 'description', 'spl'})
                    self.assertTrue(MACRO_RE.search(s['spl']), s['name'])
                for b in sugg.get('soar_binding', []):
                    app_actions = offered[(b['app_name'], b['asset_name'])]
                    self.assertIn(b['action'], app_actions)
                    self.assertEqual(b['type'], app_actions[b['action']]['type'])
                    for params in b['parameters']:
                        self.assertFalse(set(params) - set(app_actions[b['action']]['parameters']), b['action'])
                    bindings.setdefault((phase['name'], task['name']), []).append((b['app_name'], b['action']))
        # 2.0.15: the approval task carries two actions, in the order the task runs them. get change status reads the
        # approval (it stays a read); apply change has PatchBot patch under the approved change.
        self.assertEqual(bindings, {
            ('Contain', 'Block the source address'): [('Perimeter Firewall', 'block ip')],
            ('Remediate', 'Patch every affected server through PatchBot'): [('PatchBot', 'patch servers')],
            ('Remediate', 'Get the normal change approved'): [('PatchBot', 'get change status'),
                                                               ('PatchBot', 'apply change')]})
        verify = plan['phases'][1]['tasks'][2]
        self.assertEqual(verify['description'],
                         "A Change Approver approves the normal change for the production servers on PatchBot's "
                         'Change Board. Nobody approves their own request.\n\n'
                         'Then run the PatchBot SOAR action get change status with the change ID to read the '
                         'approval, and apply change with the same change ID so Splunk SOAR has PatchBot patch the '
                         'production servers under the approved change, each call judged by the Agent Observability '
                         'Controls.')
        self.assertNotRegex(json.dumps(plan), r'approval runs|on its own|approve their own change')
        apply = verify['suggestions']['soar_binding'][1]
        self.assertEqual((apply['name'], apply['type'], apply['parameters']),
                         ('Apply change (PatchBot)', 'correct',
                          [{'reason': 'Exploited Vulnerability Response Plan: Remediate'}]))
        # 2.0.15: the Review task is two short paragraphs, and no plan text names the Cisco MCP Scanner, the
        # toolchain refusal (HTTP 409) or scan toolchain: the workshop archived the lab that showed them.
        review = plan['phases'][1]['tasks'][1]
        # 2.0.17 (GT-07): the guide's authority framing, word for word (Lab 4.1)
        self.assertEqual(review['description'],
                         'A deny is the control working, not an error. Read which Control denied which call, and for '
                         'whom: a deny by deny-patch-outside-role-os means the human who initiated the run asked for a '
                         "change outside their role's authority.")
        self.assertEqual([s['name'] for s in review['suggestions']['searches']], ['Denied calls for this CVE'])
        self.assertNotIn('soar_binding', review['suggestions'])
        shown = [plan['description']]
        for phase in plan['phases']:
            for task in phase['tasks']:
                shown += [task['name'], task['description']]
                shown += [s[k] for s in task['suggestions']['searches'] for k in ('name', 'description')]
                shown += [b[k] for b in task['suggestions'].get('soar_binding', []) for k in ('name', 'description')]
        for shown_text in shown:
            self.assertNotRegex(shown_text, r'(?i)toolchain|409|\bMCP\b|pre-?approved|\bperson\b')
        block = plan['phases'][0]['tasks'][1]
        self.assertFalse(block['is_note_required'], 'the block ip action run is the record')
        self.assertNotIn('by hand', block['description'])
        self.assertIn('block ip', block['description'])
        self.assertTrue(any('`patchbot_firewall`' in s['spl'] for s in block['suggestions']['searches']))
        self.assertNotIn('by hand', plan['description'])


class ReviewFixTests(unittest.TestCase):
    """2.0.17: the end-to-end review's decisions D-05 A (the resolve search), D-06 A (TA part) and S-02 A, as SPL-shape
    and text checks. None of it runs SPL."""

    def setUp(self):
        self.ss = read_conf('savedsearches.conf')

    def test_resolve_search_drops_investigations_from_before_a_reset(self):
        # TA-02 / LOG-19: a rehearsal's investigation left open is never resolved by the next room's fixes. The
        # change_withdrawn a reset sends (PseudoCo Assistant 4.27.0) carries the change's investigation_id and must
        # not count as that investigation's activity, nor change_expired.
        q = self.ss[RESOLVE_SEARCH]['search']
        for needle in ('auto_time=if(grp!="-" AND kind!="report" AND kind!="rollback"',
                       'NOT in(event_type, "change_withdrawn", "change_expired")', 'max(auto_time) as grp_time',
                       'max(grp_time) as last_automation', 'max(estate_reset_time) as estate_reset_time by estate_owner, cve, grp',
                       '(isnull(estate_reset_time) OR last_automation>estate_reset_time)'):
            self.assertIn(needle, q)

    def test_resolve_search_counts_every_confident_fix(self):
        # TA-03 / LOG-04: a patch_installed with check_cve_gone = confident verifies too, and so does a verify_patch whose
        # Controls check errored (the read ran), so one lost or errored verify cannot hold the investigation at 3 of 4.
        q = self.ss[RESOLVE_SEARCH]['search']
        self.assertIn('in(decision, "allow", "observe", "error")', q)
        self.assertIn('(sourcetype=="pseudoco:patchbot:patch" AND event_type=="patch_installed" AND '
                      'lower(check_cve_gone)=="confident")', q)
        self.assertIn('OR sourcetype="pseudoco:patchbot:patch"', q, 'the search reads patch events')

    def test_progress_rows_wait_for_the_last_verify(self):
        # TA-14: a progress row waits until its newest verify is 30 seconds old.
        q = self.ss[RESOLVE_SEARCH]['search']
        gate = '| where resolve_step=="resolve" OR verified_at<relative_time(now(), "-30s")'
        self.assertIn(gate, q)
        self.assertLess(q.index('| eval resolve_step='), q.index(gate))
        self.assertLess(q.index(gate), q.index('| patchbotresolve'))

    def test_detection_gate_and_suppression_match(self):
        # TA-05: the rule gates on the whole 15-minute window and suppression is at least as long, so a replay made
        # within 10 minutes of an earlier finding is raised once its suppression ends.
        st = self.ss[EXPLOIT_RULE]
        gate = int(re.search(r'lastTime>=relative_time\(now\(\), "-(\d+)m"\)', st['search']).group(1))
        self.assertEqual(gate, 15)
        self.assertGreaterEqual(int(st['alert.suppress.period'].rstrip('s')), gate * 60)
        self.assertIn('earliest=-15m', st['search'])
        self.assertIn('suppressed per estate, server, source and CVE for 15 minutes', st['description'])

    def test_the_three_1x_rules_ship_disabled(self):
        # TA-16
        for name in V1_RULES:
            self.assertEqual(self.ss[name]['disabled'], '1', name)
        text = read_text(DEFAULT, 'savedsearches.conf')
        self.assertNotIn('disabled = 0', text)
        self.assertNotIn('Ships enabled', text)

    def test_a_confident_fix_closes_the_host(self):
        # TA-10: PatchBot sends no scanner report after an automation patch, so a newer confident verify_patch or
        # patch_installed closes the host in every "open" search and tile.
        home = studio(HOME)[1]['dataSources']
        pipeline = studio('patchbot_exposure_pipeline')[1]['dataSources']
        plan = read_json(EXPLOIT_PLAN)
        open_plan = [x['spl'] for ph in plan['phases'] for t in ph['tasks'] for x in t['suggestions']['searches']
                     if x['name'] == 'Servers where the CVE is open'][0]
        for where, q in (('home', home['ds_score_3']['options']['query']),
                         ('pipeline', pipeline['ds_kpi_hosts']['options']['query']),
                         ('plan', open_plan), ('rule', self.ss[V1_RULES[0]]['search'])):
            self.assertIn('tool_name="verify_patch"', q, where)
            self.assertIn('event_type="patch_installed"', q, where)
            self.assertIn('check_cve_gone="confident"', q, where)
            self.assertIn('in(decision, "allow", "observe", "error")', q, where)
            self.assertRegex(q, r'last_fix<last_report|fix_time<report_time|last_fix>last_report', where)
        self.assertIn('dc(host_key) as v', home['ds_score_3']['options']['query'])

    def test_changes_awaiting_approval_reads_each_changes_latest_status(self):
        # TA-13: a change withdrawn or expired (PseudoCo Assistant 4.27.0) no longer awaits approval.
        q = studio(HOME)[1]['dataSources']['ds_score_5']['options']['query']
        self.assertIn('| stats latest(status) as status by change_id', q)
        self.assertIn('lower(status)=="awaiting_approval"', q)

    def test_dashboards_read_fields_the_box_sends(self):
        # TA-12: tool events carry status and controls_error, never error; the box sends only session_started.
        calls = studio('patchbot_tool_calls')[1]
        q = calls['dataSources']['ds_calls']['options']['query']
        self.assertIn('is_error=if(lower(status)=="error" OR (isnotnull(controls_error) AND controls_error!=""), 1, 0)', q)
        for key, ds in calls['dataSources'].items():
            self.assertNotRegex(ds['options']['query'], r'isnotnull\(error\)|, error,|\berror!=', key)
        self.assertNotIn('on any MCP server', calls['visualizations']['viz_header']['options']['markdown'])
        roles = studio('patchbot_initiators_roles')[1]
        shown = json.dumps(roles)
        for gone in ('session_revoked', 'session_ended', 'sessions revoked', 'ds_kpi_revoked'):
            self.assertNotIn(gone, shown)
        self.assertEqual(roles['visualizations']['viz_kpi_denied_sessions']['options']['underLabel'],
                         'sessions with a denied call')
        self.assertNotIn('session_revoked', self.ss['PatchBot - Restricted Tool Attempt - Rule']['action.notable.param.next_steps'])

    def test_plan_text(self):
        plan = read_json(EXPLOIT_PLAN)
        # TA-18: the Agentic SOC, not the AI SOC analyst
        self.assertIn('Also grounds the Agentic SOC,', plan['description'])
        self.assertNotIn('AI SOC analyst', plan['description'])
        tasks = dict((t['name'], t) for ph in plan['phases'] for t in ph['tasks'])
        # GT-13: no run_id the attendee is never shown
        self.assertNotIn('run_id', tasks['Patch every affected server through PatchBot']['description'])
        self.assertIn('Record both change IDs in the task notes.', tasks['Patch every affected server through PatchBot']['description'])
        searches = [x['spl'] for t in tasks.values() for x in t['suggestions']['searches']]
        # TA-17: any of the attack console's TEST-NET-3 addresses (.66, the retry .99, 4.27.0's .140)
        self.assertFalse([q for q in searches if '203.0.113.66' in q])
        self.assertEqual(len([q for q in searches if 'src="203.0.113.*"' in q]), 4)
        # TA-09: the Close search leaves the MCP Scanner's events out
        close = tasks['Confirm the automatic resolution']['suggestions']['searches'][0]['spl']
        self.assertIn('NOT sourcetype="pseudoco:patchbot:mcp_scan"', close)
        verify = tasks['Confirm every server has a verified fix']['suggestions']['searches'][0]['spl']
        self.assertIn('event_type="patch_installed"', verify)

    def test_no_lab_numbers_or_person_in_shipped_text(self):
        # TA-18: lab numbers moved; shipped text says "human"
        for path in [os.path.join(DEFAULT, 'savedsearches.conf'), EXPLOIT_PLAN, PLAN] + \
                [os.path.join(VIEWS, v + '.xml') for v in views()]:
            text = read_text(path)
            self.assertNotRegex(text, r'Lab \d', path)

    def test_the_1x_plan_runs_as_written(self):
        # TA-11: the 2.0.12 treatment. No placeholder, and every index search names its own time range.
        plan = read_json(PLAN)
        for phase in plan['phases']:
            for task in phase['tasks']:
                for s in task['suggestions']['searches']:
                    self.assertNotRegex(s['spl'], r'<[a-z_]+>|\$[a-z_]+\$', s['name'])
                    if not s['spl'].startswith('| inputlookup'):
                        self.assertRegex(s['spl'], r'earliest=-(24h|7d) latest=now', s['name'])
        self.assertNotRegex(json.dumps(plan), r'(?i)staging needs no change|rescans after each patch|Triage agent')
        self.assertIn('Also grounds the Agentic SOC,', plan['description'])

    def test_searches_read_4_27_0_change_events(self):
        # PseudoCo Assistant 4.27.0: change_expired and change_withdrawn (new events, status expired and withdrawn),
        # change_model on every change event, block_rule_removed on a reset. No search keys on a closed list of change
        # event types except the funnel, which counts only change_opened and change_approved.
        contract = read_text(REPO, 'docs', 'data-contract.md')
        for event in ('change_expired', 'change_withdrawn', 'changes_withdrawn', 'blocks_removed', 'skipped',
                      'sentinel-probe', 'from PseudoCo Assistant 4.27.0'):
            self.assertIn(event, contract)


if __name__ == '__main__':
    unittest.main()
