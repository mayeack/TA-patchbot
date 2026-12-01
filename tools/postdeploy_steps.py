# encoding=utf-8
"""
postdeploy_steps.py - the steps behind tools/postdeploy.py (dev-only; tools/
is never in the TA package). Transports, the per-step report, and one function
per step, each idempotent and each touching only TA-patchbot's own records:

  index patchbot, HEC token patchbot      (ACS, or the Victoria SH index
                                           manager and splunk_httpinput)
  default search index for the AI roles   (never widens srchIndexesAllowed)
  SOAR app "PatchBot" + asset "patchbot", SOAR app "Perimeter Firewall" +
  asset "perimeter_firewall"              (SOAR REST, token or basic)
  Exploited Vulnerability Response Plan   (KV mc_response_templates, task
                                           actions bound to each binding's app)
  investigation type exploited_vulnerability (Mission Control v1 API; the plan
                                           merged into response_template_ids)
  enable the detection and the resolve search
  AI SOC analyst opt-in for the detection (es_ai_settings ai_triage_detections,
                                           merged, preferred plan set)
  both connectors on "Ask for approval"   (es_ai_settings ai_triage_connectors,
                                           merged, keyed by the SOAR app id)

Shapes verified against Mission Control 6.5.1 source (ES 8.5.1) and, for the
two es_ai_settings stanzas, against the ES 8.8 stack prd-shw-0ac567cc25243a
(2026-11-19): ai_triage_detections = {enabled: {"<rule>+<app>": null},
settings: {"<rule>+<app>": {"preferred_response_template_id": "<id>"}}};
ai_triage_connectors = {connectors: {"<soar app id>": {is_ai_triage_enabled,
actions_ai_triage_status: {action: bool}, actions_policy: {action: {"prompt":
{"required": true}}}, default_asset_id}}}, where prompt.required is the UI's
"Ask for approval".

Secrets (Splunk password or token, ACS token, SOAR token, the PatchBot access
key and automation token) come from the environment, are never printed (only
their last 4 characters), and bodies that carry them are posted quietly.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import base64
import io
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, 'bin'))

import patchbot_es as es  # noqa: E402  (names shared with the shipped resolve command)

APP_NAME = es.APP_NAME
MC_NS = es.MC_NS
INDEX = 'patchbot'
HEC_NAME = 'patchbot'
HEC_SOURCETYPE = 'pseudoco:patchbot:tool'
AI_ROLES = ('admin', 'ess_admin', 'ess_analyst')
DETECTION = es.DETECTION
RESOLVE_SEARCH = es.RESOLVE_SEARCH
INVESTIGATION_TYPE = es.INVESTIGATION_TYPE
PLAN_PATH = os.path.join(REPO, 'default', 'data', 'response_plans', 'patchbot_exploited_vulnerability.json')
SOAR_APP_SRC = os.path.join(REPO, 'soar_apps', 'patchbot')
SOAR_APP_TGZ = os.path.join(REPO, 'soar_apps', 'patchbot.tgz')
SOAR_APP_NAME = 'PatchBot'
SOAR_ASSET_NAME = 'patchbot'
# Every action of the PatchBot connector (1.1.0 adds apply change): step 8 puts each on "Ask for approval", and
# the plan binds patch servers, then get change status and apply change (all Remediate since 2.0.16).
SOAR_ACTIONS = ('test connectivity', 'patch servers', 'get change status', 'apply change', 'scan toolchain')
FIREWALL_APP_SRC = os.path.join(REPO, 'soar_apps', 'perimeter_firewall')
FIREWALL_APP_TGZ = os.path.join(REPO, 'soar_apps', 'perimeter_firewall.tgz')
FIREWALL_APP_NAME = 'Perimeter Firewall'
FIREWALL_ASSET_NAME = 'perimeter_firewall'
FIREWALL_ACTIONS = ('test connectivity', 'block ip', 'unblock ip')
# The SOAR apps this TA installs, PatchBot first. Both run on the PseudoCo Assistant box, so both assets take the
# same base_url, access key and automation token.
PATCHBOT_SPEC = {'key': 'patchbot', 'name': SOAR_APP_NAME, 'asset': SOAR_ASSET_NAME, 'src': SOAR_APP_SRC,
                 'tgz': SOAR_APP_TGZ, 'actions': SOAR_ACTIONS, 'tags': ['patchbot', 'workshop'],
                 'about': ('PatchBot automation API on {} (TA-patchbot 2.0, Splunk-first Agentic Patch Ops). '
                           'NOT simulated: patch servers and apply change patch the box\'s estate. Created by '
                           'tools/postdeploy.py.')}
FIREWALL_SPEC = {'key': 'perimeter_firewall', 'name': FIREWALL_APP_NAME, 'asset': FIREWALL_ASSET_NAME,
                 'src': FIREWALL_APP_SRC, 'tgz': FIREWALL_APP_TGZ, 'actions': FIREWALL_ACTIONS,
                 'tags': ['patchbot', 'workshop', 'firewall'],
                 'about': ('PseudoCo Perimeter Firewall on {} (TA-patchbot 2.0, Splunk-first Agentic Patch Ops): '
                           'the Contain task\'s block ip. NOT simulated: block ip changes the box\'s perimeter. '
                           'Created by tools/postdeploy.py.')}
SOAR_APPS = (PATCHBOT_SPEC, FIREWALL_SPEC)
TRIAGE_KEY = '{}+{}'.format(DETECTION, APP_NAME)
URI_SAFE = "!~*'()"        # encodeURIComponent leaves these literal (Mission Control plan encoding)
# The response plan's shape by Mission Control version (step 5 reports the one it wrote):
#   6.8 and later (ES 8.8): plain text; a plan action is bound by its SOAR app_action id.
#   6.6 and 6.7 (ES 8.6): plain text; actions bound by name. Mission Control 6.6.1 shows URL-encoded
#     plan text undecoded (%3A, %2C, %3B, %3D, every %20), so plain text starts here. Binding by name
#     is carried over from 6.5 and has not been run live on 6.6.
#   older (ES 8.5, the 6.5.1 source): every string URL-encoded; actions bound by name.
MC_PLAIN_FROM = (6, 6)
MC_ACTION_ID_FROM = (6, 8)
PLAN_ES88, PLAN_ES86, PLAN_LEGACY = 'es88', 'es86', 'legacy'
PLAN_FORMATS = {
    PLAN_ES88: 'plain text, actions by SOAR id',
    PLAN_ES86: 'plain text, actions by name',
    PLAN_LEGACY: 'URL-encoded, actions by name',
}
ESCAPE = re.compile(r'%[0-9A-Fa-f]{2}')


def last4(secret):
    secret = str(secret or '')
    return '...' + secret[-4:] if len(secret) >= 8 else '(set)' if secret else '(empty)'


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

class Reporter(object):
    """('OK'|'SKIP'|'FAIL', step, detail) rows, echoed as they happen."""

    def __init__(self, echo=None):
        self.rows = []
        self.echo = echo

    def _add(self, status, step, detail):
        self.rows.append((status, step, detail))
        if self.echo:
            self.echo('  [{:>4}] {}{}'.format(status, step, ' - ' + detail if detail else ''))

    def ok(self, step, detail=''):
        self._add('OK', step, detail)

    def skip(self, step, detail=''):
        self._add('SKIP', step, detail)

    def fail(self, step, detail=''):
        self._add('FAIL', step, detail)

    def failures(self):
        return sum(1 for status, _, _ in self.rows if status == 'FAIL')


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def ssl_context(verify):
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def http_request(context, url, method='GET', body=None, headers=None, timeout=120):
    """(status, text); never raises. A network or TLS failure is status 0."""
    request = urllib.request.Request(url, data=body, method=method)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
            return response.getcode(), response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8', 'replace')
    except Exception as exc:  # noqa: BLE001
        return 0, '{}: {}'.format(type(exc).__name__, exc)


def parse(text):
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def short(text, limit=200):
    return ' '.join(str(text or '').split())[:limit]


class Splunkd(object):
    """splunkd REST (:8089) with basic auth or a Splunk authentication token.
    Every URL gets output_mode=json. dry_run turns writes into printed no-ops
    that return (200, '{}'); quiet writes print the URL only."""

    def __init__(self, mgmt_url, username=None, password=None, token=None, verify=True,
                 dry_run=False, echo=None):
        self.mgmt = mgmt_url.rstrip('/')
        self.username, self.password, self.token = username, password, token
        self.context = ssl_context(verify)
        self.dry_run, self.echo = dry_run, echo

    def _headers(self, content_type=None):
        if self.token:
            headers = {'Authorization': 'Bearer ' + self.token}
        else:
            cred = '{}:{}'.format(self.username, self.password).encode('utf-8')
            headers = {'Authorization': 'Basic ' + base64.b64encode(cred).decode('ascii')}
        if content_type:
            headers['Content-Type'] = content_type
        return headers

    def call(self, path, method='GET', form=None, json_body=None, query=None, quiet=False, timeout=120):
        query = dict(query or {})
        query['output_mode'] = 'json'
        url = '{}{}?{}'.format(self.mgmt, path, urllib.parse.urlencode(query))
        if self.dry_run and method != 'GET':
            if self.echo:
                self.echo('       DRY-RUN {} {}'.format(method, url))
                if not quiet:
                    self.echo('       DRY-RUN body: {}'.format(short(json.dumps(
                        json_body if json_body is not None else form), 300)))
            return 200, '{}'
        if json_body is not None:
            return http_request(self.context, url, method, json.dumps(json_body).encode('utf-8'),
                                self._headers('application/json'), timeout)
        body = urllib.parse.urlencode(form, doseq=True).encode('utf-8') if form is not None else None
        return http_request(self.context, url, method, body,
                            self._headers('application/x-www-form-urlencoded' if body is not None else None),
                            timeout)

    def get_json(self, path, query=None):
        code, text = self.call(path, query=query)
        return code, parse(text) if code == 200 else None


class Acs(object):
    """Admin Config Service (admin.splunk.com), addressed by stack name."""

    def __init__(self, stack, token, dry_run=False, echo=None):
        self.stack, self.token = stack, token
        self.context = ssl_context(True)
        self.dry_run, self.echo = dry_run, echo

    def call(self, path, method='GET', payload=None, quiet=False):
        url = 'https://admin.splunk.com/{}/adminconfig/v2{}'.format(self.stack, path)
        if self.dry_run and method != 'GET':
            if self.echo:
                self.echo('       DRY-RUN {} {}'.format(method, url))
                if not quiet:
                    self.echo('       DRY-RUN body: {}'.format(short(json.dumps(payload), 300)))
            return 200, '{}'
        body = json.dumps(payload).encode('utf-8') if payload is not None else None
        return http_request(self.context, url, method, body, {
            'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'})


# ---------------------------------------------------------------------------
# SOAR transports
# ---------------------------------------------------------------------------

class SoarDirect(object):
    """SOAR REST with ph-auth-token (preferred) or basic auth. TLS verified."""

    name = 'SOAR REST'
    can_write = True

    def __init__(self, url, token=None, username=None, password=None, dry_run=False, echo=None, verify=True):
        self.base = url.rstrip('/')
        self.token, self.username, self.password = token, username, password
        self.context = ssl_context(verify)
        self.dry_run, self.echo = dry_run, echo
        self.version = None

    def _headers(self, json_body=False):
        headers = {'Accept': 'application/json'}
        if self.token:
            headers['ph-auth-token'] = self.token
        else:
            cred = '{}:{}'.format(self.username, self.password).encode('utf-8')
            headers['Authorization'] = 'Basic ' + base64.b64encode(cred).decode('ascii')
        if json_body:
            headers['Content-Type'] = 'application/json'
        return headers

    def get(self, path):
        code, text = http_request(self.context, self.base + path, 'GET', headers=self._headers())
        return code, parse(text)

    def post(self, path, payload, quiet=False, timeout=240):
        if self.dry_run:
            if self.echo:
                self.echo('       DRY-RUN POST {}{}'.format(self.base, path))
                if not quiet:
                    self.echo('       DRY-RUN body: {}'.format(short(json.dumps(payload), 300)))
            return 200, {'success': True, 'id': None, 'dry_run': True}
        code, text = http_request(self.context, self.base + path, 'POST', json.dumps(payload).encode('utf-8'),
                                  self._headers(json_body=True), timeout)
        return code, parse(text) or {'raw': short(text)}

    def paired(self):
        code, data = self.get('/rest/version')
        self.version = data.get('version') if code == 200 and isinstance(data, dict) else None
        return self.version is not None

    def find_one(self, resource, name):
        query = urllib.parse.urlencode({'_filter_name': json.dumps(name), 'page_size': 10})
        code, data = self.get('/rest/{}?{}'.format(resource, query))
        for item in (data or {}).get('data') or [] if code == 200 and isinstance(data, dict) else []:
            if item.get('name') == name:
                return item
        return None

    def app_actions(self, app_id):
        query = urllib.parse.urlencode({'_filter_app': app_id, 'page_size': 200})
        code, data = self.get('/rest/app_action?{}'.format(query))
        if code != 200 or not isinstance(data, dict):
            return {}
        return dict((item.get('action'), item) for item in data.get('data') or [])

    def install_app(self, tgz_bytes):
        code, data = self.post('/rest/app', {'app': base64.b64encode(tgz_bytes).decode('ascii')}, quiet=True)
        if code == 200 and isinstance(data, dict) and data.get('success'):
            return data, None
        return None, 'HTTP {} {}'.format(code, short(data))


class SoarViaEsProxy(object):
    """SOAR through Mission Control's pairing proxy (no SOAR credential).
    Read-only here: it finds the app, the asset and the app's actions so the
    plan can be bound when the app was installed by hand."""

    name = 'ES pairing proxy'
    can_write = False

    def __init__(self, splunkd):
        self.splunkd = splunkd
        self.version = None

    def _get(self, route, params=None):
        code, text = self.splunkd.call('{}/v1/soar/{}'.format(MC_NS, route), query=params)
        return code, parse(text)

    @staticmethod
    def _rows(data):
        if isinstance(data, dict):
            if isinstance(data.get('data'), list):
                return data['data']
            payload = data.get('payload')
            if isinstance(payload, dict) and isinstance(payload.get('data'), list):
                return payload['data']
        return []

    def paired(self):
        code, data = self._get('version')
        self.version = data.get('version') if code == 200 and isinstance(data, dict) else None
        return self.version is not None

    def find_one(self, resource, name):
        code, data = self._get(resource, {'_filter_name': json.dumps(name), 'page_size': 10})
        for item in self._rows(data):
            if item.get('name') == name:
                return item
        return None

    def app_actions(self, app_id):
        """Action names only: the proxy's app record lists _pretty_actions (with pretty=true on ES 8.8)
        but never the app_action ids an ES 8.8 plan binds by."""
        code, data = self._get('app/{}'.format(app_id), {'pretty': 'true'})
        record = (data or {}).get('payload', data) if isinstance(data, dict) else {}
        return dict((item.get('name'), {'action': item.get('name'), 'type': item.get('type', 'generic')})
                    for item in (record or {}).get('_pretty_actions') or [])


# ---------------------------------------------------------------------------
# Splunk platform steps
# ---------------------------------------------------------------------------

def step_index(splunkd, acs, rep, label='1. index patchbot'):
    """ACS when a token is given; otherwise the Victoria search head's index
    manager (/services/cluster_blaster_indexes/sh_indexes_manager), which is
    what Splunk Web's Indexes page writes to on Splunk Cloud."""
    if acs is not None:
        code, text = acs.call('/indexes/' + INDEX)
        if code == 200:
            rep.ok(label, 'exists (ACS)')
            return
        code, text = acs.call('/indexes', 'POST', {'name': INDEX, 'datatype': 'event', 'searchableDays': 90})
        if code in (200, 201, 202):
            rep.ok(label, 'created through ACS (can take a few minutes to appear)')
        else:
            rep.fail(label, 'ACS HTTP {} {}'.format(code, short(text)))
        return
    code, data = splunkd.get_json('/services/data/indexes/' + INDEX)
    if code == 200:
        rep.ok(label, 'exists')
        return
    code, text = splunkd.call('/services/cluster_blaster_indexes/sh_indexes_manager', 'POST', form={
        'name': INDEX, 'datatype': 'event', 'frozenTimePeriodInSecs': str(90 * 86400),
        'maxGlobalDataSizeMB': '0', 'maxGlobalRawDataSizeMB': '0'})
    if code in (200, 201):
        rep.ok(label, 'created through the search head index manager (90 days)')
    elif code == 404:
        rep.fail(label, 'no ACS token and no Victoria index manager here: create index {} by hand '
                        '(Settings > Indexes)'.format(INDEX))
    else:
        rep.fail(label, 'HTTP {} {}'.format(code, short(text)))


def step_hec(splunkd, acs, rep, out, label='2. HEC token patchbot'):
    """A HEC token for PatchBot: default index patchbot, the only index it may
    write to. The token value goes to `out` (written 0600 by the caller) and is
    reported by its last 4 characters only."""
    if acs is not None:
        code, text = acs.call('/inputs/http-event-collectors/' + HEC_NAME)
        data = parse(text) or {}
        if code == 200:
            spec = data.get('spec', data) if isinstance(data, dict) else {}
            out['hec_token'] = spec.get('token') or (data.get('http-event-collector') or {}).get('token')
            rep.ok(label, 'exists (ACS, token {})'.format(last4(out.get('hec_token'))))
            return
        code, text = acs.call('/inputs/http-event-collectors', 'POST', {
            'name': HEC_NAME, 'defaultIndex': INDEX, 'allowedIndexes': [INDEX],
            'defaultSourcetype': HEC_SOURCETYPE, 'disabled': False}, quiet=True)
        data = parse(text) or {}
        if code in (200, 201, 202):
            out['hec_token'] = (data.get('http-event-collector') or data).get('token') if isinstance(data, dict) else None
            rep.ok(label, 'created through ACS (token {})'.format(last4(out.get('hec_token'))))
        else:
            rep.fail(label, 'ACS HTTP {} {}'.format(code, short(text)))
        return
    path = '/servicesNS/nobody/splunk_httpinput/data/inputs/http'
    code, data = splunkd.get_json(path + '/' + urllib.parse.quote('http://' + HEC_NAME, safe=''))
    if code != 200:
        code, text = splunkd.call(path, 'POST', form={
            'name': HEC_NAME, 'index': INDEX, 'indexes': INDEX, 'sourcetype': HEC_SOURCETYPE,
            'description': 'PatchBot (TA-patchbot): PseudoCo Assistant PatchBot events'}, quiet=True)
        if code not in (200, 201):
            rep.fail(label, 'HTTP {} {}'.format(code, short(text)))
            return
        data = parse(text) if not splunkd.dry_run else None
        created = True
    else:
        created = False
    try:
        out['hec_token'] = data['entry'][0]['content'].get('token')
    except (TypeError, KeyError, IndexError):
        out['hec_token'] = None
    rep.ok(label, '{} (token {})'.format('created' if created else 'exists', last4(out.get('hec_token'))))


def _as_list(value):
    if not value:
        return []
    return [value] if isinstance(value, str) else list(value)


def step_role_indexes(splunkd, rep, label='3. default search index'):
    """Add patchbot to srchIndexesDefault of the roles the AI SOC analyst's
    evidence searches run under (they carry no index=). Never widens
    srchIndexesAllowed: a role that cannot already search it is reported."""
    import fnmatch
    for role in AI_ROLES:
        row = '{} for {}'.format(label, role)
        path = '/services/authorization/roles/' + urllib.parse.quote(role, safe='')
        code, data = splunkd.get_json(path)
        if code == 404:
            rep.skip(row, 'role not on this stack')
            continue
        try:
            content = data['entry'][0]['content']
        except (TypeError, KeyError, IndexError):
            rep.fail(row, 'HTTP {}: could not read the role'.format(code))
            continue
        defaults = _as_list(content.get('srchIndexesDefault'))
        if INDEX in defaults:
            rep.ok(row, 'already includes {}'.format(INDEX))
            continue
        allowed = _as_list(content.get('srchIndexesAllowed')) + _as_list(content.get('imported_srchIndexesAllowed'))
        if not any(fnmatch.fnmatchcase(INDEX, pattern) for pattern in allowed):
            rep.fail(row, '{} is not in srchIndexesAllowed; grant search access first (not done here)'.format(INDEX))
            continue
        code, text = splunkd.call(path, 'POST', form={'srchIndexesDefault': defaults + [INDEX]})
        if code in (200, 201):
            rep.ok(row, ', '.join(defaults + [INDEX]))
        else:
            rep.fail(row, 'HTTP {} {}'.format(code, short(text)))


def saved_search_path(name):
    return '/servicesNS/nobody/{}/saved/searches/{}'.format(APP_NAME, urllib.parse.quote(name, safe=''))


def step_enable_searches(splunkd, rep, label='6. enable'):
    for name in (DETECTION, RESOLVE_SEARCH):
        row = '{} "{}"'.format(label, name)
        code, text = splunkd.call(saved_search_path(name), 'POST', form={'disabled': '0'})
        if code in (200, 201):
            rep.ok(row)
        elif code == 404:
            rep.fail(row, 'not found: is TA-patchbot 2.0 installed?')
        else:
            rep.fail(row, 'HTTP {} {}'.format(code, short(text)))


# ---------------------------------------------------------------------------
# SOAR steps
# ---------------------------------------------------------------------------

def soar_app_version(spec=PATCHBOT_SPEC):
    with io.open(os.path.join(spec['src'], spec['key'] + '.json'), encoding='utf-8') as handle:
        return json.load(handle).get('app_version')


def soar_app_tgz(spec=PATCHBOT_SPEC):
    if os.path.exists(spec['tgz']):
        with open(spec['tgz'], 'rb') as handle:
            return handle.read()
    import importlib.util
    module_spec = importlib.util.spec_from_file_location('patchbot_soar_build', os.path.join(HERE, 'soar', 'build.py'))
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return module.build_tgz(spec['src'])


def step_soar_app(soar, rep, label=None, spec=PATCHBOT_SPEC):
    label = label or '4. SOAR app {}'.format(spec['name'])
    wanted = soar_app_version(spec)
    app = soar.find_one('app', spec['name'])
    if app and app.get('app_version') == wanted:
        rep.ok(label, 'installed (id {}, v{})'.format(app.get('id'), wanted))
        return app
    if not soar.can_write:
        rep.fail(label, '{} via {}: install soar_apps/{}.tgz in SOAR (Apps > Install App), or pass '
                        '--soar-url with $SOAR_AUTH_TOKEN'.format('v{} found, v{} wanted'.format(
                            app.get('app_version'), wanted) if app else 'not installed', soar.name, spec['key']))
        return app
    result, error = soar.install_app(soar_app_tgz(spec))
    if soar.dry_run:
        rep.ok(label, 'dry-run: would {} v{}'.format('update to' if app else 'install', wanted))
        return app or {'id': None, 'name': spec['name'], 'app_version': wanted}
    if error:
        rep.fail(label, error)
        return app
    app = soar.find_one('app', spec['name']) or {'id': (result or {}).get('id'), 'name': spec['name']}
    rep.ok(label, 'installed v{} (id {})'.format(wanted, app.get('id')))
    return app


def asset_record(app, base_url, access_key, automation_token, verify_ssl, spec=PATCHBOT_SPEC):
    return {
        'name': spec['asset'],
        'product_vendor': 'PseudoCo',
        'product_name': spec['name'],
        'app': (app or {}).get('id'),
        'description': spec['about'].format(urllib.parse.urlsplit(base_url).netloc),
        'configuration': {'base_url': base_url, 'access_key': access_key,
                          'automation_token': automation_token, 'verify_ssl': bool(verify_ssl)},
        'tags': list(spec['tags']),
    }


def step_soar_asset(soar, rep, app, base_url, access_key, automation_token, verify_ssl,
                    label=None, spec=PATCHBOT_SPEC):
    label = label or '4. SOAR asset {}'.format(spec['asset'])
    existing = soar.find_one('asset', spec['asset'])
    missing = [name for name, value in (('--patchbot-url', base_url), ('$PATCHBOT_ACCESS_KEY', access_key),
                                        ('$PATCHBOT_AUTOMATION_TOKEN', automation_token)) if not value]
    if missing:
        if existing:
            rep.ok(label, 'exists (id {}); not updated: {} not set'.format(existing.get('id'), ', '.join(missing)))
        else:
            rep.fail(label, 'set {} to create it'.format(', '.join(missing)))
        return existing
    if not soar.can_write:
        rep.fail(label, 'creating it needs SOAR REST (--soar-url with $SOAR_AUTH_TOKEN)')
        return existing
    record = asset_record(app, base_url, access_key, automation_token, verify_ssl, spec)
    path = '/rest/asset/{}'.format(existing['id']) if existing else '/rest/asset'
    code, data = soar.post(path, record, quiet=True)
    if soar.dry_run:
        rep.ok(label, 'dry-run: would {} it (base_url {}, key {}, token {})'.format(
            'update' if existing else 'create', base_url, last4(access_key), last4(automation_token)))
        return existing or {'id': None, 'name': spec['asset']}
    if code == 200 and isinstance(data, dict) and (data.get('success') or data.get('id')):
        asset = soar.find_one('asset', spec['asset']) or {'id': data.get('id'), 'name': spec['asset']}
        rep.ok(label, '{} (id {}, {}, key {}, token {})'.format(
            'updated' if existing else 'created', asset.get('id'), base_url, last4(access_key),
            last4(automation_token)))
        return asset
    rep.fail(label, 'HTTP {} {}'.format(code, short(data)))
    return existing


def step_soar_smoke(soar, rep, app, asset, label='4. SOAR smoke test'):
    """test connectivity on a scratch container: read-only, it proves the asset's
    URL and both credentials, and PatchBot's answer says whether the box applies a
    normal change on approval (PATCHBOT_APPLY_ON_APPROVAL: on until the plan carries
    apply change, off afterwards; tools/es-premier-runbook.md has the order). Never
    runs patch servers, apply change or block ip."""
    if soar.dry_run:
        rep.ok(label, 'dry-run: would run test connectivity on a scratch container')
        return
    if not (soar.can_write and app and asset and app.get('id') and asset.get('id')):
        rep.skip(label, 'app or asset not available')
        return
    code, data = soar.post('/rest/container', {
        'name': '{} smoke test {}'.format((app or {}).get('name') or 'PatchBot',
                                          time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())),
        'label': 'events', 'severity': 'low', 'tags': ['patchbot', 'smoke-test'],
        'description': 'Scratch container from TA-patchbot tools/postdeploy.py (test connectivity). Safe to delete.'})
    if code != 200 or not isinstance(data, dict) or not data.get('id'):
        rep.fail(label, 'could not create a scratch container: HTTP {} {}'.format(code, short(data)))
        return
    container = data['id']
    code, run = soar.post('/rest/action_run', {
        'action': 'test connectivity', 'type': 'test', 'name': 'postdeploy smoke test',
        'container_id': container, 'run_automation': False,
        'targets': [{'assets': [asset['name']], 'app_id': app['id'], 'parameters': [{}]}]})
    run_id = (run or {}).get('action_run_id') or (run or {}).get('id') if isinstance(run, dict) else None
    record, deadline = {}, time.time() + 90
    while run_id and time.time() < deadline:
        code, record = soar.get('/rest/action_run/{}'.format(run_id))
        if isinstance(record, dict) and record.get('status') not in ('running', 'pending', None, ''):
            break
        time.sleep(3)
    if isinstance(record, dict) and record.get('status') == 'success':
        rep.ok(label, short(record.get('message'), 140) or 'success')
    else:
        rep.fail(label, short((record or {}).get('message') if isinstance(record, dict) else record) or
                 'no result within 90 s')
    soar.post('/rest/container/{}'.format(container), {'status': 'closed'}, quiet=True)


# ---------------------------------------------------------------------------
# Enterprise Security steps
# ---------------------------------------------------------------------------

def load_plan(path=PLAN_PATH):
    with io.open(path, encoding='utf-8') as handle:
        plan = json.load(handle)
    plan.pop('_comment', None)
    return plan


def encode_plan(obj):
    """URL-encode every string value (never keys), as Mission Control stores
    them; drop _comment keys."""
    if isinstance(obj, dict):
        return dict((k, encode_plan(v)) for k, v in obj.items() if not k.startswith('_comment'))
    if isinstance(obj, list):
        return [encode_plan(v) for v in obj]
    if isinstance(obj, str):
        return urllib.parse.quote(obj, safe=URI_SAFE)
    return obj


def decode_plan(obj):
    if isinstance(obj, dict):
        return dict((k, decode_plan(v)) for k, v in obj.items())
    if isinstance(obj, list):
        return [decode_plan(v) for v in obj]
    if isinstance(obj, str):
        return urllib.parse.unquote(obj)
    return obj


def iter_tasks(plan):
    for phase in plan.get('phases') or []:
        for task in phase.get('tasks') or []:
            yield phase, task


def mc_version(splunkd):
    """Mission Control's version as a tuple, (6, 8, 0) on ES 8.8; None if it cannot be read."""
    code, data = splunkd.get_json('/services/apps/local/missioncontrol')
    try:
        raw = data['entry'][0]['content']['version']
    except (TypeError, KeyError, IndexError):
        return None
    numbers = re.findall(r'\d+', str(raw))
    return tuple(int(n) for n in numbers[:3]) if numbers else None


def plan_format(version):
    """es88 (plain text, actions by SOAR id) from Mission Control 6.8; es86 (plain text, actions by name)
    on 6.6 and 6.7; legacy (URL-encoded, actions by name) before 6.6 and when the version cannot be
    read, which is what the TA wrote before ES 8.8."""
    mc = tuple(version[:2]) if version else None
    if mc and mc >= MC_ACTION_ID_FROM:
        return PLAN_ES88
    if mc and mc >= MC_PLAIN_FROM:
        return PLAN_ES86
    return PLAN_LEGACY


def names_encoded(plan):
    """True when a plan's phase or task names hold %XX escapes, as in a plan an older TA wrote
    URL-encoded. Names only: a plain plan's suggested searches may hold SPL like "%ab"."""
    return any(ESCAPE.search(str(phase.get('name') or '')) or ESCAPE.search(str(task.get('name') or ''))
               for phase, task in iter_tasks(plan))


def parse_action_ids(text):
    """'patch servers=2794,get change status=2795,apply change=2797' -> {'patch servers': '2794', ...}."""
    out = {}
    for part in (text or '').split(','):
        name, sep, value = part.partition('=')
        if sep and name.strip() and value.strip().isdigit():
            out[name.strip()] = value.strip()
    return out


def mc_shape(plan, now):
    """Give phases, tasks and suggestion items the fields the ES UI writes and Mission Control 6.8 reads:
    stable ids (uuid5 of the plan key and names, so a re-run keeps them), create and update times, and a
    task's working fields. Without a phase id, Start investigation fails ("Failure when ingesting
    finding": KeyError 'id' in create_response_plans, ES 8.8)."""
    def stable_id(*parts):
        return str(uuid.uuid5(uuid.NAMESPACE_URL, '/'.join([plan['_key']] + [str(p) for p in parts])))

    for phase in plan.get('phases') or []:
        phase.setdefault('id', stable_id('phase', phase.get('name')))
        phase.setdefault('create_time', now)
        phase.setdefault('update_time', now)
        for task in phase.get('tasks') or []:
            where = ('task', phase.get('name'), task.get('name'))
            task.setdefault('id', stable_id(*where))
            task.setdefault('tag', stable_id(*(where + ('tag',))))
            for key, value in (('create_time', now), ('update_time', now), ('status', 'Pending'),
                               ('is_note_required', False), ('files', []), ('notes', []), ('start_time', 0),
                               ('end_time', 0), ('total_time_taken', 0), ('ai_executed', False),
                               ('ai_summary', ''), ('owner', '')):
                task.setdefault(key, value)
            suggestions = task.setdefault('suggestions', {})
            for kind in ('actions', 'searches', 'playbooks'):
                for i, item in enumerate(suggestions.setdefault(kind, [])):
                    item.setdefault('id', stable_id(*(where + (kind, i, item.get('name')))))
                    item.setdefault('create_time', now)
                    item.setdefault('update_time', now)
    return plan


def bind_actions(plan, app, asset, actions, rep, label, fmt=PLAN_LEGACY, action_ids=None, others=None):
    """suggestions.soar_binding[] -> Mission Control Action records in
    suggestions.actions[]; soar_binding is always stripped. Returns (bound, dropped).
    Each binding names its app_name: PatchBot's resolve to app/asset/actions, any other app's to
    others[app_name] = (app, asset, actions). An app with no record yet drops its bindings.
    legacy and es86 (Mission Control 6.5 to 6.7): action = the action name, type = the action type, as the
    missioncontrol Action model takes it. es88 (Mission Control 6.8), as the ES UI writes it: action = the SOAR
    app_action id (from SOAR's app_action records, or action_ids), type = the action name, name
    "<action> - <app>", last_job_id 0. An es88 binding with no id is left out and reported."""
    bound = dropped = 0
    for phase, task in iter_tasks(plan):
        suggestions = task.get('suggestions') or {}
        for binding in suggestions.pop('soar_binding', None) or []:
            row = '{} "{}" -> {}'.format(label, task.get('name', '?')[:40], binding.get('action'))
            app_name = binding.get('app_name') or SOAR_APP_NAME
            if app_name == SOAR_APP_NAME:
                b_app, b_asset, b_actions = app, asset, actions
            else:
                b_app, b_asset, b_actions = (others or {}).get(app_name) or (None, None, {})
            b_actions = b_actions or {}
            if not (b_app and b_asset and b_app.get('id') is not None and b_asset.get('id') is not None):
                dropped += 1
                continue
            if b_actions and binding.get('action') not in b_actions:
                rep.fail(row, 'action not offered by the {} app'.format(app_name))
                dropped += 1
                continue
            record = {
                'last_job_id': None,
                'name': binding.get('name') or '{} ({})'.format(binding['action'], app_name),
                'description': binding.get('description', ''),
                'action': binding['action'],
                'type': binding.get('type') or (b_actions.get(binding['action']) or {}).get('type') or 'generic',
                'app_id': b_app['id'],
                'asset': b_asset['id'],
                'parameters': list(binding.get('parameters') or [{}]),
            }
            if fmt == PLAN_ES88:
                action_id = (action_ids or {}).get(binding['action']) or (b_actions.get(binding['action']) or {}).get('id')
                if action_id in (None, ''):
                    rep.fail(row, 'no SOAR action id: ES 8.8 binds a plan action by its id. Give SOAR credentials '
                                  '(the id comes from SOAR\'s app_action records; the ES pairing proxy does not '
                                  'return it) or --soar-action-ids "{}=<id>"'.format(binding['action']))
                    dropped += 1
                    continue
                record.update(action=str(action_id), type=binding['action'], last_job_id=0,
                              name='{} - {}'.format(binding['action'], app_name))
            suggestions.setdefault('actions', []).append(record)
            bound += 1
    return bound, dropped


def preserve_live_actions(plan, live, fmt=PLAN_LEGACY):
    """Keep actions/playbooks an analyst attached in the ES UI on any task the
    seed leaves without them (matched on phase and task name). A live plan an
    older TA wrote URL-encoded is decoded first, so its names match and the
    actions it keeps are written in plain text."""
    if not isinstance(live, dict):
        return 0
    readable = decode_plan(live) if fmt == PLAN_LEGACY or names_encoded(live) else live
    existing = dict(((p.get('name'), t.get('name')), t.get('suggestions') or {})
                    for p, t in iter_tasks(readable))
    kept = 0
    for phase, task in iter_tasks(plan):
        old = existing.get((phase.get('name'), task.get('name'))) or {}
        suggestions = task.setdefault('suggestions', {'searches': [], 'actions': [], 'playbooks': []})
        took = False
        for key in ('actions', 'playbooks'):
            if not suggestions.get(key) and old.get(key):
                suggestions[key] = old[key]
                took = True
        kept += 1 if took else 0
    return kept


def kv_path(collection, key=None):
    base = '{}/storage/collections/data/{}'.format(MC_NS, collection)
    return base + '/' + urllib.parse.quote(key, safe='') if key else base


def step_plan(splunkd, rep, app=None, asset=None, actions=None, label='5. response plan', action_ids=None,
              others=None):
    """Upsert the Exploited Vulnerability Response Plan into
    mc_response_templates, in the shape this stack's Mission Control reads
    (plan_format). Returns its template_id."""
    plan = load_plan()
    version = mc_version(splunkd)
    fmt = plan_format(version)
    code, live = splunkd.get_json(kv_path('mc_response_templates', plan['_key']))
    live = live if code == 200 and isinstance(live, dict) else None
    bound, dropped = bind_actions(plan, app, asset, actions or {}, rep, label, fmt, action_ids, others)
    kept = preserve_live_actions(plan, live, fmt)
    now = int(time.time())
    plan['create_time'] = (live or {}).get('create_time') or now
    plan['update_time'] = now
    plan.setdefault('generation_origin', 'manual')
    mc_shape(plan, now)
    record = encode_plan(plan) if fmt == PLAN_LEGACY else json.loads(json.dumps(plan))
    record['_key'] = plan['_key']
    rep.ok(label + ' format', '{} (Mission Control {})'.format(
        PLAN_FORMATS[fmt], '.'.join(str(n) for n in version) if version else 'version unknown'))
    code, text = splunkd.call(kv_path('mc_response_templates', plan['_key']), 'POST', json_body=record)
    how = 'updated'
    if code not in (200, 201):
        code, text = splunkd.call(kv_path('mc_response_templates'), 'POST', json_body=record)
        how = 'created'
    if code not in (200, 201):
        rep.fail('{} "{}"'.format(label, plan['name']), 'HTTP {} {}'.format(code, short(text)))
        return None
    rep.ok('{} "{}"'.format(label, plan['name']), '{} (template_id {})'.format(how, plan['template_id']))
    if bound:
        rep.ok(label + ' SOAR actions', 'bound {} task action(s) to {} asset {}{}'.format(
            bound, SOAR_APP_NAME, (asset or {}).get('id'), ''.join(
                ', {} asset {}'.format(name, (pair[1] or {}).get('id')) for name, pair in sorted((others or {}).items())
                if pair and pair[1])))
        if dropped:
            rep.skip(label + ' SOAR actions not bound', '{} binding(s) not resolved (an app or asset is missing, '
                                                        'or see the rows above)'.format(dropped))
    elif dropped and not (app and asset):
        rep.skip(label + ' SOAR actions', '{} binding(s) not resolved (no PatchBot app/asset yet); {} task(s) '
                                          'kept live actions; re-run after step 4'.format(dropped, kept))
    elif dropped:
        rep.skip(label + ' SOAR actions', '{} binding(s) not resolved (see the rows above); {} task(s) '
                                          'kept live actions'.format(dropped, kept))
    return plan['template_id']


def step_investigation_type(splunkd, rep, template_id, label='5. investigation type'):
    """Read exploited_vulnerability first: create it with the plan when it is
    missing, add the plan to an existing type's response_template_ids when it
    lacks it (PUT replaces the record, so the other plans on it are carried
    over), and write nothing when the plan is already there. Mission Control
    answers DELETE on a type with 405, so a type outlives the TA (README,
    Uninstall)."""
    row = '{} {}'.format(label, INVESTIGATION_TYPE)
    base = '{}/v1/investigationtypes'.format(MC_NS)
    path = base + '/' + urllib.parse.quote(INVESTIGATION_TYPE, safe='')
    description = ('Exploited vulnerability: a server answered exploitation of a CVE that is still open '
                   '(TA-patchbot). Response plan: Exploited Vulnerability Response Plan.')
    code, text = splunkd.call(path)
    current = parse(text) if code == 200 else None
    if isinstance(current, dict) and 'entry' in current:
        current = (current.get('entry') or [{}])[0].get('content') or {}
    if code == 200 and isinstance(current, dict):
        ids = list(current.get('response_template_ids') or [])
        if template_id in ids:
            rep.ok(row, 'exists with the plan ({} plan(s))'.format(len(ids)))
            return
        code, text = splunkd.call(path, 'PUT', json_body={
            'incident_type': INVESTIGATION_TYPE, 'description': current.get('description') or description,
            'response_template_ids': ids + [template_id]})
        if code in (200, 201):
            rep.ok(row, 'existed; plan added ({} plan(s))'.format(len(ids) + 1))
        else:
            rep.fail(row, 'existed; adding the plan failed: HTTP {} {}'.format(code, short(text)))
        return
    if code != 404:
        rep.fail(row, 'could not read it: HTTP {} {}'.format(code, short(text)))
        return
    code, text = splunkd.call(base, 'POST', json_body={
        'incident_type': INVESTIGATION_TYPE, 'description': description, 'response_template_ids': [template_id]})
    if code in (200, 201):
        rep.ok(row, 'dry-run: would create it with the plan' if splunkd.dry_run else 'created with the plan')
    else:
        rep.fail(row, 'HTTP {} {}'.format(code, short(text)))


def _ai_settings(splunkd, stanza):
    code, data = splunkd.get_json('{}/configs/conf-es_ai_settings/{}'.format(MC_NS, stanza))
    try:
        return code, data['entry'][0]['content']
    except (TypeError, KeyError, IndexError):
        return code, None


def _json_field(content, key):
    raw = (content or {}).get(key)
    if raw in (None, ''):
        return {}
    value = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(value, dict):
        raise ValueError('{} is not a JSON object'.format(key))
    return value


def step_triage_detection(splunkd, rep, template_id, label='7. AI SOC analyst'):
    """Opt the detection in (es_ai_settings ai_triage_detections): merge
    enabled["<rule>+TA-patchbot"] = null and its settings'
    preferred_response_template_id. Every other detection is kept."""
    row = '{} detection opt-in'.format(label)
    code, content = _ai_settings(splunkd, 'ai_triage_detections')
    if content is None:
        rep.skip(row, 'es_ai_settings ai_triage_detections not readable (HTTP {}): ES 8.7+ Premier with a '
                      'paired SOAR has it; opt the detection in by hand'.format(code))
        return
    try:
        enabled, settings = _json_field(content, 'enabled'), _json_field(content, 'settings')
    except ValueError as exc:
        rep.fail(row, '{}; left unchanged'.format(exc))
        return
    wanted = {'preferred_response_template_id': template_id}
    if TRIAGE_KEY in enabled and (settings.get(TRIAGE_KEY) or {}).get('preferred_response_template_id') == template_id:
        rep.ok(row, 'already on, preferred plan set ({} detection(s) opted in)'.format(len(enabled)))
        return
    enabled[TRIAGE_KEY] = None
    settings[TRIAGE_KEY] = dict(settings.get(TRIAGE_KEY) or {}, **wanted)
    code, text = splunkd.call('{}/configs/conf-es_ai_settings/ai_triage_detections'.format(MC_NS), 'POST',
                              form={'enabled': json.dumps(enabled), 'settings': json.dumps(settings)})
    if code in (200, 201):
        rep.ok(row, 'on, preferred plan {} ({} detection(s) opted in)'.format(template_id, len(enabled)))
    else:
        rep.fail(row, 'HTTP {} {}'.format(code, short(text)))


def connector_record(current, asset_id, actions=SOAR_ACTIONS):
    record = dict(current or {})
    record['is_ai_triage_enabled'] = True
    record['actions_ai_triage_status'] = dict(record.get('actions_ai_triage_status') or {},
                                              **dict((a, True) for a in actions))
    policy = dict(record.get('actions_policy') or {})
    for action in actions:
        entry = dict(policy.get(action) or {})
        entry['prompt'] = dict(entry.get('prompt') or {}, required=True)
        policy[action] = entry
    record['actions_policy'] = policy
    if asset_id is not None:
        record['default_asset_id'] = str(asset_id)
    return record


def step_connector_approval(splunkd, rep, app, asset, label='8. Guided Response connector', spec=PATCHBOT_SPEC):
    """A connector on "Ask for approval" (es_ai_settings ai_triage_connectors):
    every action of the app allowed for the agent with prompt.required = true,
    its asset as default. Keyed by the SOAR app id; the other connectors are
    left as they are."""
    row = '{} {}'.format(label, spec['name'])
    if not (app and app.get('id') is not None):
        rep.skip(row, '{} SOAR app id unknown (step 4)'.format(spec['name']))
        return
    code, content = _ai_settings(splunkd, 'ai_triage_connectors')
    if content is None:
        rep.skip(row, 'es_ai_settings ai_triage_connectors not readable (HTTP {}): set {} to '
                      '"Ask for approval" by hand (Configure > AI > AI SOC analyst > Connectors)'.format(
                          code, spec['name']))
        return
    try:
        connectors = _json_field(content, 'connectors')
    except ValueError as exc:
        rep.fail(row, '{}; left unchanged'.format(exc))
        return
    key = str(app['id'])
    record = connector_record(connectors.get(key), (asset or {}).get('id'), spec['actions'])
    if connectors.get(key) == record:
        rep.ok(row, 'already "Ask for approval" on {} action(s), default asset {}'.format(
            len(spec['actions']), record.get('default_asset_id')))
        return
    connectors[key] = record
    code, text = splunkd.call('{}/configs/conf-es_ai_settings/ai_triage_connectors'.format(MC_NS), 'POST',
                              form={'connectors': json.dumps(connectors)})
    if code in (200, 201):
        rep.ok(row, '"Ask for approval" on {}, default asset {} (app {}; {} other connector(s) unchanged)'.format(
            ', '.join(spec['actions']), record.get('default_asset_id'), key, len(connectors) - 1))
    else:
        rep.fail(row, 'HTTP {} {}'.format(code, short(text)))


# ---------------------------------------------------------------------------
# Verify (read-only)
# ---------------------------------------------------------------------------

def step_verify(splunkd, rep, app=None, label='9. verify'):
    code, data = splunkd.get_json(saved_search_path(DETECTION))
    try:
        content = data['entry'][0]['content']
        state = 'enabled' if str(content.get('disabled')) in ('0', 'False', 'false') else 'DISABLED'
        kind = content.get('action.notable.param.investigation_type')
        (rep.ok if state == 'enabled' and kind == INVESTIGATION_TYPE else rep.fail)(
            label + ' detection', '{}, investigation type {}'.format(state, kind))
    except (TypeError, KeyError, IndexError):
        rep.fail(label + ' detection', 'HTTP {}'.format(code))
    code, live = splunkd.get_json(kv_path('mc_response_templates', load_plan()['_key']))
    if code == 200 and isinstance(live, dict):
        tasks = [t.get('name') for _, t in iter_tasks(decode_plan(live)) if (t.get('suggestions') or {}).get('actions')]
        (rep.ok if tasks else rep.skip)(label + ' plan task actions',
                                        '; '.join(tasks) if tasks else 'no task carries a SOAR action yet')
    else:
        rep.fail(label + ' plan', 'HTTP {}'.format(code))
    code, content = _ai_settings(splunkd, 'ai_triage_detections')
    try:
        (rep.ok if TRIAGE_KEY in _json_field(content, 'enabled') else rep.fail)(
            label + ' AI SOC analyst opt-in', TRIAGE_KEY)
    except ValueError as exc:
        rep.fail(label + ' AI SOC analyst opt-in', str(exc))
    if app and app.get('id') is not None:
        code, content = _ai_settings(splunkd, 'ai_triage_connectors')
        try:
            record = _json_field(content, 'connectors').get(str(app['id'])) or {}
            asks = [a for a in SOAR_ACTIONS if ((record.get('actions_policy') or {}).get(a) or {}).get(
                'prompt', {}).get('required')]
            (rep.ok if len(asks) == len(SOAR_ACTIONS) and record.get('is_ai_triage_enabled') else rep.fail)(
                label + ' connector approval', '{} of {} action(s) on "Ask for approval", enabled {}'.format(
                    len(asks), len(SOAR_ACTIONS), record.get('is_ai_triage_enabled')))
        except ValueError as exc:
            rep.fail(label + ' connector approval', str(exc))
