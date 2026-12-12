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
                                           merged, keyed by the SOAR app id; only
                                           the plan's actions on for the agent)
  rebind                                  (2.0.17: only the plan actions' SOAR
                                           action ids, after a connector install)
  verify                                  (read-only; both connectors, and the
                                           four plan actions bound to ids SOAR has
                                           now; what it cannot read is "not checked")
  asset list, asset correlation           (2.0.19, read-only: PatchBot's server
                                           inventory merged by ES; correlation on stash)
  ES's "Critical Priority Destination"    (2.0.19, decision D-03 B: the one step that
  risk factor on                           changes a record TA-patchbot does not own)

2.0.17 guards: a live plan is backed up and never replaced without reseed
(postdeploy.py --reseed-plan); only a 404 means "no plan"; an unreadable Mission
Control version keeps the live plan's format; SOAR's action ids win over
--soar-action-ids; no request follows a redirect.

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
# same base_url and access key; the firewall asset's automation token can differ (asset_automation_token).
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
# The four actions the plan binds, each with its app (2.0.17). Step 8 turns only these on for the agent, and
# verify fails unless each is bound to an action id SOAR has now.
PLAN_ACTIONS = (('block ip', FIREWALL_APP_NAME), ('patch servers', SOAR_APP_NAME),
                ('get change status', SOAR_APP_NAME), ('apply change', SOAR_APP_NAME))
NOT_CHECKED = 'not checked'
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

    def unchecked(self, step, detail=''):
        """A check that could not run (2.0.17: verify with no SOAR session). A SKIP whose detail starts with
        NOT_CHECKED, counted apart so a summary never reads "0 failures" as "all checked"."""
        self._add('SKIP', step, NOT_CHECKED + (': ' + detail if detail else ''))

    def failures(self):
        return sum(1 for status, _, _ in self.rows if status == 'FAIL')

    def not_checked(self):
        return sum(1 for status, _, detail in self.rows if status == 'SKIP' and str(detail).startswith(NOT_CHECKED))


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def ssl_context(verify):
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect (2.0.17). urllib's default handler would send the request again, with its
    Authorization or ph-auth-token header, to whatever the Location names; the SOAR connectors refuse
    redirects the same way. The 3xx then comes back as an HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_request(context, url, method='GET', body=None, headers=None, timeout=120):
    """(status, text); never raises. A network or TLS failure is status 0. A redirect is never followed:
    it comes back as its 3xx status with a "redirect refused" text."""
    request = urllib.request.Request(url, data=body, method=method)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.getcode(), response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            where = urllib.parse.urlsplit(str((exc.headers or {}).get('Location') or ''))
            return exc.code, 'redirect refused (HTTP {}) to {}: credentials are never sent on to a redirect'.format(
                exc.code, '{}://{}{}'.format(where.scheme, where.netloc, where.path) if where.netloc else
                (where.path or 'an unnamed location'))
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
    try:
        package = soar_app_tgz(spec)
    except ValueError as exc:            # build.IncompleteSource: no .tgz and a partial source folder
        rep.fail(label, str(exc))
        return app
    result, error = soar.install_app(package)
    if soar.dry_run:
        rep.ok(label, 'dry-run: would {} v{}'.format('update to' if app else 'install', wanted))
        return app or {'id': None, 'name': spec['name'], 'app_version': wanted}
    if error:
        rep.fail(label, error)
        return app
    app = soar.find_one('app', spec['name']) or {'id': (result or {}).get('id'), 'name': spec['name']}
    rep.ok(label, 'installed v{} (id {})'.format(wanted, app.get('id')))
    return app


def asset_automation_token(env, spec=PATCHBOT_SPEC):
    """The automation token for one SOAR asset. The firewall asset takes the box's
    PERIMETER_AUTOMATION_TOKEN when it is set (PseudoCo Assistant 4.27.0: once set,
    the PatchBot token no longer opens the firewall), else PATCHBOT_AUTOMATION_TOKEN,
    which the box's firewall routes accept while it has no token of its own."""
    token = env.get('PATCHBOT_AUTOMATION_TOKEN')
    if spec['key'] == 'perimeter_firewall':
        return env.get('PERIMETER_AUTOMATION_TOKEN') or token
    return token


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
    on 6.6 and 6.7; legacy (URL-encoded, actions by name) before 6.6. step_plan never calls it without a
    version (2.0.17): an unknown version keeps the live plan's format (live_format) or fails."""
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


def by_id(action):
    """True when a plan action is bound by its SOAR app_action id (the ES 8.8 shape)."""
    return isinstance(action, dict) and str(action.get('action') or '').isdigit()


def action_name(action):
    """The SOAR action a plan action runs, whatever its format: ES 8.8 keeps the app_action id in `action`
    and the name in `type`; earlier formats keep the name in `action`."""
    return action.get('type') if by_id(action) else action.get('action')


def action_app(action):
    """The app name a plan action's display name carries ("patch servers - PatchBot" on ES 8.8,
    "Patch servers (PatchBot)" before), or None."""
    name = str((action or {}).get('name') or '')
    for app_name in (SOAR_APP_NAME, FIREWALL_APP_NAME):
        if name.endswith(' - ' + app_name) or name.endswith('(' + app_name + ')'):
            return app_name
    return None


def plan_actions(plan):
    """(phase, task, action) for every action a plan's tasks carry."""
    for phase, task in iter_tasks(plan):
        for action in (task.get('suggestions') or {}).get('actions') or []:
            if isinstance(action, dict):
                yield phase, task, action


def live_format(live):
    """The format a live plan was written in, for a run that cannot read Mission Control's version (2.0.17):
    legacy when its names hold %XX escapes, es88 when an action is bound by a SOAR app_action id, es86 when
    actions are bound by name; None when a plain-text plan binds no action, so its binding style is unknown."""
    if not isinstance(live, dict):
        return None
    if names_encoded(live):
        return PLAN_LEGACY
    actions = [a for _, _, a in plan_actions(live)]
    if any(by_id(a) for a in actions):
        return PLAN_ES88
    return PLAN_ES86 if actions else None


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
                # 2.0.17: the id SOAR returns wins over --soar-action-ids; a flag that disagrees fails the row.
                soar_id = (b_actions.get(binding['action']) or {}).get('id')
                flag_id = (action_ids or {}).get(binding['action'])
                if soar_id not in (None, '') and flag_id not in (None, '') and str(soar_id) != str(flag_id):
                    rep.fail(row, 'SOAR has action id {} for {}, --soar-action-ids says {}: bound to SOAR\'s id; '
                                  'correct or drop the flag'.format(soar_id, binding['action'], flag_id))
                action_id = soar_id if soar_id not in (None, '') else flag_id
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
    """Keep what the live plan carries and this run does not write, matched on phase and task name. Since
    2.0.17 per action, not per task: a live action stays on its task unless this run bound the same action of
    the same app there, so a binding this run could not resolve (apply change missing from --soar-action-ids,
    say) keeps the live one, and actions an analyst attached in the ES UI stay too. On ES 8.8 a live action
    bound by name is not kept (8.8 runs a plan action by its id). Playbooks are kept the same way, by playbook.
    A live plan an older TA wrote URL-encoded is decoded first, so its names match and what it keeps is written
    in plain text. Returns the number of tasks that kept something."""
    if not isinstance(live, dict):
        return 0
    readable = decode_plan(live) if fmt == PLAN_LEGACY or names_encoded(live) else live
    existing = dict(((p.get('name'), t.get('name')), t.get('suggestions') or {})
                    for p, t in iter_tasks(readable))
    kept = 0
    for phase, task in iter_tasks(plan):
        old = existing.get((phase.get('name'), task.get('name'))) or {}
        suggestions = task.setdefault('suggestions', {'searches': [], 'actions': [], 'playbooks': []})
        bound = [a for a in suggestions.get('actions') or [] if isinstance(a, dict)]
        keys = set((str(a.get('app_id')), action_name(a)) for a in bound)
        names = set((action_name(a), action_app(a)) for a in bound if action_app(a))
        took = False
        for action in old.get('actions') or []:
            if not isinstance(action, dict):
                continue
            key = (str(action.get('app_id')), action_name(action))
            # the same action of the same app: by app id, or by the app its name carries (an app reinstalled
            # under a new id leaves no stale copy beside the new binding)
            if key in keys or (action_app(action) and (action_name(action), action_app(action)) in names):
                continue
            if fmt == PLAN_ES88 and not by_id(action):
                continue
            suggestions.setdefault('actions', []).append(action)
            keys.add(key)
            took = True
        playbooks = set(str(p.get('playbook') or p.get('name')) for p in suggestions.get('playbooks') or []
                        if isinstance(p, dict))
        for playbook in old.get('playbooks') or []:
            if isinstance(playbook, dict) and str(playbook.get('playbook') or playbook.get('name')) not in playbooks:
                suggestions.setdefault('playbooks', []).append(playbook)
                took = True
        kept += 1 if took else 0
    return kept


def kv_path(collection, key=None):
    base = '{}/storage/collections/data/{}'.format(MC_NS, collection)
    return base + '/' + urllib.parse.quote(key, safe='') if key else base


def backup_live_plan(live, backup_dir, key):
    """Write the live plan record to <backup_dir>/plan-backup-<key>-<UTC time>.json, mode 0600, never over an
    existing file. Returns the path."""
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    base = os.path.join(os.path.abspath(backup_dir or os.getcwd()), 'plan-backup-{}-{}'.format(key, stamp))
    for n in range(100):
        path = base + ('-{}'.format(n) if n else '') + '.json'
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, 'w') as handle:
            json.dump(live, handle, indent=2, sort_keys=True)
        os.chmod(path, 0o600)
        return path
    raise OSError('no free backup file name for ' + base)


def step_plan(splunkd, rep, app=None, asset=None, actions=None, label='5. response plan', action_ids=None,
              others=None, reseed=False, backup_dir=None, reseed_flag='--reseed-plan', rebind_hint='--rebind'):
    """Seed the Exploited Vulnerability Response Plan into mc_response_templates, in the shape this stack's
    Mission Control reads (plan_format). Returns its template_id, or None when nothing is in place.

    2.0.17, a live plan is never replaced by accident (SO-01): when the stack already has one, it is saved to
    a backup file (backup_live_plan) and the step stops without writing, unless reseed is set (postdeploy.py
    --reseed-plan, stack_setup.py --reseed). A fresh stack, with no live plan, gets one as before. Only a 404
    on the live read means "no plan"; any other answer fails the step without writing. When Mission
    Control's version cannot be read, the live plan's own format is kept (live_format); with no live plan to
    read it from, the step fails instead of guessing."""
    plan = load_plan()
    row = '{} "{}"'.format(label, plan['name'])
    code, live = splunkd.get_json(kv_path('mc_response_templates', plan['_key']))
    if code == 404:
        live = None
    elif code != 200 or not isinstance(live, dict):
        rep.fail(row, 'could not read the live plan (HTTP {}): nothing written. Only a 404 means the stack has '
                      'none; re-run when Mission Control answers'.format(code))
        return None
    if live is not None:
        if splunkd.dry_run:
            saved = 'dry-run: would back it up to {}'.format(os.path.abspath(backup_dir or os.getcwd()))
        else:
            try:
                saved = 'backed up to {}'.format(backup_live_plan(live, backup_dir, plan['_key']))
            except OSError as exc:
                rep.fail(row, 'could not back up the live plan ({}): nothing written'.format(exc))
                return None
        if not reseed:
            rep.skip(row, 'a live plan exists (template_id {}): not reseeded, nothing written; {}. Pass {} to '
                          'replace it with the seed, or run {} to refresh only its SOAR action ids'.format(
                              live.get('template_id') or plan['template_id'], saved, reseed_flag, rebind_hint))
            return live.get('template_id') or plan['template_id']
        rep.ok(row + ' backup', saved)
    version = mc_version(splunkd)
    if version:
        fmt = plan_format(version)
        source = 'Mission Control {}'.format('.'.join(str(n) for n in version))
    else:
        fmt = live_format(live)
        if fmt is None:
            rep.fail(label + ' format', 'Mission Control version unknown and {}: nothing written; re-run when '
                     '/services/apps/local/missioncontrol answers'.format(
                         'no live plan to take the format from' if live is None else
                         'the live plan binds no action to tell the format by'))
            return None
        source = 'Mission Control version unknown: kept from the live plan'
    bound, dropped = bind_actions(plan, app, asset, actions or {}, rep, label, fmt, action_ids, others)
    kept = preserve_live_actions(plan, live, fmt)
    now = int(time.time())
    plan['create_time'] = (live or {}).get('create_time') or now
    plan['update_time'] = now
    plan.setdefault('generation_origin', 'manual')
    mc_shape(plan, now)
    record = encode_plan(plan) if fmt == PLAN_LEGACY else json.loads(json.dumps(plan))
    record['_key'] = plan['_key']
    rep.ok(label + ' format', '{} ({})'.format(PLAN_FORMATS[fmt], source))
    code, text = splunkd.call(kv_path('mc_response_templates', plan['_key']), 'POST', json_body=record)
    how = 'reseeded' if live is not None else 'updated'
    if code not in (200, 201):
        code, text = splunkd.call(kv_path('mc_response_templates'), 'POST', json_body=record)
        how = 'created'
    if code not in (200, 201):
        rep.fail(row, 'HTTP {} {}'.format(code, short(text)))
        return None
    rep.ok(row, '{} (template_id {})'.format(how, plan['template_id']))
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
                                          'kept live actions; re-run with {} after step 4'.format(
                                              dropped, kept, reseed_flag))
    elif dropped:
        rep.skip(label + ' SOAR actions', '{} binding(s) not resolved (see the rows above); {} task(s) '
                                          'kept live actions'.format(dropped, kept))
    return plan['template_id']


def current_action_ids(apps, action_ids=None, rep=None, label='5. rebind'):
    """{app id (str): (app name, {action name: id})}: the app_action ids SOAR has now, per app. SOAR's own id
    wins over --soar-action-ids (action_ids); a flag that disagrees fails a row (SO-08). The flag fills in only
    an id SOAR did not return (the ES pairing proxy returns names, never ids)."""
    out = {}
    for app_name, triple in (apps or {}).items():
        app, _, actions = triple or (None, None, {})
        if not (app and app.get('id') is not None):
            continue
        ids = {}
        for name, item in (actions or {}).items():
            soar_id, flag_id = (item or {}).get('id'), (action_ids or {}).get(name)
            if soar_id not in (None, '') and flag_id not in (None, '') and str(soar_id) != str(flag_id) and rep:
                rep.fail('{} {} ids'.format(label, name), 'SOAR has action id {}, --soar-action-ids says {}: SOAR\'s '
                         'id is used; correct or drop the flag'.format(soar_id, flag_id))
            chosen = soar_id if soar_id not in (None, '') else flag_id
            if chosen not in (None, ''):
                ids[name] = str(chosen)
        out[str(app['id'])] = (app_name, ids)
    return out


def step_rebind(splunkd, rep, apps, label='5. rebind', action_ids=None, reseed_flag='--reseed-plan'):
    """Rewrite only each plan action's SOAR app_action id (2.0.17, SO-03). Installing a connector, even the
    same app again, gives every one of its actions a new id, and an ES 8.8 plan runs an action by that id, so
    after a connector install the plan's actions point at ids SOAR no longer has. This step reads the live
    plan and, for each action bound by id, looks up the id SOAR has now for the same action name (the plan
    action's `type`) in the same app (its `app_id`), and writes that id. Nothing else in the record changes:
    no text, search, task id, status or used flag, and no action is added or removed (a missing binding
    needs the plan step with reseed). Writes nothing when every id is current.
    apps: {app name: (app, asset, {action name: app_action record with its id})}.
    Returns the number of ids rewritten, or None when the step could not run."""
    row = label + ' plan action ids'
    key = load_plan()['_key']
    code, live = splunkd.get_json(kv_path('mc_response_templates', key))
    if code == 404:
        rep.fail(row, 'no live plan on this stack (HTTP 404): run the plan step first')
        return None
    if code != 200 or not isinstance(live, dict):
        rep.fail(row, 'could not read the live plan (HTTP {}): nothing written'.format(code))
        return None
    current = current_action_ids(apps, action_ids, rep, label)
    if not current:
        rep.fail(row, 'SOAR\'s apps were not read, so there is nothing to rebind to: give SOAR credentials (or, '
                      'through the ES pairing proxy, --soar-action-ids); nothing written')
        return None
    ours = set(name for name, _ in PLAN_ACTIONS)
    changed, same, problems, seen = [], 0, 0, 0
    for _, task, action in plan_actions(live):
        if not by_id(action):
            continue
        seen += 1
        name, app_id = action_name(action), str(action.get('app_id'))
        where = '{} "{}" -> {}'.format(label, urllib.parse.unquote(str(task.get('name') or '?'))[:40], name)
        if app_id not in current:
            if action_app(action) or name in ours:
                rep.fail(where, 'bound to app id {}, which is not the id of an app SOAR has now ({}): re-run the '
                                'plan step with {}'.format(app_id, ', '.join(
                                    '{} {}'.format(n, i) for i, (n, _) in sorted(current.items())) or 'none read',
                                    reseed_flag))
                problems += 1
            continue
        app_name, ids = current[app_id]
        new = ids.get(name)
        if new in (None, ''):
            rep.fail(where, 'the {} app on SOAR has no id for {} (not offered, or SOAR\'s ids were not read: give '
                            'SOAR credentials or --soar-action-ids)'.format(app_name, name))
            problems += 1
            continue
        if str(new) == str(action.get('action')):
            same += 1
            continue
        changed.append((where, str(action.get('action')), new))
        action['action'] = new
    if not seen:
        rep.skip(row, 'the live plan binds no action by SOAR id (before ES 8.8 actions are bound by name): '
                      'nothing to rebind')
        return 0
    if not changed:
        (rep.ok if not problems else rep.skip)(row, '{} action(s) already bound to the ids SOAR has now; nothing '
                                                    'written'.format(same))
        return 0
    record = dict(live)
    record.pop('_user', None)
    code, text = splunkd.call(kv_path('mc_response_templates', key), 'POST', json_body=record)
    if code not in (200, 201):
        rep.fail(row, 'HTTP {} {}: nothing rewritten'.format(code, short(text)))
        return None
    for where, old, new in changed:
        rep.ok(where, '{}action id {} -> {}'.format('dry-run: ' if splunkd.dry_run else '', old, new))
    rep.ok(row, '{} {} action id(s), {} already current; nothing else in the plan changed'.format(
        'dry-run: would rewrite' if splunkd.dry_run else 'rewrote', len(changed), same))
    return len(changed)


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


def connector_record(current, asset_id, actions=SOAR_ACTIONS, enable=None):
    """The connector's es_ai_settings entry. Every action in `actions` goes on "Ask for approval"
    (prompt.required). Since 2.0.17 (SO-14) only `enable` (default: the plan's actions among `actions`) are
    turned on for the agent, and only where actions_ai_triage_status has no value yet: an action switched off
    by hand stays off, and the app's other actions (scan toolchain, unblock ip, test connectivity) are left as
    they are."""
    if enable is None:
        enable = [a for a, _ in PLAN_ACTIONS if a in actions]
    record = dict(current or {})
    record['is_ai_triage_enabled'] = True
    status = dict(record.get('actions_ai_triage_status') or {})
    for action in enable:
        status.setdefault(action, True)
    record['actions_ai_triage_status'] = status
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
    every action of the app with prompt.required = true, its asset as default, and
    the plan's actions of the app on for the agent unless switched off by hand
    (connector_record). Keyed by the SOAR app id; the other connectors are left as
    they are."""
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
        status = record.get('actions_ai_triage_status') or {}
        plan = [a for a, _ in PLAN_ACTIONS if a in spec['actions']]
        off = [a for a in plan if status.get(a) is not True]
        rep.ok(row, '"Ask for approval" on {}, default asset {} (app {}; {} other connector(s) unchanged); on for '
                    'the agent: {}{}'.format(', '.join(spec['actions']), record.get('default_asset_id'), key,
                                             len(connectors) - 1, ', '.join(a for a in plan if a not in off) or 'none',
                                             '; left off by hand: ' + ', '.join(off) if off else ''))
    else:
        rep.fail(row, 'HTTP {} {}'.format(code, short(text)))


# ---------------------------------------------------------------------------
# Verify (read-only)
# ---------------------------------------------------------------------------

def step_verify(splunkd, rep, app=None, label='9. verify', apps=None, soar_seen=None):
    """Read-only. The detection (enabled, investigation type), the plan's four actions, the AI SOC analyst
    opt-in, and both connectors (2.0.17, SO-03).
    apps: {app name: (app, asset, {action name: app_action record})} as read from SOAR. A plan action passes
    only when it is bound to the app SOAR has now and, on ES 8.8, to an action id SOAR has now for it (after a
    connector install every id changes: run rebind). Each connector passes only when its app and asset are on
    SOAR and every action is on "Ask for approval" with the plan's actions on for the agent.
    What cannot be read is reported "not checked" (Reporter.unchecked), never passed: SOAR's action ids
    without SOAR credentials (the ES pairing proxy returns names only), and a connector with no SOAR at all.
    soar_seen: whether SOAR was reached at all (an app missing then fails instead of being not checked)."""
    if apps is None:
        apps = {SOAR_APP_NAME: (app, None, {})} if app else {}
    if soar_seen is None:
        soar_seen = any((triple or (None,))[0] for triple in apps.values())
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
        _verify_plan_actions(decode_plan(live) if names_encoded(live) else live, rep, label, apps)
    else:
        rep.fail(label + ' plan', 'HTTP {}'.format(code))
    code, content = _ai_settings(splunkd, 'ai_triage_detections')
    try:
        (rep.ok if TRIAGE_KEY in _json_field(content, 'enabled') else rep.fail)(
            label + ' AI SOC analyst opt-in', TRIAGE_KEY)
    except ValueError as exc:
        rep.fail(label + ' AI SOC analyst opt-in', str(exc))
    code, content = _ai_settings(splunkd, 'ai_triage_connectors')
    for spec in SOAR_APPS:
        _verify_connector(spec, apps.get(spec['name']) or (None, None, {}), content, code, rep, label, soar_seen)


def _verify_plan_actions(plan, rep, label, apps):
    found = {}
    for _, task, action in plan_actions(plan):
        found.setdefault(action_name(action), []).append((task.get('name'), action))
    for name, app_name in PLAN_ACTIONS:
        row = '{} plan action {}'.format(label, name)
        bound = found.get(name) or []
        if not bound:
            rep.fail(row, 'no plan task carries it: run the plan step (with --reseed-plan on a stack that has a plan)')
            continue
        app, _, actions = apps.get(app_name) or (None, None, {})
        tasks = '; '.join(sorted(set(str(t) for t, _ in bound)))
        if not (app and app.get('id') is not None):
            rep.unchecked(row, 'bound on "{}"; the {} app was not read from SOAR'.format(tasks, app_name))
            continue
        stale_app = [a for _, a in bound if str(a.get('app_id')) != str(app['id'])]
        if stale_app:
            rep.fail(row, 'bound to app id {}, but SOAR\'s {} app is {} now: re-run the plan step with '
                          '--reseed-plan'.format(stale_app[0].get('app_id'), app_name, app['id']))
            continue
        ids = [a for _, a in bound if by_id(a)]
        if not ids:
            rep.ok(row, 'bound by name to {} (app {}) on "{}"'.format(app_name, app['id'], tasks))
            continue
        soar_id = ((actions or {}).get(name) or {}).get('id')
        if soar_id in (None, ''):
            rep.unchecked(row, 'bound to action id {} on "{}"; SOAR\'s action ids were not read (they need SOAR '
                               'credentials)'.format(', '.join(a['action'] for a in ids), tasks))
            continue
        stale = [a['action'] for a in ids if a['action'] != str(soar_id)]
        if stale:
            rep.fail(row, 'bound to action id {}, SOAR has {} now (a connector install changes every id): run '
                          'rebind'.format(', '.join(stale), soar_id))
        else:
            rep.ok(row, 'action id {} of {} (app {}) on "{}"'.format(soar_id, app_name, app['id'], tasks))


def _verify_connector(spec, triple, content, code, rep, label, soar_seen):
    app, asset, _ = triple
    row = '{} connector {}'.format(label, spec['name'])
    if not (app and app.get('id') is not None):
        if soar_seen:
            rep.fail(row, 'the {} app is not installed on SOAR (step 4)'.format(spec['name']))
        else:
            rep.unchecked(row, 'no SOAR session or credential, so the app, its asset and its approvals were not read')
        return
    if asset and asset.get('id') is not None:
        rep.ok(row + ' asset', '{} (id {})'.format(spec['asset'], asset['id']))
    else:
        rep.fail(row + ' asset', 'asset {} not found on SOAR (step 4)'.format(spec['asset']))
    if content is None:
        rep.fail(label + ' connector approval ' + spec['name'], 'es_ai_settings ai_triage_connectors not readable '
                 '(HTTP {})'.format(code))
        return
    try:
        record = _json_field(content, 'connectors').get(str(app['id'])) or {}
    except ValueError as exc:
        rep.fail(label + ' connector approval ' + spec['name'], str(exc))
        return
    asks = [a for a in spec['actions'] if ((record.get('actions_policy') or {}).get(a) or {}).get(
        'prompt', {}).get('required')]
    status = record.get('actions_ai_triage_status') or {}
    off = [a for a, n in PLAN_ACTIONS if n == spec['name'] and status.get(a) is not True]
    good = len(asks) == len(spec['actions']) and record.get('is_ai_triage_enabled') and not off
    (rep.ok if good else rep.fail)(
        label + ' connector approval ' + spec['name'], '{} of {} action(s) on "Ask for approval", enabled {}{}'.format(
            len(asks), len(spec['actions']), record.get('is_ai_triage_enabled'),
            '; off for the agent: ' + ', '.join(off) if off else ''))


# ---------------------------------------------------------------------------
# Server inventory and risk (2.0.19)
# ---------------------------------------------------------------------------

ASSET_INPUT = 'patchbot_assets'
ASSET_PROBE_HOST = 'web-prod-01'
ASSET_PROBE_PRIORITY = 'critical'
IDM_NS = 'SA-IdentityManagement'
RISK_NS = 'SA-ThreatIntelligence'
RISK_FACTOR = 'Critical Priority Destination'
ASSET_DEST_LOOKUP = 'LOOKUP-zu-asset_lookup_by_str-dest'
# props stanzas that put ES's asset correlation on stash, the sourcetype of findings and risk events
CORRELATION_STANZAS = ('default', 'stash')


def first_value(value):
    """A search result field as one lowercase string (an mv field gives its first value)."""
    if isinstance(value, list):
        value = value[0] if value else ''
    return str(value or '').strip().lower()


def search_rows(splunkd, spl, earliest='-24h', latest='now', timeout=120):
    """Read-only: (status, [result dict]) from search/jobs/export. It is a GET, so it also runs under
    --dry-run. The JSON output is one object per line; the rows are the objects with a "result"."""
    code, text = splunkd.call('/services/search/jobs/export', query={
        'search': spl, 'earliest_time': earliest, 'latest_time': latest}, timeout=timeout)
    rows = []
    if code == 200:
        for line in (text or '').splitlines():
            item = parse(line.strip())
            if isinstance(item, dict) and isinstance(item.get('result'), dict):
                rows.append(item['result'])
    return code, rows


def step_asset_list(splunkd, rep, label='10. asset list'):
    """Read-only (2.0.19). PatchBot's server inventory: [identity_manager://patchbot_assets] is registered and
    on, and ES has merged it (asset_lookup_by_str gives web-prod-01 priority critical). ES merges asset lists
    about five minutes after install, so a list not merged yet is "not checked", not failed: run --es-only
    again. A different priority fails: another asset list that ranks above patchbot_assets overrides it."""
    code, data = splunkd.get_json('/servicesNS/nobody/{}/data/inputs/identity_manager/{}'.format(
        APP_NAME, ASSET_INPUT))
    try:
        content = data['entry'][0]['content']
    except (TypeError, KeyError, IndexError):
        rep.fail(label + ' registered', 'HTTP {}{}'.format(
            code, ': not found: is TA-patchbot 2.0.19 installed on a stack with ES?' if code == 404 else ''))
        return
    off = str(content.get('disabled')).lower() in ('1', 'true')
    (rep.fail if off else rep.ok)(label + ' registered', '{} as {}{}'.format(
        content.get('url'), content.get('target'), ' (DISABLED)' if off else ''))
    code, rows = search_rows(splunkd, '| inputlookup asset_lookup_by_str where nt_host="{}" | head 1 '
                             '| fields nt_host priority owner bunit category'.format(ASSET_PROBE_HOST))
    row = label + ' merged'
    if code != 200:
        rep.unchecked(row, 'HTTP {}: the asset search did not run'.format(code))
    elif not rows:
        rep.unchecked(row, 'not merged yet: ES merges asset lists about five minutes after install; '
                           'run --es-only again')
    else:
        found = rows[0]
        priority = first_value(found.get('priority'))
        (rep.ok if priority == ASSET_PROBE_PRIORITY else rep.fail)(row, '{} priority {}, owner {}, bunit {}{}'.format(
            ASSET_PROBE_HOST, priority or '(none)', first_value(found.get('owner')) or '-',
            first_value(found.get('bunit')) or '-',
            '' if priority == ASSET_PROBE_PRIORITY else ': another asset list ranks above patchbot_assets'))


def _factor_summary(content):
    try:
        conditions = json.loads(content.get('conditions') or '[]')
        text = ', '.join('{} {} {}'.format(c.get('field'), c.get('comparator'), c.get('value')) for c in conditions)
    except (TypeError, ValueError, AttributeError):
        text = short(content.get('conditions'), 80)
    return '{}, {} {}'.format(text or 'no condition', content.get('operation_group'), content.get('value'))


def step_risk_factor(splunkd, rep, label='11. risk factor'):
    """2.0.19, decision D-03 B of the server inventory review: turn on ES's own risk factor "Critical Priority
    Destination" (ES ships it disabled: dest_priority critical, mult 1.5), so risk on a critical server such as
    web-prod-01 counts 1.5 times toward risk totals and the entity risk score. ES's endpoint
    (SA-ThreatIntelligence alerts/risk_factors) edits the factor and reloads the factors into the Risk data
    model. The one step that changes a record TA-patchbot does not own: the factor applies to every detection
    on the stack, as decided. Idempotent; never changes the factor's conditions or value."""
    path = '/servicesNS/nobody/{}/alerts/risk_factors/{}'.format(RISK_NS, urllib.parse.quote(RISK_FACTOR, safe=''))
    code, data = splunkd.get_json(path)
    try:
        content = data['entry'][0]['content']
    except (TypeError, KeyError, IndexError):
        rep.fail(label, 'HTTP {}{}'.format(code, ': ES has no "{}" risk factor'.format(RISK_FACTOR)
                                           if code == 404 else ''))
        return
    summary = _factor_summary(content)
    if str(content.get('disabled')).lower() in ('0', 'false'):
        rep.ok(label, '"{}" already on ({})'.format(RISK_FACTOR, summary))
        return
    code, text = splunkd.call(path, 'POST', form={'disabled': '0'})
    if code in (200, 201):
        rep.ok(label, '{} "{}" ({}); ES applies it to the Risk data model'.format(
            'dry-run: would turn on' if splunkd.dry_run else 'turned on', RISK_FACTOR, summary))
    else:
        rep.fail(label, 'HTTP {} {}'.format(code, short(text)))


def step_correlation(splunkd, rep, label='12. asset correlation'):
    """Read-only (2.0.19). Findings and risk events are sourcetype stash. Their server fields in search
    (dest_priority, dest_owner, dest_bunit, dest_category) need ES's asset correlation on stash: its automatic
    lookup LOOKUP-zu-asset_lookup_by_str-dest in SA-IdentityManagement, on [default] (all sourcetypes) or
    [stash]. Step 11's risk factor needs it too: it matches dest_priority on the risk event (index risk,
    sourcetype stash), which only asset correlation provides. Urgency does not need it: Mission Control reads
    the merged asset store itself. Changes nothing; when correlation is off for stash, the report names the ES
    setting to change."""
    code, data = splunkd.get_json('/servicesNS/nobody/{}/data/props/lookups'.format(IDM_NS), query={
        'search': 'name="* : {}"'.format(ASSET_DEST_LOOKUP), 'count': '0'})
    if code != 200 or not isinstance(data, dict):
        rep.unchecked(label, 'HTTP {}: the correlation lookups could not be read'.format(code))
        return
    stanzas = set()
    for entry in data.get('entry') or []:
        name = str(entry.get('name') or '')
        content = entry.get('content') or {}
        app = (entry.get('acl') or {}).get('app')
        if not name.endswith(ASSET_DEST_LOOKUP) or (app and app != IDM_NS):
            continue
        if str(content.get('disabled')).lower() in ('1', 'true'):
            continue
        stanzas.add(str(content.get('stanza') or name.split(' : ')[0]).strip())
    covered = [s for s in CORRELATION_STANZAS if s in stanzas]
    if covered:
        rep.ok(label, 'on for {}'.format('all sourcetypes' if 'default' in covered else 'stash'))
    else:
        rep.fail(label, 'off for stash{}: findings get their urgency but no server fields in search, and the Critical '
                        'Priority Destination factor never matches. In ES, Configure > All '
                        'configurations > Data > Assets and identities > Correlation setup: turn asset correlation '
                        'on for all sourcetypes, or include stash'.format('; on for ' + ', '.join(sorted(stanzas)) if stanzas else ''))
