# encoding=utf-8
"""
patchbot_api.py - the minimal client behind the "PatchBot" Splunk SOAR
connector: PatchBot's automation API (DemoBot docs/patchbot-automation-api.md),
the routes under /api/patchbot/automation on a PseudoCo Assistant box.

    GET  /health                     asset test connectivity
    POST /remediate                  patch a CVE on its affected servers
    GET  /changes/{change_id}        one change and its per-server outcome
    POST /changes/{change_id}/apply  patch under an approved normal change (1.1.0)
    POST /toolchain/scan             rescan PatchBot's own MCP servers

Each route has its own timeout (1.1.1, TIMEOUTS): 20 s for the two reads, 90 s
for the runs. The box sits behind a Cloudflare tunnel that gives up on a
request after about 100 s (HTTP 524), so a run's timeout stays under it. A
request that went out but got no answer in time (a read timeout, or the
connection closed before an answer) raises PatchBotNoAnswer: the box may still
be working on it, which is not the same as "cannot reach PatchBot" (DNS, a
refused connection or a connect timeout: nothing was sent).

Auth, both layers on every call: HTTP Basic with the room access key as the
password (the user name is ignored; this client sends "soar"), and the
X-PatchBot-Automation-Token header. Neither value is ever logged, returned or
put in an error message.

Standard library only (Python 3.9 and 3.13). TLS is verified unless the
asset's verify_ssl is off. Redirects are never followed: a redirect would carry
both credentials to wherever it points, so a 3xx comes back as an error that
names the status (usually an http:// base URL on an https box).

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import base64
import html
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

API_PREFIX = '/api/patchbot/automation'
TOKEN_HEADER = 'X-PatchBot-Automation-Token'
BASIC_USER = 'soar'
USER_AGENT = 'PatchBot-SOAR-Connector/1.1.1'
# Seconds per route (1.1.1; 1.1.0 waited 180 s on every call). The reads answer at once. The runs are kept under
# the Cloudflare tunnel's limit of about 100 s: patch servers rescans the toolchain and patches before it answers
# (36 to 46 s on a cold box, 8 to 18 s warm), apply change takes a few seconds, scan toolchain runs the Cisco MCP
# Scanner over three servers.
TIMEOUTS = {'health': 20, 'change': 20, 'remediate': 90, 'apply_change': 90, 'scan_toolchain': 90}
TEXT_LIMIT = 300


class PatchBotError(Exception):
    """A configuration or transport failure, already safe to show."""

    def __init__(self, message, http_status=None, body=None):
        super(PatchBotError, self).__init__(message)
        self.http_status = http_status
        self.body = body if isinstance(body, dict) else {}


class PatchBotNoAnswer(PatchBotError):
    """The request went out and no answer came back: a read timeout, or the connection closed before an
    answer. The box may still be working on it, so the caller must not say "cannot reach"."""

    def __init__(self, host, timeout, closed=False):
        super(PatchBotNoAnswer, self).__init__(
            'PatchBot at {} {}'.format(host, 'closed the connection before answering' if closed else
                                       'did not answer within {:g} s'.format(timeout)))
        self.host, self.timeout, self.closed = host, timeout, closed


def plain_text(text, limit=TEXT_LIMIT):
    """An answer that is not JSON, made safe to quote: an HTML page (a tunnel or proxy error page, for example
    Cloudflare's 524) becomes its <title> or its visible text, entities decoded and whitespace collapsed."""
    text = str(text or '')
    if re.search(r'<[a-zA-Z!/][^>]*>', text):
        title = re.search(r'(?is)<title[^>]*>(.*?)</title>', text)
        text = title.group(1) if title and title.group(1).strip() else text
        text = re.sub(r'(?is)<(script|style)\b.*?</\1\s*>', ' ', text)
        text = re.sub(r'(?s)<!--.*?-->', ' ', text)
        text = re.sub(r'<[^>]*>', ' ', html.unescape(re.sub(r'<[^>]*>', ' ', text)))
    return ' '.join(text.split())[:limit]


def normalize_base_url(value):
    """https://host[:port][/path] with no trailing slash and no API prefix.
    Refuses credentials in the URL, a query or fragment, and anything not
    http(s)."""
    raw = (value or '').strip()
    if not raw:
        raise PatchBotError('base_url is required, for example https://pseudocoassistant.com')
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise PatchBotError('base_url must be an http:// or https:// URL with a host name')
    if parts.username or parts.password or '@' in parts.netloc:
        raise PatchBotError('base_url must not carry credentials; put the access key in the asset field')
    if parts.query or parts.fragment:
        raise PatchBotError('base_url must not carry a query or fragment')
    path = parts.path.rstrip('/')
    if path.endswith(API_PREFIX):
        path = path[:-len(API_PREFIX)]
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, '', ''))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def urllib_transport(method, url, headers, body, timeout, verify):
    """(status, text). HTTP errors come back as their status; network and TLS
    failures raise PatchBotError without the URL's secrets (it has none)."""
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())
    request = urllib.request.Request(url, data=body, method=method)
    for key, value in headers.items():
        request.add_header(key, value)
    host = urllib.parse.urlsplit(url).netloc
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.getcode(), response.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as exc:
        try:
            text = exc.read().decode('utf-8', 'replace')
        except Exception:  # noqa: BLE001
            text = ''
        return exc.code, text
    except urllib.error.URLError as exc:
        # urllib wraps what fails before the request is sent (DNS, a refused connection, the TLS handshake, a
        # connect timeout): nothing reached the box.
        raise PatchBotError('cannot reach PatchBot at {}: {}'.format(host, getattr(exc, 'reason', exc)))
    except socket.timeout:
        # Raised unwrapped while waiting for the answer: the request was sent and the box may still be on it.
        raise PatchBotNoAnswer(host, timeout)
    except ValueError as exc:
        raise PatchBotError('cannot reach PatchBot at {}: {}'.format(host, exc))
    except OSError:
        # Any other unwrapped socket error comes after the request was sent: the connection closed before an
        # answer (a reset, or http.client's RemoteDisconnected).
        raise PatchBotNoAnswer(host, timeout, closed=True)


class PatchBotClient(object):

    def __init__(self, base_url, access_key, automation_token, verify=True, timeout=None, transport=None):
        self.base_url = normalize_base_url(base_url)
        if not (access_key or '').strip():
            raise PatchBotError('access_key (the PseudoCo room access key) is required')
        if not (automation_token or '').strip():
            raise PatchBotError('automation_token (PATCHBOT_AUTOMATION_TOKEN) is required')
        self._basic = 'Basic ' + base64.b64encode(
            '{}:{}'.format(BASIC_USER, access_key.strip()).encode('utf-8')).decode('ascii')
        self._token = automation_token.strip()
        self.verify = bool(verify)
        # timeout, when given, replaces every route's own (TIMEOUTS).
        self.timeouts = dict((route, timeout or seconds) for route, seconds in TIMEOUTS.items())
        self.transport = transport or urllib_transport

    @property
    def host(self):
        return urllib.parse.urlsplit(self.base_url).netloc

    def request(self, method, route, payload=None, timeout=None):
        """(status, parsed JSON or {}). An answer that is not JSON comes back as {'detail': its text made plain
        (plain_text), 'not_json': True}: not the automation API's own answer (a tunnel or proxy page). Never logs
        or returns the credentials."""
        headers = {'Authorization': self._basic, TOKEN_HEADER: self._token,
                   'Accept': 'application/json', 'User-Agent': USER_AGENT}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        status, text = self.transport(method, self.base_url + API_PREFIX + route, headers, body,
                                      timeout or max(self.timeouts.values()), self.verify)
        try:
            data = json.loads(text) if text else {}
        except ValueError:
            data = {'detail': plain_text(text), 'not_json': True}
        return status, data if isinstance(data, dict) else {'items': data}

    def health(self):
        return self.request('GET', '/health', timeout=self.timeouts['health'])

    def remediate(self, payload):
        return self.request('POST', '/remediate', payload, timeout=self.timeouts['remediate'])

    def change(self, change_id):
        return self.request('GET', '/changes/' + urllib.parse.quote(change_id, safe=''),
                            timeout=self.timeouts['change'])

    def apply_change(self, change_id, payload=None):
        """Patch under an approved change. Every body field is optional (investigation_id, finding_id,
        requested_by, reason), so an empty JSON object is a full request. 409: there is nothing to apply,
        and the answer names the change's status."""
        return self.request('POST', '/changes/' + urllib.parse.quote(change_id, safe='') + '/apply',
                            dict(payload or {}), timeout=self.timeouts['apply_change'])

    def scan_toolchain(self):
        return self.request('POST', '/toolchain/scan', {}, timeout=self.timeouts['scan_toolchain'])
