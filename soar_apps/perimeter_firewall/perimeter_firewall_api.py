# encoding=utf-8
"""
perimeter_firewall_api.py - the minimal client behind the "Perimeter Firewall"
Splunk SOAR connector: the synthetic PseudoCo Perimeter Firewall's API
(DemoBot docs/patchbot-automation-api.md, Perimeter firewall), the routes under
/api/perimeter on a PseudoCo Assistant box.

    GET  /health    asset test connectivity
    POST /block     add a deny rule for one IP address
    POST /unblock   remove it

Each route has its own timeout (1.0.1, TIMEOUTS): 20 s for the health check,
30 s for a rule change. A request that went out but got no answer in time (a
read timeout, or the connection closed before an answer) raises
FirewallNoAnswer: the rule may already have changed, which is not the same as
"cannot reach the perimeter firewall" (DNS, a refused connection or a connect
timeout: nothing was sent).

Auth, both layers on every call: HTTP Basic with the room access key as the
password (the user name is ignored; this client sends "soar"), and the
X-Perimeter-Automation-Token header: the box's PERIMETER_AUTOMATION_TOKEN
(PseudoCo Assistant 4.27.0), or PATCHBOT_AUTOMATION_TOKEN on a box that has no
firewall token of its own.
Neither value is ever logged, returned or put in an error message.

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

API_PREFIX = '/api/perimeter'
TOKEN_HEADER = 'X-Perimeter-Automation-Token'
BASIC_USER = 'soar'
USER_AGENT = 'PerimeterFirewall-SOAR-Connector/1.0.1'
# Seconds per route (1.0.1): a rule change is one write on the box, well under the box's tunnel limit (~100 s).
TIMEOUTS = {'health': 20, 'block': 30, 'unblock': 30}
TEXT_LIMIT = 300


class FirewallError(Exception):
    """A configuration or transport failure, already safe to show."""

    def __init__(self, message, http_status=None, body=None):
        super(FirewallError, self).__init__(message)
        self.http_status = http_status
        self.body = body if isinstance(body, dict) else {}


class FirewallNoAnswer(FirewallError):
    """The request went out and no answer came back: a read timeout, or the connection closed before an
    answer. The rule may already have changed, so the caller must not say "cannot reach"."""

    def __init__(self, host, timeout, closed=False):
        super(FirewallNoAnswer, self).__init__(
            'The perimeter firewall at {} {}'.format(host, 'closed the connection before answering' if closed else
                                                     'did not answer within {:g} s'.format(timeout)))
        self.host, self.timeout, self.closed = host, timeout, closed


def plain_text(text, limit=TEXT_LIMIT):
    """An answer that is not JSON, made safe to quote: an HTML page (a tunnel or proxy error page) becomes its
    <title> or its visible text, entities decoded and whitespace collapsed."""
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
        raise FirewallError('base_url is required, for example https://pseudocoassistant.com')
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise FirewallError('base_url must be an http:// or https:// URL with a host name')
    if parts.username or parts.password or '@' in parts.netloc:
        raise FirewallError('base_url must not carry credentials; put the access key in the asset field')
    if parts.query or parts.fragment:
        raise FirewallError('base_url must not carry a query or fragment')
    path = parts.path.rstrip('/')
    if path.endswith(API_PREFIX):
        path = path[:-len(API_PREFIX)]
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, '', ''))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def urllib_transport(method, url, headers, body, timeout, verify):
    """(status, text). HTTP errors come back as their status; network and TLS
    failures raise FirewallError without the URL's secrets (it has none)."""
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
        # urllib wraps what fails before the request is sent: nothing reached the box.
        raise FirewallError('cannot reach the perimeter firewall at {}: {}'.format(host, getattr(exc, 'reason', exc)))
    except socket.timeout:
        # Raised unwrapped while waiting for the answer: the request was sent.
        raise FirewallNoAnswer(host, timeout)
    except ValueError as exc:
        raise FirewallError('cannot reach the perimeter firewall at {}: {}'.format(host, exc))
    except OSError:
        # Any other unwrapped socket error comes after the request was sent: the connection closed first.
        raise FirewallNoAnswer(host, timeout, closed=True)


class FirewallClient(object):

    def __init__(self, base_url, access_key, automation_token, verify=True, timeout=None, transport=None):
        self.base_url = normalize_base_url(base_url)
        if not (access_key or '').strip():
            raise FirewallError('access_key (the PseudoCo room access key) is required')
        if not (automation_token or '').strip():
            raise FirewallError('automation_token (the box\'s PERIMETER_AUTOMATION_TOKEN, or '
                                'PATCHBOT_AUTOMATION_TOKEN when it has none) is required')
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
        (plain_text), 'not_json': True}: not the firewall API's own answer (a tunnel or proxy page). Never logs or
        returns the credentials."""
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

    def block(self, payload):
        return self.request('POST', '/block', payload, timeout=self.timeouts['block'])

    def unblock(self, payload):
        return self.request('POST', '/unblock', payload, timeout=self.timeouts['unblock'])
