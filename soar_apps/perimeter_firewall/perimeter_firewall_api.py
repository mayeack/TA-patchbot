# encoding=utf-8
"""
perimeter_firewall_api.py - the minimal client behind the "Perimeter Firewall"
Splunk SOAR connector: the synthetic PseudoCo Perimeter Firewall's API
(DemoBot docs/patchbot-automation-api.md, Perimeter firewall), the routes under
/api/perimeter on a PseudoCo Assistant box.

    GET  /health    asset test connectivity
    POST /block     add a deny rule for one IP address
    POST /unblock   remove it

Auth, both layers on every call: HTTP Basic with the room access key as the
password (the user name is ignored; this client sends "soar"), and the
X-Perimeter-Automation-Token header (the box's PATCHBOT_AUTOMATION_TOKEN).
Neither value is ever logged, returned or put in an error message.

Standard library only (Python 3.9 and 3.13). TLS is verified unless the
asset's verify_ssl is off. Redirects are never followed: a redirect would carry
both credentials to wherever it points, so a 3xx comes back as an error that
names the status (usually an http:// base URL on an https box).

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import base64
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

API_PREFIX = '/api/perimeter'
TOKEN_HEADER = 'X-Perimeter-Automation-Token'
BASIC_USER = 'soar'
USER_AGENT = 'PerimeterFirewall-SOAR-Connector/1.0.0'
TIMEOUT_SECONDS = 30


class FirewallError(Exception):
    """A configuration or transport failure, already safe to show."""

    def __init__(self, message, http_status=None, body=None):
        super(FirewallError, self).__init__(message)
        self.http_status = http_status
        self.body = body if isinstance(body, dict) else {}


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
        raise FirewallError('cannot reach the perimeter firewall at {}: {}'.format(
            urllib.parse.urlsplit(url).netloc, getattr(exc, 'reason', exc)))
    except (OSError, ValueError) as exc:
        raise FirewallError('cannot reach the perimeter firewall at {}: {}'.format(
            urllib.parse.urlsplit(url).netloc, exc))


class FirewallClient(object):

    def __init__(self, base_url, access_key, automation_token, verify=True, timeout=TIMEOUT_SECONDS,
                 transport=None):
        self.base_url = normalize_base_url(base_url)
        if not (access_key or '').strip():
            raise FirewallError('access_key (the PseudoCo room access key) is required')
        if not (automation_token or '').strip():
            raise FirewallError('automation_token (the box\'s PATCHBOT_AUTOMATION_TOKEN) is required')
        self._basic = 'Basic ' + base64.b64encode(
            '{}:{}'.format(BASIC_USER, access_key.strip()).encode('utf-8')).decode('ascii')
        self._token = automation_token.strip()
        self.verify = bool(verify)
        self.timeout = timeout
        self.transport = transport or urllib_transport

    @property
    def host(self):
        return urllib.parse.urlsplit(self.base_url).netloc

    def request(self, method, route, payload=None):
        """(status, parsed JSON or {}). Never logs or returns the credentials."""
        headers = {'Authorization': self._basic, TOKEN_HEADER: self._token,
                   'Accept': 'application/json', 'User-Agent': USER_AGENT}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        status, text = self.transport(method, self.base_url + API_PREFIX + route, headers, body,
                                      self.timeout, self.verify)
        try:
            data = json.loads(text) if text else {}
        except ValueError:
            data = {'detail': ' '.join(str(text).split())[:300]}
        return status, data if isinstance(data, dict) else {'items': data}

    def health(self):
        return self.request('GET', '/health')

    def block(self, payload):
        return self.request('POST', '/block', payload)

    def unblock(self, payload):
        return self.request('POST', '/unblock', payload)
