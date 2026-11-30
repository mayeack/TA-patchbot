# encoding=utf-8
"""
patchbot_es.py - resolve an Enterprise Security investigation, and its
findings, once PatchBot has verified the fix on every server in scope.

The core of `| patchbotresolve` (bin/patchbotresolve.py), which the shipped,
disabled search "PatchBot - ES - Resolve Verified Investigations" runs. That
search does the deciding in SPL (every host with an open scanner report for
the estate and CVE has a newer verify_patch call with check_cve_gone =
confident); this module only writes the outcome to ES, through the ES public
API:

    GET  /servicesNS/nobody/missioncontrol/public/v2/investigations?ids=<id>
    GET  /servicesNS/nobody/missioncontrol/public/v2/findings/<finding id>
    GET  /servicesNS/nobody/missioncontrol/public/v2/investigations/<id>/notes
    POST /servicesNS/nobody/missioncontrol/public/v2/investigations/<id>?inherit_fields=true
         {"status": "Resolved", "disposition": "True Positive - Suspicious Activity"}
         (ES 8.8 refuses inherit_fields with 400 MC_0215; the same update is then sent without it)
    POST /servicesNS/nobody/missioncontrol/public/v2/investigations/<id>/notes
         {"title": "PatchBot: verified fix", "content": "..."}

The update route takes an investigation's display ID (ES-00042), its GUID or
a finding ID (<uuid>@@notable@@<hash>), and maps status and disposition labels
to the stack's own keys, so labels work whatever the keys are. With
inherit_fields=true Mission Control copies the status and disposition onto the
findings the investigation includes. A disposition is sent because a stack
that requires one on closing refuses an end status without it.

A row where only some servers are verified (0 < verified_count < scope_count;
2.0.8) is a progress row: the standard change has patched and verified the
non-production servers, and the normal change for production waits for
approval (once approved, Splunk SOAR's apply change action has PatchBot patch
under it; 2.0.15). It changes no status. It adds one note, "PatchBot:
progress", naming the servers verified so far, the servers still waiting and
the changes with their change model, and adds it once per set of verified
servers:

    POST /servicesNS/nobody/missioncontrol/public/v2/investigations/<id>/notes
         {"title": "PatchBot: progress", "content": "PatchBot progress on ..."}

Idempotent, and it never overrides an analyst:
  - already in an end status (Resolved, Closed): nothing is changed; PatchBot's
    note is added if it is missing (a previous run resolved it and then failed
    to write the note); a progress row adds nothing;
  - not in an end status but PatchBot's note is there: an analyst reopened it
    after PatchBot resolved it, so it is left alone (status "reopened");
  - a progress row whose progress note (same verified servers) is already
    there adds nothing (status "progress_unchanged");
  - otherwise: resolve, then add the note (or, for a progress row, add the
    progress note).

What the note carries (R-SEC-001): the CVE, the estate, host names, change IDs
and counts, each checked against a strict pattern. Nothing a person or an
agent wrote reaches ES.

Standard library only, and no HTTP of its own: the caller passes a transport
with call(method, path, query=None, json_body=None) -> (status, text) that
never raises. bin/patchbotresolve.py adapts splunklib to it (the search's own
session); the tests pass a fake.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import json
import re
import time
import urllib.parse

APP_NAME = 'TA-patchbot'
MC_NS = '/servicesNS/nobody/missioncontrol'
PUBLIC_V2 = MC_NS + '/public/v2'
INVESTIGATIONS = PUBLIC_V2 + '/investigations'
FINDINGS = PUBLIC_V2 + '/findings'

DETECTION = 'PatchBot - Active Exploitation of Known Vulnerability - Rule'
RESOLVE_SEARCH = 'PatchBot - ES - Resolve Verified Investigations'
INVESTIGATION_TYPE = 'exploited_vulnerability'

NOTE_TITLE = 'PatchBot: verified fix'
NOTE_MARKER = 'PatchBot verified the fix for'
# The progress note (2.0.8). Its title and its first words differ from the
# verified-fix note's, so is_patchbot_note() never takes it for that note and
# a progress note never reads as "an analyst reopened it".
PROGRESS_TITLE = 'PatchBot: progress'
PROGRESS_MARKER = 'PatchBot progress on'
CHANGE_MODELS = ('standard', 'normal')
DEFAULT_STATUS = 'Resolved'
DEFAULT_DISPOSITION = 'True Positive - Suspicious Activity'
# ES's shipped end statuses (reviewstatuses.conf, end = 1): 4 Resolved and
# 5 Closed, for findings and investigations alike. Labels are compared too, so
# a stack with renumbered statuses still reads right.
END_STATUS_LABELS = ('resolved', 'closed')
END_STATUS_KEYS = ('4', '5', 'investigation:4', 'investigation:5')

# IDs, host names, CVE and change IDs. An unresolved ES token ($user$, %24...),
# whitespace or anything longer than 200 characters never matches.
SAFE_VALUE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,199}$')
NOTE_LIMIT = 9000          # Mission Control rejects note content over 10000
MAX_LISTED = 25            # hosts or changes named in one note


# ---------------------------------------------------------------------------
# Row helpers
# ---------------------------------------------------------------------------

def as_values(value):
    """A search field as a list of strings: splunklib hands a multivalue field
    over as a list, and a single value as a string (possibly with newlines)."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = str(value).split('\n')
    return [str(item).strip() for item in items if str(item).strip()]


def clean(value):
    """Safe, de-duplicated values in first-seen order."""
    out = []
    for item in as_values(value):
        if SAFE_VALUE.match(item) and item not in out:
            out.append(item)
    return out


def first(value):
    values = clean(value)
    return values[0] if values else None


def target_of(row):
    """(kind, id): the investigation when the run named one, else the ES
    finding, else (None, None)."""
    investigation = first(row.get('investigation_id'))
    if investigation:
        return ('finding' if '@@' in investigation else 'investigation'), investigation
    finding = first(row.get('es_finding_id'))
    if finding:
        return 'finding', finding
    return None, None


def quote_id(value):
    # '@' and ':' are legal in a path segment and Mission Control's finding IDs
    # carry '@@'; everything else is escaped.
    return urllib.parse.quote(value, safe='@:')


def _int(value, default=0):
    try:
        return int(float(first(value) or default))
    except (TypeError, ValueError):
        return default


def _when(epoch):
    try:
        return time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(float(epoch)))
    except (TypeError, ValueError, OverflowError):
        return None


def _listed(values):
    values = sorted(values)
    shown = values[:MAX_LISTED]
    more = len(values) - len(shown)
    return ', '.join(shown) + (' and {} more'.format(more) if more > 0 else '')


def note_content(row, status=DEFAULT_STATUS, disposition=DEFAULT_DISPOSITION, inherited=True):
    """The note PatchBot leaves on the investigation: counts, names and IDs only. ``inherited`` says
    whether Mission Control took inherit_fields (ES 8.5) so the findings follow the status."""
    cve = first(row.get('cve')) or 'the CVE'
    estate = first(row.get('estate_owner')) or 'its'
    servers = clean(row.get('servers'))
    changes = clean(row.get('change_id'))
    scope = _int(row.get('scope_count'), len(servers))
    verified = _int(row.get('verified_count'), len(servers))
    parts = ['{} {} on every server in scope for the {} estate ({} of {}): {}.'.format(
        NOTE_MARKER, cve, estate, verified, scope, _listed(servers) or 'none named')]
    if changes:
        parts.append('Changes: {}.'.format(_listed(changes)))
    when = _when(first(row.get('verified_at')))
    if when:
        parts.append('Last verification {} (verify_patch with check_cve_gone = confident, newer than '
                     "each server's last open scanner report).".format(when))
    if inherited:
        parts.append('Resolved by {} ("{}") with status {} and disposition {}; the investigation\'s '
                     'findings follow it (inherit_fields).'.format(APP_NAME, RESOLVE_SEARCH, status, disposition))
    else:
        parts.append('Resolved by {} ("{}") with status {} and disposition {}.'.format(
            APP_NAME, RESOLVE_SEARCH, status, disposition))
    return ' '.join(parts)[:NOTE_LIMIT]


def counts(row):
    """(scope, verified). Without the count fields (a hand-made row) both default to the number of
    servers named, so such a row resolves as before 2.0.8."""
    servers = clean(row.get('servers'))
    return _int(row.get('scope_count'), len(servers)), _int(row.get('verified_count'), len(servers))


def is_partial(row):
    """Some, not all, servers in scope are verified: the standard change landed, the normal change has not."""
    scope, verified = counts(row)
    return 0 < verified < scope


def change_labels(row):
    """The row's change IDs, each with its change model when the search found one
    (change_models holds "<change id>:standard" or "<change id>:normal")."""
    models = {}
    for pair in clean(row.get('change_models')):
        change, _, model = pair.rpartition(':')
        if change and model.lower() in CHANGE_MODELS and SAFE_VALUE.match(change):
            models.setdefault(change, model.lower())
    return [('{} ({})'.format(c, models[c]) if c in models else c) for c in clean(row.get('change_id'))], models


def progress_key(row):
    """The progress note's first sentence, which names the verified servers: a note that already holds
    it is not written again, and a new set of verified servers gets a new note."""
    cve = first(row.get('cve')) or 'the CVE'
    estate = first(row.get('estate_owner')) or 'its'
    scope, verified = counts(row)
    done = clean(row.get('verified_servers'))
    listed = ' ({})'.format(_listed(done)) if done else ''
    return '{} {} for the {} estate: fix verified on {} of {} servers in scope{}'.format(
        PROGRESS_MARKER, cve, estate, verified, scope, listed)


def progress_content(row):
    """The progress note: counts, names and IDs only (R-SEC-001), like the verified-fix note."""
    done = clean(row.get('verified_servers'))
    waiting = [s for s in clean(row.get('servers')) if s not in done] if done else []
    labels, models = change_labels(row)
    parts = [progress_key(row) + '.']
    if waiting:
        parts.append('Not verified yet: {}.'.format(_listed(waiting)))
    if labels:
        parts.append('Changes: {}.'.format(_listed(labels)))
    if 'normal' in models.values():
        # 2.0.15: the approval only records the decision; Splunk SOAR's apply change is what patches.
        parts.append('Normal changes wait for approval on the Change Board; once approved, Splunk SOAR\'s '
                     'apply change action has PatchBot patch under them.')
    when = _when(first(row.get('verified_at')))
    if when:
        parts.append('Last verification {} (verify_patch with check_cve_gone = confident).'.format(when))
    parts.append('The investigation stays open: {} ("{}") resolves it once every server in scope is '
                 'verified.'.format(APP_NAME, RESOLVE_SEARCH))
    return ' '.join(parts)[:NOTE_LIMIT]


# ---------------------------------------------------------------------------
# ES reads
# ---------------------------------------------------------------------------

def parse_json(text):
    try:
        return json.loads(text) if text else None
    except (TypeError, ValueError):
        return None


def as_list(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ('items', 'data', 'investigations', 'findings', 'notes', 'entry', 'payload'):
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


IDENTITY_KEYS = ('investigation_id', 'investigation_guid', 'display_id', 'id', 'finding_id', 'notable_id', '_key')


def _matches(record, ident):
    return isinstance(record, dict) and any(str(record.get(k) or '') == ident for k in IDENTITY_KEYS)


def get_record(transport, kind, ident):
    """(http status, record or None)."""
    if kind == 'finding':
        code, text = transport.call('GET', FINDINGS + '/' + quote_id(ident))
        data = parse_json(text)
        if isinstance(data, dict) and not as_list(data):
            return code, data if code == 200 else None
        rows = as_list(data)
    else:
        code, text = transport.call('GET', INVESTIGATIONS, query={'ids': ident, 'limit': 10})
        rows = as_list(parse_json(text))
    if code != 200:
        return code, None
    for record in rows:
        if _matches(record, ident):
            return code, record
    return code, rows[0] if len(rows) == 1 and isinstance(rows[0], dict) else None


def status_text(record):
    if not isinstance(record, dict):
        return ''
    for key in ('status_name', 'status_label', 'status'):
        if record.get(key) not in (None, ''):
            return str(record.get(key))
    return ''


def is_end_status(record):
    if not isinstance(record, dict):
        return False
    labels = [str(record.get(k) or '').strip().lower() for k in ('status_name', 'status_label', 'status')]
    return any(label in END_STATUS_LABELS or label in END_STATUS_KEYS for label in labels)


def get_notes(transport, ident):
    """(http status, [note, ...])."""
    code, text = transport.call('GET', INVESTIGATIONS + '/' + quote_id(ident) + '/notes')
    return code, as_list(parse_json(text)) if code == 200 else []


def is_patchbot_note(note):
    """PatchBot's own note. ES 8.5 keeps the title; ES 8.8 stores an empty title and folds it into the
    content ("PatchBot: verified fix\\nPatchBot verified the fix for ...")."""
    if not isinstance(note, dict):
        return False
    content = str(note.get('content') or '').lstrip()
    if note.get('title') == NOTE_TITLE or content.startswith(NOTE_MARKER):
        return True
    return content.startswith(NOTE_TITLE) and content[len(NOTE_TITLE):].lstrip().startswith(NOTE_MARKER)


def has_progress_note(notes, key):
    """PatchBot's progress note for this set of verified servers is there (ES 8.5 keeps the title, ES 8.8
    folds it into the content; either way the content holds the key)."""
    return any(isinstance(n, dict) and key in str(n.get('content') or '') for n in notes)


def included_finding_ids(record):
    """The finding IDs an investigation record lists (ES 8.8: consolidated_findings.event_id)."""
    merged = record.get('consolidated_findings') if isinstance(record, dict) else None
    values = merged.get('event_id') if isinstance(merged, dict) else None
    ids = []
    for value in (values if isinstance(values, list) else [values]):
        if isinstance(value, str) and '@@notable@@' in value and value not in ids:
            ids.append(value)
    return ids


# ---------------------------------------------------------------------------
# ES writes
# ---------------------------------------------------------------------------

def add_note(transport, ident, content, title=NOTE_TITLE):
    return transport.call('POST', INVESTIGATIONS + '/' + quote_id(ident) + '/notes',
                          json_body={'title': title, 'content': content})


INHERIT_REFUSED = 'MC_0215'   # "The following fields are not allowed to be updated: inherit_fields."


def _inherit_refused(code, text):
    """ES 8.8 (Mission Control 6.8) reads the inherit_fields query parameter as a field to update and
    refuses the whole request with 400 MC_0215; ES 8.5 (Mission Control 6.5) takes it."""
    if code != 400:
        return False
    data = parse_json(text)
    if isinstance(data, dict) and data.get('code') == INHERIT_REFUSED:
        return True
    message = data.get('message') if isinstance(data, dict) else text
    return 'inherit_fields' in str(message or '')


def set_resolved(transport, ident, status=DEFAULT_STATUS, disposition=DEFAULT_DISPOSITION):
    """(http status, response text, inherited). Sends inherit_fields=true first, so ES 8.5 copies the
    status and disposition onto the investigation's findings; when Mission Control refuses the parameter
    (ES 8.8, 400 MC_0215), sends the same update again without it."""
    path = INVESTIGATIONS + '/' + quote_id(ident)
    body = {'status': status, 'disposition': disposition}
    code, text = transport.call('POST', path, query={'inherit_fields': 'true'}, json_body=body)
    if not _inherit_refused(code, text):
        return code, text, True
    code, text = transport.call('POST', path, json_body=body)
    return code, text, False


def resolve_findings(transport, record, status=DEFAULT_STATUS, disposition=DEFAULT_DISPOSITION):
    """ES 8.8 does not carry an investigation's status onto its findings without inherit_fields, so
    the same update goes to each included finding (the update route takes a finding ID).
    Returns (updated, [failure detail, ...])."""
    updated, failures = 0, []
    for finding in included_finding_ids(record):
        code, text = transport.call('POST', INVESTIGATIONS + '/' + quote_id(finding),
                                    json_body={'status': status, 'disposition': disposition})
        if code in (200, 201, 202):
            updated += 1
        else:
            failures.append(_error_detail(code, text))
    return updated, failures


def _error_detail(code, text):
    data = parse_json(text)
    message = ''
    if isinstance(data, dict):
        message = data.get('message') or data.get('error') or ''
        if not message and isinstance(data.get('messages'), list) and data['messages']:
            message = (data['messages'][0] or {}).get('text', '')
    message = message or (text or '')
    return 'HTTP {}: {}'.format(code, ' '.join(str(message).split())[:200])


def progress_row(transport, row, kind, ident, record, notes_code, notes, dry_run=False):
    """A partly verified row: add the progress note once, change nothing else."""
    out = {'resolve_target': ident, 'resolve_http': ''}
    scope, verified = counts(row)
    if is_end_status(record):
        out.update(resolve_status='already_resolved', resolve_detail='{} {} is already {}; no progress note'.format(
            kind, ident, status_text(record)))
        return out
    if notes_code != 200:
        out.update(resolve_status='failed', resolve_http=str(notes_code), resolve_detail=(
            "could not read {} {}'s notes (HTTP {}), so no progress note this run".format(kind, ident, notes_code)))
        return out
    if any(is_patchbot_note(n) for n in notes):
        out.update(resolve_status='reopened', resolve_detail=(
            '{} {} carries PatchBot\'s note but is {}: an analyst reopened it after PatchBot resolved it, '
            'so it is left alone'.format(kind, ident, status_text(record) or 'open')))
        return out
    if has_progress_note(notes, progress_key(row)):
        out.update(resolve_status='progress_unchanged', resolve_detail=(
            '{} {} already carries the progress note for {} of {} servers verified'.format(kind, ident, verified, scope)))
        return out
    if dry_run:
        out.update(resolve_status='dry_run', resolve_detail='would add the progress note to {} {} ({} of {} servers '
                   'verified)'.format(kind, ident, verified, scope))
        return out
    code, text = add_note(transport, ident, progress_content(row), title=PROGRESS_TITLE)
    out['resolve_http'] = str(code)
    if code in (200, 201):
        out.update(resolve_status='progress_noted', resolve_detail='progress note added to {} {} ({} of {} servers '
                   'verified)'.format(kind, ident, verified, scope))
    else:
        out.update(resolve_status='failed', resolve_detail='progress note failed ({}), the next run adds it'.format(
            _error_detail(code, text)))
    return out


def resolve_row(transport, row, status=DEFAULT_STATUS, disposition=DEFAULT_DISPOSITION, dry_run=False):
    """Resolve one search row, or note its progress when only some servers are verified. Returns the
    fields the command adds to it: resolve_status (resolved, already_resolved, reopened, progress_noted,
    progress_unchanged, dry_run, not_found, no_target, failed), resolve_detail, resolve_target,
    resolve_http."""
    kind, ident = target_of(row)
    if not ident:
        return {'resolve_status': 'no_target', 'resolve_target': '', 'resolve_http': '',
                'resolve_detail': 'the row names no usable investigation_id or es_finding_id'}
    out = {'resolve_target': ident, 'resolve_http': ''}
    code, record = get_record(transport, kind, ident)
    if record is None:
        out.update(resolve_status='not_found' if code in (200, 404) else 'failed', resolve_http=str(code),
                   resolve_detail='ES has no {} {} (HTTP {})'.format(kind, ident, code))
        return out
    notes_code, notes = get_notes(transport, ident)
    if is_partial(row):
        return progress_row(transport, row, kind, ident, record, notes_code, notes, dry_run=dry_run)
    ours = any(is_patchbot_note(n) for n in notes)
    content = note_content(row, status, disposition)
    if is_end_status(record):
        out['resolve_status'] = 'already_resolved'
        if ours or notes_code != 200:
            out['resolve_detail'] = '{} {} is already {}'.format(kind, ident, status_text(record))
            return out
        if dry_run:
            out['resolve_detail'] = 'dry run: {} is already {}; would add the note'.format(ident, status_text(record))
            return out
        code, text = add_note(transport, ident, content)
        out['resolve_http'] = str(code)
        out['resolve_detail'] = '{} {} is already {}; {}'.format(
            kind, ident, status_text(record),
            'added the missing note' if code in (200, 201) else 'note failed: ' + _error_detail(code, text))
        return out
    if ours:
        out.update(resolve_status='reopened', resolve_detail=(
            '{} {} carries PatchBot\'s note but is {}: an analyst reopened it after PatchBot resolved it, '
            'so it is left alone'.format(kind, ident, status_text(record) or 'open')))
        return out
    if dry_run:
        out.update(resolve_status='dry_run', resolve_detail='would set {} {} to {} ({}) and add the note'.format(
            kind, ident, status, disposition))
        return out
    code, text, inherited = set_resolved(transport, ident, status, disposition)
    out['resolve_http'] = str(code)
    if code not in (200, 201, 202):
        out.update(resolve_status='failed', resolve_detail='resolve refused: ' + _error_detail(code, text))
        return out
    findings_detail = '; findings follow it'
    if not inherited:
        content = note_content(row, status, disposition, inherited=False)
        updated, failures = resolve_findings(transport, record, status, disposition)
        findings_detail = '; {} included finding(s) set to {}'.format(updated, status)
        if failures:
            findings_detail += '; finding update failed: ' + failures[0]
    note_code, note_text = add_note(transport, ident, content)
    detail = '{} {} set to {} ({}){}'.format(kind, ident, status, disposition, findings_detail)
    if note_code not in (200, 201):
        detail += '; note failed ({}), the next run adds it'.format(_error_detail(note_code, note_text))
    else:
        detail += '; note added'
    out.update(resolve_status='resolved', resolve_detail=detail)
    return out
