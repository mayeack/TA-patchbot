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

Only PatchBot's own investigations are written to (2.0.17). The record's
investigation type (investigation_type or incident_type) must be
exploited_vulnerability and, when the record names the rules of its findings
(consolidated_findings.search_name, or search_name on a finding), one of them
must be PatchBot's exploitation detection. Either field present and naming
something else gives the status "not_ours" and nothing is written. Neither
field present: the row goes ahead and resolve_check reads "type_unknown", with
the record's field names (never values) in resolve_detail and the log, so a
dry run on the live stack shows which field to check.

Idempotent, and it never overrides an analyst:
  - already in an end status (Resolved, Closed): nothing is changed. When
    PatchBot's note is missing, a neutral verified-fix note is added, without
    "Resolved by" (an analyst may have closed it, as a false positive say;
    2.0.17); a progress row adds nothing;
  - "done" is the Status field, not the note (2.0.17): after the update the
    record is read again, and the note is written only once its status reads
    an end status (the note then says so). An update ES accepted but whose
    status did not take writes no note, so the next run tries again;
  - not in an end status but PatchBot's note is there: the status changed
    after the note, so an analyst reopened it and it is left alone ("reopened").
    A note from 2.0.16 or earlier does not say it saw the end status: the
    record's status or update time is compared with the note's time instead,
    and a record not changed since the note is resolved again (no second
    note); with no times to compare it is left alone;
  - notes that cannot be read stop the row ("failed") unless the record is
    already in an end status (2.0.17); notes are read page by page;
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
# 2.0.17: a verified-fix note is written only once the record's status reads an end status, and says so with
# this phrase. Such a note on a record that is open again means the status changed after the note: a reopen.
CONFIRMED_MARKER = 'when this note was written'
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

# Which investigations are PatchBot's (2.0.17). The field names are not verified on a live stack, so a missing
# field never refuses a row (resolve_check = type_unknown); only a field that is there and names something
# else does (resolve_status = not_ours).
TYPE_KEYS = ('investigation_type', 'incident_type')
DETECTION_KEY = 'patchbot - active exploitation of known vulnerability'
# Times on a record and on a note, for a note written before 2.0.17 (see reopen_verdict).
RECORD_TIME_KEYS = (
    'status_update_time',
    'status_updated_time',
    'status_modified_time',
    'status_time',
    'update_time',
    'updated_time',
    'modified_time',
    'last_modified',
)
NOTE_TIME_KEYS = (
    'create_time',
    'created_time',
    'creation_time',
    'time',
    'timestamp',
    'update_time',
)
REOPEN_MARGIN = 60  # seconds: writing the note itself may touch the record's update time
NOTES_PAGE = 100  # notes read per request
NOTES_MAX_PAGES = 20

# IDs, host names, CVE and change IDs. An unresolved ES token ($user$, %24...),
# whitespace or anything longer than 200 characters never matches.
SAFE_VALUE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,199}$')
NOTE_LIMIT = 9000  # Mission Control rejects note content over 10000
MAX_LISTED = 25  # hosts or changes named in one note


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
    return ', '.join(shown) + (f' and {more} more' if more > 0 else '')


def note_content(
    row,
    status=DEFAULT_STATUS,
    disposition=DEFAULT_DISPOSITION,
    inherited=True,
    read_status=None,
    resolved_by=True,
):
    """The note PatchBot leaves on the investigation: counts, names and IDs only. ``inherited`` says
    whether Mission Control took inherit_fields (ES 8.5) so the findings follow the status. ``read_status``
    is the status the record read when the note was written (2.0.17). ``resolved_by`` False is the neutral
    note for an investigation that was already in an end status: PatchBot changed nothing on it."""
    cve = first(row.get('cve')) or 'the CVE'
    estate = first(row.get('estate_owner')) or 'its'
    servers = clean(row.get('servers'))
    changes = clean(row.get('change_id'))
    scope = _int(row.get('scope_count'), len(servers))
    verified = _int(row.get('verified_count'), len(servers))
    parts = [
        '{} {} on every server in scope for the {} estate ({} of {}): {}.'.format(
            NOTE_MARKER, cve, estate, verified, scope, _listed(servers) or 'none named'
        )
    ]
    if changes:
        parts.append(f'Changes: {_listed(changes)}.')
    when = _when(first(row.get('verified_at')))
    if when:
        parts.append(
            f'Last verification {when} (a confident verify_patch or patch_installed, newer than '
            "each server's last open scanner report)."
        )
    read = first(read_status) if read_status else None
    if not resolved_by:
        parts.append(
            'The investigation was already {} and PatchBot changed nothing on it; its status read {} {}.'.format(
                read or 'closed', read or 'closed', CONFIRMED_MARKER
            )
        )
    elif inherited:
        parts.append(
            f'Resolved by {APP_NAME} ("{RESOLVE_SEARCH}") with status {status} and disposition {disposition}; the investigation\'s '
            'findings follow it (inherit_fields).'
        )
    else:
        parts.append(
            f'Resolved by {APP_NAME} ("{RESOLVE_SEARCH}") with status {status} and disposition {disposition}.'
        )
    if resolved_by and read:
        parts.append(f'Its status read {read} {CONFIRMED_MARKER}.')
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
    return [
        (f'{c} ({models[c]})' if c in models else c) for c in clean(row.get('change_id'))
    ], models


def progress_key(row):
    """The progress note's first sentence, which names the verified servers: a note that already holds
    it is not written again, and a new set of verified servers gets a new note."""
    cve = first(row.get('cve')) or 'the CVE'
    estate = first(row.get('estate_owner')) or 'its'
    scope, verified = counts(row)
    done = clean(row.get('verified_servers'))
    listed = f' ({_listed(done)})' if done else ''
    return f'{PROGRESS_MARKER} {cve} for the {estate} estate: fix verified on {verified} of {scope} servers in scope{listed}'


def progress_content(row):
    """The progress note: counts, names and IDs only (R-SEC-001), like the verified-fix note."""
    done = clean(row.get('verified_servers'))
    waiting = [s for s in clean(row.get('servers')) if s not in done] if done else []
    labels, models = change_labels(row)
    parts = [progress_key(row) + '.']
    if waiting:
        parts.append(f'Not verified yet: {_listed(waiting)}.')
    if labels:
        parts.append(f'Changes: {_listed(labels)}.')
    if 'normal' in models.values():
        # 2.0.15: the approval only records the decision; Splunk SOAR's apply change is what patches.
        parts.append(
            'Normal changes wait for approval on the Change Board; once approved, Splunk SOAR\'s '
            'apply change action has PatchBot patch under them.'
        )
    when = _when(first(row.get('verified_at')))
    if when:
        parts.append(f'Last verification {when} (verify_patch with check_cve_gone = confident).')
    parts.append(
        f'The investigation stays open: {APP_NAME} ("{RESOLVE_SEARCH}") resolves it once every server in scope is '
        'verified.'
    )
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


IDENTITY_KEYS = (
    'investigation_id',
    'investigation_guid',
    'display_id',
    'id',
    'finding_id',
    'notable_id',
    '_key',
)


def _matches(record, ident):
    return isinstance(record, dict) and any(
        str(record.get(k) or '') == ident for k in IDENTITY_KEYS
    )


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
    labels = [
        str(record.get(k) or '').strip().lower() for k in ('status_name', 'status_label', 'status')
    ]
    return any(label in END_STATUS_LABELS or label in END_STATUS_KEYS for label in labels)


def _note_id(note):
    if not isinstance(note, dict):
        return None
    for key in ('id', 'note_id', '_key', 'guid'):
        if note.get(key) not in (None, ''):
            return str(note.get(key))
    return json.dumps(note, sort_keys=True)


def get_notes(transport, ident):
    """(http status, [note, ...]), every page (2.0.17: PatchBot's note may be past the first page). A page
    shorter than NOTES_PAGE ends the list; a page with nothing new (a server that ignores offset) ends it too."""
    path = INVESTIGATIONS + '/' + quote_id(ident) + '/notes'
    notes, seen = [], set()
    for page in range(NOTES_MAX_PAGES):
        code, text = transport.call(
            'GET', path, query={'limit': NOTES_PAGE, 'offset': page * NOTES_PAGE}
        )
        if code != 200:
            return code, []
        rows = as_list(parse_json(text))
        fresh = [n for n in rows if _note_id(n) not in seen]
        for note in fresh:
            seen.add(_note_id(note))
        notes.extend(fresh)
        if len(rows) < NOTES_PAGE or not fresh:
            break
    return 200, notes


def is_patchbot_note(note):
    """PatchBot's own note. ES 8.5 keeps the title; ES 8.8 stores an empty title and folds it into the
    content ("PatchBot: verified fix\\nPatchBot verified the fix for ...")."""
    if not isinstance(note, dict):
        return False
    content = str(note.get('content') or '').lstrip()
    if note.get('title') == NOTE_TITLE or content.startswith(NOTE_MARKER):
        return True
    return content.startswith(NOTE_TITLE) and content[len(NOTE_TITLE) :].lstrip().startswith(
        NOTE_MARKER
    )


def has_progress_note(notes, key):
    """PatchBot's progress note for this set of verified servers is there (ES 8.5 keeps the title, ES 8.8
    folds it into the content; either way the content holds the key)."""
    return any(isinstance(n, dict) and key in str(n.get('content') or '') for n in notes)


def is_confirmed_note(note):
    """A verified-fix note written by 2.0.17 or later, once the record's status read an end status."""
    return is_patchbot_note(note) and CONFIRMED_MARKER in str(note.get('content') or '')


def _epoch(value):
    """Epoch seconds from an epoch number or string, or an ISO 8601 time; None when it is neither."""
    if value in (None, '') or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        pass
    text = str(value).strip().replace('Z', '+00:00')
    try:
        import datetime

        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.timestamp()


def _first_time(record, keys):
    if not isinstance(record, dict):
        return None
    for key in keys:
        when = _epoch(record.get(key))
        if when is not None:
            return when
    return None


def reopen_verdict(record, notes):
    """For a record not in an end status that carries PatchBot's verified-fix note: "reopened" (the status
    changed after the note: leave it alone), "retry" (nothing changed since the note: the status update did
    not take, so send it again) or "unknown" (no times to compare: leave it alone).

    A 2.0.17 note is written only once the status read an end status, so on an open record it always means
    "reopened". An older note is compared by time: the record's status or update time against the newest
    PatchBot note's time, with REOPEN_MARGIN seconds for the note's own write."""
    ours = [n for n in notes if is_patchbot_note(n)]
    if any(is_confirmed_note(n) for n in ours):
        return 'reopened'
    note_times = [t for t in (_first_time(n, NOTE_TIME_KEYS) for n in ours) if t is not None]
    changed = _first_time(record, RECORD_TIME_KEYS)
    if not note_times or changed is None:
        return 'unknown'
    return 'reopened' if changed > max(note_times) + REOPEN_MARGIN else 'retry'


def _names(value):
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v not in (None, '')]
    return [str(value)] if value not in (None, '') else []


def _type_name(value):
    return '_'.join(str(value).strip().lower().replace('-', ' ').split())


def _is_rule_name(value):
    """A value that names a rule (letters and a space), not an ID or a placeholder."""
    return any(c.isalpha() for c in value) and ' ' in value.strip()


def ownership(record, kind):
    """(check, detail) before any write (2.0.17): "ours" when the record's investigation type or the rule of
    one of its findings says PatchBot; "not_ours" when a type is there and is not exploited_vulnerability, or
    rule names are there and none is PatchBot's exploitation detection; "type_unknown" when the record has
    neither, which goes ahead (the field names are not verified on a live stack). Field names only, never
    values, go in the detail of type_unknown."""
    if not isinstance(record, dict):
        return 'type_unknown', 'the record is not an object'
    types = []
    for key in TYPE_KEYS:
        types += [(key, v) for v in _names(record.get(key))]
    merged = (
        record.get('consolidated_findings')
        if isinstance(record.get('consolidated_findings'), dict)
        else {}
    )
    rules = [('consolidated_findings.search_name', v) for v in _names(merged.get('search_name'))]
    if kind == 'finding':
        rules += [('search_name', v) for v in _names(record.get('search_name'))]
    rules = [(k, v) for k, v in rules if _is_rule_name(v)]
    for key, value in types:
        if _type_name(value) != INVESTIGATION_TYPE:
            return 'not_ours', f'its {key} is {_short(value)}, not {INVESTIGATION_TYPE}'
    if rules and not any(DETECTION_KEY in v.lower() for _, v in rules):
        return (
            'not_ours',
            f'none of its findings comes from "{DETECTION}" ({rules[0][0]}: {_short(rules[0][1])})',
        )
    if types or rules:
        return 'ours', f'its {(types or rules)[0][0]} names PatchBot'
    fields = ', '.join(sorted(str(k) for k in record))[:300]
    return 'type_unknown', 'no {} or finding rule name on the record (fields: {})'.format(
        ' or '.join(TYPE_KEYS), fields
    )


def _short(value):
    return ' '.join(str(value).split())[:80]


def included_finding_ids(record):
    """The finding IDs an investigation record lists (ES 8.8: consolidated_findings.event_id)."""
    merged = record.get('consolidated_findings') if isinstance(record, dict) else None
    values = merged.get('event_id') if isinstance(merged, dict) else None
    ids = []
    for value in values if isinstance(values, list) else [values]:
        if isinstance(value, str) and '@@notable@@' in value and value not in ids:
            ids.append(value)
    return ids


# ---------------------------------------------------------------------------
# ES writes
# ---------------------------------------------------------------------------


def add_note(transport, ident, content, title=NOTE_TITLE):
    return transport.call(
        'POST',
        INVESTIGATIONS + '/' + quote_id(ident) + '/notes',
        json_body={'title': title, 'content': content},
    )


INHERIT_REFUSED = 'MC_0215'  # "The following fields are not allowed to be updated: inherit_fields."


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
        code, text = transport.call(
            'POST',
            INVESTIGATIONS + '/' + quote_id(finding),
            json_body={'status': status, 'disposition': disposition},
        )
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
        out.update(
            resolve_status='already_resolved',
            resolve_detail=f'{kind} {ident} is already {status_text(record)}; no progress note',
        )
        return out
    if notes_code != 200:
        out.update(
            resolve_status='failed',
            resolve_http=str(notes_code),
            resolve_detail=(
                f"could not read {kind} {ident}'s notes (HTTP {notes_code}), so no progress note this run"
            ),
        )
        return out
    if any(is_patchbot_note(n) for n in notes):
        out.update(
            resolve_status='reopened',
            resolve_detail=(
                '{} {} carries PatchBot\'s note but is {}: an analyst reopened it after PatchBot resolved it, '
                'so it is left alone'.format(kind, ident, status_text(record) or 'open')
            ),
        )
        return out
    if has_progress_note(notes, progress_key(row)):
        out.update(
            resolve_status='progress_unchanged',
            resolve_detail=(
                f'{kind} {ident} already carries the progress note for {verified} of {scope} servers verified'
            ),
        )
        return out
    if dry_run:
        out.update(
            resolve_status='dry_run',
            resolve_detail=f'would add the progress note to {kind} {ident} ({verified} of {scope} servers '
            'verified)',
        )
        return out
    code, text = add_note(transport, ident, progress_content(row), title=PROGRESS_TITLE)
    out['resolve_http'] = str(code)
    if code in (200, 201):
        out.update(
            resolve_status='progress_noted',
            resolve_detail=f'progress note added to {kind} {ident} ({verified} of {scope} servers '
            'verified)',
        )
    else:
        out.update(
            resolve_status='failed',
            resolve_detail=f'progress note failed ({_error_detail(code, text)}), the next run adds it',
        )
    return out


def _resolve_and_note(
    transport, row, kind, ident, record, out, status, disposition, note_exists=False
):
    """Send the status update, read the record back, and only when its status reads an end status set the
    included findings (ES 8.8) and add the note (2.0.17: "done" is the Status field, never the note)."""
    code, text, inherited = set_resolved(transport, ident, status, disposition)
    out['resolve_http'] = str(code)
    if code not in (200, 201, 202):
        out.update(
            resolve_status='failed', resolve_detail='resolve refused: ' + _error_detail(code, text)
        )
        return out
    read_code, after = get_record(transport, kind, ident)
    if not is_end_status(after):
        out.update(
            resolve_status='failed',
            resolve_detail=(
                'ES accepted the update (HTTP {}) but {} {} still reads {}; no note, the next run tries again'.format(
                    code, kind, ident, status_text(after) or f'unreadable (HTTP {read_code})'
                )
            ),
        )
        return out
    findings_detail = '; findings follow it'
    if not inherited:
        updated, failures = resolve_findings(transport, record, status, disposition)
        findings_detail = f'; {updated} included finding(s) set to {status}'
        if failures:
            findings_detail += '; finding update failed: ' + failures[0]
    detail = f'{kind} {ident} set to {status} ({disposition}){findings_detail}'
    if note_exists:
        detail += "; its status had not taken after PatchBot's earlier note, so it was sent again (no second note)"
    else:
        content = note_content(
            row, status, disposition, inherited=inherited, read_status=status_text(after)
        )
        note_code, note_text = add_note(transport, ident, content)
        if note_code not in (200, 201):
            detail += f'; note failed ({_error_detail(note_code, note_text)}), the next run adds it'
        else:
            detail += '; note added'
    out.update(resolve_status='resolved', resolve_detail=detail)
    return out


def resolve_row(
    transport, row, status=DEFAULT_STATUS, disposition=DEFAULT_DISPOSITION, dry_run=False
):
    """Resolve one search row, or note its progress when only some servers are verified. Returns the
    fields the command adds to it: resolve_status (resolved, already_resolved, reopened, progress_noted,
    progress_unchanged, dry_run, not_ours, not_found, no_target, failed), resolve_detail, resolve_target,
    resolve_http and resolve_check (ours, type_unknown or not_ours: whether the record is PatchBot's)."""
    kind, ident = target_of(row)
    if not ident:
        return {
            'resolve_status': 'no_target',
            'resolve_target': '',
            'resolve_http': '',
            'resolve_check': '',
            'resolve_detail': 'the row names no usable investigation_id or es_finding_id',
        }
    out = {'resolve_target': ident, 'resolve_http': '', 'resolve_check': ''}
    code, record = get_record(transport, kind, ident)
    if record is None:
        out.update(
            resolve_status='not_found' if code in (200, 404) else 'failed',
            resolve_http=str(code),
            resolve_detail=f'ES has no {kind} {ident} (HTTP {code})',
        )
        return out
    check, why = ownership(record, kind)
    out['resolve_check'] = check
    if check == 'not_ours':
        # 2.0.17 (TA-01): a mistyped or forged ID never resolves somebody else's investigation.
        out.update(
            resolve_status='not_ours',
            resolve_detail=f'{kind} {ident} is not PatchBot\'s: {why}; nothing written',
        )
        return out
    unknown = '; type_unknown: ' + why if check == 'type_unknown' else ''
    notes_code, notes = get_notes(transport, ident)
    if is_partial(row):
        result = progress_row(
            transport, row, kind, ident, record, notes_code, notes, dry_run=dry_run
        )
        result['resolve_check'] = check
        result['resolve_detail'] = result.get('resolve_detail', '') + unknown
        return result
    ours = [n for n in notes if is_patchbot_note(n)]
    if is_end_status(record):
        out['resolve_status'] = 'already_resolved'
        if ours or notes_code != 200:
            out['resolve_detail'] = f'{kind} {ident} is already {status_text(record)}{unknown}'
            return out
        if dry_run:
            out['resolve_detail'] = (
                f'dry run: {ident} is already {status_text(record)}; would add a neutral verified-fix note{unknown}'
            )
            return out
        # 2.0.17 (TA-06): it may be an analyst's close (a false positive, say): a neutral note, no "Resolved by".
        code, text = add_note(
            transport,
            ident,
            note_content(
                row, status, disposition, read_status=status_text(record), resolved_by=False
            ),
        )
        out['resolve_http'] = str(code)
        out['resolve_detail'] = '{} {} is already {}; {}{}'.format(
            kind,
            ident,
            status_text(record),
            'added a neutral verified-fix note'
            if code in (200, 201)
            else 'note failed: ' + _error_detail(code, text),
            unknown,
        )
        return out
    if notes_code != 200:
        # 2.0.17 (TA-07): unread notes could hold PatchBot's note on a reopened investigation: write nothing.
        out.update(
            resolve_status='failed',
            resolve_http=str(notes_code),
            resolve_detail=(
                "could not read {} {}'s notes (HTTP {}) and it is {}, so nothing was written this run{}".format(
                    kind, ident, notes_code, status_text(record) or 'open', unknown
                )
            ),
        )
        return out
    note_exists = False
    if ours:
        verdict = reopen_verdict(record, notes)
        if verdict != 'retry':
            out.update(
                resolve_status='reopened',
                resolve_detail=(
                    '{} {} carries PatchBot\'s note but is {}: {}, so it is left alone{}'.format(
                        kind,
                        ident,
                        status_text(record) or 'open',
                        'its status changed after the note (an analyst reopened it)'
                        if verdict == 'reopened'
                        else 'the record has no status time to tell a reopen from a status that did not take',
                        unknown,
                    )
                ),
            )
            return out
        note_exists = True
    if dry_run:
        out.update(
            resolve_status='dry_run',
            resolve_detail='would set {} {} to {} ({}){}{}'.format(
                kind,
                ident,
                status,
                disposition,
                ' again (no second note)' if note_exists else ' and add the note',
                unknown,
            ),
        )
        return out
    _resolve_and_note(
        transport, row, kind, ident, record, out, status, disposition, note_exists=note_exists
    )
    out['resolve_detail'] += unknown
    return out
