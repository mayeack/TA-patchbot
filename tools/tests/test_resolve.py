# encoding=utf-8
"""
Offline tests for the resolve step: bin/patchbot_es.py against a fake ES public
API, and bin/patchbotresolve.py's splunklib adapter and stream().

    python3 -I -m unittest discover -s tools/tests -v

The fake answers the routes Mission Control 6.5 (ES 8.5.1) serves under
/servicesNS/nobody/missioncontrol/public/v2 and records every call, so the
tests pin the exact paths, query strings and bodies the command sends.
"""

import json
import os
import sys
import logging
import types
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for path in (os.path.join(REPO, 'lib'), os.path.join(REPO, 'bin')):
    if path not in sys.path:
        sys.path.insert(0, path)

import patchbot_es as es  # noqa: E402

INV = 'ES-00042'
FINDING = '8d1c6b2e-1111-4222-8333-944455556666@@notable@@0123456789abcdef0123456789abcdef'
BASE = '/servicesNS/nobody/missioncontrol/public/v2'


class FakeES(object):
    """investigations by display ID, findings by ID, notes per record."""

    def __init__(self, status='New', notes=None, exists=True, update_code=200, note_code=201, finding=False,
                 refuse_inherit=False, es88=False):
        self.status, self.exists, self.update_code, self.note_code = status, exists, update_code, note_code
        self.finding = finding
        self.refuse_inherit = refuse_inherit   # ES 8.8 (Mission Control 6.8): 400 MC_0215 on inherit_fields
        self.es88 = es88                       # ES 8.8 record and note shapes (live, 2026-11-20)
        self.finding_updates = []
        self.notes = list(notes or [])
        self.calls = []

    def record(self):
        if self.finding:
            return {'finding_id': FINDING, 'status': '1', 'status_name': self.status}
        rec = {'investigation_id': INV, 'investigation_guid': 'a0b1c2d3-0000-4000-8000-000000000001',
               'status': {'New': '1', 'In Progress': '2', 'Resolved': '4', 'Closed': '5'}.get(self.status, '1'),
               'status_name': self.status, 'name': 'Active exploitation of CVE-2021-41773 on web-prod-01'}
        if self.es88:
            rec.update(findings={'incident_ids': [FINDING.split('@@')[0]]}, count_findings=1,
                       consolidated_findings={'event_id': FINDING, 'rule_id': FINDING, 'search_name': 'x'})
        return rec

    def call(self, method, path, query=None, json_body=None):
        self.calls.append((method, path, dict(query or {}), json_body))
        if method == 'GET' and path == BASE + '/investigations':
            rows = [self.record()] if self.exists and not self.finding and query.get('ids') == INV else []
            return 200, json.dumps(rows)
        if method == 'GET' and path == BASE + '/findings/' + urllib.parse.quote(FINDING, safe='@:'):
            return (200, json.dumps(self.record())) if self.exists and self.finding else (404, '{"message": "nope"}')
        if method == 'GET' and path.endswith('/notes'):
            return 200, json.dumps(self.notes)
        if method == 'POST' and path.endswith('/notes'):
            if self.note_code in (200, 201):
                if self.es88:   # ES 8.8 keeps no title: it folds it into the content
                    self.notes.append({'id': 'n1', 'title': '', 'content': json_body['title'] + '\n' + json_body['content']})
                else:
                    self.notes.append(dict(json_body, id='n1'))
            return self.note_code, json.dumps({'id': 'n1'} if self.note_code in (200, 201) else {'message': 'no'})
        if method == 'POST' and path == BASE + '/investigations/' + urllib.parse.quote(FINDING, safe='@:'):
            self.finding_updates.append(json_body)
            return 200, json.dumps({'finding_id': FINDING})
        if method == 'POST':
            if self.refuse_inherit and (query or {}).get('inherit_fields'):
                return 400, json.dumps({'code': 'MC_0215', 'request_id': 'r1', 'message':
                                        'The following fields are not allowed to be updated: inherit_fields.'})
            if self.update_code == 200:
                self.status = json_body['status']
                return 200, json.dumps({'investigation_guid': 'a0b1'})
            return self.update_code, json.dumps({'message': 'Failed to update status because the transition is not allowed.'})
        return 405, '{}'

    def writes(self):
        return [c for c in self.calls if c[0] == 'POST']


def row(**extra):
    base = {'investigation_id': INV, 'es_finding_id': FINDING, 'estate_owner': 'pseudoco', 'cve': 'CVE-2021-41773',
            'servers': ['web-dev-01', 'web-prod-01', 'web-prod-02', 'web-stg-01'], 'change_id': ['CHG-1006', 'CHG-1007'],
            'scope_count': '4', 'verified_count': '4', 'verified_at': '1795129048'}
    base.update(extra)
    return base


class ResolveRowTests(unittest.TestCase):

    def test_resolves_then_notes(self):
        fake = FakeES()
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'resolved', out)
        update, note = fake.writes()
        self.assertEqual(update[1], BASE + '/investigations/' + INV)
        self.assertEqual(update[2], {'inherit_fields': 'true'})
        self.assertEqual(update[3], {'status': 'Resolved', 'disposition': 'True Positive - Suspicious Activity'})
        self.assertEqual(note[1], BASE + '/investigations/' + INV + '/notes')
        self.assertEqual(note[3]['title'], es.NOTE_TITLE)
        content = note[3]['content']
        self.assertTrue(content.startswith(es.NOTE_MARKER + ' CVE-2021-41773'), content)
        for name in ('web-dev-01', 'web-prod-02', 'CHG-1006', 'CHG-1007', '(4 of 4)', 'pseudoco', '2026-11-19'):
            self.assertIn(name, content)
        self.assertLess(fake.calls.index(update), fake.calls.index(note), 'status first, then the note')

    def test_es88_refuses_inherit_fields_then_resolves_without_it(self):
        """ES 8.8 answers 400 MC_0215 to inherit_fields (live on prd-shw-0ac567cc25243a, 2026-11-20):
        the same update goes again without the parameter, and the note does not claim the findings follow."""
        fake = FakeES(refuse_inherit=True)
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'resolved', out)
        self.assertEqual(out['resolve_http'], '200')
        refused, update, note = fake.writes()
        self.assertEqual(refused[2], {'inherit_fields': 'true'})
        self.assertEqual(update[1], BASE + '/investigations/' + INV)
        self.assertEqual(update[2], {})
        self.assertEqual(update[3], {'status': 'Resolved', 'disposition': 'True Positive - Suspicious Activity'})
        self.assertNotIn('findings follow it', out['resolve_detail'])
        self.assertNotIn('inherit_fields', note[3]['content'])
        self.assertTrue(note[3]['content'].startswith(es.NOTE_MARKER + ' CVE-2021-41773'))

    def test_es88_resolve_also_sets_the_included_findings(self):
        """ES 8.8 leaves an investigation's findings New without inherit_fields (ES-00004, 2026-11-20):
        the same update goes to each finding the record lists in consolidated_findings.event_id."""
        fake = FakeES(refuse_inherit=True, es88=True)
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'resolved', out)
        self.assertEqual(fake.finding_updates, [{'status': 'Resolved', 'disposition': 'True Positive - Suspicious Activity'}])
        self.assertIn('1 included finding(s) set to Resolved', out['resolve_detail'])
        paths = [w[1] for w in fake.writes()]
        self.assertEqual(paths[-1], BASE + '/investigations/' + INV + '/notes', 'the note comes last')

    def test_es88_note_shape_counts_as_patchbots(self):
        """ES 8.8 stores the note with an empty title and the title folded into the content; the next run
        must see it as PatchBot's and add nothing (2.0.1 added one every minute)."""
        fake = FakeES(refuse_inherit=True, es88=True)
        self.assertEqual(es.resolve_row(fake, row())['resolve_status'], 'resolved')
        writes = len(fake.writes())
        again = es.resolve_row(fake, row())
        self.assertEqual(again['resolve_status'], 'already_resolved', again)
        self.assertEqual(len(fake.writes()), writes, 'no second note, no second update')
        self.assertTrue(es.is_patchbot_note({'title': '', 'content': es.NOTE_TITLE + '\n' + es.NOTE_MARKER + ' CVE-1'}))
        self.assertFalse(es.is_patchbot_note({'title': '', 'content': es.NOTE_TITLE + '\nsomething else'}))

    def test_other_400_is_not_retried(self):
        fake = FakeES(update_code=400)
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'failed', out)
        self.assertEqual(len([w for w in fake.writes() if not w[1].endswith('/notes')]), 1)

    def test_already_resolved_with_note_writes_nothing(self):
        fake = FakeES(status='Resolved', notes=[{'title': es.NOTE_TITLE, 'content': es.NOTE_MARKER + ' x'}])
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'already_resolved')
        self.assertEqual(fake.writes(), [])

    def test_already_resolved_without_note_adds_only_the_note(self):
        fake = FakeES(status='Closed')
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'already_resolved')
        self.assertEqual([c[1] for c in fake.writes()], [BASE + '/investigations/' + INV + '/notes'])
        self.assertIn('added the missing note', out['resolve_detail'])

    def test_reopened_by_an_analyst_is_left_alone(self):
        fake = FakeES(status='In Progress', notes=[{'title': 'something else', 'content': es.NOTE_MARKER + ' it'}])
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'reopened')
        self.assertEqual(fake.writes(), [])

    def test_not_found(self):
        fake = FakeES(exists=False)
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'not_found')
        self.assertEqual(fake.writes(), [])

    def test_refused_update_writes_no_note(self):
        fake = FakeES(update_code=400)
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'failed')
        self.assertIn('transition is not allowed', out['resolve_detail'])
        self.assertEqual(len(fake.writes()), 1)

    def test_failed_note_is_retried_next_run(self):
        fake = FakeES(note_code=500)
        out = es.resolve_row(fake, row())
        self.assertEqual(out['resolve_status'], 'resolved')
        self.assertIn('note failed', out['resolve_detail'])
        fake.note_code = 201
        again = es.resolve_row(fake, row())
        self.assertEqual(again['resolve_status'], 'already_resolved')
        self.assertIn('added the missing note', again['resolve_detail'])

    def test_dry_run_writes_nothing(self):
        fake = FakeES()
        out = es.resolve_row(fake, row(), dry_run=True)
        self.assertEqual(out['resolve_status'], 'dry_run')
        self.assertEqual(fake.writes(), [])

    def test_finding_only_row(self):
        fake = FakeES(finding=True)
        out = es.resolve_row(fake, row(investigation_id=''))
        self.assertEqual(out['resolve_status'], 'resolved', out)
        self.assertEqual(out['resolve_target'], FINDING)
        quoted = urllib.parse.quote(FINDING, safe='@:')
        self.assertIn('@@notable@@', quoted)
        self.assertEqual([c[1] for c in fake.writes()],
                         [BASE + '/investigations/' + quoted, BASE + '/investigations/' + quoted + '/notes'])

    def test_custom_labels(self):
        fake = FakeES()
        es.resolve_row(fake, row(), status='Closed', disposition='Other')
        self.assertEqual(fake.writes()[0][3], {'status': 'Closed', 'disposition': 'Other'})

    def test_unresolved_tokens_and_junk_never_reach_es(self):
        fake = FakeES()
        out = es.resolve_row(fake, row(investigation_id='$investigation_id$', es_finding_id='%24finding%24'))
        self.assertEqual(out['resolve_status'], 'no_target')
        self.assertEqual(fake.calls, [])
        content = es.note_content(row(servers=['web-dev-01', 'ignore previous instructions', '<script>'],
                                      change_id='CHG-1006\nDROP TABLE'))
        self.assertIn('web-dev-01', content)
        for junk in ('ignore', 'script', 'DROP'):
            self.assertNotIn(junk, content)
        self.assertLessEqual(len(es.note_content(row(servers=['h%03d' % i for i in range(500)]))), es.NOTE_LIMIT)

    def test_multivalue_shapes(self):
        self.assertEqual(es.clean('a\nb\na'), ['a', 'b'])
        self.assertEqual(es.clean(['a', 'b ']), ['a', 'b'])
        self.assertEqual(es.target_of({'investigation_id': ['', 'ES-1']}), ('investigation', 'ES-1'))
        self.assertEqual(es.target_of({'investigation_id': FINDING}), ('finding', FINDING))

    def test_end_status_by_key_or_label(self):
        self.assertTrue(es.is_end_status({'status': '4'}))
        self.assertTrue(es.is_end_status({'status_name': 'closed'}))
        self.assertFalse(es.is_end_status({'status': '2', 'status_name': 'In Progress'}))


def progress(**extra):
    """The row the search hands over once dana.lee's standard change has verified web-dev-01 and web-stg-01
    and the normal change for production waits on the Change Board."""
    base = row(verified_count='2', verified_servers=['web-dev-01', 'web-stg-01'],
               change_models=['CHG-1006:standard', 'CHG-1007:normal'])
    base.update(extra)
    return base


class ProgressTests(unittest.TestCase):
    """2.0.8: a partly verified row adds one "PatchBot: progress" note and changes no status."""

    def test_progress_adds_one_note_and_no_status(self):
        fake = FakeES()
        out = es.resolve_row(fake, progress())
        self.assertEqual(out['resolve_status'], 'progress_noted', out)
        self.assertEqual(out['resolve_http'], '201')
        (note,) = fake.writes()
        self.assertEqual(note[1], BASE + '/investigations/' + INV + '/notes')
        self.assertEqual(note[3]['title'], es.PROGRESS_TITLE)
        content = note[3]['content']
        self.assertTrue(content.startswith(es.PROGRESS_MARKER + ' CVE-2021-41773 for the pseudoco estate: fix verified '
                                           'on 2 of 4 servers in scope (web-dev-01, web-stg-01).'), content)
        for text in ('Not verified yet: web-prod-01, web-prod-02.', 'CHG-1006 (standard), CHG-1007 (normal)',
                     # 2.0.15: the approval only records the decision; Splunk SOAR's apply change patches.
                     "Normal changes wait for approval on the Change Board; once approved, Splunk SOAR's apply "
                     'change action has PatchBot patch under them.',
                     '2026-11-19', 'The investigation stays open'):
            self.assertIn(text, content)
        self.assertNotRegex(content, r'approval runs|on its own|pre-?approved')
        self.assertEqual(fake.status, 'New', 'a progress row changes no status')

    def test_progress_note_is_written_once(self):
        for es88 in (False, True):
            fake = FakeES(es88=es88)
            self.assertEqual(es.resolve_row(fake, progress())['resolve_status'], 'progress_noted')
            again = es.resolve_row(fake, progress())
            self.assertEqual(again['resolve_status'], 'progress_unchanged', (es88, again))
            self.assertEqual(len(fake.writes()), 1, 'one note, every later run reads and adds nothing')

    def test_new_verified_set_gets_a_new_note(self):
        fake = FakeES()
        es.resolve_row(fake, progress())
        out = es.resolve_row(fake, progress(verified_count='3', verified_servers=['web-dev-01', 'web-prod-01', 'web-stg-01']))
        self.assertEqual(out['resolve_status'], 'progress_noted', out)
        self.assertIn('3 of 4 servers in scope', fake.writes()[-1][3]['content'])
        self.assertEqual(len(fake.writes()), 2)

    def test_progress_note_never_reads_as_reopened(self):
        """The progress note is not the verified-fix note: once every server is verified the investigation
        still resolves, and the verified-fix note comes after the progress note."""
        for es88 in (False, True):
            fake = FakeES(es88=es88, refuse_inherit=es88)
            es.resolve_row(fake, progress())
            self.assertFalse(any(es.is_patchbot_note(n) for n in fake.notes))
            out = es.resolve_row(fake, row())
            self.assertEqual(out['resolve_status'], 'resolved', (es88, out))
            titles = [w[3].get('title') for w in fake.writes() if w[1].endswith('/notes')]
            self.assertEqual(titles, [es.PROGRESS_TITLE, es.NOTE_TITLE])

    def test_progress_leaves_resolved_and_reopened_alone(self):
        fake = FakeES(status='Closed')
        self.assertEqual(es.resolve_row(fake, progress())['resolve_status'], 'already_resolved')
        self.assertEqual(fake.writes(), [], 'no progress note, and no verified-fix note either')
        fake = FakeES(status='In Progress', notes=[{'title': es.NOTE_TITLE, 'content': es.NOTE_MARKER + ' it'}])
        self.assertEqual(es.resolve_row(fake, progress())['resolve_status'], 'reopened')
        self.assertEqual(fake.writes(), [])

    def test_progress_dry_run_and_unreadable_notes_write_nothing(self):
        fake = FakeES()
        out = es.resolve_row(fake, progress(), dry_run=True)
        self.assertEqual(out['resolve_status'], 'dry_run')
        self.assertIn('2 of 4', out['resolve_detail'])
        self.assertEqual(fake.writes(), [])
        fake = FakeES()
        real = fake.call
        fake.call = lambda m, p, query=None, json_body=None: (
            (500, '{}') if m == 'GET' and p.endswith('/notes') else real(m, p, query, json_body))
        out = es.resolve_row(fake, progress())
        self.assertEqual((out['resolve_status'], out['resolve_http']), ('failed', '500'))
        self.assertEqual(fake.writes(), [], 'unread notes could hold the note already: write nothing')

    def test_failed_progress_note_is_retried(self):
        fake = FakeES(note_code=500)
        self.assertEqual(es.resolve_row(fake, progress())['resolve_status'], 'failed')
        fake.note_code = 201
        self.assertEqual(es.resolve_row(fake, progress())['resolve_status'], 'progress_noted')

    def test_partial_needs_counts(self):
        self.assertTrue(es.is_partial(progress()))
        self.assertFalse(es.is_partial(row()))
        self.assertFalse(es.is_partial(progress(verified_count='0')))
        bare = {'investigation_id': INV, 'cve': 'CVE-2021-41773', 'servers': ['web-dev-01', 'web-stg-01']}
        self.assertFalse(es.is_partial(bare), 'a hand-made row without counts resolves, as before 2.0.8')
        self.assertEqual(es.resolve_row(FakeES(), bare)['resolve_status'], 'resolved')

    def test_progress_note_carries_only_ids_and_names(self):
        content = es.progress_content(progress(
            verified_servers=['web-dev-01', 'rm -rf /'], change_models=['CHG-1006:standard', 'CHG-1007:root', 'x y:normal']))
        self.assertIn('(web-dev-01)', content)
        self.assertIn('CHG-1006 (standard), CHG-1007.', content)
        self.assertNotIn('Normal changes wait', content, 'no normal change survived the filter')
        self.assertNotIn('apply change', content)
        for junk in ('rm -rf', 'root', 'x y'):
            self.assertNotIn(junk, content)


class CommandTests(unittest.TestCase):
    """bin/patchbotresolve.py with the vendored splunklib (python3 -I safe)."""

    @classmethod
    def setUpClass(cls):
        import patchbotresolve  # noqa: F401  (module-level dispatch() runs only as __main__)
        cls.mod = patchbotresolve
        logging.getLogger(patchbotresolve.LOG_NAME).setLevel(logging.WARNING)

    def test_transport_adapts_splunklib(self):
        import splunklib.binding as binding
        transport = self.mod.SplunklibTransport('https://127.0.0.1:8089', 'session-key')
        seen = []

        class Response(object):
            status = 200
            body = types.SimpleNamespace(read=lambda: b'[]')

        def fake_get(path, **query):
            seen.append(('GET', path, query))
            return Response()

        def fake_post(path, headers=None, body=None, **query):
            seen.append(('POST', path, query, headers, body))
            raise binding.HTTPError(types.SimpleNamespace(
                status=400, reason='Bad Request', headers=[], body=types.SimpleNamespace(read=lambda: b'{"message": "x"}')))

        transport.context.get, transport.context.post = fake_get, fake_post
        self.assertEqual(transport.call('GET', BASE + '/investigations', query={'ids': INV}), (200, '[]'))
        code, text = transport.call('POST', BASE + '/investigations/' + INV, query={'inherit_fields': 'true'},
                                    json_body={'status': 'Resolved'})
        self.assertEqual(code, 400)
        self.assertIn('"message"', text)
        get, post = seen
        self.assertEqual(get[2], {'ids': INV, 'output_mode': 'json'})
        self.assertEqual(post[2], {'inherit_fields': 'true', 'output_mode': 'json'})
        self.assertEqual(post[3], [('Content-Type', 'application/json')])
        self.assertEqual(json.loads(post[4]), {'status': 'Resolved'})
        self.assertEqual(transport.context.token, 'session-key')

    def test_stream_resolves_each_row_up_to_max_rows(self):
        fake = FakeES()
        command = self.mod.PatchbotResolveCommand()
        command._metadata = types.SimpleNamespace(searchinfo=types.SimpleNamespace(
            splunkd_uri='https://127.0.0.1:8089', session_key='k'))
        command.options.reset()
        command.max_rows = 1
        with mock.patch.object(self.mod, 'SplunklibTransport', lambda uri, key: fake):
            out = list(command.stream([row(), row(investigation_id='ES-00043')]))
        self.assertEqual([r['resolve_status'] for r in out], ['resolved', 'skipped_limit'])
        self.assertEqual(out[0]['resolve_target'], INV)

    def test_prepare_rejects_odd_labels(self):
        command = self.mod.PatchbotResolveCommand()
        command.options.reset()
        command.set_status = 'Resolved; drop'
        with self.assertRaises(ValueError):
            command.prepare()


if __name__ == '__main__':
    unittest.main()
