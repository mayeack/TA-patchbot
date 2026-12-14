"""
patchbotresolve.py - `| patchbotresolve`: mark the ES investigation (and its
findings) Resolved for every row of the TA's resolve search, with a note
naming the changes and servers PatchBot verified. A row where only some
servers are verified (verified_count < scope_count) gets one progress note
instead and keeps its status (2.0.8).

Run by the shipped, disabled search "PatchBot - ES - Resolve Verified
Investigations", which decides in SPL which rows are ready. Each row needs
investigation_id or es_finding_id (multivalue allowed; the first safe value is
used) and may carry estate_owner, cve, servers, verified_servers, change_id,
change_models ("<change id>:standard" or ":normal"), scope_count,
verified_count and verified_at for the note. bin/patchbot_es.py does the work;
this file only adapts splunklib to its transport and adds the result fields:

  resolve_status  resolved | already_resolved | reopened | progress_noted |
                  progress_unchanged | dry_run | not_ours | not_found |
                  no_target | failed | skipped_limit
  resolve_detail  what happened, in one line
  resolve_target  the investigation or finding ID written to
  resolve_http    the HTTP status of the last write (or read)
  resolve_check   ours | type_unknown | not_ours: whether the ES record is
                  PatchBot's (2.0.17; type_unknown goes ahead and its detail
                  names the record's fields, never their values)

Every row is also logged to $SPLUNK_HOME/var/log/splunk/patchbotresolve.log
(status, target, HTTP status, check and a one-line detail), which Splunk
indexes into _internal; the Change Chain dashboard's "Resolve status" table
reads it (2.0.17). Each ES call times out after REQUEST_TIMEOUT seconds.

Writes go to splunkd on the search's own session key (searchinfo), through the
ES public API in the missioncontrol namespace; nothing else is contacted, and
no event text is read or logged. The command is restricted to admin and
sc_admin (metadata/default.meta) and the search runs as admin.

Options:
  set_status=<label>        default Resolved
  set_disposition=<label>   default True Positive - Suspicious Activity
  dry_run=<bool>            report what would change, write nothing
  max_rows=<int>            rows written per run (default 50); the rest are
                            passed through as skipped_limit

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import json
import logging
import os
import re
import sys
from logging.handlers import RotatingFileHandler
from urllib.parse import urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'lib'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import patchbot_es as es  # noqa: E402
import splunklib.binding as binding  # noqa: E402
from splunklib.searchcommands import (  # noqa: E402
    Configuration,
    Option,
    StreamingCommand,
    dispatch,
    validators,
)

LOG_NAME = 'patchbotresolve'
REQUEST_TIMEOUT = 30  # seconds per ES call (2.0.17): a hung call ends as resolve_http 0, never blocks the next run
LABEL_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ,._()/-]{0,99}$')


def _setup_logging():
    logger = logging.getLogger(LOG_NAME)
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    log_dir = os.path.join(os.environ.get('SPLUNK_HOME', '.'), 'var', 'log', 'splunk')
    try:
        handler = RotatingFileHandler(
            os.path.join(log_dir, LOG_NAME + '.log'), maxBytes=2 * 1024 * 1024, backupCount=3
        )
    except OSError:
        handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    logger.addHandler(handler)
    return logger


# Module level, never self.logger: SearchCommand.logger is a read-only property
# in splunklib (the TA-gen_ai_cim genaiseedes lesson).
LOGGER = _setup_logging()


class SplunklibTransport:
    """patchbot_es transport over splunklib on the search's session key.
    call() never raises: an HTTP error comes back as (status, body)."""

    def __init__(self, splunkd_uri, session_key):
        parts = urlsplit(splunkd_uri)
        self.context = binding.Context(
            handler=binding.handler(timeout=REQUEST_TIMEOUT),
            scheme=parts.scheme,
            host=parts.hostname,
            port=parts.port,
            token=session_key,
            owner='nobody',
            app=es.APP_NAME,
        )

    @staticmethod
    def _text(body):
        if body is None:
            return ''
        if hasattr(body, 'read'):
            body = body.read()
        return body.decode('utf-8', 'replace') if isinstance(body, bytes) else str(body)

    def call(self, method, path, query=None, json_body=None):
        query = dict(query or {})
        query.setdefault('output_mode', 'json')
        try:
            if method == 'GET':
                response = self.context.get(path, **query)
            else:
                body = json.dumps(json_body) if json_body is not None else ''
                response = self.context.post(
                    path, headers=[('Content-Type', 'application/json')], body=body, **query
                )
            return response.status, self._text(response.body)
        except binding.HTTPError as exc:
            return exc.status, self._text(getattr(exc, 'body', ''))
        except Exception as exc:  # network, TLS: reported on the row, never raised
            return 0, type(exc).__name__


def log_line(result, dry_run):
    """One key=value line per row; the detail is one line, double quotes replaced, at most 300 characters."""
    detail = ' '.join(str(result.get('resolve_detail') or '').split()).replace('"', "'")[:300]
    return 'patchbotresolve status={} target={} http={} check={} dry_run={} detail="{}"'.format(
        result.get('resolve_status') or '-',
        result.get('resolve_target') or '-',
        result.get('resolve_http') or '-',
        result.get('resolve_check') or '-',
        dry_run,
        detail,
    )


@Configuration(distributed=False)
class PatchbotResolveCommand(StreamingCommand):
    set_status = Option(require=False, default=es.DEFAULT_STATUS)
    set_disposition = Option(require=False, default=es.DEFAULT_DISPOSITION)
    dry_run = Option(require=False, validate=validators.Boolean(), default=False)
    max_rows = Option(
        require=False, validate=validators.Integer(minimum=1, maximum=500), default=50
    )

    def prepare(self):
        for name in ('set_status', 'set_disposition'):
            value = getattr(self, name)
            if not LABEL_RE.match(str(value or '')):
                raise ValueError(
                    '{} must be a status or disposition label, for example "{}"'.format(
                        name, es.DEFAULT_STATUS if name == 'set_status' else es.DEFAULT_DISPOSITION
                    )
                )

    def stream(self, records):
        info = self._metadata.searchinfo
        transport = SplunklibTransport(info.splunkd_uri, info.session_key)
        written = 0
        for record in records:
            if written >= int(self.max_rows):
                record.update(
                    {
                        'resolve_status': 'skipped_limit',
                        'resolve_target': '',
                        'resolve_http': '',
                        'resolve_detail': f'max_rows ({self.max_rows}) reached this run',
                    }
                )
                yield record
                continue
            result = es.resolve_row(
                transport,
                record,
                status=self.set_status,
                disposition=self.set_disposition,
                dry_run=bool(self.dry_run),
            )
            written += 1
            LOGGER.info(log_line(result, bool(self.dry_run)))
            record.update(result)
            yield record


dispatch(PatchbotResolveCommand, sys.argv, sys.stdin, sys.stdout, __name__)
