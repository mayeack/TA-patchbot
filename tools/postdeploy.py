#!/usr/bin/env python3
# encoding=utf-8
"""
postdeploy.py - set up an ES Premier Splunk Cloud stack (with its paired SOAR)
for the Splunk-first Agentic Patch Ops labs, after TA-patchbot 2.0 is
installed. Dev-only: tools/ is never in the TA package. The runbook is
tools/es-premier-runbook.md.

  1. index patchbot                      ACS, or the SH index manager
  2. HEC token patchbot                  ACS, or splunk_httpinput (token to --out)
  3. patchbot as a default search index  admin, ess_admin, ess_analyst
  4. SOAR apps PatchBot and Perimeter   SOAR REST (and an opt-in smoke test);
     Firewall, assets patchbot and       both assets take the box URL, access key
     perimeter_firewall                  and automation token
  5. Exploited Vulnerability Response    KV mc_response_templates: Contain's block
     Plan + investigation type           task bound to Perimeter Firewall, Remediate
     exploited_vulnerability             (patch servers; the approval task: get
                                         change status, then apply change) to PatchBot;
                                         the type carries the plan
  6. enable the detection and the        PatchBot - Active Exploitation of Known
     resolve search                      Vulnerability - Rule, PatchBot - ES -
                                         Resolve Verified Investigations
  7. AI SOC analyst opt-in               the detection, preferred plan set
  8. Guided Response connectors          PatchBot and Perimeter Firewall on "Ask
                                         for approval"
  9. verify (read-only)                 the detection, the plan's four actions bound
                                         to ids SOAR has now, the opt-in, both
                                         connectors; what cannot be read is "not
                                         checked", never passed
 10. asset list (read-only, 2.0.19)    [identity_manager://patchbot_assets] on, and
                                         ES has merged it (web-prod-01 priority
                                         critical); "not checked" until ES merges it,
                                         about five minutes after install
 11. risk factor                        ES's own "Critical Priority Destination" on
                                         (dest_priority critical, x1.5): the one step
                                         that changes a record TA-patchbot does not
                                         own; it applies to every detection
 12. asset correlation (read-only)      ES's asset correlation covers stash, so
                                         findings show the server fields and step
                                         11's factor matches; when it is off, the
                                         report names the ES setting

Every step is idempotent and reports OK, SKIP or FAIL. Run --dry-run first.

Step 5 never replaces a live plan by accident (2.0.17): when the stack has one,
it is saved to a backup file (mode 0600, in --plan-backup-dir, default the
folder of --out or the current folder) and left as it is. --reseed-plan
replaces it with the seed (after the same backup). After a connector install,
which gives every SOAR action a new id, run --rebind: it rewrites only the
plan actions' SOAR action ids and then verifies.

Secrets come from the environment only (never argv) and are printed by their
last 4 characters at most:
  SPLUNK_ADMIN_PASSWORD (with --username) or SPLUNK_TOKEN   splunkd :8089
  SPLUNK_ACS_TOKEN                                         steps 1-2 (optional)
  SOAR_AUTH_TOKEN, or SOAR_PASSWORD with --soar-username   step 4
  PATCHBOT_ACCESS_KEY, PATCHBOT_AUTOMATION_TOKEN           the SOAR assets
  PERIMETER_AUTOMATION_TOKEN (optional)                    the perimeter_firewall asset, when
                                                           the box sets its own firewall token

Usage:
  export SPLUNK_ADMIN_PASSWORD=... SOAR_AUTH_TOKEN=...
  export PATCHBOT_ACCESS_KEY=... PATCHBOT_AUTOMATION_TOKEN=...
  python3 tools/postdeploy.py --stack https://<stack>.splunkcloud.com \\
      --soar-url https://<soar>.soar.splunkcloud.com \\
      --patchbot-url https://pseudocoassistant.com --out stack.json --dry-run

  --soar-only   steps 4 only (no splunkd needed)
  --es-only     steps 5-12 only (binds through the ES pairing proxy when no
                SOAR credential is given)
  --rebind      after a connector install: rewrite only the plan actions' SOAR
                action ids, then verify (no other step runs)
  --reseed-plan replace a live plan with the seed (it is backed up first)

splunkd's management port must be reachable from where this runs (on Splunk
Cloud: the search-api IP allowlist). Where it is not, do steps 1-3 and 5-8 in
Splunk Web by hand (tools/es-premier-runbook.md) and run --soar-only here.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import argparse
import json
import os
import sys
import tempfile
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import postdeploy_steps as steps  # noqa: E402


def summary(rep):
    counts = dict((status, sum(1 for s, _, _ in rep.rows if s == status)) for status in ('OK', 'SKIP', 'FAIL'))
    print('\n' + '=' * 72)
    unchecked = rep.not_checked()
    print('SUMMARY: {} ok, {} skipped, {} failed{}'.format(
        counts['OK'], counts['SKIP'], counts['FAIL'],
        '; {} NOT CHECKED (listed below): not a pass'.format(unchecked) if unchecked else ''))
    for status, step, detail in rep.rows:
        if status != 'OK':
            print('  {}: {}{}'.format(status, step, ' - ' + detail if detail else ''))
    print('=' * 72)
    return counts['FAIL']


def write_out(path, data):
    """Write the HEC URL and token to path, mode 0600. The secret goes into a new
    file only the owner can read (mkstemp makes it 0600), which then replaces path:
    an existing path that others can read, or hold open, never sees the token."""
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix='.' + os.path.basename(path) + '.', dir=folder)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w') as handle:
            json.dump(data, handle, indent=2)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def parse_args(argv):
    p = argparse.ArgumentParser(description='Set up an ES Premier stack for the Splunk-first PatchBot labs.')
    p.add_argument('--stack', help='Splunk Cloud stack URL or host, e.g. https://prd-shw-xxxx.splunkcloud.com')
    p.add_argument('--mgmt-url', help='splunkd URL (default https://<stack host>:8089)')
    p.add_argument('--username', default='admin', help='splunkd user for basic auth (default admin)')
    p.add_argument('--insecure', action='store_true', help='do not verify splunkd TLS')
    p.add_argument('--skip-acs', action='store_true', help='never use ACS, even with $SPLUNK_ACS_TOKEN')
    p.add_argument('--skip-index-hec', action='store_true', help='skip steps 1-2')
    p.add_argument('--soar-url', default=os.environ.get('SOAR_URL'), help='paired SOAR URL ($SOAR_URL)')
    p.add_argument('--soar-username', default=os.environ.get('SOAR_USERNAME', 'soar_local_admin'))
    p.add_argument('--soar-smoke-test', action='store_true', help='run test connectivity on a scratch container')
    p.add_argument('--patchbot-url', default=os.environ.get('PATCHBOT_URL'),
                   help='PatchBot box URL for the SOAR asset ($PATCHBOT_URL)')
    p.add_argument('--patchbot-insecure', action='store_true', help='asset verify_ssl = false')
    p.add_argument('--soar-only', action='store_true', help='step 4 only')
    p.add_argument('--es-only', action='store_true', help='steps 5-12 only')
    p.add_argument('--soar-action-ids', default='',
                   help='SOAR app_action ids for the plan on ES 8.8 when SOAR is reached through the ES pairing '
                        'proxy, which does not return them: "block ip=<id>,patch servers=<id>,get change '
                        'status=<id>,apply change=<id>"')
    p.add_argument('--reseed-plan', action='store_true',
                   help='replace a live response plan with the seed (backed up first); without it a live plan is '
                        'backed up and left as it is')
    p.add_argument('--rebind', action='store_true',
                   help='only rewrite the plan actions\' SOAR action ids to the ones SOAR has now (after a connector '
                        'install), then verify')
    p.add_argument('--plan-backup-dir', help='where step 5 saves the live plan (default: the folder of --out, or '
                                             'the current folder)')
    p.add_argument('--out', help='write the HEC URL and token to this file (mode 0600)')
    p.add_argument('--dry-run', action='store_true', help='print every write instead of making it')
    return p.parse_args(argv)


def main(argv=None, env=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    env = os.environ if env is None else env
    rep = steps.Reporter(echo=print)
    print('Mode    : {}{}'.format('DRY RUN' if args.dry_run else 'apply', ', rebind only' if args.rebind else ''))
    if args.rebind and args.soar_only:
        print('ERROR: --rebind writes the plan in ES; it cannot run with --soar-only.', file=sys.stderr)
        return 2
    backup_dir = args.plan_backup_dir or (os.path.dirname(os.path.abspath(args.out)) if args.out else os.getcwd())

    splunkd = acs = None
    host = stack = None
    if not args.soar_only:
        if not args.stack and not args.mgmt_url:
            print('ERROR: --stack is required (or pass --soar-only).', file=sys.stderr)
            return 2
        host = (urllib.parse.urlsplit(args.stack if '//' in (args.stack or '') else '//' + (args.stack or ''))
                .hostname or '') if args.stack else urllib.parse.urlsplit(args.mgmt_url).hostname
        stack = host.split('.')[0]
        password, token = env.get('SPLUNK_ADMIN_PASSWORD'), env.get('SPLUNK_TOKEN')
        if not (password or token):
            print('ERROR: set $SPLUNK_ADMIN_PASSWORD (with --username) or $SPLUNK_TOKEN.', file=sys.stderr)
            return 2
        splunkd = steps.Splunkd(args.mgmt_url or 'https://{}:8089'.format(host), username=args.username,
                                password=None if token else password, token=token, verify=not args.insecure,
                                dry_run=args.dry_run, echo=print)
        code, info = splunkd.get_json('/services/server/info')
        if code != 200:
            print('ERROR: cannot reach splunkd at {} (HTTP {}). On Splunk Cloud the management port needs the '
                  'search-api IP allowlist; or use the runbook\'s Splunk Web steps.'.format(splunkd.mgmt, code),
                  file=sys.stderr)
            return 2
        try:
            print('Splunk  : {} (Splunk {})'.format(splunkd.mgmt, info['entry'][0]['content'].get('version')))
        except (TypeError, KeyError, IndexError):
            print('Splunk  : {}'.format(splunkd.mgmt))
        if env.get('SPLUNK_ACS_TOKEN') and not args.skip_acs:
            acs = steps.Acs(stack, env['SPLUNK_ACS_TOKEN'], dry_run=args.dry_run, echo=print)
            print('ACS     : {}'.format(stack))

    soar = None
    if args.soar_url and (env.get('SOAR_AUTH_TOKEN') or env.get('SOAR_PASSWORD')):
        soar = steps.SoarDirect(args.soar_url, token=env.get('SOAR_AUTH_TOKEN'), username=args.soar_username,
                                password=env.get('SOAR_PASSWORD'), dry_run=args.dry_run, echo=print)
        if not soar.paired():
            print('ERROR: cannot reach SOAR at {}'.format(soar.base), file=sys.stderr)
            return 2
        print('SOAR    : {} (v{})'.format(soar.base, soar.version))
    elif args.soar_only:
        print('ERROR: --soar-only needs --soar-url and $SOAR_AUTH_TOKEN (or $SOAR_PASSWORD).', file=sys.stderr)
        return 2
    elif splunkd is not None:
        proxy = steps.SoarViaEsProxy(splunkd)
        if proxy.paired():
            soar = proxy
            print('SOAR    : via the ES pairing proxy (v{}); read-only, no app install'.format(proxy.version))
    print('-' * 72)

    out = {}
    if splunkd is not None and not args.es_only and not args.rebind:
        if args.skip_index_hec:
            rep.skip('1-2. index and HEC token', '--skip-index-hec')
        else:
            steps.step_index(splunkd, acs, rep)
            steps.step_hec(splunkd, acs, rep, out)
        steps.step_role_indexes(splunkd, rep)

    # Every SOAR app this TA installs (PatchBot, Perimeter Firewall): {name: (app, asset, actions)}.
    soar_apps = dict((spec['name'], (None, None, {})) for spec in steps.SOAR_APPS)
    if soar is None:
        rep.skip('4. SOAR apps and assets', 'no SOAR: pass --soar-url with $SOAR_AUTH_TOKEN')
    else:
        for spec in steps.SOAR_APPS:
            if not (args.es_only or args.rebind) and soar.can_write:
                app = steps.step_soar_app(soar, rep, spec=spec)
                asset = steps.step_soar_asset(soar, rep, app, args.patchbot_url, env.get('PATCHBOT_ACCESS_KEY'),
                                              steps.asset_automation_token(env, spec), not args.patchbot_insecure,
                                              spec=spec)
                if args.soar_smoke_test:
                    steps.step_soar_smoke(soar, rep, app, asset, label='4. SOAR smoke test {}'.format(spec['name']))
                else:
                    rep.skip('4. SOAR smoke test {}'.format(spec['name']),
                             'pass --soar-smoke-test to run test connectivity')
            else:
                app = soar.find_one('app', spec['name'])
                asset = soar.find_one('asset', spec['asset'])
                (rep.ok if app and asset else rep.fail)(
                    '4. SOAR app and asset {} ({})'.format(spec['name'], soar.name), 'app {}, asset {}'.format(
                        (app or {}).get('id', 'missing'), (asset or {}).get('id', 'missing')))
            actions = soar.app_actions(app['id']) if app and app.get('id') is not None else {}
            soar_apps[spec['name']] = (app, asset, actions)
    app, asset, actions = soar_apps[steps.SOAR_APP_NAME]
    others = dict((name, triple) for name, triple in soar_apps.items() if name != steps.SOAR_APP_NAME)

    action_ids = steps.parse_action_ids(args.soar_action_ids)
    if splunkd is not None and args.rebind:
        steps.step_rebind(splunkd, rep, soar_apps, action_ids=action_ids)
        if not args.dry_run:
            steps.step_verify(splunkd, rep, app, apps=soar_apps, soar_seen=soar is not None)
    elif splunkd is not None and not args.soar_only:
        template_id = steps.step_plan(splunkd, rep, app, asset, actions, action_ids=action_ids, others=others,
                                      reseed=args.reseed_plan, backup_dir=backup_dir)
        if template_id:
            steps.step_investigation_type(splunkd, rep, template_id)
        steps.step_enable_searches(splunkd, rep)
        if template_id:
            steps.step_triage_detection(splunkd, rep, template_id)
        for spec in steps.SOAR_APPS:
            spec_app, spec_asset, _ = soar_apps[spec['name']]
            steps.step_connector_approval(splunkd, rep, spec_app, spec_asset, spec=spec)
        if not args.dry_run:
            steps.step_verify(splunkd, rep, app, apps=soar_apps, soar_seen=soar is not None)
        # 2.0.19: the server inventory (read-only), ES's Critical Priority Destination factor, asset correlation
        steps.step_asset_list(splunkd, rep)
        steps.step_risk_factor(splunkd, rep)
        steps.step_correlation(splunkd, rep)

    failures = summary(rep)
    if out.get('hec_token'):
        hec_url = 'https://http-inputs-{}.splunkcloud.com/services/collector/event'.format(stack)
        if args.out:
            write_out(args.out, {'hec_url': hec_url, 'hec_token': out['hec_token'], 'index': steps.INDEX})
            print('\nPatchBot HEC: {} token {} written to {} (mode 0600).'.format(
                hec_url, steps.last4(out['hec_token']), args.out))
        else:
            print('\nPatchBot HEC: {} token {} (pass --out to write the full token to a 0600 file).'.format(
                hec_url, steps.last4(out['hec_token'])))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
