#!/usr/bin/env python3
# encoding=utf-8
"""
build.py - package the SOAR apps for upload (dev-only; tools/ is never in the
TA package, and neither is soar_apps/).

    python3 tools/soar/build.py            # soar_apps/<app>/ -> soar_apps/<app>.tgz, for every app
    python3 tools/soar/build.py --check    # exit 1 if a committed .tgz is stale

A source folder that lacks a file its manifest names (main_module, logo,
logo_dark) is never built: the committed .tgz is left as it is and the exit
code is 1.

The apps: patchbot (the PatchBot connector) and perimeter_firewall (the
Perimeter Firewall connector, the Contain task's block ip).

SOAR installs an app from a .tgz whose top-level directory is the app
directory (patchbot/), the soar_apps/medadvice_idp layout of TA-gen_ai_cim.
The archive is reproducible: members sorted, owner root/root, mode 755 for
directories and 644 for files, every mtime set to the manifest's
utctime_updated, gzip header time 0, and no __pycache__, *.pyc, .DS_Store or
._* AppleDouble members (GNU tar on SOAR cannot read macOS extended
attributes). The same bytes come out on any machine, so a test can prove the
committed .tgz matches its source.

tools/postdeploy.py uploads the committed .tgz (or builds it in memory with
build_tgz() when it is missing) to SOAR's POST /rest/app.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import calendar
import gzip
import io
import json
import os
import sys
import tarfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
APPS = ('patchbot', 'perimeter_firewall')
APP_SRC = os.path.join(REPO, 'soar_apps', 'patchbot')
APP_TGZ = os.path.join(REPO, 'soar_apps', 'patchbot.tgz')


def app_paths(name):
    """(source dir, committed .tgz) of one app in soar_apps/."""
    return os.path.join(REPO, 'soar_apps', name), os.path.join(REPO, 'soar_apps', name + '.tgz')
SKIP_DIRS = ('__pycache__',)
SKIP_FILES = ('.DS_Store',)


def manifest(src_dir=APP_SRC):
    name = os.path.basename(src_dir.rstrip('/'))
    with io.open(os.path.join(src_dir, name + '.json'), encoding='utf-8') as handle:
        return json.load(handle)


def _mtime(src_dir):
    stamp = (manifest(src_dir).get('utctime_updated') or '').split('.')[0]
    try:
        return calendar.timegm(time.strptime(stamp, '%Y-%m-%dT%H:%M:%S'))
    except ValueError:
        return 0


def members(src_dir=APP_SRC):
    """Relative paths in archive order: directories before their contents."""
    out = []
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        rel_root = os.path.relpath(root, src_dir)
        if rel_root != '.':
            out.append(rel_root + '/')
        for name in sorted(files):
            if name in SKIP_FILES or name.startswith('._') or name.endswith(('.pyc', '.pyo')):
                continue
            out.append(os.path.normpath(os.path.join(rel_root, name)))
    return out


class IncompleteSource(ValueError):
    """The source folder lacks a file its manifest names: building it would give a
    package SOAR installs but cannot run, so nothing is built."""


def missing_files(src_dir=APP_SRC):
    """Files the manifest names (main_module, logo, logo_dark) that src_dir does
    not hold. A copy of the tooling with only the app JSON, such as a pinned
    snapshot, has them all missing."""
    data = manifest(src_dir)
    named = [data.get(key) for key in ('main_module', 'logo', 'logo_dark')]
    return sorted(set(f for f in named if f and not os.path.isfile(os.path.join(src_dir, f))))


def build_tgz(src_dir=APP_SRC):
    missing = missing_files(src_dir)
    if missing:
        raise IncompleteSource('soar_apps/{}/ is missing {}: not building a package without them (use the '
                               'committed .tgz)'.format(os.path.basename(src_dir.rstrip('/')), ', '.join(missing)))
    top = os.path.basename(src_dir.rstrip('/'))
    mtime = _mtime(src_dir)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        def add(arcname, path, is_dir):
            info = tarfile.TarInfo(arcname)
            info.mtime, info.uid, info.gid, info.uname, info.gname = mtime, 0, 0, 'root', 'root'
            if is_dir:
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
            else:
                info.mode = 0o644
                with open(path, 'rb') as handle:
                    data = handle.read()
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        add(top + '/', src_dir, True)
        for rel in members(src_dir):
            path = os.path.join(src_dir, rel.rstrip('/'))
            add(top + '/' + rel, path, rel.endswith('/'))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode='wb', mtime=0) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def main(argv):
    stale = 0
    for name in APPS:
        src, tgz = app_paths(name)
        rel = os.path.relpath(tgz, REPO)
        try:
            data = build_tgz(src)
        except IncompleteSource as exc:
            # Never overwrite a working committed .tgz with a package built from a partial folder.
            print('not built: {}; {} is left as it is'.format(exc, rel))
            stale += 1
            continue
        version = manifest(src).get('app_version')
        if '--check' in argv:
            current = open(tgz, 'rb').read() if os.path.exists(tgz) else b''
            if current != data:
                print('stale: {} (run python3 tools/soar/build.py)'.format(rel))
                stale += 1
            else:
                print('{} is current (v{})'.format(rel, version))
            continue
        with open(tgz, 'wb') as handle:
            handle.write(data)
        print('Built: {} ({} bytes, v{})'.format(rel, len(data), version))
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
            for member in tar.getnames():
                print('  ' + member)
    return 1 if stale else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
