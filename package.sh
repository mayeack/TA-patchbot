#!/bin/bash
#
# package.sh - Build a Splunk Cloud / AppInspect-clean tarball of TA-patchbot.
#
# Produces ../TA-patchbot-<version>.tgz (next to the TA folder), reading the
# version from default/app.conf. Run it from the TA root or from the directory
# that contains it (the script auto-detects).
#
# Excludes everything that would fail AppInspect or does not belong on a
# Splunk instance:
#   - VCS / IDE / OS metadata (.git, .gitignore, .DS_Store, ._* AppleDouble)
#   - Local overrides (local/, metadata/local.meta)
#   - Compiled Python and logs (*.pyc, __pycache__, *.log)
#   - Developer tooling and tests (tools/, tests/, package.sh) and assistant
#     files (.claude, .cursor, CLAUDE.md)
#   - The PatchBot SOAR connector (soar_apps/): it installs on Splunk SOAR, not
#     on Splunk, so it never ships inside the TA. Upload soar_apps/patchbot.tgz
#     from a git checkout (tools/postdeploy.py does it over the SOAR REST API).
# docs/ ships: docs/data-contract.md (and its .html rendering) is the field
# contract the TA implements. bin/ (the | patchbotresolve command) and lib/
# (the Splunk SDK for Python it runs on) ship too.
#
# Validate after build:
#   splunk-appinspect inspect ../TA-patchbot-<version>.tgz --included-tags cloud

set -euo pipefail

APP_NAME="TA-patchbot"

# Resolve the workspace dir that contains the TA folder.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$(basename "${SCRIPT_DIR}")" == "${APP_NAME}" ]]; then
    WORKSPACE_DIR="$(dirname "${SCRIPT_DIR}")"
else
    WORKSPACE_DIR="${SCRIPT_DIR}"
fi

if [[ ! -d "${WORKSPACE_DIR}/${APP_NAME}" ]]; then
    echo "ERROR: ${APP_NAME} not found under ${WORKSPACE_DIR}" >&2
    exit 1
fi

VERSION=$(grep -E '^version\s*=' "${WORKSPACE_DIR}/${APP_NAME}/default/app.conf" \
    | head -n1 | awk -F= '{gsub(/[[:space:]]/,"",$2); print $2}')
VERSION="${VERSION:-0.0.0}"

OUTPUT="${WORKSPACE_DIR}/${APP_NAME}-${VERSION}.tgz"

echo "Building ${OUTPUT} from ${WORKSPACE_DIR}/${APP_NAME}"

cd "${WORKSPACE_DIR}"

# Strip macOS extended attributes and resource forks (._* AppleDouble files)
# before archiving; AppInspect rejects ._* entries.
if command -v xattr >/dev/null 2>&1; then
    xattr -rc "${WORKSPACE_DIR}/${APP_NAME}" 2>/dev/null || true
fi
export COPYFILE_DISABLE=1

# Normalize permissions per AppInspect (Splunk Cloud is Linux): directories
# 755, files 644. bin/*.py run under Splunk's own Python, so none needs an
# executable bit (AppInspect check_for_bin_files); tools/ keeps its scripts
# runnable for development.
find "${WORKSPACE_DIR}/${APP_NAME}" \
    \( -name local -o -name __pycache__ -o -name .git \) -prune -o \
    -type d -exec chmod 755 {} + 2>/dev/null || true
find "${WORKSPACE_DIR}/${APP_NAME}" \
    \( -name local -o -name __pycache__ -o -name .git -o -path "*/tools" \) -prune -o \
    -type f -exec chmod 644 {} + 2>/dev/null || true
chmod 755 "${WORKSPACE_DIR}/${APP_NAME}/package.sh" 2>/dev/null || true

# --no-xattrs (bsdtar only) keeps LIBARCHIVE.xattr.* pax headers out of the
# archive; GNU tar warns once per member on those (TA-gen_ai_cim R-PKG-001).
TAR_XATTR_FLAG=()
if tar --no-xattrs --version >/dev/null 2>&1; then
    TAR_XATTR_FLAG=(--no-xattrs)
fi

# --exclude options precede the path argument so this works on both GNU tar
# and BSD/macOS tar. ${array[@]+"${array[@]}"} keeps an empty array legal
# under set -u on bash 3.2.
COPYFILE_DISABLE=1 tar ${TAR_XATTR_FLAG[@]+"${TAR_XATTR_FLAG[@]}"} -czf "${OUTPUT}" \
    --exclude='.git' \
    --exclude='.gitignore' \
    --exclude='.gitattributes' \
    --exclude='.cursor' \
    --exclude='.claude' \
    --exclude='CLAUDE.md' \
    --exclude='.DS_Store' \
    --exclude='Thumbs.db' \
    --exclude='.idea' \
    --exclude='.vscode' \
    --exclude='*.swp' \
    --exclude='*.swo' \
    --exclude='local' \
    --exclude='local/*' \
    --exclude='metadata/local.meta' \
    --exclude='*.pyc' \
    --exclude='*.pyo' \
    --exclude='__pycache__' \
    --exclude='*.log' \
    --exclude='package.sh' \
    --exclude='tools' \
    --exclude='tools/*' \
    --exclude='tests' \
    --exclude='tests/*' \
    --exclude='soar_apps' \
    --exclude='soar_apps/*' \
    --exclude='.env' \
    --exclude='.env.*' \
    --exclude='._*' \
    --exclude='.AppleDouble' \
    "${APP_NAME}/"

echo
echo "Built: ${OUTPUT}"
ls -lh "${OUTPUT}"

cat <<EOF

Next step:

  splunk-appinspect inspect "${OUTPUT}" --included-tags cloud

EOF
