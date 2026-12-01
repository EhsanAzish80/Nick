#!/bin/zsh

set -euo pipefail

export COPYFILE_DISABLE=1

if (( $# != 1 )); then
  print -u2 "Usage: $0 /path/to/Nick.pkg"
  exit 64
fi

PACKAGE_PATH=$1
[[ -f "${PACKAGE_PATH}" ]] || {
  print -u2 "Installer package not found: ${PACKAGE_PATH}"
  exit 66
}
PACKAGE_PATH=${PACKAGE_PATH:A}

AUDIT_DIR=$(mktemp -d /private/tmp/NickPackageAudit.XXXXXX)
trap 'rm -rf "${AUDIT_DIR}"' EXIT

(
  cd "${AUDIT_DIR}"
  xar -xf "${PACKAGE_PATH}" Payload
)

PAYLOAD_PATH="${AUDIT_DIR}/Payload"
[[ -f "${PAYLOAD_PATH}" ]] || {
  print -u2 "Installer package has no payload: ${PACKAGE_PATH}"
  exit 65
}

MANIFEST="${AUDIT_DIR}/paths.txt"
APPLEDOUBLE_LIST="${AUDIT_DIR}/appledouble-paths.txt"
gzip -dc "${PAYLOAD_PATH}" \
  | cpio -it 2>/dev/null > "${MANIFEST}"
awk -F/ '$NF ~ /^\._/ { print }' "${MANIFEST}" > "${APPLEDOUBLE_LIST}"

APPLEDOUBLE_COUNT=$(wc -l < "${APPLEDOUBLE_LIST}" | tr -d ' ')
print "Installer raw-payload AppleDouble entries: ${APPLEDOUBLE_COUNT}"

if (( APPLEDOUBLE_COUNT > 0 )); then
  print -u2 "Installer payload contains AppleDouble metadata; refusing release."
  sed -n '1,20p' "${APPLEDOUBLE_LIST}" >&2
  exit 1
fi

# Nick's synchronized resources should never contain a Finder sibling copy.
# Limit the check to synchronized, project-owned resources, leaving vendor bundles alone.
awk '
  { paths[$0] = 1 }
  END {
    for (p in paths) {
      if (p ~ /\/(Nick\.app|com\.ehsanazish\.nick\.NickExtension\.systemextension)\/Contents\/Resources\/(Rules\/([^\/]+\/)*)?[^\/]+ ([2-9]|[1-9][0-9]+)\.(json|swift|yar|yara)$/) {
        base = p
        sub(/ ([2-9]|[1-9][0-9]+)\.(json|swift|yar|yara)$/, "", base)
        ext = p; sub(/^.*\./, "", ext); base = base "." ext
        if (base in paths) { print "Duplicate Nick package resource: " p; failed = 1 }
      }
      if (p ~ /\/Library\/PrivilegedHelperTools\/com\.ehsanazish\.nick\.helper$/ ||
          p ~ /\/Contents\/(MacOS|Library\/LaunchServices)\/NickHelper$/ ||
          p ~ /\/LaunchDaemons\/com\.ehsanazish\.nick\.helper\.plist$/) {
        print "Inactive NickHelper was included in the package: " p
        failed = 1
      }
    }
    exit failed
  }
' "${MANIFEST}"
