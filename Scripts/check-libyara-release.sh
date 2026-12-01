#!/bin/zsh
set -euo pipefail

VERSION_FILE="${0:A:h}/../Nick/Core/YARAEngine/Vendor/YARA_VERSION.txt"
VENDORED=$(sed -nE '1s/^v?([0-9]+\.[0-9]+\.[0-9]+), built .+$/\1/p' "${VERSION_FILE}")
[[ -n "$VENDORED" ]] || { print -u2 "Cannot read the vendored libyara version."; exit 1; }
LATEST=$(curl --fail --silent --show-error https://api.github.com/repos/VirusTotal/yara/releases/latest \
  | /usr/bin/plutil -extract tag_name raw -o - -)
print "Vendored libyara: ${VENDORED}"
print "Latest libyara: ${LATEST#v}"
[[ "${VENDORED}" == "${LATEST#v}" ]] || {
  print -u2 "The vendored libyara version differs from the latest release."
  exit 1
}
