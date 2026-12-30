#!/bin/bash
# Downloads the archives of a GitHub release and checks them against the
# checksums file the Release job wrote.
#
# Usage: GITHUB_TOKEN=... scripts/fetch-release-dist.sh <version> <sha256 of checksums.txt> <dest dir>
#
# The release jobs used to pass dist/ to each other as a workflow artifact.
# That counted against the org's artifact storage: 98% of December 2026's
# allowance, and once it was used up every release stopped before Homebrew.
# GoReleaser has already put the same files on the GitHub release, which has no
# such limit.
#
# The caller gets the sha256 from the Release job's output, not from the
# release, so a file changed on the release page after the build is refused.
set -euo pipefail

VERSION="${1:?version}"
WANT="${2:?sha256 of checksums.txt}"
DEST="${3:?destination directory}"
REPO="${GITHUB_REPOSITORY:?}"
API="${GITHUB_API_URL:-https://api.github.com}"
: "${GITHUB_TOKEN:?}"

# On stdin, not in the arguments: every job on the host can list those.
# -q (it must come first) ignores a ~/.curlrc left in the shared home folder.
api() { # <accept> <url> <output file>
  printf 'header = "Authorization: Bearer %s"\n' "${GITHUB_TOKEN}" |
    curl -q --config - -fsSL --retry 5 --retry-all-errors --connect-timeout 20 --max-time 300 \
      -H "Accept: $1" -o "$3" "$2"
}

sha() { sha256sum "$1" | cut -d' ' -f1; }

rm -rf "${DEST}"
mkdir -p "${DEST}"
LIST=$(mktemp)
trap 'rm -f "${LIST}"' EXIT
api application/vnd.github+json "${API}/repos/${REPO}/releases/tags/${VERSION}" "${LIST}"

fetch() { # <asset name>
  local id
  id=$(jq -r --arg n "$1" '[.assets[] | select(.name == $n) | .id][0] // empty' "${LIST}")
  [ -n "${id}" ] || { echo "ERROR: release ${VERSION} has no file ${1}" >&2; exit 1; }
  api application/octet-stream "${API}/repos/${REPO}/releases/assets/${id}" "${DEST}/${1}"
}

fetch checksums.txt
GOT=$(sha "${DEST}/checksums.txt")
if [ "${GOT}" != "${WANT}" ]; then
  echo "ERROR: checksums.txt of ${VERSION} is not the one this run built (${GOT}, expected ${WANT})" >&2
  exit 1
fi

COUNT=0
while read -r want name; do
  [ -n "${name}" ] || continue
  # GoReleaser writes plain file names; anything else would leave DEST.
  case "${name}" in
    agentshield_*.tar.gz | agentshield_*.zip) ;;
    *) echo "ERROR: unexpected entry in checksums.txt: ${name}" >&2; exit 1 ;;
  esac
  case "${name}" in */*) echo "ERROR: path in checksums.txt: ${name}" >&2; exit 1 ;; esac
  fetch "${name}"
  got=$(sha "${DEST}/${name}")
  if [ "${got}" != "${want}" ]; then
    echo "ERROR: ${name} does not match checksums.txt (${got}, expected ${want})" >&2
    exit 1
  fi
  COUNT=$((COUNT + 1))
done < "${DEST}/checksums.txt"

[ "${COUNT}" -gt 0 ] || { echo "ERROR: checksums.txt of ${VERSION} lists no archive" >&2; exit 1; }
echo "Fetched ${COUNT} archives of ${VERSION}, all matching checksums.txt."
