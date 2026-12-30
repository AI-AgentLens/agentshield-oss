#!/bin/bash
# Tests fetch-release-dist.sh against a fake curl that serves files from a folder.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/assets"
FAILS=0

cat > "$T/bin/curl" <<'FAKE'
#!/bin/bash
printf '%s\n' "$*" >> "$FAKE_DIR/args"
cat > "$FAKE_DIR/config"
# What a real release needs: the token from stdin, HTTP errors as failures,
# redirects followed, and the file itself instead of its JSON description.
[[ "$1" = -q && " $* " == *" --config - "* && " $* " == *" -fsSL "* ]] || exit 90
[[ "$*" != */releases/assets/* || "$*" == *"Accept: application/octet-stream"* ]] || exit 91
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac; shift; done
case "$url" in
  */releases/tags/v1.2.3) cp "$FAKE_DIR/list.json" "$out" ;;
  */releases/assets/*) cp "$FAKE_DIR/assets/${url##*/}" "$out" ;;
  *) exit 22 ;;
esac
FAKE
chmod +x "$T/bin/curl"

sha() { sha256sum "$1" | cut -d' ' -f1; }
reset() {
  rm -rf "$T/assets"/* "$T/args" "$T/out"
  echo linux > "$T/assets/11"; echo windows > "$T/assets/12"
  printf '%s  %s\n' "$(sha "$T/assets/11")" agentshield_1.2.3_linux_amd64.tar.gz \
    "$(sha "$T/assets/12")" agentshield_1.2.3_windows_amd64.zip > "$T/assets/10"
  echo '{"assets":[{"id":10,"name":"checksums.txt"},{"id":11,"name":"agentshield_1.2.3_linux_amd64.tar.gz"},{"id":12,"name":"agentshield_1.2.3_windows_amd64.zip"}]}' > "$T/list.json"
}
run() { # <version> <sha>
  FAKE_DIR="$T" PATH="$T/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_TOKEN=sample-token \
    GITHUB_API_URL=https://api.example "$HERE/fetch-release-dist.sh" "$1" "$2" "$T/out" > "$T/log" 2>&1
}
check() { # <name> <condition...>
  local name="$1"; shift
  if "$@"; then echo "ok   $name"; else echo "FAIL $name"; sed 's/^/     /' "$T/log"; FAILS=$((FAILS + 1)); fi
}
refuses() { # <name> <message> [version] [sha]
  if run "${3:-v1.2.3}" "${4:-$(sha "$T/assets/10")}"; then check "$1" false
  else check "$1" grep -q "$2" "$T/log"; fi
}

reset; run v1.2.3 "$(sha "$T/assets/10")"
check "fetches every listed archive" grep -q "Fetched 2 archives" "$T/log"
check "the zip has the right content" grep -qx windows "$T/out/agentshield_1.2.3_windows_amd64.zip"
check "the token is sent" grep -q "Bearer sample-token" "$T/config"
check "the token is not in the arguments" bash -c "! grep -q sample-token '$T/args'"

reset; mkdir -p "$T/out"; echo old > "$T/out/agentshield_0.0.1_linux_amd64.tar.gz"
run v1.2.3 "$(sha "$T/assets/10")"
check "files of an earlier run are gone" test ! -e "$T/out/agentshield_0.0.1_linux_amd64.tar.gz"

reset; echo changed > "$T/assets/11"
refuses "a changed archive is refused" "does not match checksums.txt"
reset; built=$(sha "$T/assets/10"); echo changed > "$T/assets/11"
printf '%s  %s\n' "$(sha "$T/assets/11")" agentshield_1.2.3_linux_amd64.tar.gz > "$T/assets/10"
refuses "a changed archive with a matching new checksums.txt is refused" "not the one this run built" v1.2.3 "$built"
reset; sed 's/,{"id":12[^}]*}//' "$T/list.json" > "$T/l2" && mv "$T/l2" "$T/list.json"
refuses "a missing archive is refused" "has no file agentshield_1.2.3_windows"
reset; echo "0000  ../agentshield_x.tar.gz" > "$T/assets/10"
refuses "an entry outside the folder is refused" "unexpected entry"
reset; echo "0000  agentshield_/../../x.zip" > "$T/assets/10"
refuses "a path inside a name is refused" "path in checksums.txt"
reset; : > "$T/assets/10"
refuses "an empty list is refused" "lists no archive"
reset
if run v9.9.9 "$(sha "$T/assets/10")"; then check "an unknown release fails" false; else check "an unknown release fails" true; fi

[ "$FAILS" = 0 ] && echo "All tests passed" || { echo "$FAILS failed"; exit 1; }
