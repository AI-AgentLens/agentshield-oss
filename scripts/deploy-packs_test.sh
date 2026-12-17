#!/usr/bin/env bash
# Test for deploy-packs.sh: a deploy leaves no community shell pack on disk
# (#5389), removes the legacy layouts, and keeps a user's own pack.
#
# Everything runs against a temp directory. This test must never touch a real
# ~/.agentshield.
#
# Run: bash scripts/deploy-packs_test.sh
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/deploy-packs.sh"
REPO_PACKS="$HERE/../packs"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fail=0

check() { # <desc> <expected_exit> <actual_exit>
  if [ "$2" -eq "$3" ]; then echo "  ok: $1 (exit $3)"
  else echo "  FAIL: $1 — expected exit $2 got $3"; fail=1; fi
}
same() { # <desc> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "  ok: $1"
  else echo "  FAIL: $1 — expected '$2' got '$3'"; fail=1; fi
}
listing() { ls "$1" | tr '\n' ' ' | sed 's/ $//'; }

TREE="$TMP/tree"; mkdir -p "$TREE/community/mcp" "$TREE/premium/mcp"
echo community-new > "$TREE/community/shell-a.yaml"
echo premium-new > "$TREE/premium/shell-b.yaml"
echo mcp-community > "$TREE/community/mcp/tool-a.yaml"
echo mcp-premium > "$TREE/premium/mcp/tool-b.yaml"

echo "── 1. a fresh home"
A="$TMP/fresh"
bash "$SCRIPT" "$TREE" "$A"; check "deploys into a home that does not exist yet" 0 $?
same "packs/ holds the premium shell pack only" "shell-b.yaml" "$(listing "$A/packs")"
same "mcp-packs/ holds both tool-call packs" "tool-a.yaml tool-b.yaml" "$(listing "$A/mcp-packs")"

echo "── 2. a home with leftovers from older deploys"
A="$TMP/old"; mkdir -p "$A/packs/community" "$A/packs/premium" "$A/packs/mcp" "$A/mcp-packs"
echo community-old > "$A/packs/shell-a.yaml"   # the disk copy an older deploy wrote
echo premium-old > "$A/packs/shell-b.yaml"
echo mine > "$A/packs/my-own.yaml"             # a user's pack: not ours to remove
echo x > "$A/packs/community/stale.yaml"; echo x > "$A/packs/premium/stale.yaml"; echo x > "$A/packs/mcp/stale.yaml"
echo x > "$A/packs/mcp-legacy.yaml"; echo x > "$A/packs/packs.go"
bash "$SCRIPT" "$TREE" "$A"; check "deploys over an old home" 0 $?
same "the community-named disk copy and the legacy layouts are gone; the user's pack stays" "my-own.yaml shell-b.yaml" "$(listing "$A/packs")"
same "the premium pack is the tree's" "premium-new" "$(cat "$A/packs/shell-b.yaml")"

echo "── 3. a premium pack that reuses a community file name is still installed"
T3="$TMP/tree3"; mkdir -p "$T3/community" "$T3/premium"
echo community > "$T3/community/shared.yaml"; echo premium > "$T3/premium/shared.yaml"
A="$TMP/shared"
bash "$SCRIPT" "$T3" "$A"; check "deploys" 0 $?
same "the file on disk is the premium one" "premium" "$(cat "$A/packs/shared.yaml" 2>/dev/null)"

echo "── 4. usage"
bash "$SCRIPT" > /dev/null 2>&1; check "no arguments is a usage error" 64 $?
bash "$SCRIPT" "$TMP/nope" "$TMP/x" > /dev/null 2>&1; check "a tree without community/ is refused" 1 $?
if [ -e "$TMP/x" ]; then echo "  FAIL: a refused deploy created the home"; fail=1; else echo "  ok: a refused deploy writes nothing"; fi

echo "── 5. this repo's packs: no embedded community shell pack lands on disk"
A="$TMP/repo"
bash "$SCRIPT" "$REPO_PACKS" "$A"; check "deploys the repo's packs" 0 $?
n=0; dup=""
for f in "$REPO_PACKS"/community/*.yaml; do
  n=$((n+1))
  if [ -e "$A/packs/${f##*/}" ] && [ ! -e "$REPO_PACKS/premium/${f##*/}" ]; then dup="$dup ${f##*/}"; fi
done
if [ "$n" -lt 1 ]; then echo "  FAIL: no community shell packs found in $REPO_PACKS (vacuous)"; fail=1
elif [ -n "$dup" ]; then echo "  FAIL: community shell packs on disk after the deploy:$dup"; fail=1
else echo "  ok: none of the $n community shell packs is on disk"; fi
want=$(ls "$REPO_PACKS"/premium/*.yaml | wc -l | tr -d ' ')
same "every premium shell pack is on disk" "$want" "$(ls "$A/packs" | wc -l | tr -d ' ')"

if [ "$fail" -ne 0 ]; then echo "deploy-packs_test: FAILED"; exit 1; fi
echo "deploy-packs_test: all checks passed"
