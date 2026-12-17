#!/usr/bin/env bash
# deploy-packs.sh <packs tree> <agentshield dir>
#
# Installs a checkout's packs into an AgentShield home (~/.agentshield for
# `make deploy`). One implementation for two callers: the Makefile deploy target
# and scripts/replay-audit.sh, which builds the candidate's pack set the way the
# deploy will install it. Before this script each had its own copy of the steps.
#
# What lands on disk:
#   <dir>/packs/       premium shell packs only
#   <dir>/mcp-packs/   community and premium tool-call packs
#
# Community SHELL packs are never copied, and a disk file carrying a community
# shell pack's name is removed (#5389). They are embedded in the binary
# (packs/packs.go), and the pack loader appends: it does not replace a rule that
# is already loaded. So a disk copy made every community rule load twice and run
# twice on every text. Measured 2026-12-14/15 on an M1 with the installed pack
# set: 900 rules loaded a second time, a one-word command 0.21 s with the copies
# and 0.16 s without, long commands about a third slower with them. A disk copy
# left over from an older build is worse: its older rule keeps deciding beside
# the fixed embedded one (#2550). `agentshield update` already sweeps these files
# (sweepStaleCommunityPacks); the deploy used to put them back.
set -u

SRC="${1:-}"
A="${2:-}"
if [ -z "$SRC" ] || [ -z "$A" ]; then
  echo "usage: deploy-packs.sh <packs tree> <agentshield dir>" >&2
  exit 64
fi
if [ ! -d "$SRC/community" ]; then
  echo "deploy-packs: $SRC has no community/ directory" >&2
  exit 1
fi

mkdir -p "$A/packs" "$A/mcp-packs" || exit 1

# Legacy nested layouts from historical deploys. The pack loader walks
# subdirectories, so stale copies there were loaded beside the flat layout and
# brought back rules we had retired (#1153). packs/mcp/ is the same trap with a
# louder symptom (#2219): tool-call packs use a schema the shell loader cannot
# parse, so every premium tool-call pack was reported as failed. Tool-call packs
# belong in mcp-packs/, which is what the tool-call loader, the proxy and `scan`
# read, and what `agentshield setup mcp` installs.
rm -rf "$A/packs/community" "$A/packs/premium" "$A/packs/mcp"
# Stale flat tool-call packs: older `agentshield update` clients wrote
# mcp-*.yaml directly into packs/ (#2219).
rm -f "$A/packs"/mcp-*.yaml "$A/packs/packs.go" "$A/packs/packs_premium.go"

# Community shell packs: embedded, so no disk copy (see the header). Removed
# before the premium copy, so a premium pack that reuses a community file name
# is still installed.
for f in "$SRC"/community/*.yaml; do
  [ -e "$f" ] || continue
  rm -f "$A/packs/${f##*/}"
done

cp "$SRC"/premium/*.yaml "$A/packs/" 2>/dev/null || true
cp "$SRC"/community/mcp/*.yaml "$A/mcp-packs/" 2>/dev/null || true
cp "$SRC"/premium/mcp/*.yaml "$A/mcp-packs/" 2>/dev/null || true
exit 0
