#!/bin/bash
# Generates the Homebrew cask file for agentshield.
# Usage: ./scripts/generate-cask.sh <version> <dist_dir> <output_file>
# Example: ./scripts/generate-cask.sh v0.2.9 dist /tmp/agentshield.rb

set -euo pipefail

VERSION="$1"
DIST_DIR="$2"
OUTPUT="$3"

VER_NUM="${VERSION#v}"
BASE_URL="https://aiagentlens.com/releases/${VERSION}"

SHA_DARWIN_AMD64=$(sha256sum "${DIST_DIR}/agentshield_${VER_NUM}_darwin_amd64.tar.gz" | cut -d' ' -f1)
SHA_DARWIN_ARM64=$(sha256sum "${DIST_DIR}/agentshield_${VER_NUM}_darwin_arm64.tar.gz" | cut -d' ' -f1)
SHA_LINUX_AMD64=$(sha256sum "${DIST_DIR}/agentshield_${VER_NUM}_linux_amd64.tar.gz" | cut -d' ' -f1)
SHA_LINUX_ARM64=$(sha256sum "${DIST_DIR}/agentshield_${VER_NUM}_linux_arm64.tar.gz" | cut -d' ' -f1)

# agentcompliance is an optional companion: the release job builds it with
# continue-on-error (.github/workflows/ci-cd.yml), so an archive can hold
# agentshield alone. A cask that still declares `binary "agentcompliance"` then
# cannot be installed at all: brew stops at "symlink source ... is not there".
# That shipped as v0.2.2773, .2775 and .2777, whose companion build died on a
# runner without sudo. So the cask names agentcompliance only when every
# archive has it; otherwise it ships agentshield alone, which installs.
# The listing is captured before grep reads it: under pipefail, `tar | grep -q`
# can report a SIGPIPE from tar as "missing".
COMPANION=1
for a in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64; do
  LISTING=$(tar -tzf "${DIST_DIR}/agentshield_${VER_NUM}_${a}.tar.gz")
  if ! grep -qxE '(\./)?agentcompliance' <<< "${LISTING}"; then
    COMPANION=0
    echo "WARNING: agentshield_${VER_NUM}_${a}.tar.gz has no agentcompliance; the cask installs agentshield only" >&2
  fi
done
if [ "${COMPANION}" = 1 ]; then
  BINARIES='  binary "agentshield"
  binary "agentcompliance"'
  COMPANION_XATTR='
      run "/usr/bin/xattr",
          args:         ["-dr", "com.apple.quarantine", "{{staged_path}}/agentcompliance"],
          must_succeed: false'
  TOOLS='Two tools installed:
      agentshield      — Runtime security gateway for AI agents
      agentcompliance  — Local compliance scanner (semgrep-based)'
else
  BINARIES='  binary "agentshield"'
  COMPANION_XATTR=''
  TOOLS='Installed:
      agentshield      — Runtime security gateway for AI agents'
fi

cat > "${OUTPUT}" <<CASKEOF
cask "agentshield" do
  name "agentshield"
  desc "Runtime security gateway and compliance scanner for LLM agents"
  homepage "https://aiagentlens.com"
  version "${VER_NUM}"

  livecheck do
    skip "Auto-updated by CI on release."
  end

${BINARIES}

  on_macos do
    on_intel do
      url "${BASE_URL}/agentshield_${VER_NUM}_darwin_amd64.tar.gz"
      sha256 "${SHA_DARWIN_AMD64}"
    end
    on_arm do
      url "${BASE_URL}/agentshield_${VER_NUM}_darwin_arm64.tar.gz"
      sha256 "${SHA_DARWIN_ARM64}"
    end
  end

  on_linux do
    on_intel do
      url "${BASE_URL}/agentshield_${VER_NUM}_linux_amd64.tar.gz"
      sha256 "${SHA_LINUX_AMD64}"
    end
    on_arm do
      url "${BASE_URL}/agentshield_${VER_NUM}_linux_arm64.tar.gz"
      sha256 "${SHA_LINUX_ARM64}"
    end
  end

  # Stop the heartbeat daemon before upgrading so the old binary doesn't keep
  # running as a zombie after brew replaces it.
  #
  # Structured steps, not Ruby flight blocks: Homebrew 7.0.0 deprecated
  # preflight/postflight (Homebrew/brew#23729) and the next minor release turns
  # that into an error. These steps need Homebrew >= 6.0.16; older ones refuse
  # to load the cask. They run in Homebrew's sandbox with a throwaway HOME, so
  # home paths use base: :home (a literal ~ would name the throwaway HOME), and
  # the uid comes from id -u because a steps block allows no Ruby interpolation.
  # must_succeed: false keeps system_command's ignore-failure behaviour.
  preflight_steps do
    on_macos do
      if_path_exists "Library/LaunchAgents/com.aiagentlens.agentshield.plist", base: :home do
        run "/bin/sh",
            args:         ["-c", "exec /bin/launchctl bootout gui/\$(/usr/bin/id -u)/com.aiagentlens.agentshield"],
            must_succeed: false,
            print_stderr: false
        remove "Library/LaunchAgents/com.aiagentlens.agentshield.plist", base: :home
      end
    end
  end

  postflight_steps do
    on_macos do
      run "/usr/bin/xattr",
          args:         ["-dr", "com.apple.quarantine", "{{staged_path}}/agentshield"],
          must_succeed: false${COMPANION_XATTR}
    end
  end

  uninstall launchctl: "com.aiagentlens.agentshield",
            delete:    "~/Library/LaunchAgents/com.aiagentlens.agentshield.plist"

  # brew uninstall --zap removes the agent hooks that agentshield setup wrote
  # (#4491). Zap only, never uninstall: Homebrew runs uninstall stanzas and
  # uninstall flight blocks on every upgrade and reinstall (Cask::Installer
  # start_upgrade -> uninstall_artifacts), so removing hooks there would strip
  # protection on each brew upgrade. Zap runs only on brew uninstall --zap,
  # before the binary link and the Caskroom are removed, so the staged binary
  # still runs. Each agent is non-fatal: a managed host refuses --disable and
  # keeps its hooks, which belong to the MDM. ~/.agentshield is kept on
  # purpose: it holds the audit log, which is evidence.
  zap script: {
    executable:   "/bin/sh",
    args:         ["-c", <<~'SH', "#{staged_path}/agentshield"],
      bin="\$0"
      PATH="\$(dirname "\$bin"):\$PATH"; export PATH
      for agent in claude-code gemini-cli codex copilot-cli windsurf cursor openclaw mcp; do
        echo "==> agentshield setup \$agent --disable"
        "\$bin" setup "\$agent" --disable || echo "    not removed (exit \$?); on a managed host your administrator removes it"
      done
      echo "==> ~/.agentshield kept (policy and audit log)"
    SH
    must_succeed: false,
  }

  caveats <<~EOS
    ${TOOLS}

    Quick start:
      agentshield setup
      agentshield login

    To uninstall and remove the agent hooks setup wrote:
      brew uninstall --zap --cask agentshield
    A plain brew uninstall leaves the hooks. ~/.agentshield (audit log) is kept.
  EOS
end
CASKEOF

echo "Cask generated at ${OUTPUT}"
