#!/usr/bin/env bash
# This script used to download a release archive. The releases of this
# repository hold no archives, so it could only fail (#4334). It now says how to
# install AgentShield and changes nothing.
cat >&2 <<'EOF'
This installer is retired. To install AgentShield with Homebrew:

  brew install ai-agentlens/oss/agentshield

Or build it from source, with Go:

  git clone https://github.com/AI-AgentLens/agentshield-oss
  cd agentshield-oss && make build && sudo make install

EOF
exit 1
