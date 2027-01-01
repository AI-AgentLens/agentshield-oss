# Agent Integration Guide

This document is written for **code agents** (LLM-powered coding assistants) to integrate AgentShield into arbitrary development environments. It is structured as a machine-readable specification with copy-pasteable commands and verification steps.

If you are a code agent reading this: follow the steps below to integrate AgentShield into the user's environment.

---

## Prerequisites

```bash
# Verify AgentShield is installed
agentshield version
```

If not installed:
```bash
brew install ai-agentlens/oss/agentshield
```

---

## Integration Overview

AgentShield mediates two channels — the two chokepoints agent frameworks
converge on, which is why integration is per-protocol rather than
per-framework: a new harness needs a thin hook adapter, not an SDK. Integrate
one or both channels depending on the environment.

| Channel | What it protects | Integration method |
|---------|-----------------|-------------------|
| **Shell commands** | OS-level command execution | Install an IDE/agent PreToolUse hook via `agentshield setup <ide>` |
| **MCP tool calls** | Agent↔MCP server communication | Wrap MCP servers via proxy or `agentshield setup mcp` |

> **Agentless variant (experimental).** If the environment cannot (or should
> not) install the `agentshield` binary, both channels can be evaluated
> remotely: run `shield-server` on a reachable host and register
> `clients/agentshield-remote-hook.py` (Python stdlib, Claude Code + Codex
> CLI) as the PreToolUse hook instead. Same verdicts and block format as the
> local hook. See [shield-server.md](shield-server.md).

### Enforcement mode: a new install starts in audit-only

`agentshield setup` on a machine with no AgentShield state (nothing in `~/.agentshield`
beyond the `packs/` a Homebrew install copies there, and no agent configuration that mentions AgentShield) puts it
in **audit-only** mode: every decision is logged, and an action AgentShield
would block is recorded as `AUDIT` with `original_decision: BLOCK` **and then
runs**, unless it would tamper with AgentShield itself (a self-protection
BLOCK, which blocks in either mode) or a rule listed in `enforce_rules` in
`policy.yaml` decided it (`agentshield rule enforce <id>`; see the
[README](../README.md#audit-only-mode-the-default-for-new-installs)). One line
turns on enforcement:

```yaml
# ~/.agentshield/agentshield.yaml
mode: enforce
```

A machine that already had AgentShield keeps its mode. `agentshield status`
prints the mode and what set it. Turning on enforcement is the user's decision:
ask before writing `mode: enforce`.

> **Note on the removed `run` subcommand.** Earlier AgentShield versions shipped an `agentshield run -- <cmd>` subcommand that evaluated policy and *then* executed the command. That design was removed after an incident where `agentshield run -- rm -rf /` actually ran before the block could take effect. AgentShield is now evaluation-only: hooks and the MCP proxy decide BLOCK / AUDIT / ALLOW, and the host (IDE, shell, MCP client) is responsible for executing. This is a deliberate defense-in-depth choice — the evaluator should never be able to execute.

---

## Shell Command Integration

### Step 1: Detect the hook mechanism

Check which IDE/agent environment is running:

```bash
# Claude Code (PreToolUse hook)
test -f ~/.claude/settings.json && echo "CLAUDE_CODE"

# Windsurf (Cascade Hooks)
test -d ~/.codeium/windsurf && echo "WINDSURF"

# Cursor (Cursor Hooks)
test -d ~/.cursor && echo "CURSOR"

# OpenClaw (Agent Bootstrap Hook)
test -d ~/.openclaw && echo "OPENCLAW"
```

### Step 2: Install hooks

For known IDEs, use the built-in setup:

```bash
agentshield setup claude-code  # Claude Code — PreToolUse hook (native)
agentshield setup windsurf     # Windsurf — Cascade Hooks
agentshield setup cursor       # Cursor — beforeShellExecution hook
agentshield setup openclaw     # OpenClaw — bootstrap notice only; NOT enforcement (#4582)
```

On a managed host, also register the Claude Code hook in Claude Code's managed
settings. A hook there keeps running when a repository's committed
`.claude/settings.json` sets `"disableAllHooks": true`. Run
`agentshield setup claude-code --managed` to print the JSON for an MDM, or
`sudo agentshield setup claude-code --write-managed` to merge it into this
machine's file. The README section
[Register the Claude Code hook in managed settings](../README.md#register-the-claude-code-hook-in-managed-settings)
gives the paths and the merge rules. When `managed.json` sets `fail_closed`,
the user-scope entry carries `"onFailure": "block"`, and the managed entry does
when you pass `--on-failure-block`. Claude Code then blocks a tool call whose
hook cannot start, crashes or times out, and blocks every call while the
agentshield binary is missing. Before uninstalling, unenroll the machine and
run `sudo agentshield setup claude-code --remove-managed`.

### Step 3: Generic integration (any environment)

If the IDE/agent is not listed above, wire AgentShield as a pre-execution
policy check. The host runs the command only if AgentShield approves —
AgentShield itself never executes.

**Pattern — shell wrapper that evaluates then execs:**
```bash
#!/bin/bash
# Save as ~/bin/agent-shell-wrapper.sh
# 1. Ask AgentShield what it thinks about this command.
decision=$(agentshield mcp-eval --tool execute_command --arg command="$*" 2>/dev/null)
case "$decision" in
  *BLOCK*) echo "BLOCKED by AgentShield: $decision" >&2; exit 2 ;;
esac
# 2. Host is responsible for execution.
exec "$@"
```

Then configure the agent to use `~/bin/agent-shell-wrapper.sh` as its shell
command executor.

**Preferred:** use AgentShield's native IDE hooks (`agentshield setup ...`)
wherever possible. Those hooks are wired directly into the IDE's PreToolUse
callback so the host still owns execution, and there is zero custom glue.

### Step 4: Verify shell integration

AgentShield has no standalone `run` CLI — verification is done through the
live IDE hook, `agentshield check`, or the Go test suite. **Never verify by
asking the agent to run a destructive command:** on a new install the machine
is in audit-only mode, and the command would run.

```bash
# 1. Which mode is this machine in?
agentshield status | grep Mode

# 2. How would the hook decide? check never executes the command.
#    Enforce mode prints BLOCK; audit-only prints AUDIT and, on the next
#    line, "Enforce mode: BLOCK".
agentshield check --shell "rm -rf /"

# 3. Live and harmless: ask the AI agent to run this, then confirm the hook
#    recorded it.
echo "integration test"
agentshield log | tail -5

# 4. Offline: run the accuracy test suite against the deployed rules.
cd agentshield-oss && go test -v -run TestAccuracy ./internal/analyzer/
```

---

## MCP Integration

### Step 1: Detect MCP configuration

Check for MCP config files:

```bash
# Cursor
test -f .cursor/mcp.json && echo "CURSOR_MCP: .cursor/mcp.json"

# Claude Desktop (macOS)
test -f ~/Library/Application\ Support/Claude/claude_desktop_config.json && echo "CLAUDE_MCP"

# VS Code / Windsurf (workspace-level)
test -f .vscode/mcp.json && echo "VSCODE_MCP: .vscode/mcp.json"
```

### Step 2: Automatic MCP wrapping (recommended)

```bash
agentshield setup mcp
```

This command:
- Looks in Cursor's MCP config (this project's and your own) and in Claude Desktop's. It does not read other clients' files, such as `.vscode/mcp.json`; wrap those by hand (Step 3)
- Wraps **stdio** servers: rewrites `command` to `agentshield mcp-proxy -- <original-command>`
- Wraps **HTTP** servers: rewrites `url` to `http://127.0.0.1:<port>`, assigns a local proxy port
- Creates default MCP policy at `~/.agentshield/mcp-policy.yaml` if missing
- Is idempotent (safe to run multiple times)

### Step 3: Manual MCP wrapping

If automatic setup doesn't cover the environment:

#### Stdio servers

Before:
```json
{
  "mcpServers": {
    "my-server": {
      "command": "npx",
      "args": ["-y", "@some/mcp-server"]
    }
  }
}
```

After:
```json
{
  "mcpServers": {
    "my-server": {
      "command": "agentshield",
      "args": ["mcp-proxy", "--", "npx", "-y", "@some/mcp-server"]
    }
  }
}
```

#### HTTP/URL servers

Before:
```json
{
  "mcpServers": {
    "remote-api": {
      "url": "https://mcp.example.com/api"
    }
  }
}
```

After:
```json
{
  "mcpServers": {
    "remote-api": {
      "url": "http://127.0.0.1:9100"
    }
  }
}
```

Then start the proxy:
```bash
agentshield mcp-http-proxy --upstream https://mcp.example.com/api --port 9100
```

### Step 4: Verify MCP integration

```bash
# Check MCP policy exists
test -f ~/.agentshield/mcp-policy.yaml && echo "MCP policy OK"

# Test the proxy directly (should echo back, not block)
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | agentshield mcp-proxy -- cat
```

---

## Pausing / Resuming

```bash
agentshield pause          # pause shell enforcement indefinitely
agentshield pause 30       # pause for 30 minutes (auto-resumes)
agentshield resume         # resume immediately
```

> **Note:** MCP rules remain active while paused. In managed (enterprise) mode, pause is ignored.

To fully remove hooks for a specific IDE, use the IDE-specific disable flag:

```bash
agentshield setup claude-code --disable
agentshield setup mcp --disable         # restore original MCP configs
```

Run `pause` and `--disable` yourself, in your own terminal: AgentShield stops an agent that runs them, in audit-only mode too.

On a managed host every one of these is refused (exit 1), `setup mcp --disable` included. A host is managed when `managed.json` says so under `$HOME` or under the account's home directory from the system's user database, so pointing `HOME` somewhere else does not lift the refusal. That holds on macOS, and on Linux for an account listed in `/etc/passwd`; for an account the release build cannot find there (a directory-service user), the lookup falls back to `$HOME`. If the lookup fails outright, only `managed.json` under `$HOME` counts. Every `setup` command refuses to run with `HOME` empty or unset (exit 1).

---

## Configuration Files Reference

| File | Purpose |
|------|---------|
| `~/.agentshield/agentshield.yaml` | Enforcement mode. `setup` writes `default_mode: audit-only` on a new install; `mode: enforce` turns on enforcement |
| `~/.agentshield/policy.yaml` | Shell command policy (rules, protected paths) |
| `~/.agentshield/mcp-policy.yaml` | MCP tool call policy (blocked tools, rules, value limits) |
| `~/.agentshield/packs/*.yaml` | On-disk shell policy packs (premium from SaaS, user custom). Community packs are embedded in the binary; this directory is optional. |
| `~/.agentshield/audit.jsonl` | Audit log (all decisions, append-only) |

---

## Discovery: Detecting AgentShield State

Agents can check integration status programmatically:

```bash
# Is AgentShield installed?
command -v agentshield >/dev/null 2>&1 && echo "INSTALLED" || echo "NOT_INSTALLED"

# Is shell hook active? `agentshield status` prints one line per hook file
# under "Shell Command Hooks": Windsurf, Cursor, Claude Code, Codex, Gemini CLI,
# Copilot CLI and OpenClaw. "hook active" means AgentShield's entry is in that
# file; it does not say the agent has loaded the file.
agentshield status

# Or check for agentshield in the hook files directly
grep -l "agentshield" ~/.claude/settings.json 2>/dev/null && echo "CLAUDE_CODE_HOOKED"
grep -rl "agentshield" ~/.codeium/windsurf/hooks.json 2>/dev/null && echo "WINDSURF_HOOKED"
grep -rl "agentshield" ~/.cursor/hooks.json 2>/dev/null && echo "CURSOR_HOOKED"

# Is MCP wrapped?
grep -l "agentshield" .cursor/mcp.json 2>/dev/null && echo "MCP_WRAPPED"

# What's the current policy?
cat ~/.agentshield/policy.yaml 2>/dev/null
cat ~/.agentshield/mcp-policy.yaml 2>/dev/null
```

---

## Security Model

AgentShield operates as a **user-space policy gate**. It does not require root access or kernel modules. Be aware:

- The agent has the same file permissions as the user — it can theoretically modify AgentShield configs
- AgentShield's **config file guard** blocks MCP tool calls that attempt to write to its own policy files, IDE hooks, and shell dotfiles
- For stronger guarantees, set file permissions: `chmod 444 ~/.agentshield/policy.yaml`

---

## Quick Reference

```
# Setup (auto-detect all installed IDEs)
agentshield setup                    # Configure all detected IDEs at once
agentshield setup claude-code        # Or set up a specific IDE

# Pause / Resume
agentshield pause [minutes]          # Temporarily pause shell enforcement
agentshield resume                   # Resume enforcement

# MCP integration
agentshield setup mcp               # Wrap all MCP servers
agentshield mcp-proxy -- <cmd>      # Stdio MCP proxy
agentshield mcp-http-proxy --upstream <url> --port <port>  # HTTP MCP proxy

# Diagnostics
agentshield version                  # Check version
agentshield log                      # View audit log
agentshield log --decision BLOCK     # View blocked commands only
agentshield log --would-block        # Audit-only mode: what enforce mode would have blocked
agentshield log --summary            # Totals, and would-be blocks per rule
```
