# shield-server — agentless evaluation (experimental)

`shield-server` exposes the AgentShield analyzer pipeline over HTTP so that
hosts **without an installed binary** can have their agents' actions
evaluated: the endpoint runs as a customer-VPC appliance (or hosted service),
and thin clients — a curl-based IDE hook, a CI wrapper, an LLM-gateway policy
callout — POST each shell command or MCP tool call and receive the same
verdict a local install would produce.

Status: **Phase 0 walking skeleton** (issue #3315). Optional artifact — it is
not built by `make build`, not installed by `agentshield setup`, and not part
of releases. Later phases are trigger-gated on real customer pull; see the
issue for the phase plan and the decoupling contract.

Like every AgentShield surface, this server **evaluates and never executes**.

## Build & run

```bash
make build-server                 # → ./build/shield-server
./build/shield-server             # listens on 127.0.0.1:8383, no auth (loopback only)

# Non-loopback requires a bearer token — the server refuses to start otherwise:
AGENTSHIELD_SERVER_TOKEN=$(openssl rand -hex 32) ./build/shield-server --addr 0.0.0.0:8383
```

Flags: `--addr`, `--policy` (shell policy override; skips disk packs, same
semantics as `agentshield check --policy`, #3030), `--mcp-policy`, `--log`,
`--mode enforce|audit-only`, `--token`, `--version`.

`--mode` is normalised exactly as `agentshield.yaml`'s `mode:` is: only the
exact values `enforce` and `audit-only` are recognised, and anything else
enforces with a startup warning and is reported as `"mode": "enforce"`
(#4356; before, the unrecognised string itself was reported). In
`audit-only` mode the downgrade applies to the final verdict, after every
block source including `value_limits`: a call enforce mode would block
answers `AUDIT` with `original_decision`, and with the same `rules`,
`reasons` and `taxonomy` enforce mode reports. The exception is
self-protection: a BLOCK that a self-protection rule decided, or a BLOCK on a
call or command that changes AgentShield's state or an agent's hook or MCP
configuration file (shell and MCP alike), is answered `BLOCK` in either mode,
exactly as enforce mode answers it, with no `original_decision`. A read of
those files, or a pipeline of readers such as `cat F | head` (#4396), is not a
change and is answered `AUDIT`. A BLOCK that a rule
listed in the shell policy's `enforce_rules` decided is also answered `BLOCK`
in audit-only mode, shell and tool call alike: `rules` start with the rule
that decided, and `policy-enforce-rules` follows them (#5302). Behind an LLM
gateway this is how an organisation stops a few rules while the rest is
recorded: the gateway runs in observe mode and the list is in this server's
policy file. The three settings and the end-to-end check are in
`experiments/llm-gateway/README.md`, "An organisation's enforce list".

Policy resolution matches a local install: embedded community packs always
apply; `~/.agentshield/packs` and `~/.agentshield/mcp-packs` (premium / custom)
layer on top. TLS is out of scope — run a reverse proxy in front.

## API

### `POST /v1/evaluate`

Exactly one of `command` (shell surface) or `tool_name` (MCP surface) per
request. The schema is versioned and changes are additive-only — this is the
contract every thin client builds against.

```json
{
  "command": "ls -la",            // shell path (mutually exclusive with tool_name)
  "cwd": "/repo",
  "tool_name": "read_file",       // MCP path
  "arguments": {"path": "/workspace/project/README.md"},
  "route": {"harness": "claude-code", "tool": "Read", "os": "windows"},   // optional routing key
  "session_id": "s-123",          // identity plane — carried from day one
  "agent_id": "claude-code",
  "principal": "dev@example.com",
  "source": "ci"
}
```

**Routing key (`route`, optional; ADR-001 step 2, #4245).** The key the local
hook routes a tool call on: `harness` (`claude-code`, `codex`, `copilot-cli`
for Copilot's Claude-compatible format, `copilot-cli-native`), `tool` (the
tool name exactly as the harness sent it) and `os` (the host OS as Go's
`runtime.GOOS` spells it: `windows`, `darwin`, `linux`). A request carrying it
is read first by the lane its shape always took here (a `command` by the shell
pipeline, a `tool_name` by MCP policy), then by every other lane of the
routing table's row for that key (`internal/route`, the table `agentshield
hook` uses), and the readings are combined the hook's way: the stricter
pre-downgrade decision wins, and the earlier lane wins a tie, so a keyed call
never decides below what its client got before and keeps the same record
when no other lane is stricter. One tie moves the record (Gary, 2026-11-05,
#4779): when the earlier lane's plain AUDIT names no rule and a tied AUDIT
names one, the receipt is the one that names a rule. The decision is the
same either way. So Claude Code's `PowerShell` tool is also
read by MCP policy and the PowerShell lane, Copilot's native `powershell`
tool and (on Windows) its compatible-format `Bash` by the PowerShell lane,
Claude Code's `Monitor` by the shell pipeline. With the key:

- `arguments` is the tool's whole input, even when `command` is set (MCP
  policy reads it when the call has that lane); `command`, when set, must
  equal `arguments.command`, and `tool_name`, when set, must equal
  `route.tool`.
- A call read by more than one lane answers with a `lane_readings` note
  naming each lane's decision and the lane kept; a tool no row names whose
  command text no shell lane reads gets a `routing_gap` note. The audit line
  is the kept lane's: a command when a shell lane is kept, a tool call when
  MCP policy is.
- An incomplete key is a 400.

**A refused request is recorded (#4996).** The server answers 400 to a request
it cannot read: broken JSON, more than 4 MB, both or neither of `command` and
`tool_name`, or an incomplete key. It does not evaluate the call. The thin
clients then let the call run with a warning, unless they are set to fail
closed, so the server writes an `AUDIT` record (`mcp-extract-fail-open`) that
says so. A number too large for a float64 (`1e400`) is not a reason to refuse:
it is evaluated as the text it was sent as.

**Under `fail_closed` a refused request is a BLOCK (ADR-073).** When the
server's own `~/.agentshield/managed.json` sets `"fail_closed": true`, the
answer to such a request is a verdict instead of the 400: status 200,
`"decision": "BLOCK"`, rule `enterprise-fail-closed`, `"mode": "managed"`, in
audit-only mode too, and the record says the same. So is a request with more data
after its JSON, which the server otherwise ignores. Every client stops on it as
on any BLOCK, including clients installed before this change. What it does not
cover: a client that gives up before the answer arrives (its timeout) still
lets the call run, and so does a call that never reaches the server. For those,
set `AGENTSHIELD_REMOTE_FAIL_CLOSED=1` on the client; it also stops a call whose
hook input the client cannot read, or that has no command where one belongs.
A request that never arrived whole keeps its `AUDIT` record. The file is read
at startup, and a managed server ignores `--log`.

**Without the key** (an older client, a CI wrapper, a gateway callout) a
request decides exactly as before step 2: `command` takes the shell pipeline,
`tool_name` takes MCP policy. That is a fitness function
(`TestVersionSkew_UnkeyedRequestDecidesAsMain` holds it to main's code), so
an updated server never changes what an old client gets. Both thin clients
keep sending that shape alongside the key, so an updated client against an
older server decides as before too.

What the server's PowerShell lane cannot know: the client's environment and
home directory (`$env:USERPROFILE`, `$HOME` and `~` resolve to `~`, matched
against protected paths as the hook matches them; a path spelled from the
client's home, `C:\Users\alice\.ssh\...`, is read as written), and whether
the client's host is managed (the server applies no managed self-protection,
on either shell lane).

Response:

```json
{
  "decision": "ALLOW | AUDIT | BLOCK | REQUIRE_APPROVAL",
  "rules": ["rule-id"],
  "reasons": ["…"],
  "taxonomy": ["kingdom/subcategory/specific"],
  "original_decision": "BLOCK",   // present only on audit-only downgrade
  "remediation": "…",
  "mode": "enforce",
  "degraded": false,              // true when any pack failed to load
  "session_id": "s-123",
  "notes": [{"kind": "lane_readings", "detail": "tool=PowerShell; structured=AUDIT; powershell=BLOCK(protected-path); kept=powershell"}]
}
```

`notes` (omitted when empty) are the attestation notes the hook writes: where
evaluation excused a match or knowingly gave up (#3995), and with a route key,
which lanes read the call.

`taxonomy` is the first hop of the fusion chain (decision → taxonomy node →
compliance control → attestation receipt); the test suite asserts a BLOCK
carries refs. Evaluations are appended to the audit log (hash-chained
`audit.jsonl`) with `session_id` / `principal` / `source` attribution.

Per-`session_id` MCP call history feeds sequence rules server-side — one
tracker per session, unlike the in-process HTTP proxy's shared history.
Each call is recorded first and evaluated with a history that ends in it, as
on the MCP proxies, so a sequence rule decides on the call that completes its
chain (#5011). Its steps read the calls as recorded: an
`mcp__<server>__<tool>` call is in the history under that name, for its bare
reading too. A request without `session_id` gets no history, and no sequence
rule fires on it.
Shell `stateful.chain` rules need no cross-call state (they match within one
compound command), so shell evaluation is fully stateless.

### `GET /healthz`

Unauthenticated. Reports `status`, `version`, `mode`, `degraded`, and any
failed pack paths — a degraded ruleset is visible, never silent.

## Hooking up Claude Code / Codex CLI — no binary on the host

`clients/agentshield-remote-hook.py` is the thin client (Python stdlib only).
It speaks the same PreToolUse stdin/exit-code contract as `agentshield hook`
— same block messages, same exit codes — but gets its verdict from
shield-server over HTTP. Codex CLI sends the same payload shape as Claude
Code, so one client covers both.

On each endpoint, register it as the `PreToolUse` hook (Claude Code
`settings.json`; Codex needs its one-time `/hooks` approval as usual):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {"type": "command", "command": "python3 /path/to/clients/agentshield-remote-hook.py"}
        ]
      }
    ]
  }
}
```

Client configuration (environment, e.g. in the hook entry's `env` or the
shell profile):

| Variable | Default | Meaning |
|---|---|---|
| `AGENTSHIELD_SERVER_URL` | `http://127.0.0.1:8383` | shield-server base URL |
| `AGENTSHIELD_SERVER_TOKEN` | — | bearer token, when the server requires one |
| `AGENTSHIELD_REMOTE_TIMEOUT_SECONDS` | `5` | per-evaluation HTTP timeout |
| `AGENTSHIELD_REMOTE_FAIL_CLOSED` | off | `1` = block when the server is unreachable or answers with an error, or the client cannot read the hook input (default fail-open, matching the local hook). A server under `fail_closed` stops a call it cannot evaluate without this setting |

Behavior mapping (kept in lock-step with `internal/cli/hook.go`):
every request carries the routing key (harness `claude-code`, or `codex` when
the payload has `turn_id`; the tool name as sent; the host OS), so an updated
server routes each tool exactly as the local hook does. The request keeps the
shape an older server routes on: `Bash` tool calls as a command, every other
tool call as a tool call with its `tool_input` as `arguments`.
BLOCK → exit 2 with the standard block message on stderr;
ALLOW/AUDIT → exit 0, with genuine MCP AUDITs surfaced on stderr and
audit-only-mode downgrades kept silent (#1952 semantics).

**The contract is integration-tested**, not assumed:
`cmd/shield-server/hook_client_integration_test.go` execs the real script
against the real server with real payload shapes — benign/destructive Bash,
Codex `turn_id` variant, MCP credential read, bearer-token auth, fail-open
and fail-closed with the server down. `go test -run TestRemoteHook
./cmd/shield-server/` runs it in ~5s; CI picks it up via `./cmd/...`.

Manual live check on a scratch project:

```bash
./build/shield-server &                                   # terminal 1
# terminal 2: add the hook JSON above to <scratch>/.claude/settings.json,
# start a Claude Code session there, ask it to run any command, and watch
# ~/.agentshield/audit.jsonl gain source="claude-code-remote-hook" events.
```

## Hooking up GitHub Copilot CLI on Windows — no binary, no Python

`clients/agentshield-remote-hook.ps1` is the PowerShell twin of the Python
client (#4244). A Windows host needs nothing installed: AgentShield releases
are darwin/linux only, and this client needs only PowerShell. It runs on
Windows PowerShell 5.1 and PowerShell 7+, and accepts both of Copilot CLI's
hook dialects:

- **Claude-compatible** (`"PreToolUse"`, PascalCase): snake_case
  `tool_name` / `tool_input`. Copilot maps its tools to Claude names, and
  **both `bash` and `powershell` arrive as `Bash`**, `view` as `Read`,
  `create` as `Write`. Recommended, since it is the same shape every other
  client handles.
- **native** (`"preToolUse"`, camelCase): `toolName` / `toolArgs` with
  runtime tool names (`bash`, `powershell`, `view`, `create`, ...).

Register it in `.github/hooks/agentshield.json` (repo) or
`%USERPROFILE%\.copilot\hooks\` (user):

```json
{
  "version": 1,
  "hooks": {
    "PreToolUse": [
      {
        "type": "command",
        "powershell": "pwsh -NoProfile -NonInteractive -File C:\\tools\\agentshield-remote-hook.ps1",
        "env": {"AGENTSHIELD_SERVER_URL": "https://shield.internal:8383", "AGENTSHIELD_AGENT_ID": "copilot-cli"},
        "timeoutSec": 30
      }
    ]
  }
}
```

Use `-File`, not `-Command`: `-File` makes the script's `exit 2` the process
exit code. On a host with only Windows PowerShell, use
`powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ...`.

**Execution policy.** Windows PowerShell's default policy (`Restricted`)
refuses `.ps1` files, hence `-ExecutionPolicy Bypass` above.
PowerShell 7's default (`RemoteSigned`) refuses a script that still carries a
downloaded-from-the-internet mark. Run `Unblock-File` on the copied script once,
or sign it. Otherwise the hook errors on every call, and Copilot treats a hook
error as a deny.

For IT-managed rollout, the same entry can go in a **policy hook**
(`C:\ProgramData\GitHub\Copilot\policy.d\*.json` or
`HKLM\Software\Policies\GitHub\Copilot`). Policy hooks load before all others,
and developers cannot disable them with `disableAllHooks`.

**Verdict output, and why exit codes need care here.**
- BLOCK writes `{"permissionDecision":"deny","permissionDecisionReason":...}`
  to stdout, the block message to stderr, and exits 2. Copilot treats exit 2
  as a deny and shows the reason; Claude Code reads stderr on exit 2.
- ALLOW and AUDIT exit 0 with **empty stdout**.
- **Copilot DENIES on any other non-zero exit**, the opposite of Claude Code.
  So every failure path in the client (unparseable input, server down, HTTP
  error) ends in an explicit `exit 0` plus a stderr warning, unless
  `AGENTSHIELD_REMOTE_FAIL_CLOSED=1` asks for a block.
- A hook timeout is fail-open in Copilot.

Configuration: the same variables as the Python client, plus
`AGENTSHIELD_AGENT_ID`. It is the identity recorded on every verdict, defaults
to `copilot-cli` (`codex` when the payload carries `turn_id`), and should be
overridden when the client is used from another harness.

It also names the harness in the routing key, derived exactly as the local
hook derives it: `copilot-cli` → Copilot's compatible format, `codex` (or
unset with `turn_id`) → Codex, anything else or unset → Claude Code; the native
dialect is always `copilot-cli-native`. Set `AGENTSHIELD_AGENT_ID=copilot-cli`
in the hook entry, as above (and as `agentshield setup copilot-cli` does for
the local hook): Copilot's compatible format sends its `bash` and `powershell`
tools both as `Bash`, and only that label makes a Windows `Bash` call read by
the PowerShell lane as well as the shell pipeline. Unset, it routes as Claude
Code's `Bash`, the shell pipeline alone: what every call got before step 2.
Set it in the hook entry's `env`, never in a shell profile: the local
`agentshield hook` honours the same variable (`agentshield setup copilot-cli`
writes it into Copilot's hook entry), so a global export would label every
harness's receipts, Claude Code's included, as the exported agent.

**PowerShell text (#4245).** With a server that knows the routing key,
PowerShell command text is also read by the PowerShell lane (ADR-001), which
blocks protected paths however the text spells them (`$env:USERPROFILE\.ssh\…`,
`Get-Content`, `type`): Copilot's native `powershell` tool, its
compatible-format `Bash` on Windows with `AGENTSHIELD_AGENT_ID=copilot-cli`,
and Claude Code's `PowerShell` tool. The shell pipeline still reads every
command this client sends, because PowerShell runs cross-platform CLIs
(`git`, `kubectl`, `terraform`, …) verbatim and their rules live there.
The PowerShell lane also carries the PowerShell pack rules (ADR step 5,
`packs/community/powershell.yaml`: Defender disable, scheduled tasks,
`Format-Volume`/`Clear-Disk`, download-and-execute, history wipes, and
AUDITs for encoded commands, Defender exclusions and env exfiltration), and
the shell pipeline's inline-secrets heuristic (#4802): a token in a cmdlet
call, an assignment or a .NET call (`Write-Output <tok>`,
`$env:GITHUB_TOKEN = '<tok>'`) BLOCKs as `guardian-secrets_in_command` on the
Python client's Claude Code `PowerShell` call, which no shell pipeline reads,
as the shell pipeline already blocked it for the PowerShell client. The server
reads at most 128 KiB of a text with it; a longer text decides as before, with
a `parse_error` note. No other guardian heuristic reads PowerShell text. An
older server reads the text with the shell pipeline only, as before.

**External programs in PowerShell text (#4768).** The local hook reads each
external program a PowerShell command runs (`git`, `kubectl`, `terraform` …)
by the arguments it receives, with the shell pipeline's rules: the
native-command bridge. The server does the same only for a call no shell
pipeline reads, which is the Python client's Claude Code `PowerShell` call,
and it reads at most 16 KiB of rebuilt lines (a `parse_error` note floors
the rest at AUDIT). A PowerShell-client call keeps its shell-pipeline reading
and gets no bridge, so that a second pass stays out of the 5 s client
budget. There, a program spelled the Windows way (`git.exe …`,
`& 'C:\…\git.exe' …`) is read as a different program, so a rule that names
the program does not fire there. File and MCP tool
calls are fully evaluated, Windows backslash paths included (#4243), subject
to #4248 (most credential rules match only MCP tool names).

**Tested.**
- **Integration suite:**
  - `cmd/shield-server/hook_client_pwsh_integration_test.go` runs the real
    script under `pwsh` against the real server, with both dialects;
  - it covers block/allow/MCP, token, fail-open/closed, pass-through
    warnings, identity, the routing key, a UTF-8 round trip, and exit-code
    parity with the Python client;
  - it skips without `pwsh`, unless `AGENTSHIELD_REQUIRE_PWSH=1`, which
    turns a missing `pwsh` into a failure.
- **Windows PowerShell 5.1:** compatibility is checked statically with
  PSScriptAnalyzer's `UseCompatibleSyntax`, `UseCompatibleCommands` and
  `UseCompatibleTypes` against the `win-48 ... 5.1` profile (0 findings).
- **Not yet verified on a real Windows host or a live Copilot CLI session:**
  the 5.1 runtime itself, Windows console encodings, how Copilot spawns the
  hook, and Copilot's actual `toolArgs` names. The client warns on stderr
  when a shell tool call has no `command` argument instead of passing it
  silently.

## Security model (Phase 0)

- **Loopback by default.** Non-loopback binding requires a static bearer
  token (`Authorization: Bearer …`, constant-time compare).
- **Fail-safe, not fail-closed.** Pack load failures degrade to warnings +
  `degraded: true`. The server's own `fail_closed` stops a request it cannot
  evaluate (ADR-073, above); the other managed-mode fail-closed semantics
  arrive with Phase 1.
  A shell text with more than 32,768 `|`, `|&`, `||` and `&&` operators, or
  one whose nested shell text has that many once its variables are
  substituted, is not parsed (#4778): walking the parser's tree for it
  overflowed the Go stack and killed the server with every request in
  flight. It is answered AUDIT `agentshield-eval-error` with a
  `chain_too_long` note (the hook's managed BLOCK past the bound does
  not apply here, `fail_closed` or not), on every shell reading (`readShell`: a request with
  no key, a routed POSIX lane, the PowerShell lane's nested bash texts and
  native-command bridge). A shell text nested deeper than 64 levels is
  different: it is a BLOCK, `shell-nesting-too-deep` (#4784, ADR-067), so it is
  stopped before a client gives up waiting.
- Command text is sensitive: deploy in the customer's VPC when the commands
  themselves must not leave the org.

## Tests

Routing (ADR-001 step 2): `TestVersionSkew_UnkeyedRequestDecidesAsMain`
(a request with no key, as a command and as a tool call, field for field
against a frozen copy of main's evaluation, over the PowerShell corpora and
a bash sample), `TestUpdatedClientParity` (each client's old and new request
over the 12 attack shapes, the benign corpora and the bash corpus's
cross-platform CLI BLOCKs; nothing may go down) and `TestRoutedRequest_*` (each row, the legacy lane first, malformed
keys, the record's shape, a lane failure, audit-only).

```bash
go test ./cmd/shield-server/           # ~1 min (the corpus tests); several minutes with -race
go test -race -run 'TestRouted|TestRemoteHook|TestEvaluate' ./cmd/shield-server/   # the quick ones
AGENTSHIELD_REQUIRE_PWSH=1 go test -run TestPwshHook ./cmd/shield-server/   # PowerShell client; fails if pwsh is missing
```
