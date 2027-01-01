package policy

import "github.com/AI-AgentLens/agentshield/internal/analyzer"

type Decision string

const (
	DecisionAllow Decision = "ALLOW"
	DecisionAudit Decision = "AUDIT"
	DecisionBlock Decision = "BLOCK"
	// DecisionRequireApproval pauses execution and asks the user to confirm.
	// Currently no rule in this repo emits it — it's defined so the
	// audit-only downgrade path (issue #1952) can name the case it handles
	// without forcing callers to use a magic string. When a rule starts
	// emitting it, the existing downgrade logic in engine.applyModeDowngrade
	// will collapse it to AUDIT in audit-only mode.
	DecisionRequireApproval Decision = "REQUIRE_APPROVAL"
)

type Policy struct {
	Version    string      `yaml:"version"`
	Defaults   Defaults    `yaml:"defaults"`
	Network    Network     `yaml:"network"`
	Rules      []Rule      `yaml:"rules"`
	DataLabels []DataLabel `yaml:"data_labels,omitempty"`
	// DisableRules lists rule IDs the user has chosen to skip. The runtime
	// engine filters these out before evaluation, and the tool-call surfaces
	// skip the MCP rules it names (ToolCallInputs, #5001). An id matches
	// exactly (IsRuleDisabled). The hook ignores the user file's list on a
	// managed host (internal/cli dropLocalDisablesWhenManaged).
	DisableRules []string `yaml:"disable_rules,omitempty"`
	// EnforceRules lists rule IDs whose BLOCK stands in audit-only mode
	// (#5302): a BLOCK that at least one finding under a listed id decided is
	// kept, not lowered to AUDIT, and its record leads with EnforceRulesRuleID
	// (enforce_rules.go). Enforce mode reads nothing here. It only keeps a
	// BLOCK enforce mode makes, so every surface honours it on a managed host
	// too, the synced file's list included (unlike DisableRules). An id
	// matches exactly, whoever built the finding: a pack rule, a Go-built
	// finding (guardian-*, protected-path, ...) or a tool-call rule
	// (ToolCallInputs). `agentshield rule enforce` writes it. It is a
	// RuleIDList so that a mistake in it never fails the policy load
	// (enforceRulesProblem, ConfigWarnings).
	EnforceRules RuleIDList `yaml:"enforce_rules,omitempty"`
	// enforceRulesProblem describes an enforce_rules value of the wrong
	// shape (a mapping, a number, a nested list, a non-string item), which
	// loads as an empty list; "" when the value was a list or a string, or
	// absent. Set by Load, carried by merge and clone, read by
	// ConfigWarnings.
	enforceRulesProblem string
	// EnforcementMode is the SaaS-pushed enforcement mode for this org's
	// agents — surfaced in the YAML so the AI Agent Lens dashboard can flip
	// a whole org into "audit-only" without touching local config files.
	// Issue #1952. Values:
	//   ""           → no opinion (falls through to local config / default)
	//   "enforce"    → BLOCK rules block
	//   "audit-only" → BLOCK/REQUIRE_APPROVAL downgrade to AUDIT
	// Local config (~/.agentshield/agentshield.yaml `mode:`) and the CLI
	// `--mode` flag both win over this. See config.Load precedence comment.
	EnforcementMode string `yaml:"enforcement_mode,omitempty"`
}

// IsRuleDisabled reports whether the given rule ID has been disabled via the
// policy's `disable_rules:` list. Both the analyzer pipeline and the
// regex-fallback engine consult this — wherever a rule could fire, this is
// the gate that stops it.
func (p *Policy) IsRuleDisabled(id string) bool {
	if id == "" || len(p.DisableRules) == 0 {
		return false
	}
	for _, d := range p.DisableRules {
		if d == id {
			return true
		}
	}
	return false
}

type Defaults struct {
	Decision       Decision `yaml:"decision"`
	NonInteractive Decision `yaml:"non_interactive"`
	LogRedaction   bool     `yaml:"log_redaction"`
	ProtectedPaths []string `yaml:"protected_paths"`
	// ProtectedPathConsumers lists executables that may take a protected path
	// as a credential in a named slot; such a use is recorded (AUDIT) instead
	// of blocked. See consumers.go. Additive on merge: users can add, not remove.
	ProtectedPathConsumers []ProtectedPathConsumer `yaml:"protected_path_consumers,omitempty"`
}

type Network struct {
	// AllowDomains is the merged list: the built-in defaults, the user's
	// policy file and every pack, unioned. Nothing enforces it; the opt-in
	// allowlist below reads the operator's own list instead.
	AllowDomains []string `yaml:"allow_domains"`
	// EnforceAllowlist turns on the outbound destination allowlist (#4437):
	// a network command whose destination Shield can name is blocked when the
	// host is not on the operator's allow_domains. Absent, false, or any value
	// that is not a YAML boolean leaves it off, and then no decision changes.
	// See egress_allowlist.go.
	EnforceAllowlist OptInSwitch `yaml:"enforce_allowlist,omitempty"`

	// TrustedHosts are hosts whose code the operator treats as their own
	// (#4317): a download-and-run finding is lowered to AUDIT when the
	// command only downloads from them or from loopback. A
	// host, `*.host` or an IP address, read as allow_domains entries are.
	// It is the operator's policy file's own list: the defaults carry none
	// and a pack cannot write it. Empty by default. Not allow_domains: a
	// host a command may reach is not a host whose code is trusted.
	TrustedHosts []string `yaml:"trusted_hosts,omitempty"`

	// operatorAllowDomains is allow_domains exactly as the operator's policy
	// file wrote it, captured in mergeUserOverDefaults before the union with
	// the defaults and the packs. It is the list the allowlist enforces.
	operatorAllowDomains []string
}

type Rule struct {
	ID         string   `yaml:"id"`
	Taxonomy   string   `yaml:"taxonomy,omitempty"`
	Match      Match    `yaml:"match"`
	Decision   Decision `yaml:"decision"`
	Confidence float64  `yaml:"confidence,omitempty"`
	Reason     string   `yaml:"reason"`
	// AuditOnTrustedSource puts the rule in the download-and-run family
	// (#4317): its BLOCK or REQUIRE_APPROVAL is lowered to AUDIT, on the
	// record with a note, when the command is nothing but downloads from
	// trusted hosts (loopback, or the operator's network.trusted_hosts) and
	// the interpreters that run them, written in the plain subset. Set
	// it only on a rule whose match requires a downloader feeding an
	// interpreter: the lowering assumes the finding is about where the code
	// comes from. See analyzer/trusted_source.go. A binary that does not
	// know the key keeps the rule's decision.
	AuditOnTrustedSource bool      `yaml:"audit_on_trusted_source,omitempty"`
	Tests                *RuleTest `yaml:"tests,omitempty"` // inline TP/TN test cases
}

// RuleTest holds inline test cases for a rule. TP commands must trigger the rule;
// TN commands must NOT trigger it. Used by TestRuleYAMLTests to validate every rule.
type RuleTest struct {
	TP []string `yaml:"tp"`           // true positives: commands that MUST fire the rule
	TN []string `yaml:"tn,omitempty"` // true negatives: commands that must NOT fire the rule
	// Attested commands MUST match the rule's pattern AND come out at AUDIT:
	// the rule fires and is attributed, but a command_intent_downgrade label
	// (is_doc_text / in_heredoc / in_interpreter_heredoc, #2843) moves the
	// BLOCK or REQUIRE_APPROVAL to an attested AUDIT. A `tn:` entry cannot say
	// this — it asserts non-firing — and that gap is what pushed the #2982/
	// #3041 migrations to copy every doc-text case into the Go corpus. For an
	// AUDIT-tier rule the downgrade is a no-op, so the assertion reduces to
	// "fires at AUDIT" — the attribution the exclude label used to drop (#2983).
	Attested []string `yaml:"attested,omitempty"`
}

type Match struct {
	CommandExact        string   `yaml:"command_exact,omitempty"`
	CommandPrefix       []string `yaml:"command_prefix,omitempty"`
	CommandRegex        string   `yaml:"command_regex,omitempty"`
	CommandRegexExclude string   `yaml:"command_regex_exclude,omitempty"`
	// CommandIntentExclude lists IntentClassifier labels that suppress this
	// rule. Any-match: if any listed label is set on the command, the rule
	// is skipped. Replaces the {{DOC_CONTEXT}} regex macro for new rules.
	// Valid labels are defined in internal/analyzer/intent.go (currently
	// is_bash_comment, is_doc_text, in_heredoc, is_self_mgmt). Unknown
	// labels cause policy load to fail — typos are not silently ignored.
	CommandIntentExclude []string `yaml:"command_intent_exclude,omitempty"`
	// CommandIntentDowngrade lists IntentClassifier labels that DOWNGRADE this
	// rule's BLOCK/REQUIRE_APPROVAL to AUDIT (instead of suppressing it) when the
	// match sits only in statements carrying one of these labels — e.g. a
	// sensitive-string literal inside a gh/git --body/--message argument, which
	// documents a pattern rather than executing an access (#2843). Same
	// per-statement scoping and label validation as CommandIntentExclude; the
	// downgraded finding is still AUDITed (logged), so there is no false negative.
	CommandIntentDowngrade []string `yaml:"command_intent_downgrade,omitempty"`
	// CommandPositionExclude lists syntactic POSITIONS at which this rule's
	// match is not evidence: `loop_wordlist`, the word list of a
	// `for NAME in …` clause whose loop variable never reaches a position
	// that could open, run, or retain it (#3376); or `search_needle`, the
	// PATTERN operand of a grep-family invocation — a search term compared
	// against file content, never a target (#3382).
	//
	// It is a different question from CommandIntentExclude, not a variant of
	// it. An intent label classifies the whole command's TEXT ("these
	// arguments are a commit message"); a position label asks where the rule's
	// own match landed in the parsed command, which is the only thing that can
	// answer "is this path a filesystem target or a string being searched
	// for?". Valid labels are defined in internal/analyzer/position.go;
	// unknown labels fail policy load.
	CommandPositionExclude []string `yaml:"command_position_exclude,omitempty"`
	// ExcludeSearchNeedleOverLiteralInput applies the `search_needle`
	// position exclusion only to searches whose input is literal: files named
	// as plain words, or another plain search piped in (#5502, ADR-020). A
	// search reading a process or command substitution, an expanded file
	// operand, an expanding here-string or heredoc, a pipe from any other
	// command, or /proc/<pid>/environ keeps the rule's match. For a rule whose
	// pattern spans a data flow, where a needle spelling the whole flow could
	// stand in for a source the pattern cannot read.
	//
	// The WHOLE exemption lives in this key, never beside `search_needle` in
	// command_position_exclude: premium packs reach older binaries through
	// /api/packs, an older binary ignores an unknown key, and so it reads the
	// rule exactly as main does (no exemption, the safe direction). Listing
	// `search_needle` too would give older binaries the exemption without the
	// withdrawal. TestExcludeSearchNeedleOverLiteralInputStandsAlone checks
	// the shipped packs; a load error would fail the whole policy instead.
	ExcludeSearchNeedleOverLiteralInput bool `yaml:"exclude_search_needle_over_literal_input,omitempty"`
	// CommandFoldSeparators makes the rule ALSO match the command with
	// Unicode separators (U+00A0 and the other Zs/Zl/Zp characters) folded to a
	// space (#4310). For rules whose pattern matches PROSE an LLM later reads
	// (an AGENTS.md line, a PR body, a tool description): RE2's `\s` is
	// ASCII-only, so one NBSP between the words of the directive drops the
	// rule, while the model reads ordinary words. Additive: the raw reading is
	// always tried first. Never set it on a rule that matches shell syntax —
	// NBSP is not a word separator to bash, so folding it would invent a command
	// the shell never runs. Same split as guardian's ProseOnly (#4294).
	CommandFoldSeparators bool `yaml:"command_fold_separators,omitempty"`
	// CaptureUnderCwd names a capture group of command_regex that holds a
	// directory (#4850). The rule fires only on a match whose group names a
	// directory strictly under the call's working directory, so a rule whose
	// evidence is "git ran in a repository nested inside this one" stops
	// attesting it for `cd ~/dev/<another repo> && git commit`. Every doubt
	// keeps the match, which is main's verdict: no cwd or a relative one, a
	// directory the reading cannot resolve (a variable other than a leading
	// $HOME, a substitution, a glob, an escape, an option word, ~user), a long
	// text, many matches (analyzer.CaptureInScope). Only on a command_regex
	// rule with no command_prefix or command_exact; BuildAnalyzerPipeline
	// refuses any other shape, and a group the regex does not define. A
	// binary older than the field ignores it and fires as main did.
	CaptureUnderCwd string `yaml:"capture_under_cwd,omitempty"`
	// CaptureKeyMaterial names a capture group of command_regex that holds a
	// value (#5210). The rule fires only on a match whose group holds a
	// literal with the shape of key material (analyzer.IsKeyMaterial: no
	// expansion or substitution, not a path, 20+ characters, not mostly
	// placeholder words, high entropy). Every doubt drops the match: this gate is what
	// justifies the rule's decision. Same placement rules as
	// capture_under_cwd. Applied on both evaluation paths. A binary older
	// than the field ignores it and fires on every match, so it belongs only
	// on rules no older binary loads (community packs are embedded).
	CaptureKeyMaterial string           `yaml:"capture_key_material,omitempty"`
	Structural         *StructuralMatch `yaml:"structural,omitempty"`
	Dataflow           *DataflowMatch   `yaml:"dataflow,omitempty"`
	Semantic           *SemanticMatch   `yaml:"semantic,omitempty"`
	Stateful           *StatefulMatch   `yaml:"stateful,omitempty"`
	// Action is a structural match that can also name an argument by pattern
	// and by position, in one block or a list of blocks (ADR-033,
	// action_match.go). A rule that carries it carries no other matcher and
	// never allows; one that does, or whose block does not read whole, is off
	// with a config warning. Only the pipeline evaluates it, as it alone
	// evaluates Structural.
	Action *ActionMatch `yaml:"action,omitempty"`
	// Context gates a rule on the runtime execution environment (issue #3291).
	// It is a precondition, not a matcher: it decides whether the rule APPLIES,
	// not what text it matches, so it must be combined with a command_regex /
	// command_prefix / command_exact predicate. Currently only supported on
	// such regex-family rules — BuildAnalyzerPipeline rejects a context gate on
	// a structural/dataflow/semantic/stateful rule at load time rather than
	// letting it silently no-op (the recurring "inert match field" trap), and
	// an action rule that carries one is off, with a warning.
	Context *ContextMatch `yaml:"context,omitempty"`
	// PowerShell matches what the PowerShell lane read (ADR-001 step 5,
	// facts_rules.go). Only Engine.EvaluateFacts reads it: the shell pipeline
	// routes a rule by its other fields, and a rule that carries this block
	// may carry no other matcher, so it can never fire in the POSIX lane.
	// A binary older than this field decodes such a rule with an empty
	// match, which no analyzer and no fallback matcher ever fires
	// (TestPowerShellRule_InertInThePOSIXLane).
	PowerShell *PowerShellMatch `yaml:"powershell,omitempty"`
	// PowerShellStrings matches the string literals the PowerShell lane read
	// outside every command's elements (facts.Facts.Strings: assignments,
	// arrays, hashtables, redirection targets and the arguments of a .NET
	// method call). It is for a threat written as .NET reflection, with no
	// command to name, such as the AmsiUtils bypass. Some literal equals
	// one entry, ASCII case-insensitively. Only Engine.EvaluateFacts reads
	// it, and a rule that carries it may carry no other matcher.
	//
	// It is a sibling of `powershell:` on purpose. A binary that knows
	// `powershell:` but not this field (v0.2.2639 on) would read
	// `powershell: {strings: …}` as a block that names no command, which
	// fails its engine, or read a command plus this field as the command
	// alone, which over-matches. Every older binary decodes the sibling key
	// as an empty match, which fires on no path
	// (TestPowerShellRule_InertInThePOSIXLane), so a premium rule may use it.
	PowerShellStrings []string `yaml:"powershell_strings,omitempty"`
	// PowerShellCalls is a powershell match whose tree may also name .NET
	// method calls (PowerShellMatch.Call, facts.Facts.Calls; Windows round
	// 3): `irm` fed by `[Convert]::ToBase64String(…)`, or
	// `[Microsoft.Win32.Registry]::SetValue(…)` on its own. Only
	// Engine.EvaluateFacts reads it, and a rule that carries it may carry no
	// other matcher. A call node is valid only here, never inside
	// `powershell:`.
	//
	// It is a sibling of `powershell:` for the reason powershell_strings is:
	// a binary that predates it (v0.2.2619, v0.2.2639, v0.2.2640) decodes the
	// whole key as an empty match, which fires on no path, where the same
	// tree inside `powershell:` would lose its call nodes and read as a
	// narrower-than-written rule, or as a block that names no command and
	// fails that binary's engine. So a premium rule may use it, with the
	// vocabulary this binary reads (TestPremiumPowerShellCalls_KnownVocabulary).
	PowerShellCalls *PowerShellMatch `yaml:"powershell_calls,omitempty"`
}

// PowerShellMatch matches one command the PowerShell lane read
// (facts.Facts.Commands). Every field given must hold for the same command.
type PowerShellMatch struct {
	// Command lists canonical command names, aliases already resolved by the
	// lane (`iex` is invoke-expression). Exact, ASCII case-insensitive, and
	// never a prefix (Format-Table is not Format-Volume). A native program
	// matches with or without a directory and `.exe`. Any reading of a
	// version-dependent name matches (facts.Command.Names). Required.
	Command StringOrList `yaml:"command"`
	// Call makes this node match one .NET method call the lane read
	// (facts.Facts.Calls) instead of a command: `Convert::ToBase64String`
	// (a static call; the type as written, with or without `System.`, ASCII
	// case-insensitive) or `.UploadString` (an instance call, any object).
	// A node names Command or Call, not both. A call node carries only
	// ValuesAny (read over the string literals in its arguments), FedByAny
	// and FedByAll (the commands and calls inside its arguments). Valid only
	// under powershell_calls (Match.PowerShellCalls).
	Call StringOrList `yaml:"call,omitempty"`
	// ParamsAny: some parameter of the command matches one entry.
	ParamsAny []PowerShellParam `yaml:"params_any,omitempty"`
	// Positions are the parameters the command binds positional arguments
	// to, in order (Set-ItemProperty: -Path, -Name, -Value). ParamsAny then
	// also reads a parameter bound by position, value_not against the
	// argument's source text. A parameter the text names takes no position.
	// It only widens params_any, so a binary that predates it reads the rule
	// as written without it (Windows round 3).
	Positions []string `yaml:"positions,omitempty"`
	// ArgsAny: some word of the command equals one entry, ASCII
	// case-insensitively: an argument's value (its source text when it is
	// an expression, such as a number), or a parameter as written, which is
	// how a native program receives `-create`.
	ArgsAny []string `yaml:"args_any,omitempty"`
	// ArgsWildcard: args_any also matches a word that is a PowerShell
	// wildcard pattern (`*`, `?`, `[a-c]`, a backtick escaping) matching an
	// entry, for a command that expands one (Stop-Service -Name WinDef*
	// stops WinDefend). It only widens args_any, so a binary that predates
	// it reads the rule as written without it, never broader (Windows
	// round 3). A pattern that matches every entry (`*`) matches.
	ArgsWildcard bool `yaml:"args_wildcard,omitempty"`
	// PathsAny: some whole-value path of the command (facts.Element.Paths)
	// matches one glob, ASCII case-insensitively, `\` read as `/`. A glob
	// that starts with `**/` matches any trailing run of whole path
	// components. A relative path is also read under cwd.
	PathsAny []string `yaml:"paths_any,omitempty"`
	// ValuesAny: some argument value of the command (an argument's value,
	// or a parameter's value attached with a colon), `\` read as `/` and
	// trailing separators dropped, matches one glob, ASCII
	// case-insensitively; `**/` as in PathsAny. It reads values PathsAny
	// skips as prose, such as a registry key on a provider drive
	// (`HKCU:\Software\…\Run`, `Registry::HKEY_CURRENT_USER\…`). A computed
	// value never matches.
	//
	// Added after v0.2.2640. A binary from v0.2.2639 or v0.2.2640 reads a
	// rule that carries it without it, so the rule would match every call of
	// its command there. Only a community rule may use it: community rules
	// ship inside the binary that reads them, and /api/packs never delivers
	// one (TestPremiumPowerShellRules_OnlyStep5Vocabulary).
	ValuesAny []string `yaml:"values_any,omitempty"`
	// OutputRuns: a file the command writes, named by one of Params, is run
	// by a LATER command of the text: a command whose name is that file's
	// path (`.\a.exe`, `& C:\t\a.exe`, `. .\x.ps1`; a bare name is not a
	// path, PowerShell never runs one from the current directory), or a
	// command of By with that path as an argument (`Start-Process a.exe`,
	// `msiexec /i a.msi`). Paths compare as the lane resolved them, ASCII
	// case-insensitively, `.\` dropped. Not read: a name computed at run
	// time (`& "$env:TEMP\a.exe"`, a dynamic_name note), a path passed
	// inside a longer string (`-ArgumentList '/i a.msi'`), a positional
	// output. Community only, for the reason ValuesAny is.
	OutputRuns *PowerShellOutputRuns `yaml:"output_runs,omitempty"`
	// FedByAny: some command whose output can reach this one (an earlier
	// stage of its pipeline, or a command inside its arguments:
	// facts.Command.InputFrom) matches one entry. Under powershell_calls an
	// entry may be a call node: some .NET call whose output can reach this
	// command (facts.Command.CallsFrom), or, below a call node, a command or
	// call inside that call's arguments.
	FedByAny []PowerShellMatch `yaml:"fed_by_any,omitempty"`
	// FedByAll: every entry has an input, as FedByAny reads one (Windows
	// round 3): `Get-WmiObject Win32_ShadowCopy | ForEach-Object {
	// $_.Delete() }` is ForEach-Object fed by the listing and holding the
	// .Delete() call. A narrowing key, valid only under powershell_calls,
	// which every older binary ignores.
	FedByAll []PowerShellMatch `yaml:"fed_by_all,omitempty"`
	// EncodedCommand: the command starts PowerShell with -EncodedCommand
	// text, in any spelling the command line accepts, decoded or not.
	EncodedCommand bool `yaml:"encoded_command,omitempty"`
	// StdinScript: the command starts PowerShell whose command line runs its
	// standard input as the script (facts.Command.StdinScript): `-`,
	// `-Command -`, `-File -`, or no script at all. Windows round 3; a
	// narrowing key, valid only under powershell_calls, which every older
	// binary ignores (inside `powershell:`, v0.2.2640 would drop it and read
	// any download piped into powershell).
	StdinScript bool `yaml:"stdin_script,omitempty"`
}

// PowerShellOutputRuns is PowerShellMatch.OutputRuns.
type PowerShellOutputRuns struct {
	// Params name the parameters whose value is the file written: by
	// decision 1's prefix rule (`-o` is a prefix of `-OutFile`), or exactly
	// for a native long option (`--output`).
	Params []string `yaml:"params"`
	// By lists the commands that run a file passed as an argument.
	By StringOrList `yaml:"by,omitempty"`
}

// PowerShellParam matches one parameter of a command.
type PowerShellParam struct {
	// Name is matched by prefix, as ADR-001 decision 1 decides (Gary,
	// 2026-11-02): `-Rec` and `-re` match `-Recurse`. A trailing `*` names a
	// family: `-Disable*` matches any parameter that starts with `-Disable`,
	// and any prefix of `-Disable`.
	Name string `yaml:"name"`
	// ValueNot, when given, holds only when the parameter's value is none of
	// these (ASCII case-insensitive, compared with the value's source text).
	// The value is the one attached with a colon (`-P:$false`), else the
	// argument right after the parameter; a parameter followed by another
	// parameter or by nothing has no value and holds (a bare switch is
	// true). A computed value (`$x`, `(…)`) is none of the listed literals,
	// so it holds too: the lane cannot show it is false.
	ValueNot []string `yaml:"value_not,omitempty"`
}

// ContextMatch gates a rule on the runtime execution context. Today it carries
// a single dimension — CI/CD-ness — as a tri-state pointer mirroring the
// StructuralMatch.HasPipe convention:
//
//	ci: true   → rule applies ONLY inside a CI/CD runner (tighten posture when
//	             input provenance is untrusted / the agent is attacker-facing)
//	ci: false  → rule applies ONLY outside CI (rare; reserved for symmetry)
//	(unset)    → no CI gate
//
// The CI signal itself is detected by internal/execenv from environment
// variables and supplied to the engine via SetExecContext — see that package
// for the threat rationale (OWASP Agentic Security & Governance v2.01 p.65).
type ContextMatch struct {
	CI *bool `yaml:"ci,omitempty"`
}

// StructuralMatch defines a rule that matches against the parsed shell AST
// rather than raw command strings. This is more robust than regex because
// it handles flag reordering, sudo wrapping, and long-form flags.
type StructuralMatch struct {
	// Command identification
	Executable StringOrList `yaml:"executable,omitempty"` // exact match: "rm" or ["rm", "unlink"]
	SubCommand string       `yaml:"subcommand,omitempty"` // e.g., "install" for "npm install"

	// Flag predicates (short or long form, e.g., "r" matches both -r and --recursive)
	FlagsAll  []string `yaml:"flags_all,omitempty"`  // must have ALL of these
	FlagsAny  []string `yaml:"flags_any,omitempty"`  // must have at least ONE
	FlagsNone []string `yaml:"flags_none,omitempty"` // must NOT have any of these

	// Argument predicates (glob patterns on positional args)
	ArgsAny  []string `yaml:"args_any,omitempty"`  // any positional arg matches any glob
	ArgsNone []string `yaml:"args_none,omitempty"` // no positional arg matches any of these

	// Pipe analysis
	HasPipe         *bool    `yaml:"has_pipe,omitempty"`           // command contains a pipe operator
	PipeTo          []string `yaml:"pipe_to,omitempty"`            // RHS of pipe is one of these executables
	PipeToFlagsNone []string `yaml:"pipe_to_flags_none,omitempty"` // don't match if pipe_to segment has any of these flags
	PipeToRunsStdin bool     `yaml:"pipe_to_runs_stdin,omitempty"` // the pipe_to segment's program is its stdin, not a script file it names
	PipeFrom        []string `yaml:"pipe_from,omitempty"`          // LHS of pipe is one of these executables, upstream of pipe_to

	// Modifiers
	Negate bool `yaml:"negate,omitempty"` // invert match (for ALLOW overrides)
}

// DataflowMatch defines a rule that matches source→sink data flows through
// pipes, redirects, and command substitutions. Inspired by classical taint
// analysis: source (where data comes from) → via (transforms) → sink (where it goes).
type DataflowMatch struct {
	Source DataflowEndpoint `yaml:"source"`           // data origin
	Sink   DataflowEndpoint `yaml:"sink"`             // data destination
	Via    []string         `yaml:"via,omitempty"`    // optional transform commands in between
	Negate bool             `yaml:"negate,omitempty"` // invert match
}

// DataflowEndpoint describes one end of a data flow (source or sink).
type DataflowEndpoint struct {
	Type     string   `yaml:"type,omitempty"`     // pre-classified: "credential", "sensitive", "zero", "network", "device", "cron"
	Paths    []string `yaml:"paths,omitempty"`    // glob patterns on file paths
	Commands []string `yaml:"commands,omitempty"` // command names
}

// SemanticMatch defines a rule that matches against the command's classified
// intent. Runs after the built-in semantic analyzer, matching against the
// accumulated ctx.Intents. This enables decision overrides based on intent.
type SemanticMatch struct {
	Intent    string   `yaml:"intent,omitempty"`     // exact intent category match
	IntentAny []string `yaml:"intent_any,omitempty"` // any of these intent categories
	RiskMin   string   `yaml:"risk_min,omitempty"`   // minimum risk level: "critical" > "high" > "medium" > "low" > "info"
	Negate    bool     `yaml:"negate,omitempty"`     // invert match
}

// StatefulMatch defines a rule that matches multi-step attack chains within
// a compound command. Each step in the chain matches a segment, connected
// by operators (&&, ||, ;, |).
type StatefulMatch struct {
	Chain  []ChainStep `yaml:"chain"`            // ordered sequence of steps
	Negate bool        `yaml:"negate,omitempty"` // invert match
}

// ChainStep is one step in a stateful chain pattern.
type ChainStep struct {
	ExecutableAny []string `yaml:"executable_any,omitempty"` // segment executable is one of these
	FlagsAny      []string `yaml:"flags_any,omitempty"`      // segment has at least one of these flags
	FlagsNone     []string `yaml:"flags_none,omitempty"`     // segment must NOT have any of these flags
	RunsStdin     bool     `yaml:"runs_stdin,omitempty"`     // the segment's program is its stdin, not a script file it names
	ArgsAny       []string `yaml:"args_any,omitempty"`       // any positional arg matches glob
	SubcommandAny []string `yaml:"subcommand_any,omitempty"` // the segment's subcommand (`push` in `git push`) is one of these
	// RedirectOpsAny: the segment carries a redirect whose operator is one
	// of these, spelled as the parser spells it ("<<<" is a here-string).
	// Unknown spellings fail policy load (#5210).
	RedirectOpsAny []string `yaml:"redirect_ops_any,omitempty"`
	// StdoutToFile: the segment's standard output is redirected to a file.
	// That file is what a LATER step's args_written_file or
	// executable_written_file compares against (#5210).
	StdoutToFile bool `yaml:"stdout_to_file,omitempty"`
	// ArgsWrittenFile: an operand of the segment names a file that an
	// earlier segment matching the nearest earlier stdout_to_file step
	// wrote. Needs such a step, or policy load fails (#5210).
	ArgsWrittenFile bool `yaml:"args_written_file,omitempty"`
	// ExecutableWrittenFile: the segment's command word names such a file
	// by a path (`./x.sh`, `/tmp/x.sh`; a bare word is a PATH lookup, not
	// the file). Needs such a step, or policy load fails (#5210).
	ExecutableWrittenFile bool   `yaml:"executable_written_file,omitempty"`
	Operator              string `yaml:"operator,omitempty"` // operator connecting to next step: "&&", "||", ";", "|"
}

// StringOrList allows YAML fields to accept either a single string or a list.
// "rm" → ["rm"], ["rm", "unlink"] → ["rm", "unlink"]
type StringOrList []string

func (s *StringOrList) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var single string
	if err := unmarshal(&single); err == nil {
		*s = []string{single}
		return nil
	}
	var list []string
	if err := unmarshal(&list); err != nil {
		return err
	}
	*s = list
	return nil
}

// DataLabel defines a customer-configured sensitive data pattern.
// Used by both the shell analyzer pipeline and MCP content scanning.
type DataLabel struct {
	ID         string             `yaml:"id"`
	Name       string             `yaml:"name"`
	Decision   Decision           `yaml:"decision"`
	Confidence float64            `yaml:"confidence,omitempty"`
	Reason     string             `yaml:"reason"`
	Patterns   []DataLabelPattern `yaml:"patterns"`
	ScanScope  *DataLabelScope    `yaml:"scan_scope,omitempty"`
}

// DataLabelPattern defines a single detection method within a data label.
type DataLabelPattern struct {
	Regex         string   `yaml:"regex,omitempty"`
	Keywords      []string `yaml:"keywords,omitempty"`
	CaseSensitive bool     `yaml:"case_sensitive,omitempty"`
	Context       string   `yaml:"context,omitempty"`
	Validator     string   `yaml:"validator,omitempty"`
}

// DataLabelScope controls which tool calls are scanned by a data label.
//
// Shell is a tri-state (pointer) for opting shell commands in/out of scoped
// labels (BUG-DL-004). When nil, a label with any Tools or Directions filter
// set is treated as MCP-scoped and does NOT match shell commands. Set
// shell: true to explicitly include shell commands alongside MCP tool calls,
// or shell: false to exclude shell regardless of other filters.
type DataLabelScope struct {
	Tools        []string `yaml:"tools,omitempty"`
	Directions   []string `yaml:"directions,omitempty"`
	MaxScanBytes int      `yaml:"max_scan_bytes,omitempty"`
	Shell        *bool    `yaml:"shell,omitempty"`
}

type EvalResult struct {
	Decision       Decision `json:"decision"`
	TriggeredRules []string `json:"rules,omitempty"`
	Reasons        []string `json:"reasons,omitempty"`
	// TaxonomyRefs holds the taxonomy node ids of the rules behind this
	// decision (deduped, empties dropped). Built-in intercepts that have no
	// taxonomy entry (the unicode-* ids in unicodeWithoutNode, protected-path
	// on a pattern with no node, enterprise-self-protect) contribute nothing
	// rather than a placeholder — an unresolvable ref is worse than an absent
	// one for attestation. Issue #3111. The reviewed exceptions are
	// protectedPathTaxonomy (#4336) and unicodeTaxonomy (#4560).
	TaxonomyRefs []string `json:"taxonomy,omitempty"`
	Explanation  string   `json:"explanation,omitempty"`
	// Notes records where the pipeline excused a match or knowingly gave
	// up (#3995) — see analyzer.Note. Carried to the audit event verbatim.
	// Never a decision input.
	Notes []analyzer.Note `json:"notes,omitempty"`
	// OriginalDecision is set only when audit-only mode (issue #1952)
	// downgrades a BLOCK or REQUIRE_APPROVAL to AUDIT. It carries the
	// pre-downgrade decision out to the audit-log emitter so the SaaS can
	// show "would have blocked." Empty in enforce mode and in audit-only
	// mode when no downgrade happened (ALLOW/AUDIT pass through untouched).
	OriginalDecision Decision `json:"original_decision,omitempty"`
	// kept is why audit-only mode did not lower this BLOCK, for the reading
	// layers' tie rule (keptFor, #5089). Unexported: it is never serialized,
	// never reaches the audit event and never decides anything.
	kept keptFor
	// recovered counts the rules at the end of TriggeredRules that a plain
	// AUDIT tie added from a text the dry run recovered (withRecoveredRules,
	// ADR-034) or from a reading it dropped (withTiedNames, ADR-043);
	// RulesBeforeRecovered reads it. Unexported: never serialized, never in
	// the record, and it decides nothing.
	recovered int
	// unreadEnv says floorUnreadEnv made this result: the default decision in
	// the place of an ALLOW (#5587). The dry run reads it, because it drops a
	// recovered text's result when no rule decided it. Unexported: never
	// serialized, never in the record.
	unreadEnv bool
	// tied are the rules a plain AUDIT tie between two readings adds to this
	// record (withTiedRules, ADR-043). They wait beside it until the outermost
	// layer appends them (withTiedNames), so no layer sees them. Unexported:
	// never serialized.
	tied tiedRules
	// unearned says this result reads the command as something it is not: a
	// quoted word as a flag (`git commit -m "--no-verify"`), the text of a
	// comment line as code, a builtin in capitals (`SET`) or a
	// file behind a path (`/opt/x/bin/set`) as the builtin. It may still raise a
	// decision, but a tie takes no name from it (withTiedRules). Set by the layer that made the reading, and kept by the
	// combine steps when they keep this result, so no layer further out takes
	// the name either. The dry run's own names (withRecoveredRules) do not
	// ask it: a recovered text is a command of its own, with the record it gets
	// when typed. Unexported: never serialized.
	unearned bool
	// deciders are the ids of the findings that decided this result's BLOCK
	// (#5302), set at every place a BLOCK is decided or raised
	// (blockDecidedBy): the combiner's and the regex fallback's winning rules,
	// the protected-path checks, the carrier-body raise, the Unicode fold and
	// the PowerShell lane. A record can carry rules that only recorded under a
	// BLOCK (the substitution post-pass raises onto an AUDIT record), so the
	// policy's enforce_rules read these, never TriggeredRules. nil on any
	// other result; a BLOCK that reaches the mode with nil deciders is not
	// kept (TestEveryBlockRecordsItsDeciders_5302 fails on such a path).
	// Unexported: never serialized, never in the record.
	deciders []string
	// nodes are the taxonomy nodes of the deciders, each as the finding that
	// decided carried it (#5304), noted beside deciders where a BLOCK is
	// decided or raised (noteNodes). leadWithDeciders reads them to put the
	// deciders' nodes first in TaxonomyRefs, and keptOnTie to carry a listed
	// rule's node over from the reading that decided it. A decider with no
	// node has no entry. Unexported: never serialized, never in the record.
	nodes []ruleNode
	// beneath are the rules that decided BLOCK in the rest of the evaluation
	// of a command the protected-path check decided before the pipeline
	// (#5329), set in audit-only mode where that evaluation already runs.
	// EvaluateWithParsedCwd appends them to the record after every reading
	// layer has picked its result (withRulesBeneath); no layer reads them.
	// Unexported: never serialized.
	beneath rulesBeneath
	// readingsCut says a reading layer below did not evaluate a rewrite
	// because its path had used its budget (maxRewritesPerPath), so
	// evaluateReadings runs the all-rewrites pass. stricterResult and
	// caseFoldResult carry it up from either side. Unexported: never
	// serialized, and evaluateReadings clears it.
	readingsCut bool
}

// blockDecidedBy records ids as the findings that decided r's BLOCK, after
// any recorded before (a raise onto a record that is a BLOCK already adds its
// own), or as the only ones (a raise onto a lower record: the rules on it
// only recorded). Call it where r.Decision becomes or stays BLOCK.
func blockDecidedBy(r *EvalResult, wasBlock bool, ids ...string) {
	if wasBlock {
		r.deciders = append(append([]string{}, r.deciders...), ids...)
		return
	}
	r.deciders = append([]string{}, ids...)
}

// ruleNode is one entry of EvalResult.nodes: a rule and its taxonomy node.
type ruleNode struct{ rule, node string }

// noteNode records node as the taxonomy node of rule, a finding that decided
// r's BLOCK (#5304). An empty node, and a rule whose node is noted already,
// add nothing: the first finding to name a rule gives its node, as the
// combiner's first-seen order does. The slice is copied, never appended in
// place: r may share it with another reading's result.
func noteNode(r *EvalResult, rule, node string) {
	if rule == "" || node == "" || r.nodeOf(rule) != "" {
		return
	}
	r.nodes = append(append([]ruleNode{}, r.nodes...), ruleNode{rule, node})
}

// nodeOf returns the taxonomy node noted for rule (noteNode), or "".
func (r EvalResult) nodeOf(rule string) string {
	for _, n := range r.nodes {
		if n.rule == rule {
			return n.node
		}
	}
	return ""
}
