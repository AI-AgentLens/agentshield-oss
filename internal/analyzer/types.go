package analyzer

import (
	"github.com/AI-AgentLens/agentshield/internal/execenv"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// Analyzer is the interface every analysis layer implements.
// Each analyzer receives the full AnalysisContext (original input + accumulated
// enrichments from prior layers) and returns zero or more Findings.
type Analyzer interface {
	// Name returns the analyzer's identifier (e.g., "regex", "structural", "semantic").
	Name() string

	// Analyze inspects the command and returns findings.
	// Analyzers may also enrich ctx (e.g., structural sets ctx.Parsed).
	Analyze(ctx *AnalysisContext) []Finding
}

// AnalysisContext carries the original input and accumulated enrichments
// through all analyzer layers. Every analyzer reads from and writes to this.
type AnalysisContext struct {
	RawCommand string
	Args       []string
	Cwd        string
	// Home is the home directory a leading `~` or $HOME names, for the
	// capture_under_cwd gate (#4850). Empty leaves those words unresolved,
	// which keeps a gated rule's match.
	Home string
	// Recovered is true for a text recovered from inside another command (a
	// dry-run reading), read without what that command wrote or redirected
	// (shellparse.ParsedCommand.Recovered). It can only keep a finding.
	Recovered bool
	Paths     []string // filesystem paths extracted by normalizer
	Domains   []string // domains extracted by normalizer

	// ExecContext describes the runtime environment this command is being
	// evaluated in — currently whether the process lives inside a CI/CD
	// runner (issue #3291). Set by the engine from execenv.Detect at
	// evaluation time. Zero-value (CI:false) when the engine has no exec
	// context configured — the historical trusted-developer baseline — so any
	// analyzer reading it must be safe with that default. Rules opt into
	// gating on this via `match.context.ci` (see analyzer.RegexRule.RequireCI).
	ExecContext execenv.Context

	// Enrichments added by analyzers (downstream layers can read these)
	Parsed *ParsedCommand // set by structural analyzer (or reused from normalizer)
	// Intents is the semantic analyzer's behavioral classification (what the
	// command DOES: file-delete, network-exfil, code-execute, …). Unrelated to
	// CommandFacts below, which records structural facts about the command
	// text itself.
	Intents      []CommandIntent // set by semantic analyzer
	DataFlows    []DataFlow      // set by dataflow analyzer (Phase 3)
	SessionState *SessionState   // set by stateful analyzer (Phase 4)

	// MaterializedPaths are paths reconstructed from variable substitution
	// (Layer 2.5 — Substitution analyzer). Populated when a command like
	//   P1=~/.ssh; P2=id_rsa; cat $P1/$P2
	// is statically resolvable to a concrete path. The engine re-runs
	// protected-path matching against these post-pipeline so split-concat
	// bypasses are caught by the same policy that catches the literal form.
	// Empty when no substitution-derived paths are recoverable.
	MaterializedPaths []string

	// Notes records where the pipeline knowingly gave up or excused a match
	// (#3995). An attestation record, never a decision input: nothing reads
	// Notes to decide, and a note's absence is not evidence of anything.
	// Appended through AddNote so duplicates from repeated probes collapse.
	Notes []Note

	// Assignments are the constant `NAME=value` bindings the Substitution
	// analyzer resolved, in name order. Deliberately SEPARATE from
	// MaterializedPaths: an assignment reads nothing, so a protected path
	// appearing here must never produce a BLOCK (`P=~/.kube/config` alone
	// has always been allowed and stays allowed). The engine consults this
	// set only to ATTRIBUTE an assignment into a designated consumer's
	// environment credential slot — `export KUBECONFIG=~/.kube/config` is
	// kubectl's credential slot by environment rather than by flag, so it is
	// recorded as protected-path-consumer AUDIT instead of going unnamed
	// (#3630). Covers `export VAR=`, the `VAR=… cmd` prefix form, and a bare
	// `VAR=…` statement. Empty when nothing statically resolved.
	Assignments []Assignment

	// CommandFacts are structural facts about the command TEXT (is it a bash
	// comment, doc-text vehicle like `git -m`/`gh --body`, heredoc body,
	// agentshield self-management). Populated by IntentClassifier — the
	// first analyzer in the pipeline. Rules opt out via
	// command_intent_exclude in YAML rather than OR-ing alternations into
	// shared regex macros. Zero-value when the classifier hasn't run
	// (e.g., regex-fallback path), so any analyzer reading these must be
	// safe with a default of "no labels set". Not to be confused with
	// Intents above (the semantic analyzer's behavioral classification).
	CommandFacts CommandFacts

	// RawStatements are the literal source text of each top-level shell
	// statement in RawCommand (split on &&/||/;/|/bare-newline, heredoc
	// bodies preserved) — see shellparse.SplitTopLevelStatements. Populated
	// by IntentClassifier alongside CommandFacts. Consumed by
	// IntentExcludedForStatements to scope command_intent_exclude per
	// statement instead of over the whole command, so a chained dangerous
	// statement can't be excused by an adjacent doc-text-shaped one.
	RawStatements []string

	// RawStatementsParsed reports whether RawCommand's top-level split
	// (shellparse.SplitTopLevelStatementsChecked) reflects a genuine shell
	// parse, as opposed to the single-element fallback used when RawCommand
	// fails to parse as shell syntax. false is indistinguishable from a real
	// single-statement command by RawStatements' shape alone — both are a
	// one-element slice holding the whole text — so IntentExcludedForStatements
	// needs this separately to fail closed on a parse-failure fallback
	// instead of trusting whole-blob classification (#3467).
	RawStatementsParsed bool

	// ResolveProgramPaths turns on #3991's reading of path-spelled command
	// words as the programs they run (`/usr/bin/rm` as `rm`): restrictView,
	// the regex layer's restrict candidates, and guardian's archive check.
	// Off, every analyzer behaves byte-for-byte as it did before #3991.
	//
	// It is set per evaluation by policy.Engine, never globally: the engine
	// evaluates a path-spelled command both ways and keeps the ON result only
	// when it is strictly more restrictive (policy.stricterResult). That max()
	// is the safety guarantee. The restrict-only discipline below is
	// precision — it keeps ON from inventing ALLOWs — not safety.
	ResolveProgramPaths bool

	// programView memoizes shellparse.ProgramView(Parsed) — see
	// restrictView. Unexported: it is a restrict-only rendering and must
	// not become something any analyzer reads by default.
	programView     *ParsedCommand
	programViewDone bool
	// pathBuiltin is ReadsPathAsBuiltin's answer.
	pathBuiltin bool
}

// ReadsPathAsBuiltin reports whether this evaluation read a path that ends in a
// shell builtin's name (`/opt/x/bin/set`) as that builtin, in any text or tree it
// matched rules against. The steps that put the name there set it, resolvePrograms
// and restrictView, so it holds for every carrier they see through. Ask it after
// the pipeline ran.
func (ctx *AnalysisContext) ReadsPathAsBuiltin() bool { return ctx.pathBuiltin }

// resolvePrograms is shellparse.BasenameCommandWord for this evaluation. Every
// program-name rendering of a text goes through it.
func (ctx *AnalysisContext) resolvePrograms(text string) string {
	named, builtin := shellparse.BasenameCommandWordBuiltin(text)
	ctx.pathBuiltin = ctx.pathBuiltin || builtin
	return named
}

// restrictView returns the program-name view of ctx.Parsed (#3991): every
// segment's Executable replaced by the program it runs when it was spelled as
// an absolute or home-anchored path, or nil when no segment was.
//
// RESTRICT-ONLY. Evaluate a rule or check against it only when a match there
// makes the decision stricter — a BLOCK/AUDIT/REQUIRE_APPROVAL rule that is not
// negated, a hard-coded detection — and only as a union with the match against
// ctx.Parsed itself, so the result can gain findings and never lose one. Never
// an ALLOW rule, an exemption, an intent label that an ALLOW rule could read,
// or a file-identity comparison: a binary planted at /tmp/x/rm is not rm.
//
// When the raw command itself spells a command word as a path, the view is
// built from a re-parse of the command with those words resolved, so that the
// parser's own name-keyed decomposition applies too: `/usr/bin/bash -c '…'`
// and `/usr/bin/su -c '…'` are only split into their inner commands when the
// carrier is recognised, and the inner `rm --recursive --force /` is caught
// only there. Remaining path-spelled words (inside a carrier body, say) are
// then resolved segment by segment.
func (ctx *AnalysisContext) restrictView() *ParsedCommand {
	if !ctx.ResolveProgramPaths {
		return nil
	}
	if !ctx.programViewDone {
		ctx.programViewDone = true
		base := ctx.Parsed
		resolved := false
		if rewritten := ctx.resolvePrograms(ctx.RawCommand); rewritten != "" {
			if rp := shellparse.Parse(rewritten, restrictViewParseDepth); rp != nil {
				base, resolved = rp, true
			}
		}
		pv := shellparse.ProgramView(base)
		ctx.pathBuiltin = ctx.pathBuiltin || shellparse.ParsedPathNamesShellBuiltin(base)
		if pv == nil && resolved {
			pv = base
		}
		if ctx.Recovered {
			pv = pv.Recovered()
		}
		ctx.programView = pv
	}
	return ctx.programView
}

// restrictViewParseDepth is the indirect-execution depth of restrictView's
// re-parse: config.AnalyzerConfig's default. A deployment configured deeper
// gets a shallower restrict view than its main parse — less coverage for the
// path-spelled case, never a relaxation.
const restrictViewParseDepth = 2

// restrictingDecision reports whether a finding at decision d makes the
// verdict stricter than doing nothing, i.e. whether a rule at d may be
// matched against restrictView. ALLOW, and anything unrecognised, may not.
func restrictingDecision(d string) bool {
	switch d {
	case "BLOCK", "AUDIT", "REQUIRE_APPROVAL":
		return true
	}
	return false
}

// Assignment is one constant `NAME=value` binding resolved by the
// Substitution analyzer. Value is the materialized right-hand side with
// $HOME already folded to `~` (same folding the path check applies), so a
// consumer of this type compares it exactly as it would an argv word.
type Assignment struct {
	Name  string
	Value string
}

// Finding is a single result from an analyzer.
type Finding struct {
	AnalyzerName string   // "regex", "structural", "semantic", etc.
	RuleID       string   // rule that produced this finding
	Decision     string   // "BLOCK", "AUDIT", "ALLOW"
	Confidence   float64  // 0.0–1.0, used by combiner for prioritization
	Reason       string   // human-readable explanation
	TaxonomyRef  string   // link to taxonomy entry
	Tags         []string // e.g., ["exfiltration", "credential-access"]

	// waits marks an action rule's finding that rests on a program name a
	// further reading of the command resolves (action_program.go).
	waits bool
}

// ---------------------------------------------------------------------------
// Type aliases — canonical types live in shellparse, re-exported here for
// backward compatibility so all existing analyzer code compiles unchanged.
// ---------------------------------------------------------------------------

type ParsedCommand = shellparse.ParsedCommand
type CommandSegment = shellparse.CommandSegment
type Redirect = shellparse.Redirect

// ---------------------------------------------------------------------------
// CommandIntent — produced by the semantic analyzer
// ---------------------------------------------------------------------------

// CommandIntent classifies a command's purpose using a security-relevant taxonomy.
type CommandIntent struct {
	Category   string  // e.g., "file-delete", "network-exfil", "code-execute"
	Risk       string  // "critical", "high", "medium", "low", "info"
	Confidence float64 // 0.0–1.0
	Segment    int     // which pipeline segment this applies to (-1 = whole command)
	Detail     string  // human-readable explanation
}

// ---------------------------------------------------------------------------
// DataFlow — produced by the dataflow analyzer (Phase 3 placeholder)
// ---------------------------------------------------------------------------

// DataFlow tracks data movement from source to sink through a command.
type DataFlow struct {
	Source    string // e.g., "/dev/zero", "~/.ssh/id_rsa", "env"
	Sink      string // e.g., "/dev/sda", "curl", "network"
	Transform string // e.g., "base64", "gzip", "pipe"
	Risk      string // "critical", "high", "medium", "low"
}

// ---------------------------------------------------------------------------
// SessionState — produced by the stateful analyzer (Phase 4 placeholder)
// ---------------------------------------------------------------------------

// SessionState tracks state across multiple commands in a session.
type SessionState struct {
	CommandCount  int
	RiskScore     float64
	AccessedPaths []string
}

// Note kinds (#3995). A bare default decision used to be indistinguishable
// from an evaluated one: when a rule's pattern fired but its labels excused
// it, when the shell parser gave up and the text was matched as one blob,
// when the scope walker dropped a binding past its cap, or when text fed to
// an executor could not be resolved, the event carried nothing. Every one of
// those is a place the pipeline knows it is being lossy; a Note says so on
// the audit event so a receipt can tell "nothing matched" from "something
// matched and was excused" and from "we could not fully evaluate this".
//
// The decision never changes on account of a note (the 2026-09-06 rule:
// only deny what you can justify). Kinds:
const (
	// NoteExcused: a restricting rule's pattern fires on this command and
	// the rule's own exclusion removed it — intent labels (regex and
	// semantic stages) or a position (regex stage). Rule names the rule;
	// Detail names the exclusion. command_regex_exclude is NOT noted: it is
	// part of the pattern itself (a match predicate, not an excusal).
	NoteExcused = "excused"
	// NoteDowngraded: a BLOCK/REQUIRE_APPROVAL match was downgraded to AUDIT
	// by command_intent_downgrade (#2843). The AUDIT already names the rule;
	// the note makes the downgrade machine-readable.
	NoteDowngraded = "downgraded"
	// NoteParseFallback: the shell parser failed, so per-statement
	// attribution ran on the whole text as one statement (#3467).
	NoteParseFallback = "parse_fallback"
	// NoteScopeAlternatesCapped: the scope walker dropped a conditional
	// binding past maxScopeAlternates (#3769 shape 5), so a protected read
	// behind it may have reached the default decision unattributed.
	NoteScopeAlternatesCapped = "scope_alternates_capped"
	// NoteExecutedTextUnresolved: text handed to an executor carried an
	// unexpanded `$` or backquote and was not retried (#3938). Detail is
	// the count of such texts.
	NoteExecutedTextUnresolved = "executed_text_unresolved"
	// NotePolicyDegraded: a policy layer could not be loaded and evaluation
	// ran without it (#4077: an unreadable disk packs directory, so premium
	// and custom rules were absent; #4809: one pack file or folder; #5654: a
	// tool call's rules). Written by the caller that loads the policy, not by
	// an analyzer stage. Detail names the missing layer and
	// what the decision was actually evaluated against, so the SaaS never
	// attests a degraded evaluation as full enforcement.
	//
	// The engine writes it too, when an analyzer panicked and the others BLOCKed
	// (policy.settleCrash, #4334). Detail then names the analyzer, never the panic's text,
	// which can quote the command.
	NotePolicyDegraded = "policy_degraded"
	// NotePayloadCwdUnusable: the harness payload named a working directory
	// that could not be evaluated against (relative, missing, or not a
	// directory), so the command was evaluated against the hook process's own
	// directory instead (#4452). Written by the hook, not a stage. Detail
	// names the payload value and why it was refused, so a receipt never
	// presents a fallback directory as the one the agent's shell was in.
	NotePayloadCwdUnusable = "payload_cwd_unusable"
	// NoteRoutingGap: a tool call whose input carries command text, from a
	// harness and tool no routing row names (internal/route, ADR-001 D5), was
	// evaluated as a tool call by MCP policy, as every unnamed tool was before
	// ADR-001, and no shell lane read its text. Claude Code's PowerShell tool
	// is the case that went unnoticed. Written by the hook, not a stage, on
	// the MCP event. Detail names the tool and the harness. The decision is
	// MCP policy's, unchanged.
	//
	// The PowerShell lane writes the same kind for an interpreter its text
	// starts with that no lane reads (route.NestedLane: cmd, wsl), on its own
	// shell-shaped event, naming the interpreter. There the text went unread
	// by any lane, so the lane's decision is at least AUDIT (ADR-001 D4, D5).
	NoteRoutingGap = "routing_gap"
	// NoteLaneReadings: the call's routing row names more than one lane
	// (internal/route, ADR-001 D4), every lane read it, and the stricter
	// verdict was kept, the earlier lane winning ties, except that a
	// rule-less AUDIT gives way to a tied AUDIT that names a rule (#4779).
	// Written by the hook,
	// not a stage, on the one event the call records: the kept lane's own.
	// Detail names the tool, then every lane's decision and first rule in row
	// order and the lane kept, e.g. "tool=Monitor; structured=AUDIT;
	// posix=BLOCK(ts-block-rm-root); kept=posix" (route.ReadingsDetail): a
	// receipt kept from the POSIX lane is shell-shaped, and the tool is the
	// only thing on it that says it was not a Bash call. The decision is the
	// kept lane's own, raised only by the AUDIT floor; under audit-only's
	// keep-BLOCK rule the kept lane is the one whose BLOCK survived.
	NoteLaneReadings = "lane_readings"

	// NoteDialect: the decision was made on what a dialect lane read
	// (ADR-001, D3), not on the shell pipeline. Written by
	// policy.Engine.EvaluateFacts on every result it returns. Detail names the
	// lane (facts.Facts.Dialect, `powershell`), so a receipt whose command is
	// PowerShell text says how it was read without a schema change (ADR-001,
	// decision 2). Never a decision input.
	NoteDialect = "dialect"

	// NoteNestedDepthExceeded: a dialect lane found an interpreter started
	// with text of its own (`powershell -EncodedCommand …`, `bash -c …`)
	// deeper than the nesting the hook reads (ADR-001 D6: the text of the
	// call and analyzer.max_parse_depth levels of nesting under it, default
	// 2). That text was not read, so the lane's decision is at least AUDIT.
	// Written by the hook, not a stage. Detail names the interpreter and the
	// depth.
	NoteNestedDepthExceeded = "nested_depth_exceeded"

	// NotePathMention: a dialect lane's text names a protected path only
	// inside a longer value or where its raw-text scan alone found it (a
	// commit message, a printed label, a comment: facts.Facts.Mentions), not
	// as a value it hands to anything. Written by policy.Engine.EvaluateFacts,
	// which floors the decision at AUDIT and never BLOCKs on a mention (Gary's
	// rule: only BLOCK what you can justify). Detail names the protected
	// pattern.
	NotePathMention = "path_mention"

	// NoteAnalysisBudgetExceeded: the hook ran out of its decision budget
	// (#4772) before the evaluation had a verdict, so the call was decided
	// the way every evaluation failure is (failSafeDecision): BLOCK
	// (enterprise-fail-closed) under managed fail_closed, AUDIT
	// (agentshield-eval-error) otherwise. The budget sits just under the
	// harness's own hook timeout, past which the harness runs the call
	// unevaluated and unrecorded. Written by the hook, not a stage, on the one
	// event the call records. Detail names the budget, the harness, its
	// timeout and the tool. Nothing was matched: the decision is the
	// fail-safe's, not a rule's.
	NoteAnalysisBudgetExceeded = "analysis_budget_exceeded"

	// NoteLateAnswer: an evaluation's own record started within the hook's
	// exit guard of the harness's hook timeout (#4818), so the answer may
	// have reached the harness after it had stopped waiting and run the
	// call. The watchdog's late answer says the same on its
	// analysis_budget_exceeded note (#4785). Written by the hook, not a
	// stage. Detail: answered_after_harness_timeout=possible|true,
	// recorded_at, the harness, its timeout and the exit guard. The decision
	// is the evaluation's, unchanged.
	NoteLateAnswer = "late_answer"

	// NoteChainTooLong: the command, or a text derived from it that a reading
	// was about to parse (a nested shell's text after variable substitution),
	// had more `|`, `|&`, `||` and `&&` operators than
	// shellparse.MaxChainOperators (#4778). The parser's tree for such a chain
	// overflows the Go stack when walked, which kills the process, so the text
	// was not parsed and the call was decided the way every evaluation failure
	// is: on the hook failSafeDecision's (BLOCK enterprise-fail-closed under
	// managed fail_closed, AUDIT agentshield-eval-error otherwise), on
	// shield-server AUDIT. Written by the surface, not a stage. Detail names
	// the bound and whether the text was derived. Nothing was matched: the
	// decision is the fail-safe's, not a rule's.
	NoteChainTooLong = "chain_too_long"

	// NoteDryRun: a rule on this record was read in a text a dry run of the
	// command proved would reach a program that runs it (#3798,
	// policy.Engine.EvaluateDryRun): a shell's stdin or -c argument, eval's
	// arguments, `source /dev/stdin`, or a command whose name was computed at
	// run time. Written by the engine in two cases. The recovered text raised
	// the decision: the decision is then that text's own, strictly above the
	// as-written one, and Rule names the record's first rule. Or both decided
	// AUDIT and the text's rules were added to the as-written record (ADR-034):
	// the decision is unchanged, and Rule names the first rule added. Detail says
	// how the text reached its program ("stdin reached a shell named by
	// $SHELL"), from a fixed vocabulary and at most a variable's name: never
	// the text itself, which can carry secrets.
	NoteDryRun = "dry_run"

	// NoteEnvUnread: a rule allowed the command, and the command runs a
	// program through env in a spelling the engine has no reading of (#5587,
	// ADR-048), so the ALLOW did not stand and the policy's default decision
	// did. Written by the engine (policy.Engine.floorUnreadEnv), only where it
	// did that: the record then names no rule, and this says why. Rule is
	// empty. Detail is one of shellparse's EnvUnread constants, never a word
	// of the command.
	NoteEnvUnread = "env_unread"
)

// Note is one attestation record on an evaluation. See the kinds above.
type Note struct {
	Kind   string `json:"kind"`
	Rule   string `json:"rule,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// AppendNote adds n to notes unless an identical note is already there.
func AppendNote(notes []Note, n Note) []Note {
	for _, have := range notes {
		if have == n {
			return notes
		}
	}
	return append(notes, n)
}

// AddNote records a note on the context (nil-safe, deduplicated).
func (ctx *AnalysisContext) AddNote(kind, rule, detail string) {
	if ctx == nil {
		return
	}
	ctx.Notes = AppendNote(ctx.Notes, Note{Kind: kind, Rule: rule, Detail: detail})
}

// MatchedIntentLabels returns the labels in want that hold on the command or
// on any of its attribution statements — the ones that could have excused a
// match — in want's order. A note's Detail names these rather than the
// rule's whole configured list, so an auditor can tell "was a comment" from
// "was self-management" (Opus review of #4005). Falls back to want when
// nothing holds on that view (an excusal decided on a carrier-resolved or
// heredoc-recovered statement), so the note is never empty.
func MatchedIntentLabels(classifier *IntentClassifier, command string, statements []string, want []string) []string {
	if classifier == nil || len(want) == 0 {
		return want
	}
	facts := []CommandFacts{classifier.Classify(command)}
	for _, s := range statements {
		if s != command {
			facts = append(facts, classifier.Classify(s))
		}
	}
	var out []string
	for _, label := range want {
		for _, f := range facts {
			if f.HasAny([]string{label}) {
				out = append(out, label)
				break
			}
		}
	}
	if len(out) == 0 {
		return want
	}
	return out
}

// MatchedPositions returns the positions in want that on their own exclude
// the match, in want's order; falls back to want if none does alone.
func MatchedPositions(command string, want []string, foldCtx *StatementFoldContext, matches func(string) bool) []string {
	var out []string
	for _, p := range want {
		if PositionExcluded(command, []string{p}, foldCtx, matches) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return want
	}
	return out
}
