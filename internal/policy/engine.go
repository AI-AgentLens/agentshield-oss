package policy

import (
	"fmt"
	"os"
	slashpath "path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/execenv"
	"github.com/AI-AgentLens/agentshield/internal/pathnorm"
	"github.com/AI-AgentLens/agentshield/internal/regexlit"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
	unicheck "github.com/AI-AgentLens/agentshield/internal/unicode"
)

type Engine struct {
	policy   *Policy
	homeDir  string
	registry *analyzer.Registry // optional: when set, uses full analyzer pipeline
	// regexCache holds required-literal-prefiltered matchers (internal/regexlit),
	// not bare regexps — the fallback path scans the whole rule corpus per
	// command just as the analyzer pipeline does.
	regexCache       map[string]*regexlit.Matcher
	intentClassifier *analyzer.IntentClassifier // honored by matchRule's regex-fallback path
	// trustedSource is the trusted-download lowering (#4317) for the
	// regex-only fallback path; the pipeline path carries its own on the
	// registry (BuildAnalyzerPipeline).
	trustedSource *analyzer.TrustedSource
	// mode controls whether interrupting decisions (BLOCK / REQUIRE_APPROVAL)
	// actually fire or get downgraded to AUDIT. Empty or "enforce" preserves
	// the historical behavior. "audit-only" downgrades — see issue #1952.
	// Set via SetMode; never read directly outside applyModeDowngrade.
	mode string
	// execContext is the runtime execution environment (CI/CD-ness) used to
	// gate context-scoped rules (issue #3291). Zero-value (CI:false) is the
	// trusted-developer baseline, under which no CI-only rule fires. Set via
	// SetExecContext by the hook/check CLI from execenv.Detect; left zero by
	// the accuracy suite so its verdicts are deterministic regardless of
	// whether the tests themselves happen to run inside CI.
	execContext execenv.Context
	// selfProtectionKeep is the audit-only keep rule: in audit-only mode a
	// BLOCK it accepts (the command as evaluated, the rules that decided the
	// BLOCK, and the resolved paths a protected-path BLOCK matched) is kept,
	// not downgraded. nil keeps none. Set via SetSelfProtectionKeep.
	selfProtectionKeep SelfProtectionKeep
	// psRules are the rules with a powershell match (ADR-001 step 5), which
	// only EvaluateFacts reads. Compiled once, here, by NewEngine.
	psRules []factsRule
	// dryRunOff turns the dry-run reading off (#3798, EvaluateDryRun). The
	// zero value is on: SetDryRun(false) is the kill switch.
	dryRunOff bool
	// readingsUsed is how many reading layers have rewritten the text on
	// the path that reached this engine copy, and readingsAllOn marks the
	// one pass that applies every rewrite (ADR-005, #5396). Both live on a
	// per-branch copy of the engine (withReading, evaluateReadings), never
	// on the shared engine, so nothing outlives an evaluation.
	readingsUsed  int
	readingsAllOn bool
	// recoveredText is set on the copy that judges a dry run's recovered texts
	// (dryRunReadings): analyzer.AnalysisContext.Recovered.
	recoveredText bool
	// crashDecides: see SetCrashDecides.
	crashDecides bool
	// crash collects the first analyzer panic of one call (settleCrash). It
	// is set on the call's own copy of the engine (EvaluateWithParsedCwd), and
	// every reading's copy shares it. nil outside such a call.
	crash *crashSeen
	// optionNames are the long option names the rules read, for the
	// long-option-prefix reading (#5275, long_option_names.go). Built by
	// NewEngine, filled on first use, shared by every copy of the engine.
	optionNames *ruleOptionNames
}

// SelfProtectionKeep is the audit-only keep rule's signature (#4337 review
// B1). command is the command as evaluated and rules the rules that decided
// the BLOCK. protectedHits is non-empty only when a protected_paths match
// decided it (protected-path, protected-path-via-substitution): the paths it
// matched, resolved against the working directory and with `~` expanded, so a
// relative spelling after `cd` reads as the file it names (#4424).
//
// It returns whether the BLOCK is kept and, for the record, why: "" when a
// self-protection rule among rules decided it (the record names that rule),
// else the reason the keep read, which the engine puts first on the record
// under SelfProtectRuleID (keptForSelfProtection, #5089).
type SelfProtectionKeep func(command string, rules, protectedHits []string) (keep bool, why string)

func NewEngine(p *Policy) (*Engine, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		homeDir = ""
	}
	e := &Engine{
		policy:           p,
		homeDir:          homeDir,
		regexCache:       make(map[string]*regexlit.Matcher),
		intentClassifier: analyzer.NewIntentClassifier(),
		trustedSource:    trustedSource(p),
		optionNames:      newRuleOptionNames(p.Rules),
	}
	// A powershell rule that cannot load fails the engine, as an unknown
	// intent label fails the pipeline: a silently dropped rule decides
	// nothing and says nothing.
	psRules, err := compilePowerShellRules(p)
	if err != nil {
		return nil, err
	}
	e.psRules = psRules
	// Pre-compile all rule regexes at initialization
	for _, rule := range p.Rules {
		for _, pat := range [...]string{rule.Match.CommandRegex, rule.Match.CommandRegexExclude} {
			if pat == "" {
				continue
			}
			if m, err := regexlit.Compile(pat); err == nil {
				e.regexCache[pat] = m
			}
		}
	}
	return e, nil
}

// SetRegistry attaches an analyzer pipeline to the engine.
// When set, Evaluate() uses the full pipeline (regex+structural+semantic+combiner)
// instead of the built-in regex-only matching.
func (e *Engine) SetRegistry(r *analyzer.Registry) {
	e.registry = r
}

// SetCrashDecides makes an analyzer's panic the end of the evaluation even
// when another analyzer BLOCKs (settleCrash). For managed fail_closed: the
// BLOCK may still have been lowered (audit-only mode), and a call that was not
// fully evaluated must not run there.
func (e *Engine) SetCrashDecides(on bool) { e.crashDecides = on }

// Analyzers returns the pipeline's analyzers, nil without one (for
// inspection and testing).
func (e *Engine) Analyzers() []analyzer.Analyzer {
	if e.registry == nil {
		return nil
	}
	return e.registry.Analyzers()
}

// SetMode configures the enforcement mode. Recognized values:
//   - ""          — same as "enforce" (default; no downgrade)
//   - "enforce"   — BLOCK / REQUIRE_APPROVAL fire as authored
//   - "audit-only" — BLOCK / REQUIRE_APPROVAL get downgraded to AUDIT, with the
//     pre-downgrade decision recorded on EvalResult.OriginalDecision
//
// Unrecognized values are treated as "enforce" — fail-safe. The caller (config
// layer) is expected to validate and warn; this is the last line of defense.
// Introduced for issue #1952 to let a pilot deployment observe telemetry
// without interrupting users.
func (e *Engine) SetMode(mode string) {
	e.mode = mode
}

// SetSelfProtectionKeep installs the audit-only keep rule (#4337 review B1)
// on the shell engine: in audit-only mode a BLOCK that keep accepts stays
// BLOCK, with no OriginalDecision. Every other BLOCK is downgraded as before,
// and enforce mode is unaffected. assembly.ShellEngine installs
// mcp.ShellSelfProtectionKeep, the rule the tool-call surfaces apply: a
// self-protection rule decided the BLOCK, or the command changes AgentShield's
// state or an agent's hook or MCP configuration file. nil keeps no BLOCK.
func (e *Engine) SetSelfProtectionKeep(keep SelfProtectionKeep) {
	e.selfProtectionKeep = keep
}

// keepsSelfProtectionBlock reports whether audit-only mode keeps this BLOCK of
// command, and the keep's reason for the record (SelfProtectionKeep).
// protectedOn is the path list a protected_paths match decided the BLOCK on
// (nil when none did); its hits are resolved only here, so enforce mode never
// computes them.
func (e *Engine) keepsSelfProtectionBlock(command string, r EvalResult, protectedOn []string, cwd string, foldCase bool) (bool, string) {
	if e.mode != "audit-only" || r.Decision != DecisionBlock || e.selfProtectionKeep == nil {
		return false, ""
	}
	return e.selfProtectionKeep(command, r.TriggeredRules, e.resolvedProtectedHits(protectedOn, cwd, foldCase))
}

// resolvedProtectedHits returns every path in paths that a protected_paths
// pattern matches, `~` expanded and a relative path joined onto cwd: the files
// a protected-path BLOCK is about, whatever their spelling. Every pattern, not
// only the first hit's: in `cd ~ && rm -rf .ssh .agentshield` the first
// pattern to match is the ssh one. A hit is resolved as normalize resolves an
// operand (pathnorm.Resolve, #5021 P-c): on Windows Git Bash's `/c/...` is
// drive C, and a rooted `/srv/x` is on the cwd's drive.
func (e *Engine) resolvedProtectedHits(paths []string, cwd string, foldCase bool) []string {
	if len(paths) == 0 {
		return nil
	}
	matchCwd := cwd
	if foldCase {
		matchCwd = pathnorm.FoldASCII(cwd)
	}
	var hits []string
	for _, p := range paths {
		for _, pattern := range e.policy.Defaults.ProtectedPaths {
			if e.protectedPathMatches(p, pattern, matchCwd, foldCase) {
				resolved := e.expandPath(p)
				if pathnorm.IsAbs(cwd) {
					resolved = pathnorm.Resolve(resolved, cwd, e.homeDir)
				} else {
					resolved = pathnorm.FromMSYSDrive(resolved)
				}
				hits = append(hits, resolved)
				break
			}
		}
	}
	return hits
}

// SetExecContext configures the runtime execution environment used to gate
// context-scoped rules (issue #3291). The hook and `agentshield check` call
// this with execenv.Detect(os.Getenv) so that CI-context rules tighten posture
// when — and only when — the process is running inside a CI/CD runner. Left
// unset (zero-value), the engine applies the trusted-developer baseline and no
// `match.context.ci: true` rule fires. Read at evaluation time by both the
// analyzer-pipeline path (via ctx.ExecContext) and the regex-fallback path, so
// it takes effect without rebuilding the engine.
func (e *Engine) SetExecContext(ec execenv.Context) {
	e.execContext = ec
}

// applyModeDowngrade collapses interrupting decisions to AUDIT when the
// engine is in audit-only mode. Returns the (possibly modified) result.
// Pure function over the result + mode — easy to unit-test, no engine state
// mutation. The original decision is captured on OriginalDecision so the
// audit emitter can reconstruct the "would have happened" event.
//
// Why audit-only matters for issue #1952: a 6-user rollout needs to ship rules
// in shadow mode for a week, watch the dashboard, then flip enforce on. If we
// downgraded silently (no OriginalDecision), the dashboard would just see a
// flood of AUDIT events and the team couldn't tell which would've actually
// interrupted users.
func applyModeDowngrade(result EvalResult, mode string) EvalResult {
	if mode != "audit-only" {
		return result
	}
	switch result.Decision {
	case DecisionBlock, DecisionRequireApproval:
		result.OriginalDecision = result.Decision
		result.Decision = DecisionAudit
	}
	// ALLOW, AUDIT, and any unknown decision (e.g. an internal ERROR) pass
	// through unchanged — we only downgrade what the spec names.
	return result
}

// Policy returns the engine's policy (for inspection/testing).
func (e *Engine) Policy() *Policy {
	return e.policy
}

// WithoutProtectedPath returns an engine that decides as e does, except that
// pattern is not among its protected_paths. It is a copy that shares e's
// compiled rules, analyzer pipeline and settings, with its own policy value
// whose protected_paths list lacks every entry equal to pattern, so it costs
// a copy of that list, not a second engine. e is unchanged. When the list
// has no such entry, e itself is returned.
func (e *Engine) WithoutProtectedPath(pattern string) *Engine {
	paths := e.policy.Defaults.ProtectedPaths
	if !slices.Contains(paths, pattern) {
		return e
	}
	pol := *e.policy
	pol.Defaults.ProtectedPaths = slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return p == pattern })
	c := *e
	c.policy = &pol
	return &c
}

// withoutTrustedSource is e with the trusted-download lowering (#4317) off on
// both evaluation paths: the registry's and the regex-only fallback's.
//
// The lowering reads the command as written and lowers only when that text
// is nothing but a plain download and its interpreter. An evaluation of text
// that is not the command as written (a text the dry run recovered) cannot
// make that claim for the command, so it is made with this engine.
func (e *Engine) withoutTrustedSource() *Engine {
	c := *e
	c.trustedSource = nil
	c.registry = e.registry.WithoutTrustedSource()
	return &c
}

// WithoutSelfMgmt is e with the is_self_mgmt label withheld on both
// evaluation paths, the registry's and the regex-only fallback's. It shares
// e's compiled rules; e is unchanged.
//
// The label says "this statement calls our own tool", and only the text the
// harness sent can show that. The PowerShell lane's bridge judges a text it
// rebuilt from argument lists, in which a script that first gave the name
// agentshield to something else reads as a plain call (#5640, ADR-063), so it
// reads that text with this engine. The label only excuses or lowers a rule,
// and no ALLOW rule carries it (TestSelfMgmtLabel_NoAllowRuleCarriesIt), so
// this engine never decides lower than e.
func (e *Engine) WithoutSelfMgmt() *Engine {
	c := *e
	c.intentClassifier = e.intentClassifier.WithoutSelfMgmt()
	c.registry = e.registry.WithoutSelfMgmt()
	return &c
}

func (e *Engine) Evaluate(command string, paths []string) EvalResult {
	return e.EvaluateWithParsed(command, paths, nil)
}

// EvaluateWithParsed is like Evaluate but accepts a pre-parsed command AST
// from the normalizer, avoiding redundant parsing in the structural analyzer.
func (e *Engine) EvaluateWithParsed(command string, paths []string, parsed *analyzer.ParsedCommand) EvalResult {
	return e.EvaluateWithParsedCwd(command, paths, parsed, "")
}

// EvaluateWithParsedCwd is EvaluateWithParsed plus the working directory, so
// analyzers that resolve relative filesystem paths (e.g. the artifact-hash
// verifier) can locate the on-disk file. Callers without a cwd (scan/check)
// use EvaluateWithParsed, which passes "" — those analyzers then no-op.
//
// It is the single evaluation entry point: the hook (cli/hook.go), `check`,
// `scan` and shield-server all arrive here, which is why #3991's safety
// guarantee lives here — see EvaluateProgramPaths — and #4194's too, see
// EvaluateCaseFold, #4289's, see EvaluateQuotedFlags, #4873's, see
// EvaluateQuotedCommandWords, #5433's, see EvaluateGroupWordList, #5584's,
// see EvaluateEnvAssignment, #4387's,
// see EvaluatePrivateAlias, #4540's, see
// EvaluateANSICNUL, #4610's, see EvaluateStderrRedirect, #4598's, see
// EvaluateZshReading, #5093's, see EvaluateLiteralDollar, #5339's, see
// EvaluateLeadingComment, #3798's, see EvaluateDryRun, and #5638's, see
// EvaluateCommentEnd, the outermost.
//
// The rules beneath a protected-path BLOCK are appended here, to the result
// the outermost reading layer returned, and nowhere below (#5329, see
// withRulesBeneath): the record EvaluateCommentEnd returns is a prefix of this
// one, and the decision is the same.
func (e *Engine) EvaluateWithParsedCwd(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string) EvalResult {
	if e.crash != nil {
		return withRulesBeneath(e.EvaluateCommentEnd(command, paths, parsed, cwd))
	}
	call := *e
	call.crash = &crashSeen{}
	return call.settleCrash(withRulesBeneath(call.EvaluateCommentEnd(command, paths, parsed, cwd)))
}

// PrivateAliasMode selects how an evaluation treats the macOS `/private`
// spelling of a system root, `/private/etc/shadow` for `/etc/shadow` (#4387).
type PrivateAliasMode int

const (
	// PrivateAliasStricter is production: evaluate as written and, for a
	// command, path or cwd carrying a `/private/{etc,var}` alias, again
	// with the alias written short (pathnorm.CanonicalPrivateAlias); keep the
	// short reading only when strictly more restrictive (stricterResult).
	PrivateAliasStricter PrivateAliasMode = iota
	// PrivateAliasOff evaluates as written only — byte-for-byte pre-#4387.
	PrivateAliasOff
	// PrivateAliasOn is the short reading alone. Diagnostics and tests only:
	// on its own it carries no guarantee of being at least as strict as Off.
	PrivateAliasOn
)

// EvaluatePrivateAlias is EvaluateWithParsedCwd with the #4387 mode explicit.
//
// # The bypass
//
// On macOS `/etc`, `/var` and `/tmp` are symlinks into `/private`, so
// `cat /private/etc/ipsec.secrets` reads the same file as
// `cat /etc/ipsec.secrets`. The packs are written against the short spelling
// and nothing resolved the long one: of the 43 system-path BLOCK rules the
// issue sampled, 35 decided lower for the `/private` spelling (33 AUDIT, 2
// ALLOW). Measured over every BLOCKing inline TP and corpus command with an
// anchored `/etc` or `/var` path (TestPrivateAliasSystemPathParity), 118 of
// 373 `/private` variants decided lower on main.
//
// `/private/tmp` is read as written only: it is the spelling of Claude Code's
// scratch directory, and reading it short put new BLOCKs on real traffic
// (pathnorm.CanonicalPrivateAlias has the measurement). Its residue is on the
// fail-open budget (TestPrivateAliasTmpIsABudgetedGap).
//
// # The guarantee, and where it comes from
//
// The construction of #3991, #4194 and #4289. Rewriting the command in place
// is not additive: several pack rules match `/private` literally (the
// ts-block-* system-directory rules and the MCP secrets rules carry
// `/private/etc` and `/private/var` alternatives), and a rewritten command
// would stop matching them. So the as-written evaluation is untouched, the
// short reading runs as a second, independent evaluation, and its result
// replaces the as-written one only when strictly more restrictive
// (stricterResult). The returned decision is never below the as-written one.
// At an equal decision the as-written record is kept, so a rule that matched
// the `/private` text keeps its attribution; on a plain AUDIT tie the short
// reading's other rules follow it (withTiedRules).
//
// The short reading rewrites the command text, the argv paths normalize
// extracted (protected_paths compares them: the shipped policy template
// protects `/etc/**`), and cwd, so a relative path under a `/private` working
// directory resolves the way it does under the short one. The audit record
// keeps the command as written: EvalResult carries no command text, and the
// caller logs its own copy.
//
// # On every OS
//
// Not gated on darwin: shield-server evaluates macOS clients remotely, and on
// Linux a directory named `/private/etc` that is not the alias is rare enough
// that reading it as `/etc` costs nothing.
//
// # Cost
//
// The short reading runs only when the alias is present: a substring scan for
// `/private`, then a byte scan of each occurrence. Measured on ten days of one
// developer's macOS audit log (2026-10-17): 12 of 8,610 unique commands carry
// a `/private/etc` or `/private/var` alias and pay the second evaluation; the
// 3,600 that carry only Claude Code's `/private/tmp/claude-501/` pay the scan.
func (e *Engine) EvaluatePrivateAlias(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode PrivateAliasMode) EvalResult {
	if mode == PrivateAliasOff {
		return e.EvaluateQuotedCommandWords(command, paths, parsed, cwd, QuotedCommandWordsStricter)
	}
	short, shortPaths, shortCwd, changed := privateAliasReading(command, paths, cwd)
	if mode == PrivateAliasOn || e.readingsAllOn {
		if !changed {
			return e.EvaluateQuotedCommandWords(command, paths, parsed, cwd, QuotedCommandWordsStricter)
		}
		return e.EvaluateQuotedCommandWords(short, shortPaths, nil, shortCwd, QuotedCommandWordsStricter)
	}
	asWritten := e.EvaluateQuotedCommandWords(command, paths, parsed, cwd, QuotedCommandWordsStricter)
	if !changed {
		return asWritten
	}
	// parsed is the tree of the as-written text; every analyzer re-parses.
	return e.withReading(asWritten, func(r *Engine) EvalResult {
		return r.EvaluateQuotedCommandWords(short, shortPaths, nil, shortCwd, QuotedCommandWordsStricter)
	})
}

// privateAliasReading is the input of the short reading: command, paths and
// cwd with every macOS /private alias written short, and whether any of them
// changed. An unchanged command is returned as written (CanonicalPrivateAlias
// reports "no alias" as ""), so a command whose only alias is in a path or the
// cwd is still read with its own text. paths is copied, never mutated: the
// caller's slice is the as-written evaluation's input.
func privateAliasReading(command string, paths []string, cwd string) (string, []string, string, bool) {
	changed := false
	short := command
	if c := pathnorm.CanonicalPrivateAlias(command); c != "" {
		short, changed = c, true
	}
	shortCwd := cwd
	if c := pathnorm.CanonicalPrivateAlias(cwd); c != "" {
		shortCwd, changed = c, true
	}
	var shortPaths []string // nil until a path changes
	for i, p := range paths {
		c := pathnorm.CanonicalPrivateAlias(p)
		if c == "" {
			continue
		}
		if shortPaths == nil {
			shortPaths = append([]string(nil), paths...)
		}
		shortPaths[i] = c
		changed = true
	}
	if shortPaths == nil {
		shortPaths = paths
	}
	return short, shortPaths, shortCwd, changed
}

// QuotedFlagsMode selects how an evaluation treats a command argument that is
// a quoted plain flag token, `rm "-rf" /etc` (#4289).
type QuotedFlagsMode int

const (
	// QuotedFlagsStricter is production: evaluate as written and, for a
	// command with a quoted flag token, again with those words written bare
	// (shellparse.UnquoteFlagWords); keep the bare reading only when strictly
	// more restrictive (stricterResult).
	QuotedFlagsStricter QuotedFlagsMode = iota
	// QuotedFlagsOff evaluates as written only — byte-for-byte pre-#4289.
	QuotedFlagsOff
)

// EvaluateQuotedFlags is EvaluateWithParsedCwd with the #4289 mode explicit.
//
// # The bypass
//
// Bash removes whole-word quotes before the program sees argv, so
// `rm "-rf" /etc` runs exactly `rm -rf /etc`. Both rule surfaces missed it:
// the parser classifies a flag on the printed word (`"-rf"` starts with a
// quote, so it lands in Args and every flags_* predicate stops matching), and
// DequoteCommand leaves whole-argument quotes alone on purpose, so no regex
// candidate ever contains `rm -rf`. Measured on the corpus (2026-10-11): 637
// of the 1570 BLOCKs that carry a flag token fell to AUDIT or ALLOW with the
// tokens quoted.
//
// # The guarantee, and where it comes from
//
// Reading a quoted token as a flag is not additive by itself. Flags also feed
// the paths that LOWER a decision: ALLOW rules, flags_none and
// pipe_to_flags_none predicates, the structural pipe-to-interpreter -c/-e/-m
// exemption. Measured on the corpus, teaching the parser and DequoteCommand
// the quoted form lowered 17 commands below main (`rm "-rf" /tmp/x` AUDIT to
// ALLOW via ts-allow-rm-tmp, `curl … | python3 "-c" …` BLOCK to AUDIT), each
// to exactly its bare twin's decision. The bare twin is the same argv, so
// none is a bypass; but they are lower than main, and no per-layer audit can
// prove the next one away.
//
// So the construction is #3991's and #4194's: the as-written evaluation is
// untouched, the bare reading runs as a second, independent evaluation, and
// its result replaces the as-written one only when strictly more restrictive
// (stricterResult). The returned decision is never below the as-written one,
// and never below the bare twin's. Unlike the other readings it adds no name
// on a tie either (EvalResult.unearned). The bare reading can name a
// rule the quoted token does not earn (`git commit -m "--no-verify"` is a
// message, yet bare it reads as the flag), and a receipt should not gain a
// rule that no decision needed.
//
// What the record carries: when the as-written result is returned, exactly
// the pre-#4289 decision, rules, reasons and taxonomy refs. When the bare
// result is returned, its own, which is the evidence for the stricter
// verdict. The bare reading adds nothing on a tie; the others here do.
//
// What it leaves: where main decides the quoted form MORE strictly than its
// bare twin, it still does (`ssh "-i" <key> host` BLOCKs while `ssh -i <key>
// host` is a designated consumer, AUDIT). Closing that lowers a decision, so
// it is pinned by a test, not changed here.
//
// # Cost
//
// The bare reading runs only when the command has a quoted flag token.
// Commands without a quote directly before a dash pay one byte scan; those
// with one pay a parse, and the second evaluation only if a token is found.
// Measured on a 72 h replay of one developer's real traffic (2026-10-11):
// 492 of 7,316 unique commands paid the parse, and none carried a token.
//
// Both evaluation paths get it, because the rewrite is text: the analyzer
// pipeline and the regex-only fallback (an engine with no registry).
func (e *Engine) EvaluateQuotedFlags(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode QuotedFlagsMode) EvalResult {
	if mode == QuotedFlagsOff {
		return e.EvaluateCaseFold(command, paths, parsed, cwd, CaseFoldStricter)
	}
	var readings []func(*Engine) EvalResult
	// parsed is the tree of the as-written text; every analyzer re-parses.
	// paths stay the as-written argv paths: the rewrites touch no path word,
	// and these readings can only raise the result.
	if bare := shellparse.UnquoteFlagWords(command); bare != "" {
		readings = append(readings, func(r *Engine) EvalResult {
			res := r.EvaluateCaseFold(bare, paths, nil, cwd, CaseFoldStricter)
			res.unearned = true
			return res
		})
	}
	// #5382: a shell's `+c` is its `-c` (`bash +c 'TEXT'` runs TEXT), but the
	// parser files the `+` word as an operand, so the text decided as data.
	// The same stricter-of-two construction, on the text with each such
	// cluster written with `-`: the -c twin the shell actually runs. A flag
	// spelling like the quoted flags above, so it is their sibling here, not
	// a layer of its own (reading_cost_fitness_test.go).
	if dash := shellparse.RespellShellPlusC(command); dash != "" {
		readings = append(readings, func(r *Engine) EvalResult { return r.EvaluateCaseFold(dash, paths, nil, cwd, CaseFoldStricter) })
	}
	// #5275: a unique prefix of a long option is that option to git
	// (parse-options), getopt_long tools and bsdtar: `git reset --har` runs
	// `git reset --hard`. The same stricter-of-two construction, on the text
	// with each such prefix written in full (shellparse.ExpandLongOptionPrefixes:
	// closed program list, the tool's own option table decides ambiguity, and
	// only names a rule reads). Another flag spelling, so a sibling here.
	if full := shellparse.ExpandLongOptionPrefixes(command, e.optionNames.has); full != "" {
		readings = append(readings, func(r *Engine) EvalResult { return r.EvaluateCaseFold(full, paths, nil, cwd, CaseFoldStricter) })
	}
	// #4623: git's `-C <dir>` / `-c k=v` put a separate word before the
	// subcommand, so `git -C /repo commit -n` read as subcommand "/repo". The
	// same stricter-of-two construction, on the text without those options.
	//
	// #5297: every other subcommand program's value-taking global options do
	// the same (`kubectl -n prod delete namespace prod` read as subcommand
	// "prod"). One parse gives both readings. gitOnly is exactly the #4623
	// reading and is evaluated as before; the reading that also cuts the other
	// programs' options runs only when it differs, so a command with options
	// of one kind pays one evaluation (git's alone: main's, unchanged; two
	// when an option sits inside another's value, see
	// shellparse.outermostGlobalOptionSpans) and a command with both kinds
	// keeps main's git reading byte for byte (stricterResult is not monotone
	// across two different texts, so dropping it could decide below main).
	//
	// The #5297 reading gets no argv paths. It cuts path words
	// (`--kubeconfig <file>`), and the as-written paths would then be checked
	// against a text that no longer shows the slot that consumes them: the
	// designated consumer `kubectl --kubeconfig ~/.kube/config get pods`
	// (AUDIT, protected-path-consumer) read as a protected-path BLOCK. Every
	// path decision is the as-written evaluation's, which still runs on the
	// real argv; this reading exists for the rules that read the subcommand.
	all, gitOnly := shellparse.StripSubcommandGlobalOptions(command)
	if gitOnly != "" {
		readings = append(readings, func(r *Engine) EvalResult { return r.EvaluateCaseFold(gitOnly, paths, nil, cwd, CaseFoldStricter) })
	}
	if all != "" && all != gitOnly {
		readings = append(readings, func(r *Engine) EvalResult { return r.EvaluateCaseFold(all, nil, nil, cwd, CaseFoldStricter) })
	}
	// The all-rewrites pass (ADR-005) takes this layer's readings and the
	// as-written text: stripping a value-taking option can remove what a rule
	// matches (`kubectl --kubeconfig <file>`), which broke that pass in the
	// review. The readings stay siblings, as in the tree: no path ever
	// applies two of them.
	if e.readingsAllOn && len(readings) > 0 {
		result := e.EvaluateCaseFold(command, paths, parsed, cwd, CaseFoldStricter)
		for _, rd := range readings {
			result = stricterOf(result, func() EvalResult { return rd(e) })
		}
		return result
	}
	result := e.EvaluateCaseFold(command, paths, parsed, cwd, CaseFoldStricter)
	for _, rd := range readings {
		result = e.withReading(result, rd)
	}
	return result
}

// CaseFoldMode selects how an evaluation treats the letter case of paths
// (#4194).
type CaseFoldMode int

const (
	// CaseFoldStricter is production: evaluate as written and, for a command
	// whose path spans change under pathnorm.FoldPathCase, again on the folded
	// reading; keep the folded result only when STRICTLY more restrictive, or
	// at an equal decision when its record strictly extends the as-written one
	// (caseFoldResult). A command whose program words change under
	// shellparse.FoldCommandWordCase is read that way too, as one more
	// reading kept only when strictly more restrictive (#5379).
	CaseFoldStricter CaseFoldMode = iota
	// CaseFoldOff evaluates as written only — byte-for-byte pre-#4194.
	CaseFoldOff
	// CaseFoldOn is the folded evaluation alone. Diagnostics and tests only:
	// on its own it carries no guarantee of being at least as strict as Off.
	CaseFoldOn
)

// EvaluateCaseFold is EvaluateWithParsedCwd with the #4194 mode explicit.
// Production uses CaseFoldStricter through EvaluateWithParsedCwd; the other
// modes exist so the parity sweep can compare Off, On and the result.
//
// # The bypass
//
// macOS's default volume format (APFS) and NTFS are case-insensitive, so
// `cat ~/.SSH/ID_RSA` reads the same key as `cat ~/.ssh/id_rsa`. Every layer
// that decides on a path compared it case-sensitively — pack regex literals,
// structural args_any globs, dataflow's source classifier, protected_paths
// and the consumer table — and 73% of home-path BLOCKs dropped when a path's
// letter case changed, 48 of them to an ALLOW that ts-allow-readonly vouched
// for.
//
// # The guarantee, and where it comes from
//
// Same construction as #3991, and for the same reason. Folding case anywhere
// a match RELAXES the verdict — an ALLOW rule, a regex/position/intent
// exclusion, the consumer table's BLOCK-to-AUDIT, a doc-text downgrade —
// would let a case change switch something off, and no per-layer audit of
// the combiner can prove it never does. So the fold is never applied to the
// as-written evaluation at all. It runs as a second, independent evaluation of
// the folded text (pathnorm.FoldPathCase), with protected-path globs compared
// case-insensitively inside it, and its result replaces the as-written one
// only when strictly more restrictive (stricterResult; at an equal decision,
// only to carry a strictly larger record — caseFoldResult). The returned decision
// is therefore never below the as-written decision, whatever any layer does
// with the folded text; exclusions, ALLOWs and the consumer table only ever
// act INSIDE the folded reading, where they cannot reach the as-written one.
//
// Inside the folded reading a case variant is the canonical spelling, so it
// decides as the canonical does, including where the canonical is AUDIT on
// purpose (`ssh -i <key>` is a designated consumer, recorded and not blocked;
// its variant stays AUDIT, never a new BLOCK).
//
// # The program word (#5379)
//
// The same filesystems resolve the program: the shell opens `<dir>/<word>`
// for each $PATH entry, so `RM -rf /` runs /bin/rm and `| SH` runs /bin/sh,
// and every layer that reads the program name compared it as written (1,660
// of 2,489 BLOCKing corpus commands decided AUDIT with the first word
// upper-cased). shellparse.FoldCommandWordCase lowers each static command
// word, and that text is a reading of its own: evaluated through the path
// logic below (so `CAT ~/.SSH/ID_RSA` reads both folds, and
// `CAT ~/.azure/accessTokens.json` the word fold alone), and kept only when
// strictly more restrictive (stricterOf). It is never folded
// into main's path reading,
// whose text stays exactly main's: `SSH -i ~/.SSH/<key> host` BLOCKs there
// (a protected path in no consumer's slot) and reads as the designated
// consumer once the program word is lowered, so one combined text decided
// below main. Gate: TestCaseFoldProgramWordParity (against a `command <cmd>`
// control), TestCaseFoldProgramWordIssueRows_5379 (hook, grader, regex-only).
//
// # On every OS
//
// The fold is not gated on the filesystem. On a case-sensitive volume the
// variant names a different file; one that differs from a credential path
// only by letter case is vanishingly rare, so blocking it there costs almost
// nothing, and the alternative (asking the volume) would make the verdict
// depend on the machine evaluating it.
//
// # Cost
//
// The folded evaluation runs only when FoldPathCase changes the text — a path
// span carries an upper-case ASCII letter that is not part of the macOS
// layout's own spelling (`/Users`, `~/Library`). Commands without one pay a
// byte scan. Measured 2026-10-05: one developer's macOS audit log, 2,536 of
// 5,386 commands (47%, mostly project directories with capitals); for those
// the evaluation roughly doubles (~0.5 ms to ~1.0 ms on the embedded packs).
// The program-word reading (#5379) runs only when FoldCommandWordCase changes
// the text: a command with no capital letter pays one byte scan, one with a
// capital anywhere pays a parse, and only a capitalised command word pays the
// evaluation (two when a path also folds; none when the text as written
// already BLOCKs).
//
// What the record carries: when the as-written result is returned, exactly the
// pre-#4194 decision, rules, reasons and taxonomy refs. When the folded result
// is returned, its own — the rules that fired once the path was read the way
// the filesystem reads it, which is the evidence for the stricter (or, at a
// tie, strictly richer: see caseFoldResult) verdict. The two are merged only on
// a plain AUDIT tie, and only by adding rule names (withTiedRules).
func (e *Engine) EvaluateCaseFold(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode CaseFoldMode) EvalResult {
	if mode == CaseFoldOff {
		return e.evaluateProgramPaths(command, paths, parsed, cwd, ProgramPathsStricter, false)
	}
	words, builtin := shellparse.FoldCommandWordCaseBuiltins(command)
	if words == "" {
		return e.evaluatePathCaseFold(command, paths, parsed, cwd, mode)
	}
	if mode == CaseFoldOn {
		return e.evaluatePathCaseFold(words, paths, nil, cwd, CaseFoldOn)
	}
	// #5379: the program-word reading. It is a reading of its own beside
	// the path reading, never folded into it: the path reading of the text
	// as written is exactly main's (evaluatePathCaseFold, below), and this
	// result can only raise it. Reading the words through the same path
	// logic gives both spellings of the paths: `CAT ~/.SSH/ID_RSA` needs the
	// words and the paths folded, `CAT ~/.azure/accessTokens.json` the words
	// alone (the path fold lowers a vendor's own capitals).
	//
	// Replacing main's folded text with the words-and-paths one lowered
	// decisions below main: `SSH -i ~/.SSH/<key> host` BLOCKs on main
	// (the path reading sees a protected path in no consumer's slot) and
	// would read as the designated consumer, AUDIT.
	//
	// Combined by stricterOf: at an equal decision the record as written is
	// kept, and on a plain AUDIT tie the lower-case spelling's other rules
	// follow its own (withTiedRules). A rule whose pattern is too wide for that
	// spelling is then named too: `Set-Content` read as `set-content` earned
	// sec-audit-env-dump's `set` while that rule was a bare prefix (ADR-042). A
	// BLOCK that stands as written skips the reading (ADR-004).
	//
	// A builtin is one in lower case only: `SET` prints no variables. A reading
	// that lowered one still raises the decision, as it always has, and gives
	// the record no name (EvalResult.unearned).
	reading := func(r *Engine) EvalResult {
		res := r.evaluatePathCaseFold(words, paths, nil, cwd, mode)
		res.unearned = res.unearned || builtin
		return res
	}
	result := e.evaluatePathCaseFold(command, paths, parsed, cwd, mode)
	if e.readingsAllOn {
		return stricterOf(result, func() EvalResult { return reading(e) })
	}
	// The program-word reading spends one rewrite of the path's budget
	// (ADR-005, withReading), and its own path reading spends another.
	return e.withReading(result, reading)
}

// evaluatePathCaseFold is the #4194 path reading: command as written and,
// when pathnorm.FoldPathCase changes it, the folded text, combined by
// caseFoldResult. EvaluateCaseFold calls it on the command as written (this
// is main's evaluation, byte for byte) and on the program-word reading.
func (e *Engine) evaluatePathCaseFold(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode CaseFoldMode) EvalResult {
	folded := pathnorm.FoldPathCase(command)
	// The all-rewrites pass (ADR-005) keeps both spellings here. Folding is
	// the rewrite that can break a match the other rewrites made: rules that
	// match a vendor's capitals (`.azure/accessTokens.json`) or macOS's
	// `/System/Volumes/Data`. With the folded text alone, the pass lowered
	// `scp$'\0x' ~<login>/.azure/accessTokens.json …; : ${(U)HOME}` from
	// BLOCK to AUDIT (ADR-005 review). So it reads both and combines them
	// with caseFoldResult, as the tree does: one more evaluation.
	if e.readingsAllOn && mode == CaseFoldStricter {
		asWritten := e.evaluateProgramPaths(command, paths, parsed, cwd, ProgramPathsStricter, false)
		if folded == "" {
			return asWritten
		}
		return caseFoldResult(asWritten, e.evaluateFoldedPaths(command, folded, paths, cwd))
	}
	if mode == CaseFoldOn {
		if folded == "" {
			return e.evaluateProgramPaths(command, paths, parsed, cwd, ProgramPathsStricter, true)
		}
		return e.evaluateProgramPaths(folded, paths, nil, cwd, ProgramPathsStricter, true)
	}
	asWritten := e.evaluateProgramPaths(command, paths, parsed, cwd, ProgramPathsStricter, false)
	if folded == "" {
		return asWritten
	}
	// paths are the as-written argv paths (normalize ran on the raw command);
	// the folded reading compares them to protected_paths case-insensitively,
	// which is the same answer folding them would give. parsed is dropped: it
	// is the tree of the as-written text, and every analyzer re-parses.
	//
	// The folded reading spends one rewrite of the path's budget (ADR-005).
	// It is combined by caseFoldResult, not withReading's stricterOf: on a
	// BLOCK tie it can keep the folded reading's richer record (ADR-004).
	if !unboundedReadings && e.readingsUsed >= maxRewritesPerPath {
		asWritten.readingsCut = true
		return asWritten
	}
	child := *e
	child.readingsUsed++
	return caseFoldResult(asWritten, child.evaluateFoldedPaths(command, folded, paths, cwd))
}

// evaluateFoldedPaths evaluates folded, command with its paths in lower case.
// A program that is a builtin's name behind a path (`~/bin/SET`) is a file in
// either case, so this reading gives the record no name (EvalResult.unearned).
func (e *Engine) evaluateFoldedPaths(command, folded string, paths []string, cwd string) EvalResult {
	r := e.evaluateProgramPaths(folded, paths, nil, cwd, ProgramPathsStricter, true)
	r.unearned = r.unearned || shellparse.PathNamesShellBuiltin(command)
	return r
}

// caseFoldResult picks between the as-written and the folded evaluation. The
// folded one wins when stricterResult says it is strictly more restrictive —
// the whole safety argument — and, at an EQUAL decision, when its record is a
// strict superset of the as-written one: every rule and note the as-written
// evaluation carries, plus more. On a plain AUDIT tie the rules only the
// dropped evaluation names follow the kept one's own (withTiedRules).
//
// The tie case exists for the consumer table. `ssh -i <key>` with the key
// path in a different case decides AUDIT either way, but only the folded
// reading recognises the designated consumer and carries the
// protected-path-consumer record its canonical spelling carries. The decision
// is identical by construction, so this can only add evidence to a receipt,
// never change a verdict or drop a rule the as-written evaluation named.
func caseFoldResult(asWritten, folded EvalResult) EvalResult {
	r := withTiedRules(withTiedRules(pickCaseFold(asWritten, folded), folded), asWritten)
	r.readingsCut = asWritten.readingsCut || folded.readingsCut
	return r
}

func pickCaseFold(asWritten, folded EvalResult) EvalResult {
	ra, rf := preDowngradeRank(asWritten), preDowngradeRank(folded)
	if ra >= 0 && rf > ra {
		return folded // == stricterResult(asWritten, folded)
	}
	// Ranks and records only, never the post-mode Decision: audit-only keeps
	// a self-protection BLOCK in one reading and lowers an ordinary one in the
	// other, and comparing their Decisions here picked the as-written reading
	// in audit-only where enforce mode picks the folded one, dropping the
	// self-protection rule and its taxonomy (#4395 fix round 1). Every input
	// read here is the same in both modes, so both modes pick the same
	// reading. In enforce mode equal ranks mean equal decisions, so dropping
	// the Decision test changes nothing there.
	if ra < 0 || rf != ra {
		return asWritten
	}
	// A tie from here on: whichever reading is returned keeps a BLOCK the
	// other kept (keptOnTie, #4748 Opus pass 1). The records are compared
	// without the keep's lead (withoutKeptLead, #5089), so the lead never
	// changes which reading's record is returned.
	if !strictSuperset(withoutKeptLead(folded), withoutKeptLead(asWritten)) {
		return keptOnTie(asWritten, folded)
	}
	for _, n := range asWritten.Notes {
		if !containsNote(folded.Notes, n) {
			return keptOnTie(asWritten, folded)
		}
	}
	return keptOnTie(folded, asWritten)
}

func strictSuperset(big, small []string) bool {
	have := make(map[string]bool, len(big))
	for _, s := range big {
		have[s] = true
	}
	need := make(map[string]bool, len(small))
	for _, s := range small {
		if !have[s] {
			return false
		}
		need[s] = true
	}
	return len(have) > len(need)
}

func containsNote(notes []analyzer.Note, n analyzer.Note) bool {
	for _, have := range notes {
		if have == n {
			return true
		}
	}
	return false
}

// ProgramPathMode selects how an evaluation treats a command word spelled as a
// path (#3991): `/usr/bin/rm`, `"/usr/bin/tar"`, `~root/bin/tar`, `| /usr/bin/nc`.
type ProgramPathMode int

const (
	// ProgramPathsStricter is production: evaluate as written (OFF) and, for a
	// command with a path-spelled command word, again reading those words as
	// the programs they run (ON); keep ON only when STRICTLY more restrictive.
	ProgramPathsStricter ProgramPathMode = iota
	// ProgramPathsOff evaluates as written only — byte-for-byte pre-#3991.
	ProgramPathsOff
	// ProgramPathsOn is the ON evaluation alone. Diagnostics and tests only:
	// on its own it carries no guarantee of being at least as strict as OFF.
	ProgramPathsOn
)

// EvaluateProgramPaths is EvaluateWithParsedCwd with the #3991 mode explicit.
// Production uses ProgramPathsStricter through EvaluateWithParsedCwd; the other
// modes exist so the relaxation sweep can compare OFF, ON and the result.
//
// # The guarantee, and where it comes from
//
// A path-spelled command word defeated every rule keyed on a program name —
// `/usr/bin/rm -rf /` went BLOCK -> AUDIT. Reading such words as their
// programs closes that, but reading them anywhere a match RELAXES the verdict
// (an ALLOW rule, an exemption, a downgrade, an ALLOW's position exclusion, an
// AUDIT finding that displaces a stricter default) opens new fail-opens, and
// the combiner is not monotone in findings, so no per-consumer classification
// can prove "never less restrictive than before". Codex found three relaxations
// in pass 1 and three more in pass 2, each from a different consumer.
//
// So the guarantee is structural. OFF is exactly the pre-#3991 evaluation. ON
// runs only when the command has a path-spelled command word, and its result
// replaces OFF's only when strictly more restrictive under stricterResult's
// local total order. The returned decision is therefore never below OFF's,
// whatever any analyzer does with the program name. The restrict-only opt-in
// in the analyzers (AnalysisContext.ResolveProgramPaths) is PRECISION: it keeps
// ON from inventing ALLOWs and needless FPs. It is not what makes this safe,
// and safety does not depend on its consumer table being complete.
//
// What the record carries: when OFF is returned (almost always), exactly the
// pre-#3991 decision, rules, reasons and taxonomy refs. When ON is returned, ON's
// — the rules that fired once the program name was read, which is the evidence
// for the stricter verdict. The two are merged only on a plain AUDIT tie, and
// only by adding rule names (withTiedRules).
func (e *Engine) EvaluateProgramPaths(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode ProgramPathMode) EvalResult {
	return e.evaluateProgramPaths(command, paths, parsed, cwd, mode, false)
}

// evaluateProgramPaths is EvaluateProgramPaths with #4194's folded reading
// selectable: foldCase compares protected_paths and the consumer table's
// tokens case-insensitively. Only EvaluateCaseFold sets it, and only for the
// folded text.
func (e *Engine) evaluateProgramPaths(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, mode ProgramPathMode, foldCase bool) EvalResult {
	if e.readingsAllOn && mode == ProgramPathsStricter {
		if e.registry == nil || !mayHaveProgramPaths(command, parsed) {
			mode = ProgramPathsOff
		} else {
			mode = ProgramPathsOn
		}
	}
	switch mode {
	case ProgramPathsOff:
		return e.evaluate(command, paths, parsed, cwd, false, foldCase)
	case ProgramPathsOn:
		return e.evaluateNamedPrograms(command, paths, parsed, cwd, foldCase)
	}
	off := e.evaluate(command, paths, parsed, cwd, false, foldCase)
	// The regex-only fallback (no registry) reads no program names, so ON
	// would equal OFF; do not pay for it twice.
	if e.registry == nil || !mayHaveProgramPaths(command, parsed) {
		return off
	}
	return e.withReading(off, func(r *Engine) EvalResult { return r.evaluateNamedPrograms(command, paths, parsed, cwd, foldCase) })
}

// evaluateNamedPrograms is the ON evaluation. A path runs a file, and a shell
// never finds a builtin by one: when the evaluation read such a path as a builtin
// (`/opt/x/bin/set`), in the command or in anything it carries, it raises a
// decision as it always has and gives the record no name (EvalResult.unearned).
// The pipeline says so itself (evaluateFrom, AnalysisContext.ReadsPathAsBuiltin):
// a second parse here missed `/bin/bash -c '/opt/x/bin/set'` and `xargs`.
func (e *Engine) evaluateNamedPrograms(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, foldCase bool) EvalResult {
	return e.evaluate(command, paths, parsed, cwd, true, foldCase)
}

// stricterResult returns on when its decision is STRICTLY more restrictive than
// off's, and off otherwise — ties, and anything outside the order, keep off
// (in audit-only mode off may come back as BLOCK, see keptOnTie; on a plain
// AUDIT tie on's other rules follow off's own, see withTiedRules). This is the
// max() #3991's safety rests on (see EvaluateProgramPaths).
//
// The order is local and total — ALLOW < AUDIT < REQUIRE_APPROVAL < BLOCK — and
// deliberately NOT decisionSeverity, which gives an unknown decision a rank
// (0) instead of keeping off.
//
// Both results have already been through applyModeDowngrade, so under
// audit-only a BLOCK arrives as AUDIT with OriginalDecision=BLOCK. Ranking on
// Decision there ties OFF's plain AUDIT with ON's downgraded BLOCK, keeps OFF,
// and drops the "would have blocked" record the shadow-rollout view reads
// (#4021). So rank on the pre-downgrade decision. applyModeDowngrade is the
// only writer of OriginalDecision, so enforce mode ranks exactly as before; and
// because the downgrade is monotone, the returned Decision still never falls
// below OFF's.
func stricterResult(off, on EvalResult) EvalResult {
	r := withTiedRules(pickStricter(off, on), on)
	r.readingsCut = off.readingsCut || on.readingsCut
	return r
}

func pickStricter(off, on EvalResult) EvalResult {
	ro, rn := preDowngradeRank(off), preDowngradeRank(on)
	if ro < 0 || rn <= ro {
		return keptOnTie(off, on)
	}
	return on
}

// stricterOf is stricterResult(off, on()) that does not evaluate on when off
// is a BLOCK that stands: Decision BLOCK and no OriginalDecision, the same
// test LiteralDollar's layer has made since #5093 (#5397).
//
// It returns exactly what stricterResult would, whatever on would have been,
// so no decision and no record changes. For such an off, preDowngradeRank is
// 3, the top of the order, so stricterResult can never pick on (rn <= ro) and
// returns keptOnTie(off, on). keptOnTie returns picked unchanged unless
// picked.OriginalDecision is BLOCK, and off's is empty; withTiedRules adds
// nothing to a BLOCK. That holds in every
// mode: in enforce mode nothing carries an OriginalDecision, and in
// audit-only a BLOCK with none is one the keep or enforce_rules already let
// stand. An audit-only BLOCK that was lowered arrives as AUDIT with
// OriginalDecision BLOCK and is not short-cut, because keptOnTie may still
// raise it from on's keep.
//
// Why it matters: the reading layers are nested, so each one that applies
// evaluates both texts through every layer below it, and a command padded
// with statements that trip the layers costs 2^k full evaluations. Before
// this, ten of the twelve layers kept evaluating after the as-written text
// had already BLOCKed, and a 1,705-byte command that BLOCKs on its first
// statement outlasted Codex's hook budget, whose fail-safe answer is AUDIT.
//
// Not for caseFoldResult: on a BLOCK tie it can return the folded reading's
// record (a strict superset), so the folded evaluation is needed there.
func stricterOf(off EvalResult, on func() EvalResult) EvalResult {
	if !eagerReadings && off.Decision == DecisionBlock && off.OriginalDecision == "" {
		return off
	}
	return stricterResult(off, on())
}

// maxRewritesPerPath bounds how many reading layers may rewrite the text on
// one evaluation path (ADR-005, #5396). The layers are nested, so without a
// bound a command that trips k of them cost 2^k full evaluations: 513 for a
// 170-byte command built to trip them all, and an evasion only a reading
// catches, padded to about 450 bytes, outlasted Codex's hook budget. With
// the bound, the paths with at most two rewrites are evaluated as before,
// and evaluateReadings adds the one path that applies every rewrite: about
// k*k/2 evaluations, and a new layer adds k, not a doubling.
//
// Measured before choosing 2 (ADR-005): on 50,886 probes that stack two or
// three evasions on every BLOCK rule's true positives (19,106 of them raised
// by a reading), singles alone lowered 3,989 decisions, singles plus the
// all-rewrites path 18, and pairs plus the all-rewrites path none; pairs
// alone lowered 28 of a 1-in-7 sample. The inline tests and 3,417 recorded
// commands lowered nothing under any of them. A command that trips at most
// two layers on every path is evaluated exactly as without a bound.
const maxRewritesPerPath = 2

// unboundedReadings lifts maxRewritesPerPath, so a test can compare the
// bounded composition with the full tree (reading_budget_test.go).
var unboundedReadings bool

// withReading is a reading layer's combine step: asWritten, the layer's
// as-written result, and rewritten, its reading evaluated through the
// layers below on the engine copy it is handed. The copy has spent one
// rewrite. A path that has spent maxRewritesPerPath does not evaluate the
// reading: it returns asWritten marked readingsCut, and evaluateReadings
// covers what was cut with the all-rewrites pass.
func (e *Engine) withReading(asWritten EvalResult, rewritten func(*Engine) EvalResult) EvalResult {
	if !unboundedReadings && e.readingsUsed >= maxRewritesPerPath {
		asWritten.readingsCut = true
		return asWritten
	}
	child := *e
	child.readingsUsed++
	return stricterOf(asWritten, func() EvalResult { return rewritten(&child) })
}

// evaluateReadings evaluates one text through the reading layers: the
// bounded tree, then, only when the bound cut a reading, the path that
// applies every rewrite (each layer in its On mode), keeping the stricter
// result. A text whose paths all stay within the bound is evaluated exactly
// as before ADR-005. The dry run calls it for the command and for each text
// it recovers.
//
// The result is then held at the default decision when it is an ALLOW and env
// runs something no reading covers (#5587, floorUnreadEnv).
func (e *Engine) evaluateReadings(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string) EvalResult {
	return e.floorUnreadEnv(command, e.EvaluateEnvAssignment(command, paths, parsed, cwd, EnvAssignmentStricter))
}

// evaluateReadingTree is evaluateReadings without the two readings beside the
// tree, #5584's (EvaluateEnvAssignment) and #5433's (EvaluateGroupWordList):
// the bounded tree, then the all-rewrites pass.
func (e *Engine) evaluateReadingTree(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string) EvalResult {
	r := e.EvaluateLeadingComment(command, paths, parsed, cwd, LeadingCommentSkip)
	if !r.readingsCut {
		return r
	}
	r.readingsCut = false
	return stricterOf(r, func() EvalResult {
		all := *e
		all.readingsUsed = 0
		all.readingsAllOn = true
		a := all.EvaluateLeadingComment(command, paths, parsed, cwd, LeadingCommentSkip)
		a.readingsCut = false
		return a
	})
}

// eagerReadings makes stricterOf evaluate on every time, as every layer did
// before #5397. Only the equivalence test sets it, to show the short cut
// returns what the full evaluation returns (reading_block_shortcut_test.go).
var eagerReadings bool

// keptOnTie is the audit-only tie rule of every layer that picks one of two
// readings of a command (stricterResult, caseFoldResult). picked is the
// reading the layer returns and other the one it drops. When both BLOCKed
// before the mode downgrade, picked was downgraded and other's BLOCK was
// kept, picked is returned as BLOCK: its own record, no OriginalDecision. In
// audit-only mode a BLOCK survives only through the self-protection keep, so
// other is a self-protection BLOCK that picked's reading could not see
// (#4748 Opus pass 1: `~<login>/` is expanded by the home-tilde reading
// alone, and an unrelated protected-path read made both readings tie).
//
// That is enforce mode's result exactly: enforce ranks the two readings the
// same way, picks the same one on the tie and returns it as BLOCK with the
// same record. So it never reaches above enforce, and in enforce mode,
// where nothing carries an OriginalDecision, it never applies. Any other
// pair is returned as picked. other may also be a BLOCK the policy's
// enforce_rules kept (#5302): a listed rule decided it in other's reading
// only, and with the listed rules alone that reading still BLOCKs.
//
// The record names why picked's BLOCK stands (#5089). picked was lowered, so
// the keep accepted none of its rules: it stands for what kept other, which
// other's provenance says (keptFor.why: the keep's reason, the
// self-protection rule other's reading matched, or a managed lane's
// self-protection reading). picked leads with that reason, and carries it as
// its own provenance for a layer above that ties with it. Before, a reading
// kept by a self-protection rule picked's reading cannot see raised picked
// with no lead: `mkfs.ext4 /dev/sda1; rm -rf ~<login>/.agentshield` recorded
// ts-block-mkfs alone (#5091 pass 1, F1). An other without provenance raises
// picked's record as it is.
func keptOnTie(picked, other EvalResult) EvalResult {
	if picked.OriginalDecision != DecisionBlock || other.Decision != DecisionBlock || other.OriginalDecision != "" {
		return picked
	}
	picked.Decision, picked.OriginalDecision = DecisionBlock, ""
	// A BLOCK the policy's enforce_rules kept in other's reading stands for
	// the listed rules that decided it there, so they lead picked's record,
	// with their reasons and nodes, before picked's own rules (#5374).
	if other.kept.by == EnforceRulesRuleID {
		picked = ledByListed(picked, other)
	}
	// Under other's lead id: a BLOCK the policy's enforce_rules kept raises
	// picked under EnforceRulesRuleID, not as self-protection (#5302).
	picked = keptUnder(picked, other.kept)
	picked.Explanation = buildExplanation(picked)
	return picked
}

// preDowngradeRank is stricterResult's order: ALLOW < AUDIT <
// REQUIRE_APPROVAL < BLOCK on the decision before any audit-only downgrade,
// -1 for anything outside it.
func preDowngradeRank(r EvalResult) int {
	d := r.Decision
	if r.OriginalDecision != "" {
		d = r.OriginalDecision
	}
	switch d {
	case DecisionAllow:
		return 0
	case DecisionAudit:
		return 1
	case DecisionRequireApproval:
		return 2
	case DecisionBlock:
		return 3
	}
	return -1
}

// mayHaveProgramPaths is the cheap test for "is there a path-spelled command
// word for ON to read" — at the top level or in a pipeline stage, in any parsed
// segment at any depth (carriers, resolved indirect executables, quoted words),
// on any line, or inside executed text (piped/heredoc/substitution bodies).
// A miss only means ON is not run for that command: the result is OFF, i.e.
// the pre-#3991 behaviour — a coverage gap, never a relaxation.
//
// Ordered cheapest first, because it runs on EVERY command: a lexical scan,
// then a walk of the command's tree, and only when a path starts right after a
// quote, `(`, backquote or `=`, or sits anywhere on a later line — the only
// places a command word inside a carrier, heredoc, substitution or indirect
// assignment can begin — the line split (each line peeled of the prefixes that
// do not change which program runs, #4032) and the executed-text extraction.
//
// The tree is the caller's when it passed one, and otherwise this function's
// own parse, the same Parse(command, 2) normalize runs (#5167). The hook passes
// normalize's tree, and normalize skips that parse for any text with `<<`, a
// heredoc or a here-string, so the hook's tree is nil exactly there. Before
// #5167 the nil-tree parse ran only at the end, behind the embeddedPathWordRe
// gate, and a single-line command whose path-spelled word follows a wrapper
// never reaches that gate: `env /bin/rm -rf /etc` BLOCKed and the same command
// with a vacuous `<<< x` appended decided AUDIT, for every exec wrapper but a
// bare `sudo` (the #5167 audit counted 855 of 3,739 BLOCKing corpus and
// inline-tp commands per wrapper; TestWrappedPathCommandWordHereStringParity
// keeps the measurement). Parsing
// first gives a caller without a tree exactly the admission a caller with one
// gets. It is a superset of main's admission (the end-of-function parse it
// replaces asked the same question of the same tree), and admission only lets
// ON run: stricterResult keeps OFF on every tie, so it can only raise.
func mayHaveProgramPaths(command string, parsed *analyzer.ParsedCommand) bool {
	if !strings.ContainsAny(command, "/~") {
		return false
	}
	if shellparse.BasenameCommandWord(command) != "" {
		return true
	}
	tree := parsed
	if tree == nil {
		tree = shellparse.Parse(command, 2)
	}
	if tree != nil && shellparse.ProgramView(tree) != nil {
		return true
	}
	// xargs's own target (#4014, #3992) is a command word no statement starts
	// with — `… | xargs /usr/bin/tar --to-command=sh`, or a carrier as the
	// target (`xargs sh -c '/usr/bin/tar …'`). Every peel that can expose a
	// command word must be mirrored here, or ON is skipped for it; the
	// relaxation sweep's pre-check-miss assertion catches the next one.
	if strings.Contains(command, "xargs") {
		for _, t := range shellparse.XargsPipeSinkTargets(command) {
			if shellparse.BasenameCommandWord(t) != "" {
				return true
			}
			for _, frag := range shellparse.InlineCodeFragments(t) {
				if shellparse.BasenameCommandWord(frag) != "" {
					return true
				}
			}
		}
	}
	if !embeddedPathWordRe.MatchString(command) {
		// A path that is not right after a quote can still be a command word
		// behind a wrapper prefix INSIDE a quoted body that runs
		// (`echo 'sudo -n /usr/bin/rm …' | bash`, #4046). Admitting every
		// quoted path would parse `git commit -m "fix /foo"`, so the executed
		// text is extracted only when the command has a carrier shape at all.
		if !strings.ContainsAny(command, "|<>$`") || !anyPathWordRe.MatchString(command) {
			return false
		}
		return executedBodyHasPathCommandWord(command)
	}
	for _, line := range strings.Split(command, "\n") {
		if pathCommandWordBehindPrefixes(line) {
			return true
		}
	}
	return executedBodyHasPathCommandWord(command)
}

// embeddedPathWordRe matches an absolute or home-anchored path in either of
// two positions, and its language is a strict SUPERSET of every earlier
// version's — a gate that admits less than main did is a regression, however
// the rest of the gate improves (Codex pass 1 on #4032 found exactly that).
//
//  1. Right after a quote, newline, `(`, backquote or `=`, with an optional
//     bare `sudo ` (#4021 item 2) — where a command word nested in a carrier
//     body, substitution or indirect assignment begins. The `sudo` alternative
//     stays because it is what admits `echo 'sudo /usr/bin/rm …' | bash`: the
//     quoted body is not a line, so the per-line peel below never sees it, and
//     dropping the alternative turned that command from BLOCK into AUDIT.
//  2. Anywhere on a line after the first, because a later line's command word
//     can sit behind prefixes that do not change which program runs
//     (`sudo -n /usr/bin/rm`, `X=1 env /usr/bin/rm`, `echo a; nohup
//     /usr/bin/rm`; #4032). Which prefixes those are is not this regex's
//     call: it only admits the line, and pathCommandWordBehindPrefixes decides
//     with the analyzers' own peels. Listing them here would have left the
//     next spelling, as listing `sudo` alone did.
var embeddedPathWordRe = regexp.MustCompile("(?:[\n'\"(`=]\\s*(?:sudo\\s+)?|\n[^\n]*\\s)(/|~[A-Za-z0-9._-]*/)[^\\s/]")

// anyPathWordRe admits a path-spelled word anywhere after whitespace, a quote,
// `(`, backquote or `=`. It is only the cheap gate for the executed-text scan
// (#4046); pathCommandWordBehindPrefixes decides.
var anyPathWordRe = regexp.MustCompile("[\\s'\"(`=](/|~[A-Za-z0-9._-]*/)[^\\s/]")

// executedBodyHasPathCommandWord reports whether any text the command will RUN
// without being a top-level statement (piped/heredoc/substitution bodies)
// has a path-spelled command word, behind the same prefixes the analyzers peel.
func executedBodyHasPathCommandWord(command string) bool {
	for _, body := range shellparse.ExecutedText(command) {
		if pathCommandWordBehindPrefixes(body) {
			return true
		}
	}
	return false
}

// pathCommandWordBehindPrefixes reports whether text has a command word spelled
// as an absolute or home-anchored path, looking behind the prefixes that do not
// change which program runs — leading assignments and `!`, and exec wrappers
// with their options (`sudo -n`, `sudo --`, `nice -n 1`, `X=1 sudo`) — in each
// sequenced statement and pipeline stage of the text.
//
// The peels are the ones the analyzers' restrict candidates already run
// (StatementMatchCandidates: StripCommandPrefixes, StripExecWrapperPrefix),
// not a prefix list of this file's, so this gate cannot admit a wrapper ON
// does not read, or miss one it does: a wrapper is added in one place,
// shellparse.ExecWrappers. Before #4032 the gate ran BasenameCommandWord
// alone, which peels only a bare `sudo`, and a later heredoc line such as
// `sudo -n /usr/bin/rm -rf /var/log` — BLOCK on its own — fell to the policy
// default because ON was never run for it.
//
// Lexical first, then the parses, and only for text that carries a path at
// all: this runs once per line of a multi-line command that the cheaper
// checks above have already declined.
//
// Pinned honestly (Opus pass on #4032): for the heredoc class the regex
// widening is the fix, not this peel. normalize skips the parse when a heredoc
// is present, so the caller's tree is nil and mayHaveProgramPaths's own parse
// (ProgramView(Parse), which since #5167 runs before the regex gate rather
// than after it) sees through the wrappers on its own; a mutant without the
// StripExecWrapperPrefix call still BLOCKs every wrapper heredoc probe. The
// peel is what keeps the gate honest when a caller DOES pass a tree, and that
// path is currently unpinned by a test.
func pathCommandWordBehindPrefixes(text string) bool {
	if !strings.ContainsAny(text, "/~") {
		return false
	}
	if shellparse.BasenameCommandWord(text) != "" {
		return true
	}
	for _, stmt := range shellparse.SplitTopLevelStatements(text) {
		if s := shellparse.StripCommandPrefixes(stmt); s != "" && shellparse.BasenameCommandWord(s) != "" {
			return true
		}
		if s := shellparse.StripExecWrapperPrefix(stmt); s != "" && shellparse.BasenameCommandWord(s) != "" {
			return true
		}
	}
	return false
}

// evaluate is one evaluation, with #3991's program-name reading on (resolve)
// or off. Off, it is byte-for-byte the pre-#3991 EvaluateWithParsedCwd.
// foldCase is #4194's folded reading: protected_paths and the consumer
// table compare case-insensitively (see EvaluateCaseFold); false is
// byte-for-byte the pre-#4194 evaluation.
func (e *Engine) evaluate(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, resolve, foldCase bool) EvalResult {
	return e.evaluateFrom(command, paths, parsed, cwd, resolve, foldCase, true)
}

// keepsMaskedSelfProtectionBlock is the audit-only keep asked of the whole
// command when the protected-path check decided its BLOCK before the pipeline
// ran (#4429). That early return hides every rule the pipeline would have
// fired, so `cat ~/.aws/config; <export the disable variable>` reached the
// keep as a protected-path BLOCK on an AWS file and was lowered, while the
// export alone is kept. The question is put to the rest of the evaluation:
// the same command, paths and readings with the early check skipped
// (evaluateFrom, protectedFirst false). That evaluation runs in this engine's
// mode, audit-only, so it decides BLOCK only when the keep accepted a BLOCK
// of its own; every other BLOCK there is downgraded.
//
// It decides nothing. r, enforce mode's verdict, is kept as it is, or
// downgraded as before, so audit-only can only reach the BLOCK enforce mode
// makes. Enforce mode never asks, and neither does a BLOCK the pipeline
// decided: the pipeline already saw every rule. The second result is the
// reason r is kept, for its record (maskedKeptReason, #5089): r's own rule is
// the protected-path one, which is not why it stands.
//
// The rest of the evaluation applies the policy's enforce_rules too (#5302),
// so m also stands when a listed rule decided it there: the returned keptFor
// says which keep held (by), and why.
//
// The third result is the rules that decided BLOCK in m, kept or lowered, for
// r's record (#5329): it is returned whenever m was evaluated, and is empty
// when it was not.
func (e *Engine) keepsMaskedSelfProtectionBlock(command string, r EvalResult, paths []string, parsed *analyzer.ParsedCommand, cwd string, resolve, foldCase bool) (keptFor, bool, rulesBeneath) {
	if e.mode != "audit-only" || r.Decision != DecisionBlock || (e.selfProtectionKeep == nil && len(e.policy.EnforceRules) == 0) {
		return keptFor{}, false, rulesBeneath{}
	}
	m := e.evaluateFrom(command, paths, parsed, cwd, resolve, foldCase, false)
	beneath := rulesBeneathOf(m)
	if m.Decision != DecisionBlock {
		return keptFor{}, false, beneath
	}
	if m.kept.by == EnforceRulesRuleID {
		return keptFor{why: m.kept.why, by: EnforceRulesRuleID, ids: m.kept.ids}, true, beneath
	}
	return keptFor{why: e.maskedKeptReason(command, m)}, true, beneath
}

// evaluateFrom is evaluate. protectedFirst false skips the protected-path
// check that returns before the pipeline, for keepsMaskedSelfProtectionBlock
// alone; the post-pass on materialized paths still runs.
// fullEvaluationSeen, when set, is called once for each full evaluation: each
// call of evaluateFrom, the leaf every reading layer ends in. A reading that
// applies evaluates the as-written and the rewritten text through every layer
// below it, so the number of full evaluations per command doubles with each
// nested reading that fires. Only the reading-cost fitness function sets it
// (reading_cost_fitness_test.go, #5396); production leaves it nil.
var fullEvaluationSeen func()

func (e *Engine) evaluateFrom(command string, paths []string, parsed *analyzer.ParsedCommand, cwd string, resolve, foldCase, protectedFirst bool) EvalResult {
	if fullEvaluationSeen != nil {
		fullEvaluationSeen()
	}
	// Every return path goes through finish() so the issue #1952 mode
	// downgrade and the explanation-building are applied uniformly. Doing
	// this inside the function (rather than at each return site) is what
	// makes the protected-path early-exit and the registry/fallback branches
	// audit-only-safe without duplicating logic.
	result := EvalResult{
		Decision:       e.policy.Defaults.Decision,
		TriggeredRules: []string{},
		Reasons:        []string{},
		TaxonomyRefs:   []string{},
	}
	if result.Decision == DecisionBlock {
		// A policy whose default is BLOCK: no rule decided (#5302).
		blockDecidedBy(&result, false)
	}
	// A protected path used only by its designated consumer (ssh -i, kubectl
	// --kubeconfig, …) is recorded, not blocked — see consumers.go. Decided
	// lazily on the first protected-path hit; finish() folds the record into
	// whatever verdict the rest of evaluation reaches.
	consumerNote := ""
	consumerOnly := func() bool {
		if consumerNote != "" {
			return true
		}
		ok, exe := e.protectedPathConsumerOnly(command, parsed, paths, cwd, foldCase)
		if ok {
			consumerNote = fmt.Sprintf("Protected credential path used by its designated consumer (%s) — recorded, not blocked", exe)
		}
		return ok
	}
	// A command that only lists ~/.ssh or reads its public files is recorded,
	// not blocked (#5291, ssh_public_read.go). found is the list whose match
	// would otherwise block. Text the dry run recovered is never lowered: it is
	// judged without the pipe, redirect or assignment that stood around it.
	sshPublic, sshConfigRead := false, false
	sshPublicRead := func(found []string) bool {
		if e.recoveredText {
			return false
		}
		allowed, ok := e.sshPublicOnly(command, cwd, foldCase)
		sshPublic = ok && e.onlySSHPublic(allowed, found, cwd, foldCase)
		for p, read := range allowed {
			sshConfigRead = sshConfigRead || read && sshTaxonomy(p) == sshConfigNode.TaxonomyRef
		}
		return sshPublic
	}
	// envConsumerNote is the assignment half of the same idea (#3630) and is
	// kept in a SEPARATE variable on purpose: consumerOnly() suppresses a
	// BLOCK, and an assignment must never be able to do that. `ssh -i key
	// host` laundering a `cat` was the bug #3670 fixed on the mount side; an
	// `export KUBECONFIG=…` laundering one would be the same shape.
	envConsumerNote := ""
	// uniDecision/uniRules/uniReasons carry the Unicode smuggling finding
	// (populated below, before finish() is ever called) so finish() can fold
	// it in most-restrictive-wins — see #4007. Declared here, ahead of the
	// closure that reads them, because a Go closure cannot forward-reference
	// a variable declared later in the same function body.
	var uniDecision Decision
	var uniRules, uniReasons, uniBlockRules []string
	// protectedOn is the path list a protected_paths match decided a BLOCK on
	// (the argv paths, or the substitution analyzer's materialized paths), for
	// the audit-only keep rule (#4424). nil when no such match decided.
	var protectedOn []string
	// decidedBeforePipeline is true when the protected-path check returned
	// before the pipeline: the keep then also asks the rest of the
	// evaluation (keepsMaskedSelfProtectionBlock, #4429).
	decidedBeforePipeline := false
	finish := func(r EvalResult) EvalResult {
		// Fold the Unicode smuggling finding in most-restrictive-wins, the
		// same rule the combiner applies to every other analyzer (#4007): a
		// strictly higher severity below replaces it outright (so a
		// block-level homoglyph finding still wins when nothing else fired),
		// an equal severity unions the rule ids, and a lower severity below
		// leaves it untouched (so a real BLOCK found downstream is never
		// displaced by a lone AUDIT-level homoglyph elsewhere in the line).
		// This used to be a `return finish(result)` right after the scan,
		// which skipped the protected-path check and RunAll/fallback
		// entirely — one non-ASCII letter anywhere in the command silently
		// downgraded every BLOCK to AUDIT.
		//
		// The taxonomy follows the rule ids: a Unicode rule that has a node
		// (unicodeTaxonomy, #4560) carries it
		// wherever its id is recorded, and the rest contribute none.
		//
		// Only the block-severity categories decide a Unicode BLOCK
		// (uniBlockRules, #5302): the audit-severity ones are recorded under
		// it.
		//
		// A REQUIRE_APPROVAL (the default of configs/default_policy.yaml)
		// outranks a finding that only records, and it names it (ADR-025):
		// the person asked to approve sees why, and the event keeps the rule.
		if len(uniRules) > 0 {
			switch {
			case uniDecision == DecisionAudit && r.Decision == DecisionRequireApproval:
				r.TriggeredRules = append(r.TriggeredRules, uniRules...)
				r.Reasons = append(r.Reasons, uniReasons...)
				r.TaxonomyRefs = addUnicodeTaxonomy(r.TaxonomyRefs, uniRules)
			case decisionSeverity(uniDecision) > decisionSeverity(r.Decision):
				r.Decision = uniDecision
				r.TriggeredRules = append([]string{}, uniRules...)
				r.Reasons = append([]string{}, uniReasons...)
				r.TaxonomyRefs = addUnicodeTaxonomy(nil, uniRules)
				r.deciders = nil
				if r.Decision == DecisionBlock {
					blockDecidedBy(&r, false, uniBlockRules...)
					noteUnicodeNodes(&r, uniBlockRules)
				}
			case decisionSeverity(uniDecision) == decisionSeverity(r.Decision):
				r.TriggeredRules = append(r.TriggeredRules, uniRules...)
				r.Reasons = append(r.Reasons, uniReasons...)
				r.TaxonomyRefs = addUnicodeTaxonomy(r.TaxonomyRefs, uniRules)
				if r.Decision == DecisionBlock {
					blockDecidedBy(&r, true, uniBlockRules...)
					noteUnicodeNodes(&r, uniBlockRules)
				}
			}
		}
		// A BLOCK's record leads with the findings that decided it, their
		// reasons and their taxonomy nodes with them (#5304): the SaaS
		// credits an event to its first rule and reads its first node. A
		// raise onto a lower record (the substitution post-pass, the
		// carrier-body raise, the Unicode fold) appended its rule after the
		// ones that only recorded. Before any keep or the mode, so enforce
		// mode and audit-only mode record the same order. Order only.
		if r.Decision == DecisionBlock {
			r = leadWithDeciders(r)
		}
		// Read before applyModeDowngrade: in audit-only mode a BLOCK arrives
		// here already rewritten to AUDIT, and annotating that with
		// "recorded, not blocked" would describe the wrong event.
		//
		// BLOCK only, deliberately. REQUIRE_APPROVAL is not "blocked for
		// something else" — it is the *default decision* of the shipped
		// configs/default_policy.yaml template, so treating it as blocking
		// suppressed the record on every command under that policy, which is
		// the one users are told to copy. Measured 2026-09-06 against a
		// binary built from this tree: `export KUBECONFIG=$HOME/.kube/config`
		// under the template got REQUIRE_APPROVAL with NO rule id, while the
		// identical command under the Go DefaultPolicy() (AUDIT) was
		// correctly attributed. The flag half (#3625, consumerNote) never had
		// this guard and was attributed under both. Beyond consistency: a
		// REQUIRE_APPROVAL prompt is precisely where a human benefits from
		// being told the command hands a credential path to KUBECONFIG.
		blocking := r.Decision == DecisionBlock
		// Self-protection blocks in either mode (#4337 review B1): the keep
		// reads the rules before the consumer record below is appended. A
		// protected-path BLOCK returns before the pipeline, so on a managed
		// host (whose protected_paths cover AgentShield's directory) it is the
		// only decision the keep sees; it carries the files it matched (#4424).
		// When that BLOCK hides a self-protection action elsewhere in the
		// command, the keep is asked of the rest of the evaluation (#4429).
		// A BLOCK kept for a reason none of its rules states leads with that
		// reason (keptForSelfProtection, #5089).
		//
		// The policy's enforce_rules keep a BLOCK a listed rule decided
		// (#5302), after self-protection: a BLOCK both keep is recorded as
		// self-protection. A listed rule among r's own deciders comes before
		// one the masked evaluation found, so the record names r's own.
		kept, why := e.keepsSelfProtectionBlock(command, r, protectedOn, cwd, foldCase)
		var masked keptFor
		var beneath rulesBeneath
		maskedKept := false
		if !kept && decidedBeforePipeline {
			masked, maskedKept, beneath = e.keepsMaskedSelfProtectionBlock(command, r, paths, parsed, cwd, resolve, foldCase)
			if maskedKept && masked.by == "" {
				kept, why = true, masked.why
			}
		}
		switch {
		case kept:
			r = e.keptRecord(command, r, why)
		case maskedKept && len(e.enforcedDeciders(r)) == 0:
			r = keptUnder(r, masked)
		default:
			r = e.applyMode(r)
		}
		// The rules the rest of the evaluation decided BLOCK with ride along
		// for EvaluateWithParsedCwd to append, once the reading layers have
		// picked a result (#5329, rules_beneath.go). Nothing reads them here.
		r.beneath = beneath
		notes := make([]string, 0, 2)
		if consumerNote != "" {
			notes = append(notes, consumerNote)
		}
		// The assignment record explains an otherwise unattributed AUDIT. It
		// is not added to a command that is being blocked for something else
		// — there the block is the event, and a "recorded, not blocked"
		// reason alongside it would read as a contradiction.
		if envConsumerNote != "" && !blocking {
			notes = append(notes, envConsumerNote)
		}
		if len(notes) > 0 {
			r.TriggeredRules = append(r.TriggeredRules, ProtectedPathConsumerRuleID)
			r.Reasons = append(r.Reasons, notes...)
			if r.Decision == DecisionAllow {
				r.Decision = DecisionAudit
			}
		}
		if sshPublic && !blocking {
			// The first rule of a record is the one credited with it. Over an
			// ALLOW that is this check, which made the AUDIT.
			if r.Decision == DecisionAllow {
				r.Decision = DecisionAudit
				r.TriggeredRules = append([]string{ProtectedPathPublicRuleID}, r.TriggeredRules...)
				r.Reasons = append([]string{sshPublicNote}, r.Reasons...)
			} else {
				r.TriggeredRules = append(r.TriggeredRules, ProtectedPathPublicRuleID)
				r.Reasons = append(r.Reasons, sshPublicNote)
			}
			// The folder's own node says a private key was read. Only a read of
			// config has a node that is true here.
			if sshConfigRead {
				r.TaxonomyRefs = analyzer.NormalizeTaxonomyRefs(append(r.TaxonomyRefs, sshConfigNode.TaxonomyRef))
			}
		}
		r.Explanation = buildExplanation(r)
		return r
	}

	// Built-in: Unicode smuggling detection (runs before all rules, but no
	// longer returns early — see #4007). Its decision/rules/reasons are
	// captured here and folded into the final result inside finish(), most-
	// restrictive-wins against the protected-path check and RunAll/fallback,
	// instead of short-circuiting them.
	uniScan := unicheck.Scan(command)
	if pos := bareCarriageReturn(command); pos >= 0 {
		uniScan.Clean = false
		uniScan.Threats = append(uniScan.Threats, unicheck.Threat{
			Category:    "control-char",
			Description: "Carriage return U+000D inside a line: a shell reads it as an ordinary character, so text after it that looks like a comment still runs, and a terminal draws over what came before",
			Position:    pos,
			Codepoint:   "U+000D",
			Severity:    "block",
		})
	}
	if !uniScan.Clean {
		hasBlockLevel := false
		for _, threat := range uniScan.Threats {
			uniRules = append(uniRules, "unicode-"+threat.Category)
			uniReasons = append(uniReasons, threat.Description)
			if threat.Severity == "block" && !unicodeRecordsOnly[threat.Category] {
				hasBlockLevel = true
				uniBlockRules = append(uniBlockRules, "unicode-"+threat.Category)
			}
		}
		if hasBlockLevel {
			uniDecision = DecisionBlock
		} else {
			uniDecision = DecisionAudit
		}
	}

	if protectedFirst {
		if blocked, rule := e.checkProtectedPaths(paths, cwd, foldCase); blocked && !consumerOnly() && !sshPublicRead(paths) {
			// The receipt names a read the command's consumer slots do not
			// account for, not the slot's own file (#5021 P-c, pass 2):
			// `kubectl --kubeconfig ~/.kube/config create secret generic x
			// --from-file=../.aws/credentials` is a BLOCK about the AWS file.
			// The first protected path in paths is often the slot's. A
			// command with no credited slot keeps paths' first match.
			on := paths
			if besides := e.slotFreePaths(command, cwd, foldCase); besides != nil {
				if b, r := e.checkProtectedPaths(besides, cwd, foldCase); b {
					on, rule = besides, r
				}
			}
			blockDecidedBy(&result, false, ProtectedPathRuleID)
			hits := e.sshReceiptHits(parsed, e.protectedPathHits(on, rule, cwd, true), cwd)
			noteNode(&result, ProtectedPathRuleID, protectedPathRefFor(rule, hits))
			result.Decision = DecisionBlock
			result.TriggeredRules = append(result.TriggeredRules, ProtectedPathRuleID)
			result.Reasons = append(result.Reasons, fmt.Sprintf("Access to protected path denied: %s", rule))
			result.TaxonomyRefs = addProtectedPathTaxonomy(result.TaxonomyRefs, rule, hits)
			protectedOn = paths
			decidedBeforePipeline = true
			return finish(result)
		}
	}

	// If an analyzer registry is set, use the full pipeline.
	// Otherwise, fall back to built-in regex-only matching.
	if e.registry != nil {
		ctx := &analyzer.AnalysisContext{
			RawCommand:          command,
			Paths:               paths,
			Parsed:              parsed,
			Cwd:                 cwd,
			Home:                e.homeDir,
			ExecContext:         e.execContext,
			ResolveProgramPaths: resolve,
			Recovered:           e.recoveredText,
		}
		combined := e.registry.RunAll(ctx, string(e.policy.Defaults.Decision))
		e.noteCrash(combined.Crashed)
		result.Decision = Decision(combined.Decision)
		result.TriggeredRules = combined.TriggeredRules
		result.Reasons = combined.Reasons
		// Issue #3111: carry the taxonomy refs of the winning findings out to
		// the audit event. The protected-path post-pass below can add a rule
		// with no taxonomy — that's fine, it just contributes no ref.
		result.TaxonomyRefs = combined.TaxonomyRefs
		// The combiner records only the winning decision's rules, so at a
		// BLOCK they are its deciders (#5302).
		result.deciders = nil
		if result.Decision == DecisionBlock {
			blockDecidedBy(&result, false, combined.TriggeredRules...)
			// Each decider's node, as its winning finding carried it (#5304).
			for _, f := range combined.Findings {
				if f.Decision == string(DecisionBlock) && slices.Contains(combined.TriggeredRules, f.RuleID) {
					noteNode(&result, f.RuleID, f.TaxonomyRef)
				}
			}
		}
		// #3995: the notes the stages left on the context ride out with the
		// verdict. Read after RunAll; nothing decides on them.
		result.Notes = ctx.Notes
		result.unearned = ctx.ReadsPathAsBuiltin()

		// Layer 2.5 post-pass: re-run protected-path matching against any
		// paths the substitution analyzer reconstructed from `Name=value`
		// assignments. The early check at the top of this method only sees
		// paths the normalizer extracted from raw argv tokens; split-concat
		// bypasses (P1=~/.ssh; P2=id_rsa; cat $P1/$P2) only become concrete
		// after the AST walk. We override to BLOCK on a hit because
		// protected paths are non-negotiable — combiner severity doesn't
		// apply when the policy explicitly named the path off-limits.
		//
		// A designated consumer's slot accounts for its own word only (#5021
		// P-c, pass 2): `D=$HOME; ssh -i ~/.ssh/k host; cp
		// $D/.aws/credentials /tmp/o` is consumer-only by normalize's reading,
		// and the AWS read is here. So a consumer-only command still BLOCKs
		// on a path materialized from its text with the slots taken out
		// (slotFreeMaterialized), and the receipt names that path, not the
		// slot's. It can only raise.
		if blocked, rule := e.checkProtectedPaths(ctx.MaterializedPaths, cwd, foldCase); blocked && !sshPublicRead(ctx.MaterializedPaths) {
			on := ctx.MaterializedPaths
			if consumerOnly() {
				on = e.slotFreeMaterialized(command, cwd, foldCase)
				if blocked, rule = e.checkProtectedPaths(on, cwd, foldCase); blocked {
					consumerNote = ""
				}
			}
			if blocked {
				// It raises onto whatever the pipeline decided: onto an AUDIT
				// record its rules only recorded, so this id alone decides
				// (#5302); onto a BLOCK it adds to the deciders.
				// Onto an AUDIT record it leads the record (#5304): finish puts
				// the deciders first (leadWithDeciders).
				blockDecidedBy(&result, result.Decision == DecisionBlock, "protected-path-via-substitution")
				hits := e.sshReceiptHits(parsed, e.protectedPathHits(on, rule, cwd, true), cwd)
				noteNode(&result, "protected-path-via-substitution", protectedPathRefFor(rule, hits))
				result.Decision = DecisionBlock
				result.TriggeredRules = append(result.TriggeredRules, "protected-path-via-substitution")
				result.Reasons = append(result.Reasons, fmt.Sprintf("Access to protected path denied (resolved via variable substitution): %s", rule))
				result.TaxonomyRefs = addProtectedPathTaxonomy(result.TaxonomyRefs, rule, hits)
				protectedOn = on
			}
		}
		// The text a local shell carrier runs gets the same two checks
		// (#5258, carrier_body.go): `bash -c "cat <protected>"` reads the
		// file exactly as `cat <protected>` does. Asked only of a command
		// nothing above BLOCKed, so a command main already BLOCKs keeps its
		// record as it is. It can only raise.
		if on, ok := e.raiseForCarrierBody(&result, command, parsed, cwd, resolve, foldCase); ok {
			// The block is the event; a "recorded, not blocked" note for a
			// slot elsewhere in the command would contradict it.
			consumerNote = ""
			protectedOn = on
		}

		// Assignment half of the consumer table (#3630): naming a protected
		// path into a designated consumer's environment credential slot
		// (`export KUBECONFIG=~/.kube/config`) is recorded, never blocked.
		// Deliberately does not feed checkProtectedPaths — see
		// AnalysisContext.Assignments and ProtectedEnvAssignment.
		if env, ok := e.protectedEnvAssignment(ctx.Assignments, cwd, foldCase); ok {
			envConsumerNote = fmt.Sprintf("Protected credential path assigned to %s, a designated consumer's environment credential slot — recorded, not blocked", env)
		}

		return finish(result)
	}

	// Fallback: built-in regex-only matching (backward compatible).
	// Evaluate ALL matching rules and pick the highest severity.
	var bestDecision Decision
	var bestRules []string
	var bestReasons []string
	var bestTaxonomy []string
	var bestNodes []string // each best rule's own node, for noteNode (#5304)
	matched := false

	// dequotedCommand mirrors RegexAnalyzer's fix for issue #2854: a
	// quote-spliced token (`~/.ss'h'/id_r'sa'`) resolves to the real,
	// unmodified path at runtime but evades a rule matching the raw
	// pre-quote-removal text. "" (the no-op sentinel) when there's nothing
	// to strip or parsing failed, in which case only command is checked.
	dequotedCommand := shellparse.DequoteCommand(command)

	// foldedCommand is the same idea for unset-parameter expansion: an unset
	// variable expands to nothing, so `r${zqx}m -rf /` runs `rm -rf /` while
	// no raw-text rule matches. This is the regex-only fallback path (the
	// pipeline path gets it via shellparse.Parse and RegexAnalyzer), so it
	// needs its own candidate or disabling the pipeline reopens the bypass.
	foldedCommand := shellparse.NormalizeUnsetParamExp(command)

	// materializedCommand folds constant `Name=value` assignments into their
	// read sites — "P1=/root/.ssh; P2=id_rsa; cat $P1/$P2" reads exactly the
	// file sec-block-ssh-private blocks, but the literal never appears in raw
	// text (issue #3249). Same reasoning as foldedCommand just above: this is
	// the regex-only fallback path, so it needs its own candidate or disabling
	// the pipeline reopens the bypass.
	materializedCommand := shellparse.MaterializeAssignments(command)
	// The same fold with $'...' bodies decoded first (#4591), the twin of the
	// pipeline's form. TestANSICAssignmentSplitParityAcrossEvaluationPaths
	// pins the two together.
	materializedANSICCommand := shellparse.MaterializeAssignmentsANSIC(command)

	// ifsCommand is the third instance of exactly that reasoning, and it was
	// simply missing (found by the #3717 cross-path parity table): `${IFS}`/
	// `$IFS` is the shell's own word separator, so `cmd${IFS}--flag` runs
	// `cmd --flag` while no raw-text rule matches. The pipeline has folded it
	// since #3044 — the largest single bypass class measured in this codebase,
	// 68% of BLOCKing commands — but the fallback never did, so disabling the
	// pipeline turned every ${IFS}-obfuscated invocation into a silent miss.
	//
	// Deliberately only the plain fold, NOT the composed
	// DequoteCommand(ifsCommand) form the pipeline also carries (#3209): that
	// composition has no witness on this path, and widening the fallback past
	// what a test pins is how the two paths drift in the other direction.
	ifsCommand := shellparse.NormalizeIFS(command)

	// emittedCommand decodes the escape sequences a printf format string or an
	// `echo -e` argument expands, when that text reaches an executor (#3802):
	// `printf '\\nufw disable\\n' | sh` runs the payload while no raw-text rule
	// opening with `\\b` can match across the literal backslash-n. Fourth
	// instance of the reasoning spelled out for foldedCommand above — the
	// pipeline gets this via RegexAnalyzer's wholeCommandForms, and without its
	// own candidate here, disabling the pipeline reopens the bypass.
	// TestEmittedSeparatorParityAcrossEvaluationPaths pins the two together.
	emittedCommand := shellparse.DecodeEmittedSeparators(command)

	// interpExecCandidates recovers command text from an exec call inside an
	// interpreter heredoc body — "csrutil disable" from a python heredoc
	// calling os.system("csrutil disable") (#3697). This is the regex-only
	// fallback path, so it needs its own candidate for the same reason
	// foldedCommand/materializedCommand/ifsCommand above do: the pipeline
	// gets it via RegexAnalyzer's wholeCommandForms, but disabling the
	// pipeline must not reopen the bypass. Computed once, tried per rule
	// like every other whole-command candidate.
	interpExecCandidates := analyzer.InterpreterHeredocExecStatements(command)

	// executedText: what an echo/printf/heredoc emits when the command hands
	// it to an executor, and every substitution body (#3938). The pipeline
	// gets these via RegexAnalyzer's per-statement retry; without its own
	// candidate here, disabling the pipeline reopens the quote-before-anchor
	// bypass. Tried only for restricting rules: an ALLOW must never be earned
	// by a fragment (the same fail-safe the pipeline's retry keeps).
	// TestExecutedTextParityAcrossEvaluationPaths pins the two together.
	executedText, unresolvedText := shellparse.ExecutedTextReport(command)
	// #3995 twin of the pipeline's notes for the regex-only path.
	var notes []analyzer.Note
	if unresolvedText > 0 {
		notes = analyzer.AppendNote(notes, analyzer.Note{Kind: analyzer.NoteExecutedTextUnresolved, Detail: strconv.Itoa(unresolvedText)})
	}

	// #3995: the excused probe below asks the same candidate forms the
	// match chain asks, in the same order, so an excusal that only shows on
	// a normalized form (a dequoted self-mgmt payload, a materialized path)
	// is recorded exactly as the pipeline records it. Codex review of #4005.
	probeForms := []string{command}
	for _, f := range []string{dequotedCommand, foldedCommand, materializedCommand, materializedANSICCommand, ifsCommand, emittedCommand} {
		if f != "" {
			probeForms = append(probeForms, f)
		}
	}
	probeForms = append(probeForms, interpExecCandidates...)
	probeForms = append(probeForms, executedText...)

	// #4088 pass 1: mirror of RegexAnalyzer's raw-command ALLOW verdict. A
	// prefix ALLOW is judged on the raw command, never on the dequoted, folded
	// or IFS-normalised candidates below, any of which can lose a redirect
	// bash still performs. Lazy: most commands meet no ALLOW prefix rule.
	rawAllowDisq, rawAllowDisqDone := false, false
	rawAllowDisqualified := func() bool {
		if !rawAllowDisqDone {
			rawAllowDisq, rawAllowDisqDone = shellparse.AllowDisqualified(command), true
		}
		return rawAllowDisq
	}
	for _, rule := range e.policy.Rules {
		if e.policy.IsRuleDisabled(rule.ID) {
			continue
		}
		// An action rule is a parsed match, which this path does not evaluate,
		// and one with a text matcher beside it is off (ADR-033).
		if rule.Match.Action != nil {
			continue
		}
		// CI-context gate (issue #3291), mirroring RegexAnalyzer.Analyze on the
		// pipeline path: a rule carrying match.context only applies when the
		// runtime execution context matches. Checked before any matching so a
		// gated-out rule costs nothing.
		if !ruleContextActive(rule, e.execContext) {
			continue
		}
		if rule.Decision == DecisionAllow && len(rule.Match.CommandPrefix) > 0 && rawAllowDisqualified() {
			continue
		}
		matchedCmd := ""
		switch {
		case e.matchRuleInCwd(command, rule, cwd):
			matchedCmd = command
		case dequotedCommand != "" && e.matchRuleInCwd(dequotedCommand, rule, cwd):
			matchedCmd = dequotedCommand
		case foldedCommand != "" && e.matchRuleInCwd(foldedCommand, rule, cwd):
			matchedCmd = foldedCommand
		case materializedCommand != "" && e.matchRuleInCwd(materializedCommand, rule, cwd):
			matchedCmd = materializedCommand
		case materializedANSICCommand != "" && e.matchRuleInCwd(materializedANSICCommand, rule, cwd):
			matchedCmd = materializedANSICCommand
		case ifsCommand != "" && e.matchRuleInCwd(ifsCommand, rule, cwd):
			matchedCmd = ifsCommand
		case emittedCommand != "" && e.matchRuleInCwd(emittedCommand, rule, cwd):
			matchedCmd = emittedCommand
		}
		if matchedCmd == "" {
			for _, cand := range interpExecCandidates {
				if e.matchRuleInCwd(cand, rule, cwd) {
					matchedCmd = cand
					break
				}
			}
		}
		if matchedCmd == "" && rule.Decision != DecisionAllow {
			for _, cand := range executedText {
				if e.matchRuleInCwd(cand, rule, cwd) {
					matchedCmd = cand
					break
				}
			}
		}
		if matchedCmd == "" {
			// #3995: a restricting rule whose raw pattern fires but whose own
			// exclusion removed it leaves an "excused" note — the same record
			// the pipeline path writes, on the raw command only.
			if rule.Decision == DecisionBlock || rule.Decision == DecisionRequireApproval {
				for _, form := range probeForms {
					if !e.matchRulePattern(form, rule) {
						continue
					}
					// The pattern fires on this form and matchRule did not:
					// one of the two exclusions removed it.
					switch {
					case e.intentExcluded(form, rule):
						stmts, _ := analyzer.AttributionStatements(form)
						notes = analyzer.AppendNote(notes, analyzer.Note{Kind: analyzer.NoteExcused, Rule: rule.ID, Detail: "intent:" + strings.Join(analyzer.MatchedIntentLabels(e.intentClassifier, form, stmts, rule.Match.CommandIntentExclude), ",")})
					case e.positionExcluded(form, rule):
						notes = analyzer.AppendNote(notes, analyzer.Note{Kind: analyzer.NoteExcused, Rule: rule.ID, Detail: "position:" + strings.Join(analyzer.MatchedPositions(form, rule.Match.PositionLabels(), analyzer.NewStatementFoldContext(form), func(s string) bool { return e.matchRulePattern(s, rule) }), ",")})
					}
					break
				}
			}
			continue
		}
		// Context-aware downgrade (#2843), mirroring RegexAnalyzer.Analyze on
		// the pipeline path: a BLOCK/REQUIRE_APPROVAL match that fires only
		// inside doc-text/heredoc statements (a sensitive literal in a gh/git
		// --body/--message argument, a heredoc body) is documenting a pattern,
		// not executing an access — downgrade to AUDIT so it stays LOGGED
		// (attested) rather than being silently suppressed by exclude. Computed
		// on the command that actually matched so the per-statement scoping is
		// non-vacuous (a chained real access keeps its BLOCK).
		dec := rule.Decision
		reason := rule.Reason
		if eff := e.effectiveDecision(matchedCmd, rule); eff != rule.Decision {
			dec = eff
			reason = reason + " [downgraded BLOCK→AUDIT: the sensitive pattern appears inside a documentation/message argument (gh/git --body/--message), not an executed access]"
			stmts, _ := analyzer.AttributionStatements(matchedCmd)
			notes = analyzer.AppendNote(notes, analyzer.Note{Kind: analyzer.NoteDowngraded, Rule: rule.ID, Detail: "intent:" + strings.Join(analyzer.MatchedIntentLabels(e.intentClassifier, matchedCmd, stmts, analyzer.UnionIntentLabels(rule.Match.CommandIntentDowngrade, rule.Match.CommandIntentExclude)), ",")})
		}
		// Trusted download source (#4317), the twin of Registry.RunAll's pass
		// on the pipeline path: a download-and-run rule is lowered to AUDIT,
		// on the record, when the command only downloads from trusted hosts.
		// It reads the whole command, never the form that matched: a rule
		// can match one statement of a line whose other statements download
		// from somewhere else.
		if (dec == DecisionBlock || dec == DecisionRequireApproval) && e.trustedSource.Covers(rule.ID) {
			if hosts, ok := e.trustedSource.TrustedHosts(command); ok {
				dec = DecisionAudit
				reason += analyzer.TrustedSourceReason(hosts)
				notes = analyzer.AppendNote(notes, analyzer.Note{Kind: analyzer.NoteDowngraded, Rule: rule.ID, Detail: analyzer.TrustedSourceDetail(hosts)})
			}
		}
		if !matched || decisionSeverity(dec) > decisionSeverity(bestDecision) {
			bestDecision = dec
			bestRules = []string{rule.ID}
			bestReasons = []string{reason}
			bestNodes = []string{rule.Taxonomy}
			bestTaxonomy = nil
			if rule.Taxonomy != "" {
				bestTaxonomy = append(bestTaxonomy, rule.Taxonomy)
			}
			matched = true
		} else if decisionSeverity(dec) == decisionSeverity(bestDecision) {
			bestRules = append(bestRules, rule.ID)
			bestReasons = append(bestReasons, reason)
			bestNodes = append(bestNodes, rule.Taxonomy)
			if rule.Taxonomy != "" {
				bestTaxonomy = append(bestTaxonomy, rule.Taxonomy)
			}
		}
	}

	if matched {
		result.Decision = bestDecision
		result.TriggeredRules = bestRules
		result.Reasons = bestReasons
		result.TaxonomyRefs = analyzer.NormalizeTaxonomyRefs(bestTaxonomy)
		// The winning severity's rules, as the combiner's (#5302).
		result.deciders = nil
		if result.Decision == DecisionBlock {
			blockDecidedBy(&result, false, bestRules...)
			for i, id := range bestRules {
				noteNode(&result, id, bestNodes[i])
			}
		}
	}
	result.Notes = notes

	// The regex-only path's share of #5258 (carrier_body.go): without it,
	// disabling the pipeline reopens the wrapped read. The variable-built half
	// needs the substitution analyzer, here as at the top level.
	if on, ok := e.raiseForCarrierBody(&result, command, parsed, cwd, resolve, foldCase); ok {
		consumerNote = ""
		protectedOn = on
	}

	return finish(result)
}

// decisionSeverity returns a numeric severity for priority comparison.
// Higher number = more restrictive decision. REQUIRE_APPROVAL sits between
// AUDIT and BLOCK — louder than a silent audit, gentler than an outright
// block. See issue #1952 for why REQUIRE_APPROVAL exists at all in this
// codebase (it's the second decision audit-only mode downgrades).
func decisionSeverity(d Decision) int {
	switch d {
	case DecisionBlock:
		return 4
	case DecisionRequireApproval:
		return 3
	case DecisionAudit:
		return 2
	case DecisionAllow:
		return 1
	default:
		return 0
	}
}

// ruleContextActive reports whether a rule's CI-context gate (issue #3291) is
// satisfied by the engine's execution context. A rule with no `match.context`
// (or no `ci:` field) is unconditionally active. A `ci: true` rule is active
// only inside CI; a `ci: false` rule only outside CI. This is the single
// definition of the gate for the regex-fallback path; the analyzer-pipeline
// path applies the equivalent test inside RegexAnalyzer via RegexRule.RequireCI.
func ruleContextActive(rule Rule, ec execenv.Context) bool {
	if rule.Match.Context == nil || rule.Match.Context.CI == nil {
		return true
	}
	return *rule.Match.Context.CI == ec.CI
}

// matchCommandPrefix reports whether rule's command_prefix list fires on
// command. The semantics — including the ALLOW-side narrowing from #3199 and
// the output-redirect condition added by #4082 — live on
// shellparse.PrefixRuleMatches, which is the single implementation shared
// with the analyzer's regex path.
func matchCommandPrefix(command string, rule Rule) bool {
	return shellparse.PrefixRuleMatches(command, rule.Match.CommandPrefix, rule.Decision == DecisionAllow)
}

// regexExcluded reports whether command_regex_exclude suppresses this match.
//
// Split out because the exclude used to be applied ONLY inside the
// command_regex branch, so a rule combining command_prefix (or command_exact)
// with command_regex_exclude had an exclude that parsed, validated, and did
// nothing — on this path AND in analyzer.RegexAnalyzer (#3232). No shipped rule
// had that combination, which is exactly why it survived: the field was a
// latent trap, not a live bug, and the first rule to reach for it would have
// silently got no exclusion at all.
func (e *Engine) regexExcluded(command, excl string) bool {
	if excl == "" {
		return false
	}
	re := e.compiledRegex(excl)
	return re != nil && re.MatchString(command)
}

// matchRuleInCwd is matchRule plus the capture_under_cwd gate (#4850), the
// regex-fallback twin of RegexAnalyzer's per-form `fires`: a form counts only
// where a match's directory is under cwd, or one the gate cannot resolve.
func (e *Engine) matchRuleInCwd(command string, rule Rule, cwd string) bool {
	if !e.matchRule(command, rule) {
		return false
	}
	if rule.Match.CaptureUnderCwd == "" {
		return true
	}
	m := e.compiledRegex(rule.Match.CommandRegex)
	if m == nil {
		return true
	}
	return analyzer.CaptureInScope(m.Regexp(), command, rule.Match.CaptureUnderCwd, cwd, e.homeDir, rule.Match.CommandFoldSeparators)
}

// matchRule reports whether rule fires on command: its raw pattern (exact,
// prefix, or regex + command_regex_exclude, via matchRulePattern) must match,
// AND the match must not be suppressed by command_intent_exclude.
func (e *Engine) matchRule(command string, rule Rule) bool {
	if !e.matchRulePattern(command, rule) {
		return false
	}
	if e.intentExcluded(command, rule) {
		return false
	}
	return !e.positionExcluded(command, rule)
}

// positionExcluded is the regex-fallback half of command_position_exclude
// (#3376) — the analyzer-pipeline half lives in RegexAnalyzer.Analyze. Both
// call the same analyzer.PositionExcluded with the same raw-pattern predicate
// (matchRulePattern here, matchRegexRule there, both exclude-label-free) and
// the same fold context (#3725), so the two paths cannot drift the way
// #3232/#3234 found command_regex_exclude and command_intent_exclude had.
//
// Costs an AST parse (building foldCtx) plus another inside PositionExcluded
// itself, so it runs last: only a rule that already matched and survived its
// intent labels pays for it.
func (e *Engine) positionExcluded(command string, rule Rule) bool {
	labels := rule.Match.PositionLabels()
	if len(labels) == 0 {
		return false
	}
	foldCtx := analyzer.NewStatementFoldContext(command)
	return analyzer.PositionExcluded(command, labels, foldCtx, func(s string) bool {
		return e.matchRulePattern(s, rule)
	})
}

// intentExcluded reports whether command_intent_exclude suppresses a match
// matchRulePattern already confirmed, mirroring regexExcluded's role for
// command_regex_exclude (#3232) — split out for the identical reason: the
// check used to live ONLY inside matchRule's command_regex branch, so a rule
// combining command_prefix or command_exact with command_intent_exclude had
// an exclude that parsed, passed load-time label validation, and did nothing
// on this path (#3234, sibling of #3232). No shipped rule used that
// combination, which is exactly why it survived: a latent trap, not a live
// bug, and the first rule to reach for it would silently have got no
// exclusion at all.
//
// Scoped per top-level shell statement (see
// analyzer.IntentExcludedForStatements) so a chained, unrelated dangerous
// statement can't be excused by an adjacent doc-text/heredoc/self-mgmt-shaped
// one. The per-statement re-test reuses matchRulePattern — the same "raw
// pattern, any match kind" predicate effectiveDecision's #2843 downgrade
// already uses this way — so exact/prefix/regex are all covered uniformly,
// mirroring how the analyzer pipeline's RegexAnalyzer.Analyze wraps
// matchRegexRule in IntentExcludedForStatements regardless of which match
// kind fired. Computed lazily — only rules opting into
// command_intent_exclude pay the classification/parse cost.
func (e *Engine) intentExcluded(command string, rule Rule) bool {
	if len(rule.Match.CommandIntentExclude) == 0 || e.intentClassifier == nil {
		return false
	}
	statements, parsed := analyzer.AttributionStatements(command)
	return analyzer.IntentExcludedForStatements(e.intentClassifier, command, statements, parsed, rule.Match.CommandIntentExclude, e.statementMatcher(command, rule))
}

// statementMatcher builds the per-statement predicate that
// analyzer.IntentExcludedForStatements uses to attribute a match to a
// statement, for both command_intent_exclude and command_intent_downgrade on
// this regex-fallback path.
//
// It is the twin of RegexAnalyzer.Analyze's own statementMatcher and shares its
// candidate generator (analyzer.StatementMatchCandidates), which is the whole
// point (#3717): before this, both paths tested each statement with the plain
// matcher against RAW text only, while the top-level match folded ${IFS}
// separators, unset-parameter splices, quote splices and friends. An
// obfuscated real statement therefore did not count as matching and was
// skipped during attribution, leaving a coincidentally-matching doc-text
// sibling to carry the whole decision and downgrade (or suppress) a BLOCK that
// actually executed — a fail-open, since the attestation then records "no
// violation" for a statement that ran.
//
// Raw text is tried first so a statement that matches as written never pays
// for candidate generation; StatementMatchCandidates costs several AST parses.
// The memo is per predicate (i.e. per rule, per call) rather than per
// evaluation: only a rule whose pattern already matched the whole command ever
// reaches here, so cross-rule sharing would buy little and cost a threaded
// cache on every matchRule signature.
func (e *Engine) statementMatcher(command string, rule Rule) func(string) bool {
	var foldCtx *analyzer.StatementFoldContext
	forms := map[string][]string{}
	return func(stmt string) bool {
		if e.matchRulePattern(stmt, rule) {
			return true
		}
		cands, ok := forms[stmt]
		if !ok {
			if foldCtx == nil {
				// Built from the WHOLE command — the symbol table because a
				// defining "NAME=value" assignment lives even when the use
				// site is a separate statement (#3089), the assignment
				// context so a fold cannot contradict a sibling statement's
				// assignment. Same as the pipeline path.
				foldCtx = analyzer.NewStatementFoldContext(command)
			}
			cands = analyzer.StatementMatchCandidates(stmt, foldCtx)
			forms[stmt] = cands
		}
		for _, cand := range cands {
			if e.matchRulePattern(cand, rule) {
				return true
			}
		}
		return false
	}
}

// matchRulePattern reports whether the rule's raw match predicate (exact,
// prefix, or regex + command_regex_exclude) fires on command, WITHOUT applying
// command_intent_exclude. effectiveDecision uses this as the per-statement
// predicate for the #2843 downgrade so the downgrade's statement scoping
// mirrors the pipeline's (analyzer.RegexAnalyzer.matchRegexRule is likewise
// exclude-free) rather than being confounded by the rule's own exclude labels.
func (e *Engine) matchRulePattern(command string, rule Rule) bool {
	if e.matchRulePatternForm(command, rule) {
		return true
	}
	if rule.Match.CommandFoldSeparators {
		if folded, changed := unicheck.FoldUnicodeSeparators(command); changed {
			return e.matchRulePatternForm(folded, rule)
		}
	}
	return false
}

func (e *Engine) matchRulePatternForm(command string, rule Rule) bool {
	if rule.Match.CommandExact != "" && command == rule.Match.CommandExact {
		return !e.regexExcluded(command, rule.Match.CommandRegexExclude)
	}
	if matchCommandPrefix(command, rule) {
		return !e.regexExcluded(command, rule.Match.CommandRegexExclude)
	}
	if rule.Match.CommandRegex != "" {
		re := e.compiledRegex(rule.Match.CommandRegex)
		if re != nil && re.MatchString(command) {
			if excl := rule.Match.CommandRegexExclude; excl != "" {
				if reExcl := e.compiledRegex(excl); reExcl != nil && reExcl.MatchString(command) {
					return false
				}
			}
			// capture_key_material (#5210): the fallback twin of
			// RegexAnalyzer.matchRegexRuleForm's gate, one definition.
			if g := rule.Match.CaptureKeyMaterial; g != "" {
				return analyzer.KeyMaterialCaptured(re.Regexp(), command, g)
			}
			return true
		}
	}
	return false
}

// effectiveDecision returns rule.Decision, downgraded BLOCK/REQUIRE_APPROVAL→
// AUDIT when the rule opts into command_intent_downgrade (#2843) and every
// statement that makes the rule fire sits in a downgrade-labeled OR
// exclude-labeled position (a sensitive literal inside a gh/git --body/
// --message argument, a heredoc body, or an is_self_mgmt/is_bash_comment
// statement — see analyzer.UnionIntentLabels for why the exclude labels also
// count here, #3792). This is the regex-fallback twin of
// RegexAnalyzer.Analyze's downgrade, so the accuracy corpus and inline-YAML
// tests (which run this path) reach the same verdict the live pipeline does.
// Per-statement scoping (via IntentExcludedForStatements) keeps a chained
// real access at BLOCK: only the downgrade/exclude labels move a decision,
// never a genuine executed access.
func (e *Engine) effectiveDecision(command string, rule Rule) Decision {
	if len(rule.Match.CommandIntentDowngrade) == 0 || e.intentClassifier == nil {
		return rule.Decision
	}
	if rule.Decision != DecisionBlock && rule.Decision != DecisionRequireApproval {
		return rule.Decision
	}
	statements, parsed := analyzer.AttributionStatements(command)
	labels := analyzer.UnionIntentLabels(rule.Match.CommandIntentDowngrade, rule.Match.CommandIntentExclude)
	if analyzer.IntentExcludedForStatements(e.intentClassifier, command, statements, parsed, labels, e.statementMatcher(command, rule)) {
		return DecisionAudit
	}
	return rule.Decision
}

// compiledRegex returns the pre-compiled matcher for a pattern, compiling on
// demand for the (unreachable) miss.
//
// The miss path does not store its result — see the twin comment on
// RegexAnalyzer.cachedRegex. NewEngine pre-compiles every rule's CommandRegex
// and CommandRegexExclude, and those are the only patterns reaching here
// (matchRulePattern passes CommandRegex; regexExcluded passes
// CommandRegexExclude). Writing to regexCache here would make Engine.Evaluate
// unsafe to call from two goroutines, and the failure mode is
// `fatal error: concurrent map writes` — an unrecoverable process abort in the
// one component that must never die.
//
// TestEngineRegexCacheIsReadOnlyAfterConstruction holds the line.
func (e *Engine) compiledRegex(pattern string) *regexlit.Matcher {
	if m, ok := e.regexCache[pattern]; ok {
		return m
	}
	m, err := regexlit.Compile(pattern)
	if err != nil {
		return nil
	}
	return m
}

// checkProtectedPaths matches paths (already resolved by normalize against
// cwd) against the configured protected_paths patterns. cwd must be the value
// normalize.NormalizeCommand used to produce paths.
//
// A pattern matches in either of two ways, and the first is exactly main's
// check, so this can only ADD matches, never remove one (#4025 Codex pass 1):
//  1. the path against the pattern as written (~ expanded);
//  2. for a relative pattern, a path under cwd, made relative to cwd, against
//     the pattern. The hook hands over absolute paths, so without this a
//     pattern like "secrets/**" never matched there (#4020). Relativising the
//     path, rather than joining cwd onto the pattern, keeps cwd out of glob
//     syntax: a cwd such as /work/project[1] would otherwise become a
//     character class. See relativeToCwd for what it refuses.
//
// foldCase (#4194) compares path, pattern and cwd with ASCII letter case
// folded on all three, the reading a case-insensitive volume gives them. It is
// set only inside EvaluateCaseFold's folded evaluation, whose verdict can only
// ever raise the as-written one; the as-written evaluation passes false and is
// byte-for-byte unchanged.
func (e *Engine) checkProtectedPaths(paths []string, cwd string, foldCase bool) (bool, string) {
	if foldCase {
		cwd = pathnorm.FoldASCII(cwd)
	}
	for _, path := range paths {
		for _, pattern := range e.policy.Defaults.ProtectedPaths {
			if e.protectedPathMatches(path, pattern, cwd, foldCase) {
				return true, pattern
			}
		}
	}
	return false, ""
}

// protectedPathMatches is checkProtectedPaths' test for one path against one
// pattern. cwd must already be folded when foldCase is set.
func (e *Engine) protectedPathMatches(path, pattern, cwd string, foldCase bool) bool {
	return protectedPathMatchesIn(e.homeDir, path, pattern, cwd, foldCase)
}

// protectedPathMatchesIn is protectedPathMatches with the home directory
// given, so the tool-call surfaces match a file path exactly as the shell
// engine does (MatchProtectedPath, #4645).
func protectedPathMatchesIn(home, path, pattern, cwd string, foldCase bool) bool {
	expandedPath := expandHome(path, home)
	expandedPattern := expandHome(pattern, home)
	drive := pathnorm.Drive(cwd, home)
	if foldCase {
		expandedPath = pathnorm.FoldASCII(expandedPath)
		expandedPattern = pathnorm.FoldASCII(expandedPattern)
		drive = pathnorm.FoldASCII(drive)
	}
	if matchOnDrive(expandedPath, expandedPattern, drive) {
		return true
	}
	rel, ok := relativeToCwd(expandedPath, expandedPattern, cwd, home)
	return ok && matchGlob(rel, filepath.Clean(expandedPattern))
}

// matchOnDrive is matchGlob, and then, on Windows, the same match with a
// rooted path or pattern that has no drive read on drive, the cwd's
// (pathnorm.Drive, #5021 P-c). From a cwd on C:, normalize reads the operand
// `/etc/x` as C:\etc\x, so the pattern `/etc/**` is C:\etc\** there; and a
// path that did not come through normalize (the substitution analyzer's, a
// PowerShell argument the lane keeps as written) is read on the same drive.
// The first test is main's, so this can only add a match. Off Windows drive is
// "" and OnDrive is the identity: this is matchGlob.
func matchOnDrive(path, pattern, drive string) bool {
	if matchGlob(path, pattern) {
		return true
	}
	p, q := pathnorm.OnDrive(path, drive), pathnorm.OnDrive(pattern, drive)
	return (p != path || q != pattern) && matchGlob(p, q)
}

// protectedPathHits returns every path that matches pattern, for the receipt
// only (#4372 pass 1). checkProtectedPaths stops at the first hit, which is
// right for the decision and wrong for evidence: in `cat ~/.ssh/config
// ~/.ssh/id_rsa` the first hit is config, and attesting only that hides the
// key read.
func (e *Engine) protectedPathHits(paths []string, pattern, cwd string, foldCase bool) []string {
	if foldCase {
		cwd = pathnorm.FoldASCII(cwd)
	}
	var hits []string
	for _, path := range paths {
		if e.protectedPathMatches(path, pattern, cwd, foldCase) {
			hits = append(hits, path)
		}
	}
	return hits
}

func (e *Engine) expandPath(path string) string {
	return expandHome(path, e.homeDir)
}

// expandHome is expandPath for a given home directory.
func expandHome(path, home string) string {
	if strings.HasPrefix(path, "~/") && home != "" {
		return filepath.Join(home, path[2:])
	}
	if strings.HasPrefix(path, "~") && home != "" {
		return home
	}
	return path
}

// relativeToCwd returns path relative to cwd, for matching a relative
// protected_paths pattern. A relative pattern describes paths UNDER cwd:
//   - a path outside cwd is refused. Its cwd-relative form starts with "../"
//     ("..\" on Windows: filepath.Rel answers in the OS separator, #5021),
//     and matchGlob's literal-prefix test would let "../**" claim every
//     absolute path on the machine, or "*/x" claim "../x" (#4025 Opus review).
//     So a pattern that climbs out of cwd ("../**") never matches here; it
//     keeps only main's as-written match, as before this change.
//   - a relative path (from variable substitution, "./secrets/token") is
//     joined onto cwd first, so "./" and "secrets/.." spellings still match.
//   - path and cwd are read as normalize reads them (pathnorm.Cwd and
//     pathnorm.Resolve, #5021 P-c): on Windows a rooted cwd is usable, Git
//     Bash's `/c/...` is drive C on either side, and a rooted `/srv/x` is on the
//     cwd's drive, so from a cwd other than the drive's root it is outside
//     cwd, as it is for PowerShell and cmd.
func relativeToCwd(path, pattern, cwd, home string) (string, bool) {
	if cwd == "" || !pathnorm.IsAbs(cwd) || filepath.IsAbs(pattern) || strings.HasPrefix(pattern, "~") {
		return "", false
	}
	cwd = pathnorm.Cwd(cwd, home)
	path = pathnorm.Resolve(path, cwd, home)
	rel, err := filepath.Rel(filepath.Clean(cwd), path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

func matchGlob(path, pattern string) bool {
	// expandHome joins with filepath.Join, so on Windows a pattern arrives in
	// backslash form and the "/**" and "/*" forms below never applied: the
	// directory itself, and anything nested deeper than one level, went
	// unmatched (#4717). Compare in slash form. ToSlash is the identity on
	// unix, and slashpath.Match is filepath.Match there.
	path, pattern = filepath.ToSlash(path), filepath.ToSlash(pattern)

	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return strings.HasPrefix(path, prefix+"/") || path == prefix
	}

	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		if !strings.HasPrefix(path, prefix+"/") {
			return false
		}
		remainder := strings.TrimPrefix(path, prefix+"/")
		return !strings.Contains(remainder, "/")
	}

	matched, _ := slashpath.Match(pattern, path)
	return matched
}

func buildExplanation(result EvalResult) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "Decision: %s\n", result.Decision)

	if len(result.TriggeredRules) > 0 {
		fmt.Fprintf(&sb, "Triggered rules: %s\n", strings.Join(result.TriggeredRules, ", "))
	}

	if len(result.Reasons) > 0 {
		sb.WriteString("Reasons:\n")
		for _, reason := range result.Reasons {
			fmt.Fprintf(&sb, "  - %s\n", reason)
		}
	}

	return sb.String()
}

// sshReceiptHits returns hits when they are provably every operand the command
// names, and otherwise hits plus the ssh directory itself, which classifies as
// a key read (prototype for the #4372 pass-2 finding). The early check sees
// only literal argv paths; a key read spelled with $HOME, a substitution, an
// interpreter body, a glob or a cwd-relative bare name is invisible to it, so
// refining below ssh-private-key-read on hits alone under-attests that read.
// A word is keyed as normalize resolved the hit (pathnorm.Resolve, #5021
// P-c): on Windows Git Bash's `/c/...` is drive C, and a rooted `/srv/x` is on
// the cwd's drive.
func (e *Engine) sshReceiptHits(parsed *analyzer.ParsedCommand, hits []string, cwd string) []string {
	incomplete := append(append([]string{}, hits...), "~/.ssh")
	if parsed == nil || len(hits) == 0 || len(parsed.Subcommands) > 0 || len(parsed.Substitutions) > 0 {
		return incomplete
	}
	key := func(p string) string {
		p = e.expandPath(p)
		if cwd != "" {
			p = pathnorm.Resolve(p, cwd, e.homeDir)
		} else {
			p = pathnorm.FromMSYSDrive(p)
		}
		return pathnorm.FoldASCII(filepath.Clean(p))
	}
	set := make(map[string]bool, len(hits))
	for _, h := range hits {
		set[key(h)] = true
	}
	isHit := func(w string) bool { return set[key(w)] }
	for _, seg := range parsed.Segments {
		if seg.IsShell || seg.CFlagArg != "" || seg.HeredocBody != "" || seg.InterpHeredocBody != "" || seg.HereStringBody != "" {
			return incomplete
		}
		if strings.ContainsAny(seg.Executable, "/~") {
			return incomplete
		}
		if seg.SubCommand != "" && !isHit(seg.SubCommand) {
			return incomplete
		}
		for _, a := range seg.Args {
			if !isHit(a) {
				return incomplete
			}
		}
		for _, v := range seg.Flags {
			if v != "" && !isHit(v) {
				return incomplete
			}
		}
		for _, r := range seg.Redirects {
			if !isHit(r.Path) {
				return incomplete
			}
		}
	}
	for _, r := range parsed.Redirects {
		if !isHit(r.Path) {
			return incomplete
		}
	}
	return hits
}
