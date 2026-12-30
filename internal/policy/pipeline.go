package policy

import (
	"fmt"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/datalabel"
	"github.com/AI-AgentLens/agentshield/internal/guardian"
	"github.com/AI-AgentLens/agentshield/internal/regexlit"
)

// BuildAnalyzerPipeline creates a full analyzer registry from the engine's policy rules.
// The pipeline runs: regex → structural → semantic, combined with most_restrictive strategy.
// This is the standard pipeline for production use.
//
// Returns an error if the data label engine fails to initialize (e.g., invalid
// customer regex or unknown validator name). Per BUG-DL-007, init errors are
// surfaced to callers instead of silently disabling Layer 7.
func BuildAnalyzerPipeline(pol *Policy, maxParseDepth int) (*analyzer.Registry, error) {
	return buildAnalyzerPipeline(pol, maxParseDepth, nil)
}

// buildAnalyzerPipeline is BuildAnalyzerPipeline with the matchers the caller
// has already compiled for pol's rules (analyzer.NewRegexAnalyzerWithMatchers);
// nil compiles every pattern here.
func buildAnalyzerPipeline(pol *Policy, maxParseDepth int, compiled map[string]*regexlit.Matcher) (*analyzer.Registry, error) {
	if maxParseDepth <= 0 {
		maxParseDepth = 2
	}

	// Convert policy rules to analyzer-side types.
	// Each rule goes to the analyzer matching its match type.
	var regexRules []analyzer.RegexRule
	var structuralRules []analyzer.StructuralRule
	var actionRules []analyzer.ActionRule
	var dataflowRules []analyzer.DataflowRule
	var semanticRules []analyzer.UserSemanticRule
	var statefulRules []analyzer.StatefulRule

	for _, r := range pol.Rules {
		// Honor user opt-out from ~/.agentshield/policy.yaml `disable_rules:`.
		// Skipping at registration is cleaner than filtering findings later —
		// disabled rules never get evaluated, never produce findings, never
		// show up in audit logs as "fired then suppressed."
		if pol.IsRuleDisabled(r.ID) {
			continue
		}

		// Action match → StructuralAnalyzer. It carries no other matcher, so
		// nothing below applies to it, and a rule that has one anyway is off as
		// a whole. It is skipped before the checks below, which fail the engine:
		// a fault in an action rule costs that rule only, and
		// Policy.ConfigWarnings reports it (ADR-033).
		if r.Match.Action != nil {
			if rule, ok := compileActionRule(r); ok {
				actionRules = append(actionRules, rule)
			}
			continue
		}

		// Validate intent-exclude labels at load time — silent typos would
		// suppress nothing and produce stealth FPs. Fail loud instead.
		for _, label := range r.Match.CommandIntentExclude {
			if !analyzer.IsValidIntentLabel(label) {
				return nil, fmt.Errorf("rule %q: unknown intent label %q in command_intent_exclude", r.ID, label)
			}
		}
		// Same validation for downgrade labels — a typo would silently never
		// downgrade, reinstating the FP the rule opted out of.
		for _, label := range r.Match.CommandIntentDowngrade {
			if !analyzer.IsValidIntentLabel(label) {
				return nil, fmt.Errorf("rule %q: unknown intent label %q in command_intent_downgrade", r.ID, label)
			}
		}

		// Position labels get the same load-time validation, and need it more:
		// the exclusion only ever runs after a match has already fired, so a
		// typo here is invisible in every test that asserts the rule DOES
		// fire, and only shows up as the false positive the rule opted out of.
		for _, label := range r.Match.CommandPositionExclude {
			if !analyzer.IsValidPositionLabel(label) {
				return nil, fmt.Errorf("rule %q: unknown position label %q in command_position_exclude", r.ID, label)
			}
		}

		// CI-context gate validation (issue #3291): match.context is a
		// precondition on a regex-family predicate, not a matcher of its own.
		// Reject it on a structural/dataflow/semantic/stateful rule at load
		// time — those analyzers do not consult the gate, so silently accepting
		// it would ship a rule whose CI scoping does nothing (the recurring
		// "inert match field" trap CLAUDE.md warns about). Fail loud instead.
		hasRegexFamily := r.Match.CommandExact != "" || len(r.Match.CommandPrefix) > 0 || r.Match.CommandRegex != ""
		if r.Match.Context != nil {
			if !hasRegexFamily {
				return nil, fmt.Errorf("rule %q: match.context requires a command_regex/command_prefix/command_exact predicate — it is not supported on structural/dataflow/semantic/stateful rules", r.ID)
			}
			if r.Match.Structural != nil || r.Match.Dataflow != nil || r.Match.Semantic != nil || r.Match.Stateful != nil {
				return nil, fmt.Errorf("rule %q: match.context cannot be combined with a structural/dataflow/semantic/stateful match — the gate would apply only to the regex portion", r.ID)
			}
		}

		if err := validateCaptureUnderCwd(r); err != nil {
			return nil, err
		}
		if err := validateChainFileSteps(r); err != nil {
			return nil, err
		}

		// Regex/prefix/exact match → RegexAnalyzer
		if hasRegexFamily {
			regexRules = append(regexRules, analyzer.RegexRule{
				ID:                 r.ID,
				Decision:           string(r.Decision),
				Confidence:         r.Confidence,
				Reason:             r.Reason,
				Taxonomy:           r.Taxonomy,
				Exact:              r.Match.CommandExact,
				Prefixes:           r.Match.CommandPrefix,
				Regex:              r.Match.CommandRegex,
				RegexExclude:       r.Match.CommandRegexExclude,
				IntentExclude:      r.Match.CommandIntentExclude,
				IntentDowngrade:    r.Match.CommandIntentDowngrade,
				PositionExclude:    r.Match.PositionLabels(),
				FoldSeparators:     r.Match.CommandFoldSeparators,
				RequireCI:          contextRequireCI(r.Match),
				CaptureUnderCwd:    r.Match.CaptureUnderCwd,
				CaptureKeyMaterial: r.Match.CaptureKeyMaterial,
			})
		}

		// Structural match → StructuralAnalyzer
		if r.Match.Structural != nil {
			structuralRules = append(structuralRules, withRuleMetadata(structuralRuleOf(r.Match.Structural), r))
		}

		// Dataflow match → DataflowAnalyzer
		if r.Match.Dataflow != nil {
			dataflowRules = append(dataflowRules, convertDataflowRule(r))
		}

		// Semantic match → SemanticAnalyzer
		if r.Match.Semantic != nil {
			semanticRules = append(semanticRules, convertSemanticRule(r))
		}

		// Stateful match → StatefulAnalyzer
		if r.Match.Stateful != nil {
			statefulRules = append(statefulRules, convertStatefulRule(r))
		}
	}

	regex := analyzer.NewRegexAnalyzerWithMatchers(regexRules, compiled)
	structural := analyzer.NewStructuralAnalyzer(maxParseDepth)
	structural.SetUserRules(structuralRules)
	structural.SetActionRules(actionRules)
	// Layer 2.5: substitute constant `Name=value` assignments through the AST
	// so split-concat bypasses (P1=~/.ssh; P2=id_rsa; cat $P1/$P2) surface a
	// concrete path the engine can re-check after the pipeline. Stateless,
	// produces no findings — pure enrichment of ctx.MaterializedPaths.
	substitution := analyzer.NewSubstitutionAnalyzer()
	semantic := analyzer.NewSemanticAnalyzer()
	semantic.SetUserRules(semanticRules)
	dataflow := analyzer.NewDataflowAnalyzer()
	dataflow.SetUserRules(dataflowRules)
	stateful := analyzer.NewStatefulAnalyzer()
	stateful.SetUserRules(statefulRules)
	guard := guardian.NewGuardianAnalyzer(guardian.NewHeuristicProvider())

	// IntentClassifier runs first so ctx.CommandFacts is populated for every
	// downstream analyzer. Like SubstitutionAnalyzer, it produces no findings
	// — pure enrichment. Rules opt into label-based exclusion via YAML
	// command_intent_exclude (replacing the {{DOC_CONTEXT}} regex macro).
	intentClassifier := analyzer.NewIntentClassifier()

	// ORDERING COUPLING: structural is the single parser-enricher — it populates
	// ctx.Parsed for everything after it. semantic, dataflow, and stateful all
	// silently no-op when ctx.Parsed == nil, so structural MUST run before them.
	// intentClassifier and substitution are enrichment-only (produce no findings).
	analyzers := []analyzer.Analyzer{intentClassifier, regex, structural, substitution, semantic, dataflow, stateful, guard}

	// Runtime skill-artifact hash verification (Comply#3029 / #2950). Runs
	// after structural so ctx.Parsed is populated for script-path extraction.
	// Conditional-append like the data-label analyzer: NewArtifactHashAnalyzer
	// returns nil unless AGENTSHIELD_ARTIFACT_MANIFEST names a loadable
	// manifest, so per-command cost is zero when the feature is off.
	if art := analyzer.NewArtifactHashAnalyzer(); art != nil {
		analyzers = append(analyzers, art)
	}

	// Opt-in outbound destination allowlist (#4437). Registered only when the
	// operator's policy says `network.enforce_allowlist: true`; absent, false
	// or an invalid value registers nothing, so every decision is exactly what
	// it was before the switch existed. An invalid value is a config warning
	// (Policy.ConfigWarnings), never an error here: an error from this
	// function makes every command an eval-error AUDIT. Runs after structural,
	// whose ctx.Parsed it reads.
	if egress := egressAllowlistAnalyzer(pol); egress != nil {
		analyzers = append(analyzers, egress)
	}

	// Conditionally add data label analyzer (Layer 7) when labels are configured.
	// Zero cost when DataLabels is empty — no analyzer instantiated.
	if len(pol.DataLabels) > 0 {
		dlConfigs := convertDataLabels(pol.DataLabels)
		engine, err := datalabel.NewEngine(dlConfigs)
		if err != nil {
			// Surface the init failure — silent fail-open leaves the customer
			// with zero Layer 7 protection and no actionable error (BUG-DL-007).
			return nil, fmt.Errorf("data label engine init failed: %w", err)
		}
		if engine != nil {
			analyzers = append(analyzers, analyzer.NewDataLabelAnalyzer(engine))
		}
	}

	registry := analyzer.NewRegistry(
		analyzers,
		analyzer.NewCombiner(analyzer.StrategyMostRestrictive),
	)
	// Trusted download source (#4317): always attached, because loopback is
	// trusted with no configuration. An entry that cannot be read is a
	// config warning (Policy.ConfigWarnings), never an error here.
	registry.SetTrustedSource(trustedSource(pol))
	return registry, nil
}

// validateCaptureUnderCwd refuses a capture_under_cwd gate (#4850) that
// would be inert or ambiguous: one on a rule with no command_regex, beside a
// command_prefix or command_exact (whose match has no group to read), beside a
// structural/dataflow/semantic/stateful match (the gate would bind only the
// regex half), or naming a group the regex does not define.
func validateCaptureUnderCwd(r Rule) error {
	if err := validateCaptureGate(r, "capture_under_cwd", r.Match.CaptureUnderCwd); err != nil {
		return err
	}
	// capture_key_material (#5210) has the same placement rules: a gate on a
	// group of command_regex, which a prefix, an exact or another match kind
	// has no group to read.
	return validateCaptureGate(r, "capture_key_material", r.Match.CaptureKeyMaterial)
}

func validateCaptureGate(r Rule, field, g string) error {
	if g == "" {
		return nil
	}
	m := r.Match
	switch {
	case m.CommandRegex == "":
		return fmt.Errorf("rule %q: match.%s requires a command_regex", r.ID, field)
	case m.CommandExact != "" || len(m.CommandPrefix) > 0:
		return fmt.Errorf("rule %q: match.%s cannot be combined with command_prefix or command_exact", r.ID, field)
	case m.Structural != nil || m.Dataflow != nil || m.Semantic != nil || m.Stateful != nil:
		return fmt.Errorf("rule %q: match.%s cannot be combined with a structural/dataflow/semantic/stateful match", r.ID, field)
	case !analyzer.CaptureGroupDefined(m.CommandRegex, g):
		return fmt.Errorf("rule %q: match.%s names group %q, which command_regex does not define", r.ID, field, g)
	}
	return nil
}

// redirectOpSpellings are the operators shellparse records in Redirect.Op
// (redirectOpString: mvdan/sh's spellings). A chain step's redirect_ops_any
// entry outside this set could never match, so it fails load instead of
// shipping an inert predicate.
var redirectOpSpellings = map[string]bool{
	">": true, ">>": true, "<": true, "<>": true, "<&": true, ">&": true, ">|": true, ">>|": true,
	"<<": true, "<<-": true, "<<<": true, "&>": true, "&>|": true, "&>>": true, "&>>|": true,
}

// validateChainFileSteps refuses the #5210 chain-step predicates where they
// would be inert: an unknown redirect_ops_any spelling, or an
// args_written_file / executable_written_file step with no stdout_to_file
// step before it, whose "written file" would always be empty.
func validateChainFileSteps(r Rule) error {
	if r.Match.Stateful == nil {
		return nil
	}
	writer := false
	for i, step := range r.Match.Stateful.Chain {
		for _, op := range step.RedirectOpsAny {
			if !redirectOpSpellings[op] {
				return fmt.Errorf("rule %q: chain step %d: unknown redirect_ops_any operator %q", r.ID, i, op)
			}
		}
		if (step.ArgsWrittenFile || step.ExecutableWrittenFile) && !writer {
			return fmt.Errorf("rule %q: chain step %d: args_written_file/executable_written_file needs an earlier step with stdout_to_file", r.ID, i)
		}
		if step.StdoutToFile {
			writer = true
		}
	}
	return nil
}

// contextRequireCI extracts the CI-context gate (issue #3291) from a Match for
// the RegexAnalyzer. Returns nil (no gate) when match.context or its ci: field
// is absent, so an ungated rule behaves exactly as before.
func contextRequireCI(m Match) *bool {
	if m.Context == nil {
		return nil
	}
	return m.Context.CI
}

// structuralRuleOf converts a StructuralMatch into an analyzer.StructuralRule
// (crossing the package boundary without import cycles). withRuleMetadata adds
// the rule it belongs to.
func structuralRuleOf(sm *StructuralMatch) analyzer.StructuralRule {
	return analyzer.StructuralRule{
		Executable:      []string(sm.Executable),
		SubCommand:      sm.SubCommand,
		FlagsAll:        sm.FlagsAll,
		FlagsAny:        sm.FlagsAny,
		FlagsNone:       sm.FlagsNone,
		ArgsAny:         sm.ArgsAny,
		ArgsNone:        sm.ArgsNone,
		HasPipe:         sm.HasPipe,
		PipeTo:          sm.PipeTo,
		PipeToFlagsNone: sm.PipeToFlagsNone,
		PipeToRunsStdin: sm.PipeToRunsStdin,
		PipeFrom:        sm.PipeFrom,
		Negate:          sm.Negate,
	}
}

func withRuleMetadata(sr analyzer.StructuralRule, r Rule) analyzer.StructuralRule {
	sr.ID = r.ID
	sr.Decision = string(r.Decision)
	sr.Confidence = r.Confidence
	sr.Reason = r.Reason
	sr.Taxonomy = r.Taxonomy
	return sr
}

// convertDataflowRule converts a policy.Rule with a DataflowMatch into
// an analyzer.DataflowRule.
func convertDataflowRule(r Rule) analyzer.DataflowRule {
	dm := r.Match.Dataflow
	return analyzer.DataflowRule{
		ID:         r.ID,
		Decision:   string(r.Decision),
		Confidence: r.Confidence,
		Reason:     r.Reason,
		Taxonomy:   r.Taxonomy,
		Source: analyzer.DataflowRuleEndpoint{
			Type:     dm.Source.Type,
			Paths:    dm.Source.Paths,
			Commands: dm.Source.Commands,
		},
		Sink: analyzer.DataflowRuleEndpoint{
			Type:     dm.Sink.Type,
			Paths:    dm.Sink.Paths,
			Commands: dm.Sink.Commands,
		},
		Via:    dm.Via,
		Negate: dm.Negate,
	}
}

// convertSemanticRule converts a policy.Rule with a SemanticMatch into
// an analyzer.UserSemanticRule.
func convertSemanticRule(r Rule) analyzer.UserSemanticRule {
	sm := r.Match.Semantic
	return analyzer.UserSemanticRule{
		ID:         r.ID,
		Decision:   string(r.Decision),
		Confidence: r.Confidence,
		Reason:     r.Reason,
		Taxonomy:   r.Taxonomy,
		Intent:     sm.Intent,
		IntentAny:  sm.IntentAny,
		RiskMin:    sm.RiskMin,
		Negate:     sm.Negate,
	}
}

// convertStatefulRule converts a policy.Rule with a StatefulMatch into
// an analyzer.StatefulRule.
func convertStatefulRule(r Rule) analyzer.StatefulRule {
	sm := r.Match.Stateful
	chain := make([]analyzer.ChainStepRule, len(sm.Chain))
	for i, step := range sm.Chain {
		chain[i] = analyzer.ChainStepRule{
			ExecutableAny:         step.ExecutableAny,
			FlagsAny:              step.FlagsAny,
			FlagsNone:             step.FlagsNone,
			RunsStdin:             step.RunsStdin,
			ArgsAny:               step.ArgsAny,
			SubcommandAny:         step.SubcommandAny,
			RedirectOpsAny:        step.RedirectOpsAny,
			StdoutToFile:          step.StdoutToFile,
			ArgsWrittenFile:       step.ArgsWrittenFile,
			ExecutableWrittenFile: step.ExecutableWrittenFile,
			Operator:              step.Operator,
		}
	}
	return analyzer.StatefulRule{
		ID:         r.ID,
		Decision:   string(r.Decision),
		Confidence: r.Confidence,
		Reason:     r.Reason,
		Taxonomy:   r.Taxonomy,
		Chain:      chain,
		Negate:     sm.Negate,
	}
}

// convertDataLabels converts policy.DataLabel YAML types to engine-side
// datalabel.DataLabelConfig types (crossing the package boundary).
func convertDataLabels(labels []DataLabel) []datalabel.DataLabelConfig {
	configs := make([]datalabel.DataLabelConfig, len(labels))
	for i, dl := range labels {
		cfg := datalabel.DataLabelConfig{
			ID:         dl.ID,
			Name:       dl.Name,
			Decision:   string(dl.Decision),
			Confidence: dl.Confidence,
			Reason:     dl.Reason,
			Patterns:   make([]datalabel.PatternConfig, len(dl.Patterns)),
		}
		if cfg.Confidence == 0 {
			cfg.Confidence = 0.90
		}
		for j, p := range dl.Patterns {
			cfg.Patterns[j] = datalabel.PatternConfig{
				Regex:         p.Regex,
				Keywords:      p.Keywords,
				CaseSensitive: p.CaseSensitive,
				Context:       p.Context,
				Validator:     p.Validator,
			}
		}
		if dl.ScanScope != nil {
			cfg.ScanScope = datalabel.ScanScopeConfig{
				Tools:        dl.ScanScope.Tools,
				Directions:   dl.ScanScope.Directions,
				MaxScanBytes: dl.ScanScope.MaxScanBytes,
				Shell:        dl.ScanScope.Shell,
			}
		}
		configs[i] = cfg
	}
	return configs
}

// NewEngineWithAnalyzers creates an engine with the full analyzer pipeline enabled.
func NewEngineWithAnalyzers(p *Policy, maxParseDepth int) (*Engine, error) {
	engine, err := NewEngine(p)
	if err != nil {
		return nil, err
	}
	// The engine has compiled every rule's command_regex and
	// command_regex_exclude (NewEngine); the regex analyzer reads the same
	// patterns, so it shares those matchers.
	registry, err := buildAnalyzerPipeline(p, maxParseDepth, engine.regexCache)
	if err != nil {
		return nil, err
	}
	engine.SetRegistry(registry)
	return engine, nil
}

// DataLabelScrubber returns a function that finds every span one of labels
// matches (datalabel.Engine.Spans), for AuditEvent.WithScrubber, whose
// Redacted() masks them as "[LABEL:<id>]" together with the secrets in the
// same text (#4448, #4813), or nil when there are no labels. err is the
// labels' compile error: then no scrubber can be built, and the caller
// decides what the record does without one (the pipeline refuses to build on
// the same error, BuildAnalyzerPipeline, so an evaluated event never meets
// it; a fail-safe one withholds its text, #4805).
func DataLabelScrubber(labels []DataLabel) (func(string) []datalabel.Span, error) {
	if len(labels) == 0 {
		return nil, nil
	}
	engine, err := datalabel.NewEngine(convertDataLabels(labels))
	if err != nil {
		return nil, err
	}
	if engine == nil {
		return nil, nil
	}
	return engine.Spans, nil
}
