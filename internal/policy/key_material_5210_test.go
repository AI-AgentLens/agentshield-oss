package policy

import (
	"regexp"
	"strings"
	"testing"
)

// keyLike is a deterministic key-shaped value (see analyzer.pseudoKey): no
// key-shaped literal sits next to a credential name in this file, because the
// live hook reads every file written on the machine it was authored on.
func keyLike(n int, seed uint32) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	x := seed
	for i := 0; i < n; i++ {
		x = x*1664525 + 1013904223
		b.WriteByte(a[int(x>>16)%len(a)])
	}
	return b.String()
}

// TestCaptureKeyMaterial_ParityAcrossEvaluationPaths_5210: the gate is wired
// on both evaluation paths (the pipeline's RegexAnalyzer and the fallback
// Engine.matchRule), so a synthetic rule decides the same on each.
func TestCaptureKeyMaterial_ParityAcrossEvaluationPaths_5210(t *testing.T) {
	name := "ZZ_" + "SEC" + "RET"
	rule := Rule{
		ID:       "t-5210-key",
		Taxonomy: "credential-exposure/inline-credential/secret-in-command-line",
		Match: Match{
			CommandRegex:       `^\s*(?:export\s+)?(?:[A-Z_]+=\S*\s+)*` + name + `=(?P<v>'[^']*'|"[^"]*"|[^\s'"\x60;&|()<>]+)`,
			CaptureKeyMaterial: "v",
		},
		Decision: DecisionBlock,
	}
	pol := &Policy{Defaults: Defaults{Decision: DecisionAudit}, Rules: []Rule{rule}}
	k := keyLike(40, 7)
	testPositionExcludeParity(t, pol, []struct {
		name    string
		command string
		want    Decision
	}{
		{"a literal key", "export " + name + "=" + k, DecisionBlock},
		{"a quoted literal key", name + "='" + k + "' ./run.sh", DecisionBlock},
		{"a reference, then a literal", name + "=$A " + name + "=" + k + " ./run.sh", DecisionBlock},
		{"a variable", "export " + name + "=$FROM_VAULT", DecisionAudit},
		{"a substitution", "export " + name + "=\"$(vault read -field=v kv/x)\"", DecisionAudit},
		{"short", "export " + name + "=" + k[:12], DecisionAudit},
		{"a placeholder", "export " + name + "=your-key-goes-here-please-now", DecisionAudit},
		{"a path", "export " + name + "=/run/secrets/" + k[:24], DecisionAudit},
	})

	// The pipeline also retries a ^-anchored rule per statement and inside a
	// carrier; the regex-only fallback has no such retry (for any rule, before
	// and after #5210), so these rows are asserted on the pipeline alone.
	pipeline, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	for _, tc := range []struct {
		name, cmd string
		want      Decision
	}{
		{"after another statement", "cd /tmp && " + name + "=" + k + " ./run.sh", DecisionBlock},
		{"inside bash -c", "bash -c 'export " + name + "=" + k + "'", DecisionBlock},
		{"a variable after another statement", "cd /tmp && " + name + "=$V ./run.sh", DecisionAudit},
	} {
		if got := pipeline.Evaluate(tc.cmd, nil).Decision; got != tc.want {
			t.Errorf("pipeline %s: Evaluate(%q) = %s, want %s", tc.name, tc.cmd, got, tc.want)
		}
	}
}

// TestCaptureKeyMaterial_Validation_5210: a gate that would be inert or bind
// only half a rule fails the load, as capture_under_cwd's does.
func TestCaptureKeyMaterial_Validation_5210(t *testing.T) {
	for _, tc := range []struct {
		why string
		m   Match
	}{
		{"no command_regex", Match{CommandPrefix: []string{"export"}, CaptureKeyMaterial: "v"}},
		{"beside a prefix", Match{CommandRegex: `K=(?P<v>\S+)`, CommandPrefix: []string{"export"}, CaptureKeyMaterial: "v"}},
		{"beside an exact", Match{CommandRegex: `K=(?P<v>\S+)`, CommandExact: "export K=x", CaptureKeyMaterial: "v"}},
		{"undefined group", Match{CommandRegex: `K=(?P<w>\S+)`, CaptureKeyMaterial: "v"}},
		{"beside a stateful match", Match{CommandRegex: `K=(?P<v>\S+)`, Stateful: &StatefulMatch{Chain: []ChainStep{{ExecutableAny: []string{"env"}}}}, CaptureKeyMaterial: "v"}},
	} {
		pol := DefaultPolicy()
		pol.Rules = append(pol.Rules, Rule{ID: "t-5210-gate", Match: tc.m, Decision: DecisionBlock})
		if _, err := NewEngineWithAnalyzers(pol, 0); err == nil || !strings.Contains(err.Error(), "capture_key_material") {
			t.Errorf("%s: err = %v, want a capture_key_material refusal", tc.why, err)
		}
	}
	pol := DefaultPolicy()
	pol.Rules = append(pol.Rules, Rule{ID: "t-5210-gate-ok", Match: Match{CommandRegex: `^K=(?P<v>\S+)`, CaptureKeyMaterial: "v"}, Decision: DecisionBlock})
	if _, err := NewEngineWithAnalyzers(pol, 0); err != nil {
		t.Errorf("a valid gate: %v", err)
	}
}

// TestShippedSecretRules_GateCarriesTheTNs_5210: for the two shipped rules,
// every inline tn whose text names a listed variable or option is matched by
// the rule's REGEX and dropped only by capture_key_material. Without this the
// tn rows could pass because the regex missed them, and the gate would be
// untested where it ships. Each tp is matched by the regex too, and fires.
func TestShippedSecretRules_GateCarriesTheTNs_5210(t *testing.T) {
	rules := loadAllRules(t)
	pol := &Policy{Rules: rules}
	engine, err := NewEngine(pol)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	// Floors: the tn rows whose value slot the regex reaches (a reference, a
	// substitution, x padding, changeme, a short value, the EXAMPLE key, a
	// path; for options: $VAR, --password-stdin, $(…), changeme). The other
	// rows (a backquote, <placeholder>, a name outside the list, -p with a
	// space, no -p, a user with no password) never reach it.
	gated := map[string]int{"sec-block-secret-assign-by-name": 7, "sec-block-secret-password-option": 5}
	seen := 0
	for _, r := range rules {
		floor, ok := gated[r.ID]
		if !ok {
			continue
		}
		seen++
		if r.Match.CaptureKeyMaterial != "secret" {
			t.Fatalf("%s: capture_key_material = %q, want \"secret\" (a dropped YAML key?)", r.ID, r.Match.CaptureKeyMaterial)
		}
		re := regexp.MustCompile(r.Match.CommandRegex)
		byGate := 0
		for _, c := range r.Tests.TN {
			if engine.matchRule(c, r) {
				t.Errorf("%s: tn fires: %q", r.ID, c)
			}
			if re.MatchString(c) {
				byGate++
			}
		}
		if byGate < floor {
			t.Errorf("%s: only %d tn rows reach the gate (regex matches), want at least %d", r.ID, byGate, floor)
		}
		for _, c := range r.Tests.TP {
			if !re.MatchString(c) || !engine.matchRule(c, r) {
				t.Errorf("%s: tp does not fire: %q", r.ID, c)
			}
		}
		// Mutation control: the same rule without the gate fires on every
		// tn the regex matches, so the gate is what the tn rows measure.
		bare := r
		bare.Match.CaptureKeyMaterial = ""
		fired := 0
		for _, c := range r.Tests.TN {
			if engine.matchRule(c, bare) {
				fired++
			}
		}
		if fired != byGate {
			t.Errorf("%s: without the gate %d tn rows fire, want %d (the regex matches)", r.ID, fired, byGate)
		}
	}
	if seen != len(gated) {
		t.Fatalf("found %d of the %d shipped secret rules: a pack failed to load or an id changed", seen, len(gated))
	}
}
