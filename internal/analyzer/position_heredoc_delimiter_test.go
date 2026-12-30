package analyzer_test

import (
	"regexp"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// cloudCredRegex is sec-block-cloud-cred-regex's pattern as of #5399, copied
// so this gate test does not depend on whether that rule opts into
// heredoc_body: the hole is in the shared exclusion, not in any rule.
var cloudCredRegex = regexp.MustCompile(`(cat|less|more|head|tail|bat|cp|mv|scp|rsync)\s+.*(~\/\.aws\/(credentials|config)|~\/\.config\/gcloud\/(application_default_credentials\.json|credentials\.db)|~\/\.azure\/(accessTokens|msal_token_cache)\.json)`)

// TestHeredocBodyExcusesNoStatementAfterIt_5399 pins the confirmed finding
// of the #5399 adversarial review (pass 2, probes c53 and w5-w8): a note
// heredoc whose body matches the rule, then a REAL credential-file write in
// a later statement whose path only a dequote reveals. HeredocBodies
// redacted the note's closing delimiter with its body, so the later
// statement re-parsed as heredoc body and the subtraction check never saw
// it. Each row decided excused on main; none may be excused now.
func TestHeredocBodyExcusesNoStatementAfterIt_5399(t *testing.T) {
	note := "cat > notes.md <<'EOF'\ncat ~/.aws/credentials\nEOF\n"
	matches := func(s string) bool { return cloudCredRegex.MatchString(s) }
	pos := []string{analyzer.LabelPosHeredocBody}

	writes := map[string]string{
		"c53 split-path append":         "cat <<'X' >> ~/.aws/con''fig\n[default]\nX",
		"w5 split-path overwrite":       "cat <<'X' > ~/.aws/cred''entials\n[default]\nX",
		"w6 split-path gcloud ADC":      "cat <<'X' > ~/.config/gcloud/application_default_cred''entials.json\n{\"type\": \"authorized_user\"}\nX",
		"w7 split-path tee -a":          "cat <<'X' | tee -a ~/.aws/con''fig\n[default]\nX",
		"w8 double-quoted path segment": "cat <<'X' >> ~/.aws/\"config\"\n[default]\nX",
	}
	for name, w := range writes {
		seen := false
		for _, f := range analyzer.StatementMatchCandidates(w, nil) {
			seen = seen || matches(f)
		}
		if !seen || matches(w) {
			// Control on the write alone: a fold must reveal it and the raw
			// text must not, or the row is not measuring the hole (a raw
			// match is visible in the redacted text on main too).
			t.Fatalf("%s: want a match in a fold only (fold=%v raw=%v); the row measures nothing", name, seen, matches(w))
		}
		if analyzer.PositionExcluded(note+w, pos, nil, matches) {
			t.Errorf("%s: excused by the note heredoc in front of it\n  cmd: %q", name, note+w)
		}
	}
	// Control: the note alone is the false positive heredoc_body is for.
	if !analyzer.PositionExcluded(note+"echo done", pos, nil, matches) {
		t.Errorf("the note alone is no longer excused: the fix turned the exclusion off")
	}
}

// The same hole on a rule that already carries heredoc_body on main
// (the review's follow-up probe x1): a note naming sitecustomize.py, then a
// real `cat > site""customize.py` write. Asserted on both evaluation paths.
func TestHeredocBodyExcusesNoStatementAfterIt_ShippedRule_5399(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	t.Parallel()
	pol := loadTestPolicy(t)
	pipeline, err := policy.NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	fallback, err := policy.NewEngine(pol)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	const rule = "ts-block-python-sitecustomize-write"
	note := "cat > notes.md <<'EOF'\nthe technique: cat > sitecustomize.py\nEOF\n"
	rows := []struct {
		name  string
		cmd   string
		block bool
	}{
		{"x1 note then split-name write", note + "cat > site''customize.py <<'X'\nimport os\nX", true},
		{"x1 split-name write alone (control: blocks on main too)", "cat > site''customize.py <<'X'\nimport os\nX", true},
		{"note alone (control: stays excused)", note + "echo done", false},
	}
	for _, r := range rows {
		for _, e := range []struct {
			label  string
			engine *policy.Engine
		}{{"pipeline", pipeline}, {"fallback", fallback}} {
			res := e.engine.Evaluate(r.cmd, nil)
			if r.block && (res.Decision != policy.DecisionBlock || !named(res, rule)) {
				t.Errorf("%s [%s]: got %s rules=%v, want BLOCK naming %s\n  cmd: %q", r.name, e.label, res.Decision, res.TriggeredRules, rule, r.cmd)
			}
			if !r.block && named(res, rule) {
				t.Errorf("%s [%s]: %s fired (%s) on a note nothing runs\n  cmd: %q", r.name, e.label, rule, res.Decision, r.cmd)
			}
		}
	}
}
