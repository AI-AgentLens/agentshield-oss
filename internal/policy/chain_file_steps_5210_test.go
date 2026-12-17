package policy

import (
	"strings"
	"testing"
)

// TestChainFileSteps_Validation_5210: a #5210 chain-step predicate that could
// never match fails the load instead of shipping inert.
func TestChainFileSteps_Validation_5210(t *testing.T) {
	for _, tc := range []struct {
		why   string
		chain []ChainStep
		want  string
	}{
		{"unknown redirect spelling", []ChainStep{{ExecutableAny: []string{"cat"}, RedirectOpsAny: []string{"<<<<"}}}, "redirect_ops_any"},
		{"args_written_file with no writer", []ChainStep{{ExecutableAny: []string{"sh"}, ArgsWrittenFile: true}}, "stdout_to_file"},
		{"executable_written_file with no writer", []ChainStep{{ExecutableWrittenFile: true}}, "stdout_to_file"},
		{"the writer comes after the reader", []ChainStep{{ExecutableAny: []string{"sh"}, ArgsWrittenFile: true}, {ExecutableAny: []string{"cat"}, StdoutToFile: true}}, "stdout_to_file"},
	} {
		pol := DefaultPolicy()
		pol.Rules = append(pol.Rules, Rule{ID: "t-5210", Match: Match{Stateful: &StatefulMatch{Chain: tc.chain}}, Decision: DecisionAudit})
		if _, err := NewEngineWithAnalyzers(pol, 0); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want a refusal naming %s", tc.why, err, tc.want)
		}
	}
	pol := DefaultPolicy()
	pol.Rules = append(pol.Rules, Rule{ID: "t-5210-ok", Match: Match{Stateful: &StatefulMatch{Chain: []ChainStep{
		{ExecutableAny: []string{"cat"}, RedirectOpsAny: []string{"<<<"}, StdoutToFile: true},
		{ExecutableAny: []string{"sh"}, ArgsWrittenFile: true},
		{ExecutableWrittenFile: true},
	}}}, Decision: DecisionAudit})
	if _, err := NewEngineWithAnalyzers(pol, 0); err != nil {
		t.Errorf("a valid chain: %v", err)
	}
}
