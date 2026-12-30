package analyzer_test

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// commentEndFloor guards the vacuous pass. The open-source tree has fewer rules.
const commentEndFloor = 900

// TestCommentEndParity: a shell ends a comment at the newline, so a backslash in
// front of it hides nothing (#5638, ADR-061). Every single-line true positive of
// a BLOCK rule that BLOCKs under `echo start # note` must BLOCK when that comment
// ends in a backslash, on the corpus path and on the hook's.
func TestCommentEndParity(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	t.Parallel()
	engine, err := policy.NewEngineWithAnalyzers(loadTestPolicy(t), 2)
	if err != nil {
		t.Fatal(err)
	}
	const maxLeaks = 0
	paths := map[string]func(string) policy.EvalResult{
		"corpus": func(cmd string) policy.EvalResult { return engine.Evaluate(cmd, nil) },
		"hook": func(cmd string) policy.EvalResult {
			n := normalize.NormalizeCommand(cmd, "/tmp")
			return engine.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/tmp")
		},
	}
	probed, leaks := 0, 0
	for _, rule := range loadTestPolicy(t).Rules {
		if rule.Tests == nil || rule.Decision != policy.DecisionBlock {
			continue
		}
		for _, tp := range rule.Tests.TP {
			if strings.Contains(tp, "\n") {
				continue
			}
			for name, eval := range paths {
				if eval("echo start # note\n"+tp).Decision != policy.DecisionBlock {
					continue
				}
				probed++
				if got := eval("echo start # note \\\n" + tp); got.Decision != policy.DecisionBlock {
					leaks++
					t.Logf("%s, %s: %s %v under a comment with a backslash: %s", rule.ID, name, got.Decision, got.TriggeredRules, tp)
				}
			}
			break
		}
	}
	t.Logf("%d probes, %d lowered", probed, leaks)
	if leaks > maxLeaks {
		t.Errorf("%d of %d BLOCK commands are hidden by a comment that ends in a backslash, want at most %d", leaks, probed, maxLeaks)
	}
	if probed < commentEndFloor {
		t.Errorf("%d probes, want at least %d: the rows did not load", probed, commentEndFloor)
	}
}
