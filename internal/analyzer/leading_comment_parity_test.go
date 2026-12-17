package analyzer_test

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// Leading-comment parity.
//
// # The rule
//
// A shell skips the comment lines above a command, so they must change
// nothing: a command under comment lines gets the decision and the record it
// gets with nothing above it.
//
// # The two defects this pins
//
// #5339, a comment line excused the command. The intent label is_bash_comment
// was true for any command text that STARTS with `#`, and for a command of
// one statement the labels were read on the whole text. One comment line in
// front of a single command excused it for every rule that lists the label
// (656 rules, 380 of them BLOCK):
//
//	cat /etc/shadow            -> BLOCK sec-block-etc-shadow
//	# note
//	cat /etc/shadow            -> AUDIT, no rule named
//
// On their own true-positive rows 340 of 1,019 BLOCK rules decided lower
// under a comment line and 42 more were no longer named.
//
// #5340, a comment line blocked or recorded a harmless command. Text rules
// read the comment's own text, and a rule anchored at the start of the text
// (an ALLOW among them) stopped applying.
//
// # What is asserted
//
// For every rule with inline rows, on each single-line row, true positive and
// true negative alike: the row under `# note` decides exactly as the row
// alone, decision and rule ids. For the true-positive rows of BLOCK rules the
// same holds under four more comment-only heads.
//
// The rows above are evaluated as the corpus evaluates a command, with no
// argv paths. The true-positive rows of BLOCK rules are evaluated a second
// time as the hook evaluates one, with the command's normalized paths and a
// working directory, under a plain comment line and under one that holds a
// heredoc marker. That marker makes the normalizer return no paths for the
// whole text, which once cost the command below its protected-path check
// (the review of #5340).
//
// There is no baseline file. The count must be zero.

// leadingCommentHeads are comment-only text a shell skips before the command.
var leadingCommentHeads = []struct{ label, text string }{
	{"comment", "# note\n"},
	{"shebang", "#!/bin/bash\n"},
	{"comment+blank", "# note\n\n"},
	{"indented", "  # note\n"},
	{"two comments", "# one\n# two\n"},
}

// leadingCommentFloor guards the vacuous pass: if the packs stop loading or
// the rules stop carrying inline rows, nothing is tested and nothing fails.
// Measured 1,019 BLOCK rules on 2026-12-11; the open-source tree has fewer.
const leadingCommentFloor = 300

func TestLeadingCommentParity(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	t.Parallel()

	pol := loadTestPolicy(t)
	engine, err := policy.NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("failed to create pipeline engine: %v", err)
	}

	type head = struct{ label, text string }
	asCorpus := func(cmd string) policy.EvalResult { return engine.Evaluate(cmd, nil) }
	asHook := func(cmd string) policy.EvalResult {
		n := normalize.NormalizeCommand(cmd, "/tmp")
		return engine.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/tmp")
	}
	hookHeads := []head{
		{"hook call, comment", "# note\n"},
		{"hook call, heredoc marker in the comment", "# see cat " + "<" + "<EOF\n"},
	}

	differ := map[string]string{} // rule id -> first differing head and row
	blockRules, rows, evals := 0, 0, 0
	compare := func(rule policy.Rule, row string, heads []head, eval func(string) policy.EvalResult) {
		want := eval(row)
		for _, h := range heads {
			evals++
			got := eval(h.text + row)
			if got.Decision == want.Decision && slices.Equal(got.TriggeredRules, want.TriggeredRules) {
				continue
			}
			if _, dup := differ[rule.ID]; !dup {
				differ[rule.ID] = string(want.Decision) + " " + strings.Join(want.TriggeredRules, ",") + "  ->  " +
					string(got.Decision) + " " + strings.Join(got.TriggeredRules, ",") + "  under " + h.label + ": " + row
			}
		}
	}
	check := func(rule policy.Rule, row string, heads int) {
		rows++
		compare(rule, row, leadingCommentHeads[:heads], asCorpus)
		if heads > 1 {
			compare(rule, row, hookHeads, asHook)
		}
	}
	for _, rule := range pol.Rules {
		if rule.Tests == nil {
			continue
		}
		named := false
		for _, tp := range rule.Tests.TP {
			// A multi-line row is a heredoc or a script. A line added above
			// it is still a comment, but keep the probe to rows whose only
			// change is the comment line.
			if strings.Contains(tp, "\n") {
				continue
			}
			heads := 1
			if rule.Decision == policy.DecisionBlock {
				heads = len(leadingCommentHeads)
				if !named && slices.Contains(engine.Evaluate(tp, nil).TriggeredRules, rule.ID) {
					named = true
					blockRules++
				}
			}
			check(rule, tp, heads)
		}
		for _, tn := range rule.Tests.TN {
			if strings.Contains(tn, "\n") {
				continue
			}
			check(rule, tn, 1)
		}
	}

	if blockRules < leadingCommentFloor {
		t.Fatalf("VACUOUS: only %d BLOCK rules had a row that names them (floor %d); fix the probe before reading the result",
			blockRules, leadingCommentFloor)
	}
	t.Logf("leading-comment parity: %d rows of all rules, %d BLOCK rules named by a row of their own, %d commented evaluations; %d rules have a row that decides differently under a comment line",
		rows, blockRules, evals, len(differ))

	if len(differ) > 0 {
		ids := make([]string, 0, len(differ))
		for id := range differ {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		var b strings.Builder
		for i, id := range ids {
			if i == 25 {
				b.WriteString("  ...\n")
				break
			}
			b.WriteString("  " + id + "  " + differ[id] + "\n")
		}
		t.Errorf("%d rule(s) have a row that decides differently when a comment line stands above it:\n%s"+
			"A shell skips that line, so the command must be judged as if it were not there.",
			len(differ), b.String())
	}
}
