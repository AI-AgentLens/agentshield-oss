package policy

import (
	"path/filepath"
	"sort"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// textBlockBaseline lists every pack rule that decides BLOCK and can fire from
// a match on command text alone. See the file's header for the policy.
var textBlockBaseline = filepath.Join("testdata", "text_block_baseline.txt")

// firesOnTextAlone reports whether a rule has a matcher that reads the command
// as text: command_regex, command_prefix or command_exact. A rule that also
// carries a structural, dataflow, semantic or stateful block still counts: the
// pipeline registers its text half with the same id and decision, so the text
// match alone BLOCKs.
func firesOnTextAlone(r Rule) bool {
	return r.Match.CommandRegex != "" || r.Match.CommandExact != "" || len(r.Match.CommandPrefix) > 0
}

// diffTextBlockBaseline compares the BLOCK rules that fire on text alone with
// the baseline. missing are such rules the baseline does not list (a new one);
// stale are baseline lines whose rule no longer is one (moved to a parsed
// match, lowered to AUDIT, or deleted).
func diffTextBlockBaseline(rules []Rule, baseline map[string]bool) (missing, stale []string, count int) {
	textBlock := map[string]bool{}
	for _, r := range rules {
		if r.Decision == DecisionBlock && firesOnTextAlone(r) {
			textBlock[r.ID] = true
		}
	}
	for id := range textBlock {
		if !baseline[id] {
			missing = append(missing, id)
		}
	}
	for id := range baseline {
		if !textBlock[id] {
			stale = append(stale, id)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	return missing, stale, len(textBlock)
}

// TestNewBlockRulesMatchAnAction is the ratchet for #5288.
//
// Policy for new rules (Gary, 2026-12-08): an action match may BLOCK; a text
// match records. A rule that matches command text fires wherever the text
// appears, in a heredoc body, a commit message or a search pattern as much as
// in a command that runs. 72% of 387 false-positive issues (2026-03 to
// 2026-12) were attack text in such a data position, and 86.5% of shell rules
// matched text only, a share that had not moved in five months because the
// rule template showed one match type and nothing measured the mix.
//
// So a new BLOCK rule matches a parsed action (structural, dataflow, stateful,
// semantic, or a powershell block). A new rule that can only be written as a
// text match decides AUDIT. Existing rules are untouched: they are the
// baseline, and they move one at a time under review.
//
// The baseline only shrinks: a BLOCK rule that fires on text and is missing
// from it fails, and so does a baseline line whose rule no longer is one.
func TestNewBlockRulesMatchAnAction(t *testing.T) {
	// The baseline lists premium rules, which the open-source tree does not carry.
	ossbuild.SkipPremiumSized(t)
	builtin := map[string]bool{}
	for _, r := range DefaultPolicy().Rules {
		builtin[r.ID] = true
	}
	var rules []Rule
	for _, r := range loadAllRules(t) {
		if !builtin[r.ID] {
			rules = append(rules, r)
		}
	}
	baseline := readDoctextDowngradeBaseline(t, textBlockBaseline)
	missing, stale, count := diffTextBlockBaseline(rules, baseline)

	for _, id := range missing {
		t.Errorf("new BLOCK rule %s matches command text (command_regex, command_prefix or command_exact). "+
			"A new BLOCK rule matches a parsed action: write it with structural, dataflow or stateful. "+
			"If the vocabulary cannot express it, decide AUDIT and say which predicate is missing. "+
			"Only a rule that is text by nature may be added to %s, with Gary + Kai sign-off (#5288)",
			id, textBlockBaseline)
	}
	for _, id := range stale {
		t.Errorf("baseline line %s no longer applies (the rule now matches an action, decides lower, or is gone): "+
			"delete it from %s so the baseline only shrinks (#5288)", id, textBlockBaseline)
	}
	// Denominator guard: a loader regression that drops packs would otherwise
	// turn this into a vacuous pass.
	if count < 800 {
		t.Fatalf("only %d BLOCK rules that fire on text loaded, expected 900+: is a pack failing to load?", count)
	}
	t.Logf("BLOCK rules that fire on text alone: %d; baselined: %d", count, len(baseline))
}

// TestTextBlockRatchetCanFail makes the ratchet red on purpose (gates must be
// able to fail, #3130): a new text-matched BLOCK rule is reported, a parsed
// BLOCK rule and a text-matched AUDIT rule are not, and a baseline line whose
// rule moved to a parsed match or to AUDIT is reported stale.
func TestTextBlockRatchetCanFail(t *testing.T) {
	rules := []Rule{
		{ID: "old-text-block", Decision: DecisionBlock, Match: Match{CommandRegex: `x`}},
		{ID: "new-text-block", Decision: DecisionBlock, Match: Match{CommandRegex: `y`}},
		{ID: "new-prefix-block", Decision: DecisionBlock, Match: Match{CommandPrefix: []string{"z"}}},
		{ID: "new-exact-block", Decision: DecisionBlock, Match: Match{CommandExact: "w"}},
		{ID: "new-text-audit", Decision: DecisionAudit, Match: Match{CommandRegex: `y`}},
		{ID: "new-parsed-block", Decision: DecisionBlock, Match: Match{Structural: &StructuralMatch{}}},
		{ID: "mixed-block", Decision: DecisionBlock, Match: Match{CommandRegex: `v`, Structural: &StructuralMatch{}}},
		{ID: "moved-to-parsed", Decision: DecisionBlock, Match: Match{Structural: &StructuralMatch{}}},
		{ID: "lowered-to-audit", Decision: DecisionAudit, Match: Match{CommandRegex: `u`}},
	}
	baseline := map[string]bool{
		"old-text-block":   true,
		"moved-to-parsed":  true,
		"lowered-to-audit": true,
		"deleted-rule":     true,
	}
	missing, stale, count := diffTextBlockBaseline(rules, baseline)

	wantMissing := []string{"mixed-block", "new-exact-block", "new-prefix-block", "new-text-block"}
	wantStale := []string{"deleted-rule", "lowered-to-audit", "moved-to-parsed"}
	if !equalStrings(missing, wantMissing) {
		t.Errorf("missing = %v, want %v", missing, wantMissing)
	}
	if !equalStrings(stale, wantStale) {
		t.Errorf("stale = %v, want %v", stale, wantStale)
	}
	if count != 5 {
		t.Errorf("count = %d, want 5 (old, new, prefix, exact, mixed)", count)
	}

	// The clean state: every text-matched BLOCK rule listed, nothing else.
	clean := map[string]bool{"old-text-block": true, "new-text-block": true, "new-prefix-block": true,
		"new-exact-block": true, "mixed-block": true}
	if missing, stale, _ := diffTextBlockBaseline(rules, clean); len(missing) != 0 || len(stale) != 0 {
		t.Errorf("clean baseline reported missing %v, stale %v", missing, stale)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
