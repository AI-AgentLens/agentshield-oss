package policy

import (
	"strings"
	"sync"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// ruleOptionNames is the set of long option names the engine's rules read
// (#5275): the words of every non-ALLOW rule's command_regex, and the flags
// of its structural and stateful predicates with their long aliases. The
// long-option-prefix reading (shellparse.ExpandLongOptionPrefixes) expands a
// prefix only to a name in this set, so a prefix no rule reads costs no
// evaluation. ALLOW rules are left out: the reading can only raise, and a
// name only an ALLOW rule reads raises nothing.
//
// Over-inclusion is harmless (a word of a regex that is not an option only
// costs an evaluation when a command abbreviates exactly that word), so the
// regex is read as words, not parsed. Built once per engine, on the first
// command that has a candidate prefix: a hook call that has none never
// builds it.
type ruleOptionNames struct {
	once  sync.Once
	rules []Rule
	set   map[string]bool
}

func newRuleOptionNames(rules []Rule) *ruleOptionNames {
	return &ruleOptionNames{rules: rules}
}

func (n *ruleOptionNames) has(name string) bool {
	if n == nil {
		return false
	}
	n.once.Do(func() { n.set = collectRuleOptionNames(n.rules) })
	return n.set[name]
}

func collectRuleOptionNames(rules []Rule) map[string]bool {
	set := map[string]bool{}
	addFlag := func(f string) {
		set[strings.TrimLeft(f, "-")] = true
		for _, a := range analyzer.FlagAliases(f) {
			set[a] = true
		}
	}
	for _, r := range rules {
		if r.Decision == DecisionAllow {
			continue
		}
		addRegexWords(set, r.Match.CommandRegex)
		var blocks []*StructuralMatch
		if r.Match.Structural != nil {
			blocks = append(blocks, r.Match.Structural)
		}
		if a := r.Match.Action; a != nil {
			for i := range a.blocks {
				blocks = append(blocks, &a.blocks[i].StructuralMatch)
			}
		}
		for _, s := range blocks {
			for _, f := range append(append([]string(nil), s.FlagsAll...), s.FlagsAny...) {
				addFlag(f)
			}
		}
		if s := r.Match.Stateful; s != nil {
			for _, step := range s.Chain {
				for _, f := range step.FlagsAny {
					addFlag(f)
				}
			}
		}
	}
	return set
}

// addRegexWords adds every run of [a-z0-9-] in a pattern, and each piece of
// it between `--` (so `\s--force` gives "force" as well as "s--force"),
// with leading dashes dropped.
func addRegexWords(set map[string]bool, pattern string) {
	isName := func(c byte) bool { return c == '-' || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') }
	for i := 0; i < len(pattern); {
		if !isName(pattern[i]) {
			i++
			continue
		}
		j := i
		for j < len(pattern) && isName(pattern[j]) {
			j++
		}
		run := pattern[i:j]
		set[strings.TrimLeft(run, "-")] = true
		for _, piece := range strings.Split(run, "--") {
			set[strings.TrimLeft(piece, "-")] = true
		}
		i = j
	}
}
