package analyzer

import "testing"

// A chain step can name a subcommand (#5296). args_any cannot: the parser keeps
// `push` in `git push` out of the arguments, so a step that listed it there
// never matched.
func TestChainStepSubcommandAny(t *testing.T) {
	read := ChainStepRule{ExecutableAny: []string{"cat"}, Operator: "&&"}
	push := ChainStepRule{ExecutableAny: []string{"git"}, SubcommandAny: []string{"push", "commit"}}
	alone := ChainStepRule{SubcommandAny: []string{"push"}}
	connector := ChainStepRule{Operator: "&&"}
	first := ChainStepRule{ExecutableAny: []string{"cat"}}

	for _, tt := range []struct {
		name, command string
		chain         []ChainStepRule
		want          bool
	}{
		{"push", "cat a && git push", []ChainStepRule{read, push}, true},
		{"commit with flags", "cat a && git commit -am x", []ChainStepRule{read, push}, true},
		// Known gap, shared with a structural rule's subcommand: the parser takes
		// the first operand, here the value of -C. A miss, never a false match.
		{"option with a value before the subcommand", "cat a && git -C d push", []ChainStepRule{read, push}, false},
		{"another subcommand", "cat a && git status", []ChainStepRule{read, push}, false},
		{"the word as an argument", "cat a && git log push", []ChainStepRule{read, push}, false},
		{"another program", "cat a && hg push", []ChainStepRule{read, push}, false},
		{"another connector", "cat a; git push", []ChainStepRule{read, push}, false},
		{"the only predicate of a step", "cat a && git push", []ChainStepRule{first, connector, alone}, true},
		{"the only predicate, other subcommand", "cat a && git status", []ChainStepRule{first, connector, alone}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parsed := NewStructuralAnalyzer(2).Parse(tt.command)
			if got := MatchStatefulRule(parsed, StatefulRule{ID: "t", Decision: "AUDIT", Chain: tt.chain}); got != tt.want {
				t.Errorf("%q: matched = %v, want %v", tt.command, got, tt.want)
			}
		})
	}
}
