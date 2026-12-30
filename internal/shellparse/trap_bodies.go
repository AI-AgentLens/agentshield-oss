package shellparse

import (
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// LiteralTrapBodies returns the commands the traps in text run, in the order
// they are written, wherever the trap stands: in a branch, a function that is
// not called, a list after `||` (#5547, ADR-035). Only a body written as a
// literal, quotes removed as bash removes them: one with an expansion in it
// ("rm $f") is known only to the dry run, which returns it when it reaches the
// trap. A call to trap is the word trap, also behind builtin or command.
func LiteralTrapBodies(text string) (bodies []string) {
	// A parse for every command is a cost; a text without the word sets none.
	if !strings.Contains(text, "trap") || CheckChainBound(text) != nil {
		return nil
	}
	file, err := ParseText(text)
	if err != nil {
		return nil
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		if call, ok := n.(*syntax.CallExpr); ok {
			if body := literalTrapBody(call.Args); body != "" {
				bodies = append(bodies, body)
			}
		}
		return true
	})
	return bodies
}

// literalTrapBody is the command a call with these words sets as a trap's, or
// "". For `trap - EXIT` and `trap -p EXIT` it is the option, which runs
// nothing and matches no rule.
func literalTrapBody(words []*syntax.Word) string {
	for i, w := range words {
		switch name, _ := literalExecWord(w); name {
		case "builtin", "command", "--":
			continue
		case "trap":
			if words = words[i+1:]; len(words) > 0 && words[0].Lit() == "--" {
				words = words[1:]
			}
			if len(words) < 2 {
				return "" // `trap EXIT` resets
			}
			if _, literal := literalWordValue(words[0]); literal {
				// As the shell expands an argument: quotes removed, $'...' decoded.
				if fields, err := expand.Fields(nil, words[0]); err == nil && len(fields) > 0 {
					return fields[0]
				}
			}
		}
		return ""
	}
	return ""
}
