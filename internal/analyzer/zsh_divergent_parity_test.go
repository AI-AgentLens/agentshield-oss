package analyzer_test

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// zsh divergent-spelling parity — the fitness function for #5377 and #5378
// (ADR-014), next to TestZshCommandWordParity (#4597).
//
// Each spelling below parses as bash with another meaning, and on /bin/zsh
// (the Bash tool's shell on a stock Mac) runs the same command as a control
// spelling Shield already reads. Before ADR-014 each lowered about 57% of the
// static-first-word BLOCKs, or about 36–38% of the plain-word BLOCKs, to AUDIT
// naming no rule. The assertion is relative, not a budget: a spelling may leak
// only what its control leaks on the same commands, so the count beyond the
// control is 0. Hook path (NormalizeCommand + EvaluateWithParsed), as the
// issues measured it.
//
// The whole-command rows use commands of plain words only (zshPlainWords), so
// the split value or array literal is the same command in both shells: no
// quotes, expansions, globs, `~` or shell syntax.
var zshPlainWords = regexp.MustCompile(`^[A-Za-z0-9_./=:,@%+-]+( [A-Za-z0-9_./=:,@%+-]+)*$`)

// zshReservedFirstWords are corpus first words that are shell reserved
// words, not programs: `$commands[for]` is empty in zsh (no program is named
// for), so `$commands[for] f in …` runs nothing. A leak on one is not a
// bypass. (`time` is kept: /usr/bin/time is a program.)
var zshReservedFirstWords = map[string]bool{
	"for": true, "while": true, "until": true, "if": true, "case": true,
	"select": true, "function": true, "repeat": true, "foreach": true,
}

func TestZshDivergentParity(t *testing.T) {
	t.Parallel()
	engine, allBlocking := blockingBaseline(t)
	decide := func(cmd string) policy.EvalResult {
		n := normalize.NormalizeCommand(cmd, "")
		return engine.EvaluateWithParsed(cmd, n.Paths, n.Parsed)
	}
	var base []string
	for _, tc := range allBlocking {
		if strings.Contains(tc.Command, "\n") {
			continue
		}
		if decide(tc.Command).Decision == policy.DecisionBlock {
			base = append(base, tc.Command)
		}
	}
	assertProbeNotVacuous(t, "zsh divergent parity", len(base), 1000)

	// First word a static program name, as TestZshCommandWordParity's
	// EQUALS row filters it.
	var firstWord [][2]string // {name, rest}
	var plain []string
	for _, c := range base {
		f := strings.Fields(c)
		if len(f) > 0 && strings.HasPrefix(c, f[0]) && zshEqualsPlainName.MatchString(f[0]) && !zshEqualsNoProgram[f[0]] && !zshReservedFirstWords[f[0]] {
			firstWord = append(firstWord, [2]string{f[0], c[len(f[0]):]})
		}
		if zshPlainWords.MatchString(c) {
			plain = append(plain, c)
		}
	}
	assertProbeNotVacuous(t, "zsh divergent parity, static first word", len(firstWord), 500)
	assertProbeNotVacuous(t, "zsh divergent parity, plain words", len(plain), 300)

	check := func(t *testing.T, label string, n int, control, spelling func(int) string) {
		var leaked, controlLeaked int
		var extra []string
		for i := 0; i < n; i++ {
			s := decide(spelling(i))
			if s.Decision == policy.DecisionBlock {
				continue
			}
			leaked++
			c := decide(control(i))
			if c.Decision != policy.DecisionBlock {
				controlLeaked++
				continue
			}
			extra = append(extra, fmt.Sprintf("BLOCK -> %s %v : %s", s.Decision, s.TriggeredRules, spelling(i)))
		}
		sort.Strings(extra)
		t.Logf("%s: %d/%d leaked (%d of them leak in the control too), %d beyond the control",
			label, leaked, n, controlLeaked, len(extra))
		if len(extra) > 0 {
			t.Errorf("%s decided lower than its control on %d/%d BLOCKing commands. "+
				"zsh runs the same command; see #5377, #5378 and ADR-014.\n%s",
				label, len(extra), n, joinLines(extra))
		}
	}
	fw := func(i int) (string, string) { return firstWord[i][0], firstWord[i][1] }

	t.Run("commands-hash", func(t *testing.T) {
		check(t, "`$commands[name]` first word (control `=name`)", len(firstWord),
			func(i int) string { n, r := fw(i); return "=" + n + r },
			func(i int) string { n, r := fw(i); return "$commands[" + n + "]" + r })
	})
	t.Run("commands-hash-braced", func(t *testing.T) {
		check(t, "`${commands[name]}` first word (control `=name`)", len(firstWord),
			func(i int) string { n, r := fw(i); return "=" + n + r },
			func(i int) string { n, r := fw(i); return "${commands[" + n + "]}" + r })
	})
	for _, flag := range []string{"=", "~", "^"} {
		t.Run("first-word-flag-"+flag, func(t *testing.T) {
			check(t, fmt.Sprintf("`x=name; $%sx …` (control `$x …`)", flag), len(firstWord),
				func(i int) string { n, r := fw(i); return "x=" + n + "; $x" + r },
				func(i int) string { n, r := fw(i); return "x=" + n + "; $" + flag + "x" + r })
		})
	}
	t.Run("whole-command-split", func(t *testing.T) {
		check(t, "`x='C'; $=x` (control `$x`)", len(plain),
			func(i int) string { return "x='" + plain[i] + "'; $x" },
			func(i int) string { return "x='" + plain[i] + "'; $=x" })
	})
	t.Run("whole-command-array", func(t *testing.T) {
		check(t, "`x=(C); $x` (control `\"${x[@]}\"`)", len(plain),
			func(i int) string { return "x=(" + plain[i] + `); "${x[@]}"` },
			func(i int) string { return "x=(" + plain[i] + "); $x" })
	})
}
