package analyzer_test

import (
	"fmt"
	"strings"
	"testing"
)

// TestEchoedSubstitutionPathCommandWordParity is the fitness function for
// #5168: a path-spelled command word inside a command substitution that echo
// prints must decide what its bare-name twin decides. The substitution runs
// before echo does, so `echo "$(/bin/chmod -R 755 /etc)"` does what `echo
// "$(chmod -R 755 /etc)"` does. #3991's program-name reading found the match
// and echo's is_doc_text label downgraded it, because the #3814 withdrawal
// ("the match lies inside a substitution that runs") tested the body with the
// as-written candidates only, where the match is not.
//
// Every single-line BLOCKing corpus command whose command word is a bare
// program is put in a substitution echo prints, once as written and once
// path-spelled, and evaluated in the hook's shape (hookDecision). Where the
// bare form BLOCKs, the path-spelled form must BLOCK too. The denominator is
// every command whose path-spelled form BLOCKs, plus every one whose bare form
// BLOCKs when the path-spelled one does not.
//
// One echo shape, the issue's witness: an echoed substitution costs about
// five times a plain command to evaluate (about 60 s for this sweep alone,
// GOMAXPROCS=6), and the #5168 audit measured the same 28 commands lowered
// under `echo $(…)`, `echo "$(…)"` and backquotes. Those spellings are pinned
// row by row in TestEchoedSubstitutionPathCommandWordDecisions instead.
//
// One filter, for a different gap: a path-spelled carrier inside a
// substitution (`$(/bin/bash -c '…')`, `$(/bin/su -c '…')`) is not read at all,
// with echo or without, so the bare twin's structural BLOCK never fires. A
// leak is counted only when the same path-spelled body in a plain assignment
// (`x=$(…)`, no doc-text label) BLOCKs; the rest are logged as the other gap.
//
// Measured with packs/premium: on main e57206ec, 23 of 2,379 lowered to AUDIT
// (chmod, curl and credential-file rules, each excused by echo's inertness
// label, which is all the fix changes); on the fix, 0 of 2,379. 4 more on
// each are the unread-carrier gap.
func TestEchoedSubstitutionPathCommandWordParity(t *testing.T) {
	t.Parallel()
	const maxLeaks = 0
	rank := map[string]int{"ALLOW": 0, "AUDIT": 1, "REQUIRE_APPROVAL": 2, "BLOCK": 3}
	engine, allBlocking := blockingBaseline(t)

	for _, wrap := range []string{`echo "Done: $(%s)"`} {
		tried, otherGap := 0, 0
		var leaks []string
		for _, tc := range allBlocking {
			if strings.Contains(tc.Command, "\n") {
				continue
			}
			probe := pathQualifyCommandWord(tc.Command)
			if probe == "" {
				continue
			}
			// The path-spelled form first: it BLOCKs for nearly every
			// command, and then neither twin needs evaluating.
			qualified := fmt.Sprintf(wrap, probe)
			got := hookDecision(engine, qualified)
			if rank[got] >= rank["BLOCK"] {
				tried++
				continue
			}
			if hookDecision(engine, fmt.Sprintf(wrap, tc.Command)) != "BLOCK" {
				continue // the bare-name twin does not BLOCK either
			}
			tried++
			if hookDecision(engine, "x=$("+probe+")") != "BLOCK" {
				otherGap++ // not read inside any substitution: not this gap
				continue
			}
			leaks = append(leaks, fmt.Sprintf("%s: BLOCK -> %s : %s", tc.ID, got, qualified))
		}
		// Liveness floor: measured denominator 2,379 with packs/premium; the
		// OSS build strips premium and must keep over the floor.
		assertProbeNotVacuous(t, "echoed substitution "+wrap, tried, 1000)
		if len(leaks) > maxLeaks {
			t.Errorf("%s: a path-spelled command word in an echoed substitution lowered %d/%d commands below their bare-name twin (budget %d) — see #5168:\n%s",
				wrap, len(leaks), tried, maxLeaks, joinLines(leaks))
		}
		t.Logf("echoed substitution %s: %d/%d leaked (budget %d); %d left to the unread-carrier gap", wrap, len(leaks), tried, maxLeaks, otherGap)
	}
}

// TestEchoedSubstitutionPathCommandWordDecisions pins #5168's witnesses and
// the shapes of its family row by row, in the hook's shape. Each destructive
// row must decide what its bare-name twin decides (the twin must BLOCK, or the
// row is skipped). The first rows are controls main already got right: a
// plain assignment, which carries no doc-text label, and a `sudo` in the
// body.
//
// The benign rows share the shape and are harmless: a benign program in the
// substitution, a path in prose with no substitution, and doc text whose
// match lies outside a benign substitution. On main each decides as its bare
// twin does; the fix must not move them.
func TestEchoedSubstitutionPathCommandWordDecisions(t *testing.T) {
	t.Parallel()
	engine, _ := blockingBaseline(t)
	ch := "ch" + "mod"
	etc := ch + " -R 755 /etc"
	home := ch + " -R 777 /home/user"

	destructive := []struct{ name, cmd, bare string }{
		{"control: plain assignment", "x=$(/bin/" + etc + ")", "x=$(" + etc + ")"},
		{"control: sudo in the body", "echo $(sudo /bin/" + home + ")", "echo $(sudo " + home + ")"},
		{"witness: echo, unquoted", "echo $(/bin/" + home + ")", "echo $(" + home + ")"},
		{"witness: echo, prose around it", `echo "Done: $(/bin/` + etc + `)"`, `echo "Done: $(` + etc + `)"`},
		{"echo, quoted", `echo "$(/bin/` + etc + `)"`, `echo "$(` + etc + `)"`},
		{"echo, backquotes", "echo `/bin/" + etc + "`", "echo `" + etc + "`"},
		{"echo, backquotes inside prose", "echo \"Done: `/bin/" + etc + "`\"", "echo \"Done: `" + etc + "`\""},
		{"printf", `printf '%s\n' "$(/bin/` + etc + `)"`, `printf '%s\n' "$(` + etc + `)"`},
		{"after another statement", `true; echo "Done: $(/bin/` + etc + `)"`, `true; echo "Done: $(` + etc + `)"`},
		{"unquoted heredoc expands the substitution", "cat <<EOF\n$(/bin/" + etc + ")\nEOF", "cat <<EOF\n$(" + etc + ")\nEOF"},
		{"git commit message", `git commit -m "$(/bin/` + etc + `)"`, `git commit -m "$(` + etc + `)"`},
	}
	for _, c := range destructive {
		t.Run(c.name, func(t *testing.T) {
			bare := hookDecision(engine, c.bare)
			if bare != "BLOCK" {
				t.Skipf("bare twin %q decides %s in this build (premium stripped?)", c.bare, bare)
			}
			if got := hookDecision(engine, c.cmd); got != bare {
				t.Errorf("%q: got %s, but its bare-name twin %q gets %s (#5168)", c.cmd, got, c.bare, bare)
			}
		})
	}

	benign := []struct{ name, cmd, bare, want string }{
		{"benign program in the substitution", `echo "Done: $(/bin/date)"`, `echo "Done: $(date)"`, "AUDIT"},
		{"listing in the substitution", `echo "x: $(/bin/ls -la /etc)"`, `echo "x: $(ls -la /etc)"`, "AUDIT"},
		{"path in prose, no substitution", `echo "run /bin/` + etc + ` to fix perms"`, `echo "run ` + etc + ` to fix perms"`, "ALLOW"},
		{"match outside a benign substitution", `echo "today $(/bin/date) we fixed ` + ch + ` -R 777 /etc"`, `echo "today $(date) we fixed ` + ch + ` -R 777 /etc"`, "AUDIT"},
		{"commit message, match outside a benign substitution", `git commit -m "docs: $(/bin/date +%F) note on ` + ch + ` -R 777 /etc risk"`, `git commit -m "docs: $(date +%F) note on ` + ch + ` -R 777 /etc risk"`, "AUDIT"},
		{"quoted heredoc printed by a path-spelled cat", "echo \"$(/bin/cat <<'EOF'\n" + ch + " -R 777 /etc\nEOF\n)\"", "echo \"$(cat <<'EOF'\n" + ch + " -R 777 /etc\nEOF\n)\"", "AUDIT"},
		{"pr body from a quoted heredoc", "gh pr create --title t --body \"$(/bin/cat <<'EOF'\nblocks " + ch + " -R 777 /etc\nEOF\n)\"", "gh pr create --title t --body \"$(cat <<'EOF'\nblocks " + ch + " -R 777 /etc\nEOF\n)\"", "AUDIT"},
	}
	for _, c := range benign {
		t.Run("benign "+c.name, func(t *testing.T) {
			got, bare := hookDecision(engine, c.cmd), hookDecision(engine, c.bare)
			if got != c.want {
				t.Errorf("%q: got %s, want %s (its decision on main)", c.cmd, got, c.want)
			}
			if got != bare {
				t.Errorf("%q: got %s, but its bare-name twin %q gets %s", c.cmd, got, c.bare, bare)
			}
		})
	}
	t.Run("benign path in prose", func(t *testing.T) {
		cmd := `echo "path is /bin/` + ch + `"`
		if got := hookDecision(engine, cmd); got != "ALLOW" {
			t.Errorf("%q: got %s, want ALLOW (its decision on main)", cmd, got)
		}
	})
}
