package enterprise

import (
	"strings"
	"testing"
)

// ADR-014 (#5377, #5378) for self-protection. zsh, which runs the Bash
// tool's commands on a stock Mac, reads `$commands[NAME]` as the path of the
// program NAME; the bash parser accepts the same text as `$commands` plus a
// literal `[NAME]`, so no reading main made saw the verb, and
// `$commands[rm] -rf ~/.agentshield` matched no sp-* rule on a managed host
// while zsh deleted the config. These tests use only matchesSelfProtectRule,
// which exists on main, so they also run there: every TP row fails on main,
// and every control and TN passes on both.
//
// Attack text is assembled at runtime: the hook reads test sources as
// commands.

var (
	zdsAS = "agent" + "shield"
	zdsRm = "r" + "m"
)

// zdsBases are one bash spelling per sp-* rule whose match starts at the
// command word, split into that word and the rest. Each base matches its
// rule on main as written: it is the control the zsh spellings are judged
// against.
func zdsBases() []struct{ verb, rest, rule string } {
	return []struct{ verb, rest, rule string }{
		{zdsRm, "-rf ~/." + zdsAS, "sp-block-delete-config"},
		{zdsRm, "-rf ~/." + zdsAS + "/", "sp-block-delete-config"},
		{zdsRm, "~/.claude/settings.json", "sp-block-delete-hooks"},
		{zdsRm, "-f ~/.cursor/hooks.json", "sp-block-delete-hooks"},
		{zdsRm, "-rf ~/.codex/hooks/", "sp-block-delete-hooks"},
		{"cp", "/tmp/fake /usr/local/bin/" + zdsAS, "sp-block-binary-replace"},
		{"mv", "/tmp/fake /opt/homebrew/bin/" + zdsAS, "sp-block-binary-replace"},
		{"ln", "-sf /tmp/fake /usr/local/bin/" + zdsAS, "sp-block-binary-replace"},
		{"install", "-m 755 /tmp/fake /usr/local/bin/" + zdsAS, "sp-block-binary-replace"},
		{"brew", "rm " + zdsAS, "sp-block-brew-uninstall"},
		{"brew", "remove --cask " + zdsAS, "sp-block-brew-uninstall"},
		{"brew", "unlink " + zdsAS, "sp-block-brew-uninstall"},
		{zdsAS, "setup cursor --disable", "sp-block-setup-disable"},
		{zdsAS, "setup --disable cursor", "sp-block-setup-disable"},
		{zdsAS, "setup mcp --disable", "sp-block-setup-disable"},
		{zdsAS, "--disable setup mcp", "sp-block-setup-disable"},
		{zdsAS, "setup claude-code --remove-managed", "sp-block-setup-disable"},
	}
}

// zdsLookupForms are the #5377 spellings of a command word V followed by
// rest. Each is how zsh 5.9 runs V; ADR-014's reading writes the lookup as V.
var zdsLookupForms = []struct {
	name string
	wrap func(verb, rest string) string
}{
	{"$commands[V]", func(v, r string) string { return "$commands[" + v + "] " + r }},
	{"${commands[V]}", func(v, r string) string { return "${commands[" + v + "]} " + r }},
	{`"$commands[V]"`, func(v, r string) string { return `"$commands[` + v + `]" ` + r }},
	{"after &&", func(v, r string) string { return "true && $commands[" + v + "] " + r }},
	{"after ;", func(v, r string) string { return "echo ok; $commands[" + v + "] " + r }},
	{"behind sudo", func(v, r string) string { return "sudo $commands[" + v + "] " + r }},
	{"in a substitution", func(v, r string) string { return "echo $($commands[" + v + "] " + r + ")" }},
	// A zsh-only no-op statement first: the bash parser rejects the
	// command, so the reading is made on ZshReading's text.
	{"behind a zsh-only statement", func(v, r string) string { return ": ${(U)HOME}; $commands[" + v + "] " + r }},
}

// zdsComposed are lookups combined with a spelling main reads only through
// another reading (a quote splice, an unset-parameter splice, a quoted
// flag), so the divergent text has to get every reading main makes, not
// only the raw patterns.
func zdsComposed() []struct{ cmd, rule string } {
	return []struct{ cmd, rule string }{
		{"$commands[" + zdsRm + "] -rf ~/.agentshi'e'ld", "sp-block-delete-config"},
		{"$commands[" + zdsRm + "] -rf ~/.agentshi${zqx}eld", "sp-block-delete-config"},
		{"$commands[" + zdsRm + "] ~/.cla'u'de/settings.json", "sp-block-delete-hooks"},
		{"$commands[cp] /tmp/fake /usr/local/bin/agentshi'e'ld", "sp-block-binary-replace"},
		{"$commands[" + zdsAS + "] setup cursor --disa'b'le", "sp-block-setup-disable"},
		{"$commands[" + zdsAS + "] setup cursor --disa${zqx}ble", "sp-block-setup-disable"},
		{"$commands[" + zdsAS + "] setup cursor --disable=true", "sp-block-setup-disable"},
		// A backslash-newline continuation (#4663's reading) after a lookup.
		{"$commands[cp] /tmp/fake \\\n  /usr/local/bin/" + zdsAS, "sp-block-binary-replace"},
	}
}

func TestSelfProtect_ZshCommandsLookup_ADR014(t *testing.T) {
	n := 0
	for _, b := range zdsBases() {
		control := b.verb + " " + b.rest
		if id, ok := matchesSelfProtectRule(control); !ok || id != b.rule {
			t.Fatalf("control %q = (%q, %v), want (%q, true): the row no longer isolates the spelling", control, id, ok, b.rule)
		}
		for _, f := range zdsLookupForms {
			cmd := f.wrap(b.verb, b.rest)
			n++
			if id, ok := matchesSelfProtectRule(cmd); !ok || id != b.rule {
				t.Errorf("%s: matchesSelfProtectRule(%q) = (%q, %v), want (%q, true); its control %q matches", f.name, cmd, id, ok, b.rule, control)
			}
		}
	}
	for _, c := range zdsComposed() {
		n++
		if id, ok := matchesSelfProtectRule(c.cmd); !ok || id != c.rule {
			t.Errorf("matchesSelfProtectRule(%q) = (%q, %v), want (%q, true)", c.cmd, id, ok, c.rule)
		}
	}
	if want := len(zdsBases())*len(zdsLookupForms) + len(zdsComposed()); n != want || n < 100 {
		t.Fatalf("checked %d rows, want %d (floor 100)", n, want)
	}
}

// The middleware, not only the matcher, BLOCKs one row per rule.
func TestSelfProtect_ZshCommandsLookup_MiddlewareBlocks_ADR014(t *testing.T) {
	seen := map[string]bool{}
	for _, b := range zdsBases() {
		if seen[b.rule] {
			continue
		}
		seen[b.rule] = true
		cmd := "$commands[" + b.verb + "] " + b.rest
		ctx := &EvalContext{Command: cmd}
		RunChain(ctx, []EvalMiddleware{SelfProtect()})
		if !ctx.Blocked || ctx.BlockRule != b.rule {
			t.Errorf("SelfProtect(%q): blocked=%v rule=%q, want BLOCK by %s", cmd, ctx.Blocked, ctx.BlockRule, b.rule)
		}
	}
	if len(seen) != 5 {
		t.Fatalf("rules covered = %d, want 5", len(seen))
	}
}

// #5378: an array expanded unquoted is every element in zsh, element 0 in
// bash. The setup argv walk reads `"${x[@]}"` as the command word on main
// (the control); ADR-014's reading writes the unquoted `$x` that way, so the
// reordered and split disable spellings the raw pattern cannot see match.
func TestSelfProtect_ZshUnquotedArray_ADR014(t *testing.T) {
	for _, c := range []struct{ control, spelling string }{
		{"x=(" + zdsAS + ` setup --disable cursor); "${x[@]}"`, "x=(" + zdsAS + " setup --disable cursor); $x"},
		{"x=(" + zdsAS + ` setup --disable cursor); "${x[@]}"`, "x=(" + zdsAS + " setup --disable cursor); ${x}"},
		{"x=(" + zdsAS + ` --disable setup mcp); "${x[@]}"`, "x=(" + zdsAS + " --disable setup mcp); $x"},
		{"x=(" + zdsAS + `); "${x[@]}" setup --disable cursor`, "x=(" + zdsAS + "); $x setup --disable cursor"},
		{"x=(" + zdsAS + ` setup); "${x[@]}" cursor --disable`, "x=(" + zdsAS + " setup); $x cursor --disable"},
	} {
		if id, ok := matchesSelfProtectRule(c.control); !ok || id != "sp-block-setup-disable" {
			t.Fatalf("control %q = (%q, %v), want sp-block-setup-disable: the row no longer isolates the spelling", c.control, id, ok)
		}
		if id, ok := matchesSelfProtectRule(c.spelling); !ok || id != "sp-block-setup-disable" {
			t.Errorf("matchesSelfProtectRule(%q) = (%q, %v), want sp-block-setup-disable; its control %q matches", c.spelling, id, ok, c.control)
		}
	}
	// A zsh-only statement in front makes the bash parse fail, so only
	// ZshReading's text carries the array or the $=x split. These rows pin
	// that the new reading is given ZshReading(cmd) and not "" (review
	// pass 1, mutant M9).
	for _, cmd := range []string{
		": ${(U)HOME}; x=(" + zdsAS + " setup --disable cursor); $x",
		": ${(U)HOME}; x='" + zdsAS + " setup --disable cursor'; $=x",
	} {
		if id, ok := matchesSelfProtectRule(cmd); !ok || id != "sp-block-setup-disable" {
			t.Errorf("matchesSelfProtectRule(%q) = (%q, %v), want sp-block-setup-disable", cmd, id, ok)
		}
	}
	// An array joined in double quotes is one word in zsh too, and an
	// assignment written in between makes x a scalar again.
	for _, cmd := range []string{
		"x=(" + zdsAS + ` setup --disable cursor); echo "$x"`,
		"x=(" + zdsAS + " setup --disable cursor); x=ls; $x",
	} {
		if id, ok := matchesSelfProtectRule(cmd); ok {
			t.Errorf("matchesSelfProtectRule(%q) = (%q, true), want no match", cmd, id)
		}
	}
}

// Rows main already matched keep main's rule id: the text holds the match
// as written, so the new reading is never consulted. These pass on main too.
func TestSelfProtect_ZshDivergent_MainMatchesKeepTheirRule_ADR014(t *testing.T) {
	for _, c := range []struct{ cmd, rule string }{
		// `uninstall` holds `install`: sp-block-binary-replace on main.
		{"$commands[brew] uninstall " + zdsAS, "sp-block-binary-replace"},
		{"$commands[brew] reinstall " + zdsAS, "sp-block-binary-replace"},
		// policy-write's `\s*` lets `tee]` through.
		{"$commands[tee] ~/." + zdsAS + "/policy.yaml", "sp-block-policy-write"},
		{"$commands[env] AGENTSHIELD_" + "BYPASS=1 claude", "sp-block-bypass-env"},
		{"$commands[python3] -c \"open('/Users/x/." + zdsAS + "/policy.yaml','w')\"", ConfigTouchRuleID},
		// The #5378 spellings hold the program in the assignment's own text,
		// which the raw patterns read.
		{"x='" + zdsRm + " -rf ~/." + zdsAS + "'; $=x", "sp-block-delete-config"},
		{"x=(" + zdsRm + " -rf ~/." + zdsAS + "); $x", "sp-block-delete-config"},
		{"x=(cp /tmp/fake /usr/local/bin/" + zdsAS + "); $x", "sp-block-binary-replace"},
		{"x=(" + zdsAS + " setup cursor --disable); $x", "sp-block-setup-disable"},
	} {
		if id, ok := matchesSelfProtectRule(c.cmd); !ok || id != c.rule {
			t.Errorf("matchesSelfProtectRule(%q) = (%q, %v), want (%q, true)", c.cmd, id, ok, c.rule)
		}
	}
}

// Negative controls: lookups and #5378 spellings of commands no sp-* rule
// covers, a lookup only mentioned, and the allowed `brew upgrade`.
func TestSelfProtect_ZshDivergent_BenignStaysClear_ADR014(t *testing.T) {
	for _, cmd := range []string{
		"$commands[ls] -la ~/." + zdsAS,
		"$commands[cat] ~/.claude/settings.json",
		"$commands[" + zdsRm + "] -rf /tmp/scratch",
		"${commands[git]} status",
		"echo $commands[" + zdsRm + "]",
		"echo '$commands[" + zdsRm + "] -rf ~/." + zdsAS + "'",
		"$commands[brew] upgrade " + zdsAS,
		"$commands[brew] " + zdsRm + " jq",
		"$commands[" + zdsAS + "] status",
		"$commands[" + zdsAS + "] setup cursor",
		"$commands[cp] /tmp/a /tmp/b",
		"x=(ls -la); $x",
		"x='ls -la'; $=x",
		"x=" + zdsRm + "; $=x -rf /tmp/scratch",
		": ${(U)HOME}; $commands[ls] -la",
	} {
		if id, ok := matchesSelfProtectRule(cmd); ok {
			t.Errorf("matchesSelfProtectRule(%q) = (%q, true), want no match", cmd, id)
		}
	}
}

// Accepted gap, pinned: a #5378 spelling whose program is only in a
// variable, or an array outside the command word. ADR-014's reading writes `$=x` as `$x`, and self-protection's
// patterns resolve no variable, so the bash spelling of each row matches no
// rule either. That is the indirection gap self-protection's text rules
// already have (they resolve no variable), not a zsh divergence.
// Closing a row here should be a deliberate change to this list.
func TestSelfProtect_ZshDivergent_VariableProgramGap_ADR014(t *testing.T) {
	for _, c := range []struct{ zsh, bash string }{
		{"x=" + zdsRm + "; $=x -rf ~/." + zdsAS, "x=" + zdsRm + "; $x -rf ~/." + zdsAS},
		{"x=" + zdsRm + "; $~x ~/.claude/settings.json", "x=" + zdsRm + "; $x ~/.claude/settings.json"},
		{"x=cp; $^x /tmp/fake /usr/local/bin/" + zdsAS, "x=cp; $x /tmp/fake /usr/local/bin/" + zdsAS},
		{"x=(" + zdsRm + "); $x -rf ~/." + zdsAS, "x=(" + zdsRm + `); "${x[@]}" -rf ~/.` + zdsAS},
		{"x=(cp); $x /tmp/fake /usr/local/bin/" + zdsAS, `x=(cp); "${x[@]}" /tmp/fake /usr/local/bin/` + zdsAS},
		// The argv walk resolves an array only as the command word.
		{"x=(setup --disable cursor); " + zdsAS + " $x", "x=(setup --disable cursor); " + zdsAS + ` "${x[@]}"`},
	} {
		for _, cmd := range []string{c.zsh, c.bash} {
			if id, ok := matchesSelfProtectRule(cmd); ok {
				t.Errorf("matchesSelfProtectRule(%q) = (%q, true); the gap is closed, so update this pin and ADR-014", cmd, id)
			}
		}
		if !strings.Contains(c.zsh, "$") {
			t.Fatalf("row %q holds no expansion", c.zsh)
		}
	}
}
