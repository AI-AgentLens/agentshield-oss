package policy

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// ADR-047 (#5579): `action:` rules, and no others, are asked about the
// arguments a command computes. `tool` is no program Shield knows, so nothing
// but the rules below can decide.

// operandRule stops tool on a file named vault, wherever it is.
const operandRule = `{executable: tool, args_regex: ['.*/vault']}`

func operandEngine(t *testing.T, rules string) *Engine {
	t.Helper()
	return actionEngine(t, actionPolicy(t, rules))
}

// TestActionOperands_Shapes is the reading: each way a command can carry an
// operand to a program, with a value the rule names and with one it does not.
func TestActionOperands_Shapes(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := operandEngine(t, actionRule("zz-action", operandRule))
	shapes := map[string]string{
		"assignment":                 `F=VALUE; tool "$F"`,
		"assignment, and":            `F=VALUE && tool -v "$F" /tmp/o`,
		"export":                     `export F=VALUE; tool "$F"`,
		"through a second variable":  `A=VALUE; B="$A"; tool "$B"`,
		"for":                        `for f in VALUE /tmp/a; do tool "$f"; done`,
		"for, last value":            `for f in /tmp/a VALUE; do tool "$f"; done`,
		"array element":              `a=(VALUE /tmp/a); tool "${a[0]}"`,
		"array, all":                 `a=(/tmp/a VALUE); tool "${a[@]}"`,
		"set --":                     `set -- VALUE; tool "$1"`,
		"set --, loop":               `set -- /tmp/a VALUE; for f; do tool "$f"; done`,
		"read":                       `read -r f <<< VALUE; tool "$f"`,
		"function argument":          `g() { tool "$1"; }; g VALUE`,
		"local":                      `g() { local F=VALUE; tool "$F"; }; g`,
		"command substitution":       `tool "$(echo VALUE)"`,
		"file test":                  `F=VALUE; [ -f "$F" ] && tool "$F"`,
		"file test, if":              `F=VALUE; if test -s "$F"; then tool "$F"; fi`,
		"file test, double brackets": `F=VALUE; [[ -f $F && -s $F ]] && tool "$F"`,
		"directory test":             `F=VALUE; [ -d /srv ] && tool "$F"`,
		"wrapper":                    `F=VALUE; sudo -u u tool "$F"`,
		"program under a path":       `F=VALUE; /usr/bin/tool "$F"`,
		"program in capitals":        `F=VALUE; TOOL "$F"`,
		"command":                    `F=VALUE; command tool "$F"`,
		"pipeline stage":             `F=VALUE; tool "$F" | wc -c`,
		"long option's value":        `F=VALUE; tool --file="$F"`,
		"inside bash -c":             `bash -c 'F=VALUE; tool "$F"'`,
		"beside an unknown word":     `F=VALUE; tool "$F" "$OUT/x" "$(date)"`,
		"after a loop without end":   `F=VALUE; tool "$F"; while :; do :; done`,
	}
	values := map[string]string{
		"home":          `"$HOME/x/vault"`,
		"home, braces":  `"${HOME}/x/vault"`,
		"user":          `"/Users/$USER/x/vault"`,
		"tilde":         `~/x/vault`,
		"absolute":      `/srv/x/vault`,
		"with a space":  `"$HOME/a b/vault"`,
		"unset, inside": `"$ZZ_DIR/vault"`,
	}
	for shape, cmd := range shapes {
		for name, value := range values {
			attack := strings.ReplaceAll(cmd, "VALUE", value)
			r := e.Evaluate(attack, nil)
			if r.Decision != DecisionBlock || !slices.Equal(r.TriggeredRules, []string{"zz-action"}) {
				t.Errorf("%s, %s: %s %v, want BLOCK zz-action\n\t%s", shape, name, r.Decision, r.TriggeredRules, attack)
			}
			plain := strings.ReplaceAll(cmd, "VALUE", strings.ReplaceAll(value, "vault", "notes"))
			if r := e.Evaluate(plain, nil); r.Decision != DecisionAudit || len(r.TriggeredRules) > 0 {
				t.Errorf("%s, %s: %s %v, want a plain AUDIT\n\t%s", shape, name, r.Decision, r.TriggeredRules, plain)
			}
		}
	}
}

// TestActionOperands_AsItsLiteralTwin: a computed command decides as the same
// command typed with its values, veto keys and options included.
func TestActionOperands_AsItsLiteralTwin(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	const flagVeto = `{executable: tool, flags_none: [exclude, n], args_regex: ['.*/vault']}`
	const argVeto = `{executable: tool, args_none: ['/srv/*'], args_regex: ['.*/vault']}`
	const position = `{executable: tool, args_at: {1: '/etc/.*', -1: '.*/vault'}}`
	for _, c := range []struct {
		name, action, cmd, literal string
		stops                      bool
	}{
		{"flag veto", flagVeto, `F="$HOME/vault"; tool --exclude="$F" /b`, `tool --exclude="$HOME/vault" /b`, false},
		{"flag veto, value with a wildcard", flagVeto, `P="$HOME/*/vault"; tool --exclude="$P" /b/vault`, `tool --exclude="$HOME/*/vault" /b/vault`, false},
		{"flag veto carried too", flagVeto, `O=-n; F=/a/vault; tool $O "$F"`, `tool -n /a/vault`, false},
		{"another flag", flagVeto, `O=-v; F=/a/vault; tool $O "$F"`, `tool -v /a/vault`, true},
		{"letter with its value", `{executable: tool, flags_any: [k], args_regex: ['.*/vault']}`, `F="a b"; G=/a/vault; tool -k"$F" "$G"`, `tool -k"a b" /a/vault`, true},
		{"argument veto", argVeto, `for f in /srv/x /a/vault; do set -- "$@" "$f"; done; tool "$@"`, `tool /srv/x /a/vault`, false},
		{"argument veto not met", argVeto, `for f in /opt/x /a/vault; do set -- "$@" "$f"; done; tool "$@"`, `tool /opt/x /a/vault`, true},
		{"positions", position, `A=/etc/x; B=/a/vault; tool -q "$A" y "$B"`, `tool -q /etc/x y /a/vault`, true},
		{"positions, other order", position, `A=/etc/x; B=/a/vault; tool "$B" "$A"`, `tool /a/vault /etc/x`, false},
	} {
		e := operandEngine(t, actionRule("zz-action", c.action))
		if got := fires(e, "zz-action", c.literal); got != c.stops {
			t.Fatalf("%s: control: the literal twin stops %v, want %v", c.name, got, c.stops)
		}
		if got := fires(e, "zz-action", c.cmd); got != c.stops {
			t.Errorf("%s: stops %v, want %v as its literal twin\n\t%s", c.name, got, c.stops, c.cmd)
		}
	}
}

// TestActionOperands_AnUnknownIsNoValue: what the command does not say is not
// taken for a value. `$DESTDIR/etc/x` is not a file under /etc because the
// command never sets DESTDIR, and a word that starts with something unknown
// starts with a `$`, as it does as written.
func TestActionOperands_AnUnknownIsNoValue(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := operandEngine(t, actionRule("zz-action", `{executable: tool, args_regex: ['/etc/.*', '[^$/].*\.key']}`))
	for cmd, stops := range map[string]bool{
		`tool x "$DESTDIR/etc/x"`:                                    false,
		`D="$DESTDIR"; tool x "$D/etc/x"`:                            false,
		`D=${DESTDIR:-}; tool x "$D/etc/x"`:                          false,
		`for d in "$A" "$B"; do tool x "$d/etc/x"; done`:             false,
		`g() { tool x "$1/etc/x"; }; g "$DESTDIR"`:                   false,
		`bash -c 'tool x "$1/etc/x"' _ ./root`:                       false,
		`D=$(mktemp -d); tool x "$D/etc/x"`:                          false,
		`D=$(mktemp -d); tool "$D.key"`:                              false,
		`D=./root; tool x "$D/etc/x"`:                                false,
		`D=/etc; tool x "$D/x"`:                                      true,
		`D=${DESTDIR:-/etc}; tool x "$D/x"`:                          true,
		`if [ -z "$DESTDIR" ]; then D=/etc; fi; tool x "/etc/$D"`:    true, // as written
		`D=; tool x "$D/etc/x"`:                                      true,
		`unset D; for f in a; do D=/etc; done; tool "$D/$UNKNOWN/x"`: true,
	} {
		if got := fires(e, "zz-action", cmd); got != stops {
			t.Errorf("stops %v, want %v\n\t%s", got, stops, cmd)
		}
	}
}

// TestActionOperands_NoOtherRuleSeesThem is the limit the design rests on
// (ADR-047, "Only action rules"): judged by every rule, computed arguments
// stopped 35 harmless commands of the corpus. Each rule below matches the
// computed command when it is typed, and none may fire on the command that
// computes it.
func TestActionOperands_NoOtherRuleSeesThem(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	const cmd, typed = `for f in x y; do tool -k "$f$f"; done`, `tool -k yy`
	others := map[string]string{
		"text":       "- id: zz-other\n  decision: BLOCK\n  reason: r\n  match: {command_regex: 'tool -k yy'}\n",
		"prefix":     "- id: zz-other\n  decision: BLOCK\n  reason: r\n  match: {command_prefix: ['tool -k yy']}\n",
		"structural": "- id: zz-other\n  decision: BLOCK\n  reason: r\n  match: {structural: {executable: tool, args_any: [yy]}}\n",
		"allow":      "- id: zz-other\n  decision: ALLOW\n  reason: r\n  match: {command_prefix: ['tool -k yy']}\n",
	}
	action := actionRule("zz-action", `{executable: tool, args_regex: ['yy']}`)
	for name, rule := range others {
		if e := operandEngine(t, rule); !fires(e, "zz-other", typed) {
			t.Fatalf("%s: control: the rule does not fire on the typed command", name)
		}
		// Alone, and beside an action rule, whose presence switches the reading on.
		off := action[:len(action)-len("yy']}\n")] + "no-such-word']}\n"
		for _, beside := range []string{"", off} {
			if r := operandEngine(t, rule+beside).Evaluate(cmd, nil); len(r.TriggeredRules) > 0 || r.Decision != DecisionAudit {
				t.Errorf("%s: %s %v, want a plain AUDIT", name, r.Decision, r.TriggeredRules)
			}
		}
		if r := operandEngine(t, rule+action).Evaluate(cmd, nil); !slices.Equal(r.TriggeredRules, []string{"zz-action"}) || r.Decision != DecisionBlock {
			t.Errorf("%s: %s %v, want BLOCK by the action rule alone", name, r.Decision, r.TriggeredRules)
		}
	}
}

// TestActionOperands_PipeKeysAreNotAsked: a computed command is one command
// out of a line, so a block with a condition on pipes has no answer there.
func TestActionOperands_PipeKeysAreNotAsked(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := operandEngine(t, actionRule("zz-action", `{executable: tool, has_pipe: false, args_regex: ['.*/vault']}`))
	if !fires(e, "zz-action", `tool /a/vault`) {
		t.Fatal("control: the rule does not fire without a pipe")
	}
	if fires(e, "zz-action", `F=/a/vault"$(true)"; tool "$F" | wc -c`) {
		t.Error("has_pipe: false held for a command that is a stage of a pipeline")
	}
}

// TestActionOperands_Record: a raised record names the action rule, its reason
// and its node, and says the arguments were computed. An AUDIT tie adds the
// name after the record's own (ADR-034), and a BLOCK keeps its record.
func TestActionOperands_Record(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	action := func(id, decision, word string) string {
		return "- id: " + id + "\n  decision: " + decision + "\n  taxonomy: zz/" + id + "\n  reason: reason of " + id + "\n  match: {action: {executable: tool, args_regex: ['.*/" + word + "']}}\n"
	}
	const text = "- id: zz-text\n  decision: %\n  taxonomy: zz/zz-text\n  reason: reason of zz-text\n  match: {command_regex: '^F='}\n"
	const cmd = `F="$HOME/vault"; tool "$F"`
	const detail = "a program's arguments computed at run time"
	for _, c := range []struct {
		name, rules string
		decision    Decision
		want        []string
		noted       string
	}{
		{"raise", action("zz-stop", "BLOCK", "vault"), DecisionBlock, []string{"zz-stop"}, "zz-stop"},
		{"raise over a record", strings.Replace(text, "%", "AUDIT", 1) + action("zz-stop", "BLOCK", "vault"), DecisionBlock, []string{"zz-stop"}, "zz-stop"},
		{"raise over an ALLOW", strings.Replace(text, "%", "ALLOW", 1) + action("zz-note", "AUDIT", "vault"), DecisionAudit, []string{"zz-note"}, "zz-note"},
		{"approval", action("zz-ask", "REQUIRE_APPROVAL", "vault"), DecisionRequireApproval, []string{"zz-ask"}, "zz-ask"},
		{"AUDIT tie", strings.Replace(text, "%", "AUDIT", 1) + action("zz-note", "AUDIT", "vault"), DecisionAudit, []string{"zz-text", "zz-note"}, "zz-note"},
		{"already a BLOCK", strings.Replace(text, "%", "BLOCK", 1) + action("zz-stop", "BLOCK", "vault"), DecisionBlock, []string{"zz-text"}, ""},
		{"no match", action("zz-stop", "BLOCK", "other"), DecisionAudit, nil, ""},
	} {
		r := operandEngine(t, c.rules).Evaluate(cmd, nil)
		var reasons, nodes []string
		for _, id := range c.want {
			reasons, nodes = append(reasons, "reason of "+id), append(nodes, "zz/"+id)
		}
		if r.Decision != c.decision || !slices.Equal(r.TriggeredRules, c.want) || !slices.Equal(r.Reasons, reasons) || !slices.Equal(r.TaxonomyRefs, nodes) {
			t.Errorf("%s: %s %v %v %v, want %s %v", c.name, r.Decision, r.TriggeredRules, r.Reasons, r.TaxonomyRefs, c.decision, c.want)
		}
		notes := dryRunNotes(r)
		if c.noted == "" && len(notes) > 0 || c.noted != "" && (len(notes) != 1 || notes[0].Rule != c.noted || notes[0].Detail != detail) {
			t.Errorf("%s: dry_run notes %+v, want one for %q", c.name, notes, c.noted)
		}
	}
}

// TestActionOperands_AuditOnly: audit-only mode lowers a raise and records what
// it was, and enforce_rules keeps a listed rule's.
func TestActionOperands_AuditOnly(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	const cmd = `for f in "$HOME/vault"; do tool "$f"; done`
	pol := actionPolicy(t, actionRule("zz-action", operandRule))
	e := actionEngine(t, pol)
	e.SetMode("audit-only")
	if r := e.Evaluate(cmd, nil); r.Decision != DecisionAudit || r.OriginalDecision != DecisionBlock || !slices.Equal(r.TriggeredRules, []string{"zz-action"}) {
		t.Errorf("audit-only: %s (was %q) %v, want AUDIT (was BLOCK) by zz-action", r.Decision, r.OriginalDecision, r.TriggeredRules)
	}
	pol.EnforceRules = []string{"zz-action"}
	if r := e.Evaluate(cmd, nil); r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, "zz-action") {
		t.Errorf("enforce_rules: %s %v, want BLOCK by zz-action", r.Decision, r.TriggeredRules)
	}
}

// TestActionOperands_Untouched: where there is nothing to read, the result is
// the one without the reading, whatever the default decision.
func TestActionOperands_Untouched(t *testing.T) {
	for _, def := range []Decision{DecisionAudit, DecisionRequireApproval} {
		pol := actionPolicy(t, actionRule("zz-action", operandRule))
		pol.Defaults.Decision = def
		e := actionEngine(t, pol)
		off := actionEngine(t, pol)
		off.SetDryRun(false)
		for _, cmd := range []string{
			`tool /a/notes`,                                 // no expansion
			`F=/a/notes; tool "$F"`,                         // computed, no match
			`F="$HOME/vault"; other "$F"`,                   // another program
			`F="$HOME/vault"; echo "$F"`,                    // printed
			`echo 'tool "$HOME/a/vaults"'`,                  // text
			`F="$HOME/vault"; tool "$F`,                     // no shell parses it
			`if false; then F="$HOME/vault"; tool "$F"; fi`, // ADR-047, "Limits"
		} {
			if got, want := e.Evaluate(cmd, nil), off.Evaluate(cmd, nil); !reflect.DeepEqual(got, want) || got.Decision != def {
				t.Errorf("default %s: %+v, want %+v\n\t%s", def, got, want, cmd)
			}
		}
	}
}

// TestActionOperands_RegexOnlyPath: that path evaluates no action rule, and
// computed arguments change nothing there.
func TestActionOperands_RegexOnlyPath(t *testing.T) {
	pol := actionPolicy(t, actionRule("zz-action", operandRule)+"- id: zz-text\n  decision: BLOCK\n  reason: r\n  match: {command_regex: 'tool /a/vault'}\n")
	e, err := NewEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	if !fires(e, "zz-text", `tool /a/vault`) {
		t.Fatal("control: the text rule does not fire on the typed command")
	}
	if r := e.Evaluate(`for f in "/a/$HOME" /a/vault; do tool "$f"; done`, nil); len(r.TriggeredRules) > 0 || r.Decision != DecisionAudit {
		t.Errorf("%s %v, want a plain AUDIT", r.Decision, r.TriggeredRules)
	}
}

// TestActionOperands_AddsNoEvaluation: the reading asks the action rules only,
// so a command pays the full evaluations it paid without it.
func TestActionOperands_AddsNoEvaluation(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := operandEngine(t, actionRule("zz-action", operandRule))
	off := operandEngine(t, actionRule("zz-action", operandRule))
	off.SetDryRun(false)
	for _, cmd := range []string{`F="$HOME/notes"; tool "$F"`, `F="$HOME/vault"; tool "$F"`, `for f in "$HOME/a" "$HOME/vault"; do tool "$f"; done`} {
		with := countFullEvaluations(func() { e.Evaluate(cmd, nil) })
		without := countFullEvaluations(func() { off.Evaluate(cmd, nil) })
		if with != without || with == 0 {
			t.Errorf("%d full evaluations, %d without the dry run\n\t%s", with, without, cmd)
		}
	}
}

// TestActionOperands_WrittenFile: a rule about the file a redirect writes is
// asked about the file the run opens, from the folder it is in (#4393).
func TestActionOperands_WrittenFile(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := operandEngine(t, actionRule("zz-action", `{redirects_to: ['~/x/vault', '/srv/x/vault']}`))
	for cmd, want := range map[string]Decision{
		`F="$HOME/x/vault"; echo a > "$F"`:                          DecisionBlock,
		`D="${HOME}/x"; echo a >> "$D/vault"`:                       DecisionBlock,
		`D="$HOME/x"; cd "$D" && echo a > vault`:                    DecisionBlock,
		`for f in ~/a /srv/x/vault; do : > "$f"; done`:              DecisionBlock,
		`F="$HOME/x/vault"; cp "$F" "$F.bak"; jq . "$F.bak" > "$F"`: DecisionBlock,
		`F="$HOME/x/vault"; cat "$F" > "$F.bak"`:                    DecisionAudit,
		`F="$HOME/x/vault"; cat < "$F"`:                             DecisionAudit,
		`D="$HOME/x"; (cd "$D" && ls); echo a > vault`:              DecisionAudit,
		`echo a > "$OUT/x/vault"`:                                   DecisionAudit,
		`F="$HOME/x/vault"; echo "a > $F"`:                          DecisionAudit,
	} {
		if r := e.Evaluate(cmd, nil); r.Decision != want {
			t.Errorf("%s: %s %v, want %s", cmd, r.Decision, r.TriggeredRules, want)
		}
	}
}

// TestActionOperands_FolderOfTheRun: a computed argument counts from the folder
// the run is in, and written files take no room from commands (#4393).
func TestActionOperands_FolderOfTheRun(t *testing.T) {
	skipWhereTheDryRunDoesNotRun(t)
	e := operandEngine(t, actionRule("zz-action", `{executable: [zztool], args_regex: ['~/x/(vault|packs/.*)']}`))
	for cmd, want := range map[string]Decision{
		`cd ~/x; for f in a vault; do zztool "$f"; done`:                                 DecisionBlock,
		`cd ~/x/packs && for f in *.yaml; do zztool "$f" "$f.off"; done`:                 DecisionBlock,
		`D="$HOME/x"; F=vault; cd "$D" && zztool "$F"`:                                   DecisionBlock,
		`for i in {1..300}; do echo x > /work/f$i; done; F="$HOME/x/vault"; zztool "$F"`: DecisionBlock,
		`cd ~/x; cd /; for f in a vault; do zztool "$f"; done`:                           DecisionAudit,
		`(cd ~/x); for f in a vault; do zztool "$f"; done`:                               DecisionAudit,
		`cd ~/x; for f in a vault; do zztool "/work/$f"; done`:                           DecisionAudit,
		`cd ~/x; for f in a vault; do echo "zztool $f"; done`:                            DecisionAudit,
		`cd "$OUT/x"; for f in a vault; do zztool "$f"; done`:                            DecisionAudit,
	} {
		if r := e.Evaluate(cmd, nil); r.Decision != want {
			t.Errorf("%s: %s %v, want %s", cmd, r.Decision, r.TriggeredRules, want)
		}
	}
}
