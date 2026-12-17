package analyzer

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// #5354: a structural rule writes a path under the home folder as `~/…`. The
// shell reaches the same file through `$HOME/…`, `${HOME}/…` and the folder's
// absolute path, and a tilde pattern matched none of them. These rows pin the
// second evaluation that reads those spellings (matchStructuralRuleHome).
// Paths are assembled: this repo dogfoods AgentShield.

const hs5354Home = "/Users/dev"

var (
	hs5354Key  = ".ssh/id_" + "rsa"
	hs5354Conf = ".ssh/con" + "fig"
)

// hs5354KeyRule has the shape of the two credential-read rules on the starter
// enforce list: tilde patterns in args_any, tilde carve-outs in args_none.
func hs5354KeyRule(decision string) StructuralRule {
	return StructuralRule{
		ID:         "t-key-read",
		Decision:   decision,
		Executable: []string{"cat", "grep", "cp"},
		ArgsAny:    []string{"~/.ssh", "~/.ssh/**"},
		ArgsNone:   []string{"~/" + hs5354Conf, "~/.ssh/*.pub"},
	}
}

func hs5354Fires(t *testing.T, cmd string, rule StructuralRule, home string) bool {
	t.Helper()
	parsed := shellparse.Parse(cmd, 2)
	if parsed == nil {
		t.Fatalf("setup: %q does not parse", cmd)
	}
	return matchStructuralRuleHome(parsed, rule, readsTwoWays(parsed), newHomeSpelling(home))
}

func TestHomeSpelling_RestrictingRuleReadsEverySpelling_5354(t *testing.T) {
	rule := hs5354KeyRule("BLOCK")
	for _, row := range []struct {
		name, cmd string
		want      bool
	}{
		{"tilde, as main", "cat ~/" + hs5354Key, true},
		{"variable", "cat $HOME/" + hs5354Key, true},
		{"variable in braces", "cat ${HOME}/" + hs5354Key, true},
		{"variable, whole word quoted", `cat "$HOME/` + hs5354Key + `"`, true},
		{"variable alone quoted", `cat "$HOME"/` + hs5354Key, true},
		{"braces alone quoted", `cat "${HOME}"/` + hs5354Key, true},
		{"absolute", "cat " + hs5354Home + "/" + hs5354Key, true},
		{"absolute, quoted", `cat "` + hs5354Home + "/" + hs5354Key + `"`, true},
		{"the folder itself, variable", "grep -r key $HOME/.ssh", true},
		{"the folder itself, absolute", "grep -r key " + hs5354Home + "/.ssh", true},
		{"wrapper in front", "sudo cat $HOME/" + hs5354Key, true},
		{"second statement", "cd /tmp && cat ${HOME}/" + hs5354Key, true},

		// args_none carves the same operands out in every spelling.
		{"carve-out, tilde, as main", "cat ~/" + hs5354Conf, false},
		{"carve-out, variable", "cat $HOME/" + hs5354Conf, false},
		{"carve-out, braces", "cat ${HOME}/" + hs5354Conf, false},
		{"carve-out, absolute", "cat " + hs5354Home + "/" + hs5354Conf, false},
		{"carve-out glob, variable", "cat $HOME/" + hs5354Key + ".pub", false},
		{"carve-out glob, absolute", "cat " + hs5354Home + "/" + hs5354Key + ".pub", false},
		// The carve-out is per operand (#4595): the key still counts.
		{"carved operand beside a key", "cat $HOME/" + hs5354Key + ".pub $HOME/" + hs5354Key, true},
		{"carved operand beside a key, mixed spellings", "cat ~/" + hs5354Conf + " " + hs5354Home + "/" + hs5354Key, true},

		// Not the home folder.
		{"another variable with the same start", "cat $HOMEBREW_PREFIX/" + hs5354Key, false},
		{"another folder with the same start", "cat " + hs5354Home + "il/" + hs5354Key, false},
		{"another account's home", "cat /Users/other/" + hs5354Key, false},
		{"home folder in the middle of the word", "cat /mnt" + hs5354Home + "/" + hs5354Key, false},
		{"a different variable", "cat $OTHER/" + hs5354Key, false},
		{"another program", "ls $HOME/.ssh", false},
	} {
		if got := hs5354Fires(t, row.cmd, rule, hs5354Home); got != row.want {
			t.Errorf("%s: %q fires = %v, want %v", row.name, row.cmd, got, row.want)
		}
	}
}

// With no home folder known the variable spellings are still read, because
// they name the home folder wherever it is. An absolute path is not.
func TestHomeSpelling_UnknownHomeReadsTheVariableOnly_5354(t *testing.T) {
	rule := hs5354KeyRule("BLOCK")
	for _, home := range []string{"", "/", "."} {
		if !hs5354Fires(t, "cat $HOME/"+hs5354Key, rule, home) {
			t.Errorf("home %q: the variable spelling did not fire", home)
		}
		if !hs5354Fires(t, "cat ${HOME}/"+hs5354Key, rule, home) {
			t.Errorf("home %q: the braces spelling did not fire", home)
		}
		for _, cmd := range []string{"cat /" + hs5354Key, "cat " + hs5354Home + "/" + hs5354Key} {
			if hs5354Fires(t, cmd, rule, home) {
				t.Errorf("home %q: %q fired with no home folder known", home, cmd)
			}
		}
	}
}

// A trailing slash on the home folder is the same folder.
func TestHomeSpelling_HomeIsCleaned_5354(t *testing.T) {
	if !hs5354Fires(t, "cat "+hs5354Home+"/"+hs5354Key, hs5354KeyRule("BLOCK"), hs5354Home+"/") {
		t.Error("home folder given with a trailing slash: the absolute spelling did not fire")
	}
}

// The first evaluation is main's. Whatever main matched still matches, and a
// pattern that is not a tilde pattern reads the argument as written in both
// evaluations.
func TestHomeSpelling_OtherPatternsReadTheWordAsWritten_5354(t *testing.T) {
	abs := StructuralRule{
		ID: "t-abs", Decision: "BLOCK", Executable: []string{"cat"},
		// One tilde pattern, so the second evaluation runs, and two patterns
		// that spell the folder another way already.
		ArgsAny:  []string{"~/.kube/**", "$HOME/.netrc", hs5354Home + "/.netrc"},
		ArgsNone: []string{hs5354Home + "/.kube/public/**"},
	}
	for _, row := range []struct {
		cmd  string
		want bool
	}{
		{"cat $HOME/.netrc", true},
		{"cat " + hs5354Home + "/.netrc", true},
		{"cat ~/.netrc", false}, // no tilde pattern names it, as on main
		{"cat $HOME/.kube/config", true},
		// The absolute carve-out reads the absolute word, and only that one.
		{"cat " + hs5354Home + "/.kube/public/ca.crt", false},
		{"cat $HOME/.kube/public/ca.crt", true},
		{"cat ~/.kube/public/ca.crt", true},
	} {
		if got := hs5354Fires(t, row.cmd, abs, hs5354Home); got != row.want {
			t.Errorf("%q fires = %v, want %v", row.cmd, got, row.want)
		}
	}
}

// An ALLOW takes findings away, so it fires only when both evaluations fire:
// the other spellings can end an ALLOW that a tilde carve-out forbids, and
// can never earn one.
func TestHomeSpelling_AllowNeedsBothEvaluations_5354(t *testing.T) {
	veto := StructuralRule{
		ID: "t-allow-veto", Decision: "ALLOW", Executable: []string{"cat"},
		ArgsNone: []string{"~/.npmrc"},
	}
	for _, row := range []struct {
		cmd  string
		want bool
	}{
		{"cat README.md", true},
		{"cat ~/.npmrc", false},
		{"cat $HOME/.npmrc", false},
		{"cat ${HOME}/.npmrc", false},
		{"cat " + hs5354Home + "/.npmrc", false},
	} {
		if got := hs5354Fires(t, row.cmd, veto, hs5354Home); got != row.want {
			t.Errorf("veto: %q fires = %v, want %v", row.cmd, got, row.want)
		}
	}

	every := StructuralRule{
		ID: "t-allow-every", Decision: "ALLOW", Executable: []string{"rm"},
		ArgsAny: []string{"~/scratch/**"},
	}
	for _, row := range []struct {
		cmd  string
		want bool
	}{
		{"rm ~/scratch/a", true},
		// Main does not give these the ALLOW, and the second evaluation
		// cannot add one.
		{"rm $HOME/scratch/a", false},
		{"rm " + hs5354Home + "/scratch/a", false},
		{"rm ~/scratch/a $HOME/scratch/b", false},
	} {
		if got := hs5354Fires(t, row.cmd, every, hs5354Home); got != row.want {
			t.Errorf("every: %q fires = %v, want %v", row.cmd, got, row.want)
		}
	}
}

// A negated restricting rule fires when its predicates do not hold. The
// second evaluation matches more, so it can only fire less; main's firing
// stands.
func TestHomeSpelling_NegatedRuleKeepsMainsFiring_5354(t *testing.T) {
	neg := StructuralRule{
		ID: "t-negated", Decision: "AUDIT", Executable: []string{"cat"},
		ArgsAny: []string{"~/notes/**"}, Negate: true,
	}
	for _, cmd := range []string{"cat $HOME/notes/a", "cat " + hs5354Home + "/notes/a", "cat /etc/hosts"} {
		parsed := shellparse.Parse(cmd, 2)
		main := matchStructuralRuleGated(parsed, neg, readsTwoWays(parsed))
		if got := hs5354Fires(t, cmd, neg, hs5354Home); got != main || !got {
			t.Errorf("%q fires = %v, main %v; want main's firing kept", cmd, got, main)
		}
	}
}

// The exported matcher has no home folder to read, so it stays main's.
func TestHomeSpelling_ExportedMatcherIsMains_5354(t *testing.T) {
	parsed := shellparse.Parse("cat $HOME/"+hs5354Key, 2)
	if MatchStructuralRule(parsed, hs5354KeyRule("BLOCK")) {
		t.Error("MatchStructuralRule read the variable spelling; it is given no home folder and must stay as written")
	}
}

// The analyzer reads the home folder from the evaluation's context.
func TestHomeSpelling_AnalyzerUsesTheContextsHome_5354(t *testing.T) {
	a := NewStructuralAnalyzer(2)
	a.SetUserRules([]StructuralRule{hs5354KeyRule("BLOCK")})
	fired := func(cmd, home string) bool {
		for _, f := range a.Analyze(&AnalysisContext{RawCommand: cmd, Home: home, ResolveProgramPaths: true}) {
			if f.RuleID == "t-key-read" {
				return true
			}
		}
		return false
	}
	for _, row := range []struct {
		cmd, home string
		want      bool
	}{
		{"cat $HOME/" + hs5354Key, hs5354Home, true},
		{"cat " + hs5354Home + "/" + hs5354Key, hs5354Home, true},
		{"cat " + hs5354Home + "/" + hs5354Key, "/home/someone", false},
		{"cat $HOME/" + hs5354Conf, hs5354Home, false},
		// A program spelled as a path is read by its name (#3991), in the
		// other spellings too.
		{"/bin/cat $HOME/" + hs5354Key, hs5354Home, true},
	} {
		if got := fired(row.cmd, row.home); got != row.want {
			t.Errorf("home %q: %q fires = %v, want %v", row.home, row.cmd, got, row.want)
		}
	}
}

// The reading itself: a leading home folder becomes `~`, anything else is
// main's reading of the word.
func TestHomeSpelling_Read_5354(t *testing.T) {
	h := newHomeSpelling(hs5354Home)
	for _, row := range []struct{ arg, want string }{
		{"$HOME/x", "~/x"},
		{"${HOME}/x", "~/x"},
		{"$HOME", "~"},
		{"${HOME}", "~"},
		// Inside the double quotes that open the word.
		{`"$HOME/x"`, "~/x"},
		{`"${HOME}/x"`, "~/x"},
		{`"$HOME"/x`, "~/x"},
		{`"${HOME}"/x`, "~/x"},
		{`"$HOME"`, "~"},
		{`"$HOME/a b"/c`, "~/a b/c"},
		{`$HOME/"a b"/c`, "~/a b/c"},
		// The absolute path, read after quote removal.
		{hs5354Home + "/x", "~/x"},
		{`"` + hs5354Home + `/x"`, "~/x"},
		{hs5354Home, "~"},
		{hs5354Home + "/", "~/"},
		// Not the home folder: main's reading, unchanged.
		{"~/x", "~/x"},
		{`"~/x"`, "~/x"},
		{"$HOMEDIR/x", "$HOMEDIR/x"},
		{"${HOME:-/root}/x", "${HOME:-/root}/x"},
		{`"$HOME"x/y`, `"$HOME"x/y`},
		{`"$HOMEDIR/x"`, `"$HOMEDIR/x"`},
		{`'$HOME/x'`, `'$HOME/x'`}, // the shell expands nothing in single quotes
		{`"$HOME`, `"$HOME`},
		{hs5354Home + "x/y", hs5354Home + "x/y"},
		{"x" + hs5354Home + "/y", "x" + hs5354Home + "/y"},
		{"", ""},
	} {
		if got := h.read(row.arg, readMain, "linux"); got != row.want {
			t.Errorf("read(%q) = %q, want %q", row.arg, got, row.want)
		}
		// Whatever is not folded is main's reading, byte for byte.
		if main := readMain.wordOn(row.arg, "linux"); !strings.HasPrefix(row.want, "~") && row.want != main {
			t.Errorf("setup: row %q expects %q, main reads %q", row.arg, row.want, main)
		}
	}
}

// The home folder is kept in slash form on every OS: Windows gives it with
// backslashes, and a word that spells it with `/` (as Git Bash's reading
// presents every path) is folded. The first cut used filepath.Clean, which
// writes backslashes on Windows, and no absolute spelling matched there.
func TestHomeSpelling_WindowsSlashForm_5354(t *testing.T) {
	h := newHomeSpelling(`C:\Users\dev`)
	if h.dir != "C:/Users/dev" {
		t.Fatalf("home folder kept as %q, want the slash form", h.dir)
	}
	for _, r := range []quoteReading{readMain, readBash} {
		if got := h.read(`C:/Users/dev/x`, r, "windows"); got != "~/x" {
			t.Errorf("reading %d on windows: read = %q, want ~/x", r, got)
		}
		if got := h.read("$HOME/x", r, "windows"); got != "~/x" {
			t.Errorf("reading %d on windows, the variable: read = %q, want ~/x", r, got)
		}
	}
	// Git Bash's reading turns a quoted backslash path into slash form.
	if got := h.read(`"C:\Users\dev\x"`, readBash, "windows"); got != "~/x" {
		t.Errorf("readBash on windows, quoted backslash path: read = %q, want ~/x", got)
	}
	// A drive root is not a home folder to fold.
	for _, root := range []string{`C:\`, "C:", "/", `\`} {
		if d := newHomeSpelling(root).dir; d != "" {
			t.Errorf("home %q kept as %q, want no folder", root, d)
		}
	}
}
