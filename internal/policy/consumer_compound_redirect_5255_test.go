package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5255: a protected file read through the redirect of a compound command
// decided the consumer's AUDIT when the command also used the file as a
// credential: `ssh -i K host && while read l; do echo $l; done < K` prints K.
// The parser dropped a compound command's redirect when the command was an
// operand of `&&`, `||` or `|`, and a redirect with no command everywhere, so
// no check saw the read, with a consumer in the command or without one.
//
// The credentials sit in a customer's folder no shipped rule names, so the
// path layer alone decides every row.

type env5255 struct {
	engines map[string]*Engine
	home    string
}

func newEnv5255(t *testing.T) env5255 {
	t.Helper()
	home := t.TempDir()
	testhome.Set(t, home)
	for _, f := range []string{".acme/key", ".acme/other", ".zeta/token", "proj/notes.txt"} {
		p := filepath.Join(home, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pol := DefaultPolicy()
	pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, "~/.acme/**", "~/.zeta/**")
	pipeline, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := NewEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	return env5255{engines: map[string]*Engine{"pipeline": pipeline, "regex-only": fallback}, home: home}
}

const (
	slot5255 = "kubectl --kubeconfig ~/.acme/key get pods"
	ssh5255  = "ssh -i ~/.acme/key host uptime"
)

// check evaluates cmd on both evaluation paths from dir, a folder under home.
func (env env5255) check(t *testing.T, cmd, dir string, want Decision, rule string) {
	t.Helper()
	for name, e := range env.engines {
		got := evalAt(e, cmd, filepath.Join(env.home, dir))
		if got.Decision != want || !slices.Contains(got.TriggeredRules, rule) {
			t.Errorf("%s %q from ~/%s: %v %v; want %v by %s", name, cmd, dir, got.Decision, got.TriggeredRules, want, rule)
		}
		if want == DecisionBlock && slices.Contains(got.TriggeredRules, ProtectedPathConsumerRuleID) {
			t.Errorf("%s %q: the BLOCK also records the consumer's AUDIT %v", name, cmd, got.TriggeredRules)
		}
	}
}

func TestConsumerSlotDoesNotLaunderACompoundRedirect_5255(t *testing.T) {
	env := newEnv5255(t)
	compounds := []string{
		"{ cat; }", "( cat )",
		"while read l; do echo $l; done", "until false; do cat; done",
		"for i in 1; do cat; done", "for ((i=0;i<1;i++)); do cat; done",
		"select x in a; do cat; done",
		"if true; then cat; fi", "case a in a) cat;; esac", "[[ -n x ]]", "((1))",
		// A statement with no command opens the file too, and zsh prints it.
		"",
	}
	// Where the compound command stands. Each %s is it with its redirect.
	places := []string{
		slot5255 + " && %s", slot5255 + " || %s", slot5255 + " | %s", slot5255 + "; %s",
		ssh5255 + " && %s", "%s && " + slot5255,
		slot5255 + " && { %s; }", slot5255 + " && if true; then %s; fi",
		slot5255 + "; ( true && { %s; } )",
		"f() { true && %s; }; " + slot5255 + "; f",
		slot5255 + "; echo $(true && %s)",
		"bash -c '" + slot5255 + " && %s'",
	}
	for _, place := range places {
		for _, c := range compounds {
			env.check(t, strings.Replace(place, "%s", c+" < ~/.acme/key", 1), "proj", DecisionBlock, ProtectedPathRuleID)
		}
	}
}

func TestCompoundRedirectSpellings_5255(t *testing.T) {
	env := newEnv5255(t)
	for _, c := range []struct{ redirect, dir string }{
		{"< ../.acme/key", "proj"},
		{"< key", ".acme"},
		{"< ke*", ".acme"},
		{"< ~/.ACME/key", "proj"},
		{"< ~/.ac${zq}me/key", "proj"},
		{"< '" + filepath.ToSlash(filepath.Join(env.home, ".acme", "key")) + "'", "proj"},
		{"< ~/.acme/other", "proj"},
		{"<> ~/.acme/key", "proj"},
		{"3< ~/.acme/key", "proj"},
		{"2>&1 <&- < ~/.acme/key", "proj"},
		{"> out.log < ~/.acme/key", "proj"},
		{"<<< text < ~/.acme/key", "proj"},
		// Opening the file to write it is no consumer's slot either; a simple
		// command's `> K` BLOCKs the same way.
		{"> ~/.acme/key", "proj"},
		{">> ~/.acme/key", "proj"},
		{"&> ~/.acme/key", "proj"},
	} {
		env.check(t, slot5255+" && { cat; } "+c.redirect, c.dir, DecisionBlock, ProtectedPathRuleID)
	}
	// Under dotglob `*` names the dot-folders, as Paths reads it.
	env.check(t, "shopt -s dotglob; "+slot5255+" && { cat; } < *", "", DecisionBlock, ProtectedPathRuleID)
}

// What opens no protected file stays the consumer's AUDIT.
func TestCompoundRedirectTrueNegatives_5255(t *testing.T) {
	env := newEnv5255(t)
	const read = "while read h; do echo $h; done "
	for _, c := range []struct{ cmd, dir string }{
		{slot5255, "proj"},
		{ssh5255 + " > out.log", "proj"},
		// The slot inside the compound command.
		{"for h in a b; do ssh -i ~/.acme/key $h uptime; done > out.log", "proj"},
		{"true && { " + slot5255 + "; } 2> err.log", "proj"},
		{"true && { " + slot5255 + "; } > /dev/null 2>&1", "proj"},
		{"true && { " + slot5255 + "; } &> err.log", "proj"},
		{"true && while read h; do " + ssh5255 + " <&3; done 3< hosts.txt", "proj"},
		{"true && while read h; do " + ssh5255 + " < /dev/null; done < hosts.txt", "proj"},
		// The slot beside it.
		{slot5255 + " && " + read + "< notes.txt", "proj"},
		{slot5255 + " && " + read + "< /dev/null", "proj"},
		{slot5255 + " && " + read + "< /dev/null", ".acme"},
		{slot5255 + " && " + read + "<&3 2>&-", ".acme"},
		// A here-string's word and a heredoc's end word are data.
		{slot5255 + " && " + read + "<<< ~/.acme/key", "proj"},
		{slot5255 + " && " + read + "<<EOF\n~/.acme/key\nEOF", "proj"},
		{slot5255 + " && " + read + "<<~/.acme/key\nx\n~/.acme/key", "proj"},
		{slot5255 + " && " + read + "<<-~/.acme/key\nx\n~/.acme/key", "proj"},
		// A process substitution is a pipe, not a name under cwd.
		{slot5255 + " && " + read + "< <(cat notes.txt)", "proj"},
		{"true && " + read + "< <(" + slot5255 + ")", "proj"},
		// `*` names no dot-folder under the shell's default options.
		{slot5255 + " && " + read + "< *", ""},
		// Text, not a redirect.
		{slot5255 + " && echo 'x && { cat; } < ~/.acme/key'", "proj"},
		{slot5255 + " # && { cat; } < ~/.acme/key", "proj"},
	} {
		env.check(t, c.cmd, c.dir, DecisionAudit, ProtectedPathConsumerRuleID)
	}
}

// The BLOCK's reason names the file the redirect opens, not the slot's.
func TestCompoundRedirectReceiptNamesTheRead_5255(t *testing.T) {
	env := newEnv5255(t)
	for _, slot := range []string{"~/.acme/key", "$HOME/.acme/key"} {
		got := evalAt(env.engines["pipeline"], "kubectl --kubeconfig "+slot+" get pods && { cat; } < ~/.zeta/token", filepath.Join(env.home, "proj"))
		reasons := strings.Join(got.Reasons, " ")
		if got.Decision != DecisionBlock || !strings.Contains(reasons, ".zeta") || strings.Contains(reasons, ".acme") {
			t.Errorf("slot %s: %v, reasons %q; want a BLOCK that names ~/.zeta only", slot, got.Decision, got.Reasons)
		}
	}
}
