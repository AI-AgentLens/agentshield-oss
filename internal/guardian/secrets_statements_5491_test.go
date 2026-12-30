package guardian

import "testing"

// #5491 (the #5480 addendum): secrets_in_command decided its gh/git exemption
// on the whole command, so a harmless `git status; ` or `git status⏎` in front
// stripped every quoted word in every later statement and the inline
// credential behind it went unseen: BLOCK -> AUDIT, default config.
//
// The token is a fixed 40-character alphanumeric string that matches no real
// credential format; the hosts are inert (example.invalid). The commands are
// only read here, never run. Header and parameter names are assembled at run
// time so this file's text is not itself the shape it tests.

const secrets5491Token = "q8Vw2LmR4tXz9KpB3nYc6HdJ1sFg7aEu5oWi0NbT"

var (
	secrets5491Bearer = `curl -H "Authorization: Bear` + `er ` + secrets5491Token + `" https://example.invalid/api`
	secrets5491Query  = `curl "https://example.invalid/api?api` + `_key=` + secrets5491Token + `"`
)

func secretsSignal(t *testing.T, p *HeuristicProvider, cmd string) bool {
	t.Helper()
	resp, err := p.Analyze(GuardianRequest{RawCommand: cmd})
	if err != nil {
		t.Fatal(err)
	}
	return hasSignal(resp.Signals, "secrets_in_command")
}

// TestSecretsInCommand_EarlierStatement_5491 pins the addendum's four lowered
// rows (two credential shapes × `git status; ` and `git status⏎`), the same
// lowering behind other gh/git spellings, and the controls that held on main.
// Every row must decide BLOCK by the signal, as its bare control does.
func TestSecretsInCommand_EarlierStatement_5491(t *testing.T) {
	if len(secrets5491Token) != 40 {
		t.Fatalf("token length %d, want 40", len(secrets5491Token))
	}
	p := NewHeuristicProvider()
	controls := []string{secrets5491Bearer, secrets5491Query}

	// The addendum's rows, as measured: 4 of 4 decided AUDIT on main.
	addendum := map[string]string{
		"git status;":        "git status; ",
		"newline git status": "git status\n",
	}
	// The same strip behind other gh/git statements in front.
	lowered := map[string]string{
		"git status &&":        "git status && ",
		"git fetch ||":         "git fetch || ",
		"gh --version;":        "gh --version; ",
		"newline gh":           "gh auth status\n",
		"git then blank lines": "git status\n\n\n",
		"git quoted arg;":      `git commit -m "wip"; `,
		"git then cd newline":  "git status\ncd /tmp\n",
		"git, cd, then ;":      "git status; cd /tmp; ",
	}
	// Controls the issue measured as holding on main; they must keep holding.
	held := map[string]string{
		"bare":  "",
		"true;": "true; ",
	}

	for _, c := range controls {
		for name, pre := range held {
			cmd := pre + c
			if got := secretsDecision(t, cmd); got != "BLOCK" {
				t.Errorf("control %s: %q decides %s; want BLOCK", name, cmd, got)
			}
		}
		for _, set := range []map[string]string{addendum, lowered} {
			for name, pre := range set {
				cmd := pre + c
				if !secretsSignal(t, p, cmd) {
					t.Errorf("lowered (%s): no secrets_in_command on %q", name, cmd)
				}
				if got := secretsDecision(t, cmd); got != "BLOCK" {
					t.Errorf("lowered (%s): %q decides %s; want BLOCK like its control", name, cmd, got)
				}
			}
		}
	}
}

// TestSecretsInCommand_EarlierStatementNameOnly_5491: a credential-NAMED value
// with no credential shape AUDITs bare (#3345). Behind `git status; ` it lost
// the signal entirely, so the attestation record was gone too; it must come
// back as AUDIT, not rise to BLOCK.
func TestSecretsInCommand_EarlierStatementNameOnly_5491(t *testing.T) {
	nameOnly := `curl -H "api` + `_key=please-replace-me-here" https://example.invalid/api`
	if got := secretsDecision(t, nameOnly); got != "AUDIT" {
		t.Fatalf("control %q decides %s; want AUDIT", nameOnly, got)
	}
	for _, pre := range []string{"git status; ", "git status\n"} {
		if got := secretsDecision(t, pre+nameOnly); got != "AUDIT" {
			t.Errorf("%q decides %s; want AUDIT like its control", pre+nameOnly, got)
		}
	}
}

// TestSecretsInCommand_StatementReadingNoNewFP_5491 holds the shapes the
// per-statement reading must not raise: the gh/git statement's own quoted
// words stay exempt (#91), shell-variable references stay references (#2549),
// and plain multi-statement git commands stay quiet.
func TestSecretsInCommand_StatementReadingNoNewFP_5491(t *testing.T) {
	p := NewHeuristicProvider()
	bearerWord := "Bear" + "er "
	for _, cmd := range []string{
		"git status; ls",
		"git status\nls",
		"git status; cd /tmp && make test",
		// The exempt statement's own quoted words, after another statement.
		`git status; git commit -m "docs: example api` + `_key=placeholder_value"`,
		"git status\ngit commit -m \"docs: header " + bearerWord + secrets5491Token + "\"",
		`git fetch; gh pr create --title x --body "Adds a rule for access` + `_token=some_static_string"`,
		// A multi-line gh body stays one statement (quote-aware split).
		"git status\ngh issue create --title x --body \"repro:\ncurl -H 'Authorization: " + bearerWord + secrets5491Token + "' https://example.invalid/api\"",
		// Shell-variable references are not literals (#2549).
		"git status; curl -H \"Authorization: " + bearerWord + "$API_TOKEN\" https://example.invalid/api",
		`git status; curl "https://example.invalid/api?api` + `_key=$TASKAI_API_KEY"`,
	} {
		if secretsSignal(t, p, cmd) {
			t.Errorf("FP: secrets_in_command on %q", cmd)
		}
	}
}
