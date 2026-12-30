package policy

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// #5587, ADR-048: an ALLOW rule matches a program wherever it stands. Where
// env runs that program in a spelling no reading covers, nothing looked at the
// words in between, so the ALLOW does not stand.

// envUnreadEngines are both evaluation paths under both shipped default
// policies. sec-audit-env-dump is taken out, as in
// TestEnvAssignment_BareEnvDecidesAsTheProgram_5584: it records any command
// that starts with env, which hides the floor, and #5550 narrows it.
func envUnreadEngines(t *testing.T) map[string]*Engine {
	t.Helper()
	pol := envAssignmentPolicy(t)
	n := len(pol.Rules)
	pol.Rules = slices.DeleteFunc(slices.Clone(pol.Rules), func(r Rule) bool { return r.ID == "sec-audit-env-dump" })
	if len(pol.Rules) != n-1 {
		t.Fatalf("%d rules removed, want 1: is sec-audit-env-dump renamed?", n-len(pol.Rules))
	}
	tmpl, err := Load(filepath.Join("..", "..", "configs", "default_policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if tmpl.Defaults.Decision != DecisionRequireApproval || pol.Defaults.Decision != DecisionAudit {
		t.Fatalf("defaults are %s and %s: the shipped policies changed", pol.Defaults.Decision, tmpl.Defaults.Decision)
	}
	out := map[string]*Engine{}
	for name, def := range map[string]Decision{"DefaultPolicy": pol.Defaults.Decision, "default_policy.yaml": tmpl.Defaults.Decision} {
		p := *pol
		p.Defaults.Decision = def
		if out[name+", pipeline"], err = NewEngineWithAnalyzers(&p, 2); err != nil {
			t.Fatal(err)
		}
		if out[name+", regex-only"], err = NewEngine(&p); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func envUnreadNotes(r EvalResult) (details []string) {
	for _, n := range r.Notes {
		if n.Kind == analyzer.NoteEnvUnread {
			details = append(details, n.Detail)
		}
	}
	return details
}

// envAllowed is a program an ALLOW rule permits, whose match does not need a
// blank after it, so it also matches in front of a quote or a semicolon.
const envAllowed = "jupyter nbconvert --to html a.ipynb"

// envUnreadShapes maps a spelling no reading covers, around prog, to the
// reason its note gives.
func envUnreadShapes(prog string) map[string]string {
	return map[string]string{
		"env $(cat settings.txt) " + prog:                    shellparse.EnvUnreadOperand,
		"env ${EXTRA_ENV} " + prog:                           shellparse.EnvUnreadOperand,
		`env "${args[@]}" ` + prog:                           shellparse.EnvUnreadOperand,
		"env A=1 $X " + prog:                                 shellparse.EnvUnreadOperand,
		"env -0 " + prog:                                     shellparse.EnvUnreadOption,
		"env -vS '" + prog + "'":                             shellparse.EnvUnreadSplit,
		"cat list | xargs env " + prog:                       shellparse.EnvUnreadStarted,
		"find . -name x -exec env " + prog + ` {} \;`:        shellparse.EnvUnreadStarted,
		"env " + prog + " =(ls)":                             shellparse.EnvUnreadZsh,
		"env $(cat settings.txt) make; " + prog:              shellparse.EnvUnreadOperand,
		"if true; then x=$(env $X true); " + prog + "; fi":   shellparse.EnvUnreadOperand,
		"env -S 'nice -n5' " + prog:                          shellparse.EnvUnreadSplit,
		"nohup env -C /srv $X " + prog + " > /dev/null 2>&1": shellparse.EnvUnreadOperand,
	}
}

// Every unread shape in front of an allowed program decides what a command no
// rule matches decides, on both paths and under both default policies.
func TestEnvUnread_DecidesTheDefault_5587(t *testing.T) {
	for name, e := range envUnreadEngines(t) {
		def := e.policy.Defaults.Decision
		if r := evalBrace(e, envAllowed); r.Decision != DecisionAllow {
			t.Fatalf("%s: the program alone decides %s %v, want ALLOW: every row below is vacuous", name, r.Decision, r.TriggeredRules)
		}
		for cmd, why := range envUnreadShapes(envAllowed) {
			if below := evalEnvAssignment(e, cmd, EnvAssignmentStricter); below.Decision != DecisionAllow {
				t.Errorf("%s: %q decides %s %v without the floor, want ALLOW: the row tests nothing", name, cmd, below.Decision, below.TriggeredRules)
			}
			got := evalBrace(e, cmd)
			if got.Decision != def || len(got.TriggeredRules)+len(got.Reasons)+len(got.TaxonomyRefs) != 0 || got.OriginalDecision != "" {
				t.Errorf("%s: %q decides %s %v, want the default %s and no rule", name, cmd, got.Decision, got.TriggeredRules, def)
			}
			if d := envUnreadNotes(got); !slices.Equal(d, []string{why}) {
				t.Errorf("%s: %q notes %q, want %q", name, cmd, d, why)
			}
			if want := "Decision: " + string(def) + "\n"; got.Explanation != want {
				t.Errorf("%s: %q explains %q, want %q", name, cmd, got.Explanation, want)
			}
		}
	}
}

// The same inside a carrier, whose text only the dry run hands over. A
// recovered text no rule decided is dropped, so this one is let through by
// name, and only over an ALLOW.
func TestEnvUnread_InARecoveredText_5587(t *testing.T) {
	for name, e := range envUnreadEngines(t) {
		def := e.policy.Defaults.Decision
		for _, cmd := range []string{"bash -c 'env $X " + envAllowed + "'", "echo 'env $X " + envAllowed + "' | $SHELL"} {
			got := evalBrace(e, cmd)
			if got.Decision != def || len(got.TriggeredRules) != 0 || !slices.Equal(envUnreadNotes(got), []string{shellparse.EnvUnreadOperand}) {
				t.Errorf("%s: %q decides %s %v, notes %v; want the default %s and the note", name, cmd, got.Decision, got.TriggeredRules, got.Notes, def)
			}
		}
		// A recorded command stays as it is, also where the default is stricter
		// than its record.
		const recorded = "sudo bash -c 'env $X " + envAllowed + "'"
		if got := evalBrace(e, recorded); got.Decision != DecisionAudit || !slices.Contains(got.TriggeredRules, "ts-audit-sudo") || envUnreadNotes(got) != nil {
			t.Errorf("%s: %q decides %s %v, notes %v; want its own AUDIT record", name, recorded, got.Decision, got.TriggeredRules, got.Notes)
		}
	}
}

// An env that is read, one that runs nothing, and a command without env keep
// the record they have below the floor.
func TestEnvUnread_ReadSpellingsDoNotMove_5587(t *testing.T) {
	for name, e := range envUnreadEngines(t) {
		for _, cmd := range []string{
			"jupyter lab",
			"make $X; jupyter lab",
			"echo env $X; jupyter lab",
			"env jupyter lab",
			"env -u HOME LANG=C jupyter lab",
			`env LANG="$L" jupyter lab "$X"`,
			"nice env jupyter lab",
			"env -S '" + envAllowed + "'",
			// A builtin behind env fails and runs nothing.
			"env eval 'x'; jupyter lab",
			"env LANG=C cd /srv; jupyter lab",
			"xargs env eval; jupyter lab",
			"env --help; jupyter lab",
			"env | sort; jupyter lab",
		} {
			below, got := evalEnvAssignment(e, cmd, EnvAssignmentStricter), evalBrace(e, cmd)
			if below.Decision != DecisionAllow {
				t.Errorf("%s: %q decides %s %v below the floor, want ALLOW: the row tests nothing", name, cmd, below.Decision, below.TriggeredRules)
			}
			if !reflect.DeepEqual(got, below) {
				t.Errorf("%s: %q moved: %+v, want %+v", name, cmd, got, below)
			}
		}
	}
}

// The floor touches an ALLOW and nothing else, whatever the default.
func TestEnvUnread_RaisesOnlyAnAllow_5587(t *testing.T) {
	const cmd = "env $X jupyter lab"
	if shellparse.UnreadEnv(cmd) == "" {
		t.Fatal("the probe is read: every row below is vacuous")
	}
	kept := []analyzer.Note{{Kind: analyzer.NoteExcused, Rule: "r"}}
	for _, def := range []Decision{DecisionAllow, DecisionAudit, DecisionRequireApproval, DecisionBlock} {
		for _, mode := range []string{"", "audit-only"} {
			p := DefaultPolicy()
			p.Defaults.Decision = def
			e, err := NewEngine(p)
			if err != nil {
				t.Fatal(err)
			}
			e.SetMode(mode)
			for _, d := range []Decision{DecisionAudit, DecisionRequireApproval, DecisionBlock, "ERROR", ""} {
				in := EvalResult{Decision: d, TriggeredRules: []string{"r"}, Notes: kept}
				if got := e.floorUnreadEnv(cmd, in); !reflect.DeepEqual(got, in) {
					t.Errorf("default %s, mode %q: a %q result became %+v", def, mode, d, got)
				}
			}
			in := EvalResult{Decision: DecisionAllow, TriggeredRules: []string{"r"}, Notes: kept}
			got := e.floorUnreadEnv(cmd, in)
			want, original := def, Decision("")
			switch {
			case def == DecisionBlock:
				want = DecisionAudit // never a BLOCK from here
			case def == DecisionRequireApproval && mode == "audit-only":
				want, original = DecisionAudit, def // the mode's one downgrade
			}
			if got.Decision != want || got.OriginalDecision != original {
				t.Errorf("default %s, mode %q: ALLOW became %s (original %q), want %s (%q)", def, mode, got.Decision, got.OriginalDecision, want, original)
			}
			if def != DecisionAllow && !slices.Contains(got.Notes, kept[0]) {
				t.Errorf("default %s, mode %q: the ALLOW's own notes are gone: %v", def, mode, got.Notes)
			}
			if len(kept) != 1 || len(in.Notes) != 1 {
				t.Error("the ALLOW's notes were appended to in place")
			}
		}
	}
}

// The floor costs no evaluation.
func TestEnvUnread_CostsNoEvaluation_5587(t *testing.T) {
	e := envAssignmentEngine(t)
	n := 0
	fullEvaluationSeen = func() { n++ }
	defer func() { fullEvaluationSeen = nil }()
	const cmd = "nice env $X jupyter lab"
	e.EvaluateEnvAssignment(cmd, nil, nil, "", EnvAssignmentStricter)
	below := n
	n = 0
	if r := e.evaluateReadings(cmd, nil, nil, ""); envUnreadNotes(r) == nil {
		t.Fatalf("%q is not floored: %s %v", cmd, r.Decision, r.TriggeredRules)
	}
	if n != below || below == 0 {
		t.Errorf("%d evaluations with the floor, %d without", n, below)
	}
}

// TestEnvUnread_TwinIsABlock_AcceptedGap5587 pins what is left. The floor does
// not know what the unread words are, so a command whose twin without env is
// stopped is recorded, not stopped. A row that starts to BLOCK means that a
// reading learned the spelling: move it to TestUnreadEnv's read rows and update
// ADR-048.
func TestEnvUnread_TwinIsABlock_AcceptedGap5587(t *testing.T) {
	ossbuild.SkipPremiumSized(t) // the rule about the module path is premium
	e := envUnreadEngines(t)["DefaultPolicy, pipeline"]
	twin := envModulePath + " jupyter lab"
	for _, cmd := range []string{twin, "env " + twin} {
		if r := evalBrace(e, cmd); r.Decision != DecisionBlock {
			t.Fatalf("control %q decides %s %v, want BLOCK", cmd, r.Decision, r.TriggeredRules)
		}
	}
	for _, cmd := range []string{
		"env $(cat settings.txt) " + twin, `env "${args[@]}" ` + twin,
		"cat list | xargs env " + twin, "env " + twin + " =(ls)",
	} {
		if r := evalBrace(e, cmd); r.Decision != DecisionAudit || envUnreadNotes(r) == nil {
			t.Errorf("%q decides %s %v, pinned at AUDIT with the note", cmd, r.Decision, r.TriggeredRules)
		}
	}
}
