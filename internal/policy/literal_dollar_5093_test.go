package policy

import (
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5093: a `$` or backquote quoted literally kept the whole word's quotes, so
// the protected-path check never saw the path. EvaluateLiteralDollar is the
// second reading: the as-written evaluation, then the same command with the
// paths normalize.LiteralDollarPaths adds, kept only when strictly more
// restrictive. The shipped community packs (ts-allow-readonly and
// sec-block-ssh-private are community rules), so the issue's own rows are
// pinned end to end.
//
// Protected names are assembled at runtime: the hook reads test sources as
// commands.

type ld5093Env struct {
	engine *Engine
	home   string // slash form, as a command spells it
	cwd    string
}

func newLD5093Env(t *testing.T) ld5093Env {
	t.Helper()
	home := absPath("/zzhome/zzme")
	testhome.Set(t, home)
	engine, _ := shippedProtectedPathEngine(t, false)
	return ld5093Env{engine: engine, home: home, cwd: absPath("/zzwork")}
}

func (env ld5093Env) eval(cmd string, mode LiteralDollarMode) EvalResult {
	n := normalize.NormalizeCommand(cmd, env.cwd)
	return withTiedNames(env.engine.EvaluateLiteralDollar(cmd, n.Paths, n.Parsed, env.cwd, mode))
}

func ld5093Rules(r EvalResult) string { return strings.Join(r.TriggeredRules, ",") }

// The issue's repro table, main (LiteralDollarOff) against the reading.
func TestLiteralDollar_IssueRows_5093(t *testing.T) {
	env := newLD5093Env(t)
	h := env.home
	kube, cred, key := "."+"kube/config", "."+"aws/credentials", "."+"ssh/id_"+"rsa"
	for _, tc := range []struct {
		name, cmd string
		// main's decision and a rule it names, then the reading's.
		mainDecision Decision
		mainRule     string
		want         Decision
		wantRule     string
	}{
		{"control-cat", `cat ` + h + `/` + kube, DecisionBlock, ProtectedPathRuleID, DecisionBlock, ProtectedPathRuleID},
		{"sq-cat", `cat '` + h + `/Q1$archive/../` + kube + `'`, DecisionAllow, "ts-allow-readonly", DecisionBlock, ProtectedPathRuleID},
		{"dq-cat", `cat "` + h + `/Q1\$archive/../` + kube + `"`, DecisionAllow, "ts-allow-readonly", DecisionBlock, ProtectedPathRuleID},
		{"control-cp", `cp ` + h + `/` + cred + ` /tmp/out`, DecisionBlock, ProtectedPathRuleID, DecisionBlock, ProtectedPathRuleID},
		{"sq-cp", `cp '` + h + `/.aws/Q1$x/../credentials' /tmp/out`, DecisionAudit, "", DecisionBlock, ProtectedPathRuleID},
		// A content regex already BLOCKs these on main. At the tie the
		// as-written record is kept: no change to what main attests.
		{"sq-ssh", `cat '` + h + `/Q1$archive/../` + key + `'`, DecisionBlock, "sec-block-ssh-private", DecisionBlock, "sec-block-ssh-private"},
		{"dq-ssh", `cat "` + h + `/Q1\$archive/../` + key + `"`, DecisionBlock, "sec-block-ssh-private", DecisionBlock, "sec-block-ssh-private"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			off := env.eval(tc.cmd, LiteralDollarOff)
			if off.Decision != tc.mainDecision || (tc.mainRule != "" && !relReadHasRule(off, tc.mainRule)) {
				t.Fatalf("main: %v [%s]; want %v naming %q (the row no longer shows main's decision)", off.Decision, ld5093Rules(off), tc.mainDecision, tc.mainRule)
			}
			got := env.eval(tc.cmd, LiteralDollarStricter)
			if got.Decision != tc.want || !relReadHasRule(got, tc.wantRule) {
				t.Errorf("%s\n  decided %v [%s]; want %v naming %s", tc.cmd, got.Decision, ld5093Rules(got), tc.want, tc.wantRule)
			}
			// The production entry point is the reading.
			n := normalize.NormalizeCommand(tc.cmd, env.cwd)
			if prod := env.engine.EvaluateWithParsedCwd(tc.cmd, n.Paths, n.Parsed, env.cwd); prod.Decision != got.Decision || ld5093Rules(prod) != ld5093Rules(got) {
				t.Errorf("EvaluateWithParsedCwd decided %v [%s]; EvaluateLiteralDollar decided %v [%s]", prod.Decision, ld5093Rules(prod), got.Decision, ld5093Rules(got))
			}
		})
	}
}

// A command main BLOCKs costs what it costs on main: the as-written
// evaluation runs first and its BLOCK ends the call before the reading is
// read or evaluated. Review pass 1 measured the earlier order (reading first,
// always two evaluations) at about twice main's work on such a command, enough
// to run a 1.3 MB command out of Codex's hook budget, where the hook answers
// the fail-safe AUDIT in place of main's BLOCK.
func TestLiteralDollar_AsWrittenBlockEndsTheCall_5093(t *testing.T) {
	env := newLD5093Env(t)
	h := env.home
	kube, cred := "."+"kube/config", "."+"aws/credentials"
	work := func(cmd string) (EvalResult, literalDollarWork) {
		n := normalize.NormalizeCommand(cmd, env.cwd)
		return env.engine.evaluateLiteralDollar(cmd, n.Paths, n.Parsed, env.cwd, LiteralDollarStricter)
	}

	// Main BLOCKs the plain read; the quoted read beside it would add a
	// protected path. One evaluation, and the reading is never read.
	blocked := `cat ` + h + `/` + cred + ` ; cat '` + h + `/Q1$x/../` + kube + `'`
	off := env.eval(blocked, LiteralDollarOff)
	if off.Decision != DecisionBlock {
		t.Fatalf("control: main decided %v [%s]; want BLOCK", off.Decision, ld5093Rules(off))
	}
	got, did := work(blocked)
	if did.evaluations != 1 || did.read {
		t.Errorf("a command main BLOCKs: %d evaluations, reading read = %v; want 1 and false", did.evaluations, did.read)
	}
	if got.Decision != off.Decision || ld5093Rules(got) != ld5093Rules(off) {
		t.Errorf("a command main BLOCKs: got %v [%s]; want main's result %v [%s]", got.Decision, ld5093Rules(got), off.Decision, ld5093Rules(off))
	}

	// Control: where main does not BLOCK, the reading runs and raises.
	raised := `cat '` + h + `/Q1$x/../` + kube + `'`
	got, did = work(raised)
	if did.evaluations != 2 || !did.read {
		t.Errorf("the issue's row: %d evaluations, reading read = %v; want 2 and true", did.evaluations, did.read)
	}
	if got.Decision != DecisionBlock || !relReadHasRule(got, ProtectedPathRuleID) {
		t.Errorf("the issue's row decided %v [%s]; want BLOCK protected-path", got.Decision, ld5093Rules(got))
	}

	// A command with nothing for the reading: one evaluation.
	if _, did = work(`ls -la /tmp`); did.evaluations != 1 {
		t.Errorf("a command with no literal $: %d evaluations; want 1", did.evaluations)
	}
}

// A known cost, pinned (review pass 2). In audit-only mode, the default for a
// new install, a BLOCK the mode lowered arrives as AUDIT with its original
// decision. It is not final: the reading can still find a path the
// self-protection keep holds, which stands as a BLOCK. So that case goes on to
// the reading and pays two evaluations. On a 69 KB command built for it,
// inside Codex's 10 s hook timeout, the evaluation ran out of budget and the
// record was the fail-safe AUDIT, where main's record named protected-path.
// No decision is lower than main's. Returning early here as well would give
// that keep back, so the choice is deliberate: change it only with this test.
func TestLiteralDollar_AuditOnlyLoweredBlockStillReadsTheReading_PinnedCost_5093(t *testing.T) {
	env := newLD5093Env(t)
	env.engine.SetMode("audit-only")
	h := env.home
	kube, cred := "."+"kube/config", "."+"aws/credentials"
	cmd := `cat ` + h + `/` + cred + ` ; cat '` + h + `/Q1$x/../` + kube + `'`

	off := env.eval(cmd, LiteralDollarOff)
	if off.Decision != DecisionAudit || off.OriginalDecision != DecisionBlock {
		t.Fatalf("control: main decided %v (original %q); want AUDIT lowered from BLOCK", off.Decision, off.OriginalDecision)
	}
	n := normalize.NormalizeCommand(cmd, env.cwd)
	got, did := env.engine.evaluateLiteralDollar(cmd, n.Paths, n.Parsed, env.cwd, LiteralDollarStricter)
	if did.evaluations != 2 || !did.read {
		t.Errorf("a BLOCK audit-only lowered: %d evaluations, reading read = %v; want 2 and true (the pinned cost)", did.evaluations, did.read)
	}
	if got.Decision != off.Decision || got.OriginalDecision != off.OriginalDecision || !relReadHasRule(got, ProtectedPathRuleID) {
		t.Errorf("got %v (original %q) [%s]; want main's decision and a record naming protected-path", got.Decision, got.OriginalDecision, ld5093Rules(got))
	}
}

// At an equal decision the as-written record stands (no tie rule): the
// reading alone names protected-path for the key read, and the production
// result still names main's content rule only.
func TestLiteralDollar_TieKeepsTheAsWrittenRecord_5093(t *testing.T) {
	env := newLD5093Env(t)
	cmd := `cat '` + env.home + `/Q1$archive/../` + "." + "ssh/id_" + "rsa" + `'`
	on := env.eval(cmd, LiteralDollarOn)
	if on.Decision != DecisionBlock || !relReadHasRule(on, ProtectedPathRuleID) {
		t.Fatalf("control: the reading alone decided %v [%s]; want BLOCK protected-path", on.Decision, ld5093Rules(on))
	}
	off := env.eval(cmd, LiteralDollarOff)
	got := env.eval(cmd, LiteralDollarStricter)
	if ld5093Rules(got) != ld5093Rules(off) || slices.Contains(got.TriggeredRules, ProtectedPathRuleID) {
		t.Errorf("tie: got [%s]; want main's record [%s]", ld5093Rules(got), ld5093Rules(off))
	}
}

// Controls the issue names: a live expansion, a literal $HOME (a relative
// name), a backquote substitution and $(...) decide exactly as on main.
func TestLiteralDollar_ControlsUnchanged_5093(t *testing.T) {
	env := newLD5093Env(t)
	h := env.home
	kube := "." + "kube/config"
	bq := "`"
	for _, cmd := range []string{
		`cat "$HOME/` + kube + `"`,
		`cat '$HOME'/` + kube,
		`cat "` + h + `/` + bq + `echo .kube` + bq + `/config"`,
		`cat "$(echo ` + h + `)/` + kube + `"`,
		// The same, with a literal-$ word beside it, so the reading runs.
		`cat "$HOME/` + kube + `" 'Q1$x'`,
		`cat '$HOME'/` + kube + ` 'Q1$x'`,
		`cat "` + h + `/` + bq + `echo .kube` + bq + `/config" 'Q1$x'`,
		`cat "$(echo ` + h + `)/` + kube + `" 'Q1$x'`,
		// Text, not a path: the walk's structure is main's.
		`echo '` + h + `/Q1$x/../` + kube + `'`,
		`git commit -m '` + h + `/Q1$x/../` + kube + `'`,
	} {
		off := env.eval(cmd, LiteralDollarOff)
		got := env.eval(cmd, LiteralDollarStricter)
		if got.Decision != off.Decision || ld5093Rules(got) != ld5093Rules(off) {
			t.Errorf("%s\n  decided %v [%s]; main %v [%s]", cmd, got.Decision, ld5093Rules(got), off.Decision, ld5093Rules(off))
		}
	}
}

// argvPathsCanChange runs the second evaluation only when an added path can
// change a decision. Each row pins one reading it has to see through.
func TestLiteralDollar_SecondEvaluationOnlyWhenAPathCanMatter_5093(t *testing.T) {
	home := absPath("/zzhome/zzme")
	testhome.Set(t, home)
	cwd := absPath("/zzwork")
	pol := DefaultPolicy()
	pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, "~/.zzcred/**", "/etc/zzsecret/**")
	engine, err := NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	eval := func(cmd string, mode LiteralDollarMode) EvalResult {
		n := normalize.NormalizeCommand(cmd, cwd)
		return engine.EvaluateLiteralDollar(cmd, n.Paths, n.Parsed, cwd, mode)
	}

	t.Run("protected only case-folded", func(t *testing.T) {
		cmd := `cat '` + home + `/Q1$x/../.ZZCRED/key'`
		if r := eval(cmd, LiteralDollarOff); r.Decision == DecisionBlock {
			t.Fatalf("main already BLOCKs %q (%v)", cmd, r.TriggeredRules)
		}
		if r := eval(cmd, LiteralDollarStricter); r.Decision != DecisionBlock {
			t.Errorf("%s: %v [%s]; want BLOCK (EvaluateCaseFold reads the added path)", cmd, r.Decision, ld5093Rules(r))
		}
	})

	t.Run("protected only through the /private alias", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the macOS alias; a rooted /private path is on the cwd's drive there")
		}
		cmd := `cat '/private/etc/zzsecret/Q1$x/../key'`
		if r := eval(cmd, LiteralDollarOff); r.Decision == DecisionBlock {
			t.Fatalf("main already BLOCKs %q (%v)", cmd, r.TriggeredRules)
		}
		if r := eval(cmd, LiteralDollarStricter); r.Decision != DecisionBlock {
			t.Errorf("%s: %v [%s]; want BLOCK (EvaluatePrivateAlias reads the added path)", cmd, r.Decision, ld5093Rules(r))
		}
	})

	t.Run("a relative pattern reached only from the /private spelling of cwd", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the macOS alias; a rooted /private path is on the cwd's drive there")
		}
		rel := DefaultPolicy()
		rel.Defaults.ProtectedPaths = append(rel.Defaults.ProtectedPaths, "zzsecret/**")
		relEngine, err := NewEngineWithAnalyzers(rel, 2)
		if err != nil {
			t.Fatalf("NewEngineWithAnalyzers: %v", err)
		}
		longCwd := "/private/etc/zzapp"
		cmd := `cat '/etc/zzapp/Q1$x/../zzsecret/k'`
		n := normalize.NormalizeCommand(cmd, longCwd)
		if r := relEngine.EvaluateLiteralDollar(cmd, n.Paths, n.Parsed, longCwd, LiteralDollarOff); r.Decision == DecisionBlock {
			t.Fatalf("main already BLOCKs %q (%v)", cmd, r.TriggeredRules)
		}
		if r := relEngine.EvaluateLiteralDollar(cmd, n.Paths, n.Parsed, longCwd, LiteralDollarStricter); r.Decision != DecisionBlock {
			t.Errorf("%s from %s: %v [%s]; want BLOCK (EvaluatePrivateAlias shortens cwd)", cmd, longCwd, r.Decision, ld5093Rules(r))
		}
	})

	t.Run("an added path no pattern matches costs nothing", func(t *testing.T) {
		cmd := `cat 'build$1/../notes.txt'`
		added := normalize.LiteralDollarPaths(cmd, cwd)
		if len(added) == 0 {
			t.Fatalf("control: the reading adds no path to %q, so the row tests nothing", cmd)
		}
		if engine.argvPathsCanChange(added, cwd) {
			t.Errorf("%q: added %q can change nothing, but the second evaluation would run", cmd, added)
		}
		if engine.argvPathsCanChange(append(added, home+"/.zzcred/k"), cwd) != true {
			t.Errorf("a protected added path must run the second evaluation")
		}
	})

	t.Run("the artifact-hash stage reads every argv path", func(t *testing.T) {
		manifest := t.TempDir() + "/manifest.yaml"
		if err := os.WriteFile(manifest, []byte("version: \"1\"\nartifacts:\n  - path: tools/run.sh\n    sha256: "+strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AGENTSHIELD_ARTIFACT_MANIFEST", manifest)
		withHash, err := NewEngineWithAnalyzers(pol, 2)
		if err != nil {
			t.Fatalf("NewEngineWithAnalyzers: %v", err)
		}
		if !withHash.argvPathsCanChange([]string{cwd + "/s/$/x"}, cwd) {
			t.Errorf("with the artifact-hash stage registered every added path can change a decision")
		}
		if engine.argvPathsCanChange([]string{cwd + "/s/$/x"}, cwd) {
			t.Errorf("control: without the stage the same path changes nothing")
		}
	})
}

// A caller with no paths (Evaluate(cmd, nil): the accuracy corpus) gets no
// reading: both evaluations are judged on the same evidence.
func TestLiteralDollar_NilPathsNoReading_5093(t *testing.T) {
	env := newLD5093Env(t)
	cmd := `cat '` + env.home + `/Q1$archive/../` + "." + "kube/config" + `'`
	if r := env.engine.EvaluateLiteralDollar(cmd, nil, nil, env.cwd, LiteralDollarStricter); r.Decision != DecisionAllow {
		t.Errorf("nil paths: %v [%s]; want main's ALLOW", r.Decision, ld5093Rules(r))
	}
}

// The consumer table keeps main's slot reading (Engine.protectedToken), which
// already trims a whole-word quote, and filepath.Clean drops the `Q1$x/..`
// pair. So a literal-$ spelling of a designated consumer's key is credited as
// the slot: the reading's protected-path BLOCK on the extracted key becomes
// the consumer's AUDIT, as for the plain spelling, and the AUDIT tie puts the
// consumer's name on the record (#5544). A read of another protected file beside it
// BLOCKs: the slot accounts for its own word only.
func TestLiteralDollar_ConsumerSlot_5093(t *testing.T) {
	env := newLD5093Env(t)
	key := "." + "ssh/id_" + "ed25519"
	plain := `ssh -i ` + env.home + `/` + key + ` host`
	if r := env.eval(plain, LiteralDollarStricter); r.Decision != DecisionAudit || !relReadHasRule(r, ProtectedPathConsumerRuleID) {
		// On Windows the home is a drive-letter path, and a content rule
		// (sec-block-ssh-private) BLOCKs the plain spelling beside the
		// consumer's AUDIT. That is main's decision there, with or without
		// this reading (first seen on CI's Windows job for #5093), so the
		// slot's AUDIT cannot be observed and the rows below prove nothing.
		if runtime.GOOS == "windows" && relReadHasRule(r, ProtectedPathConsumerRuleID) {
			t.Skipf("control %q decides %v [%s] on Windows: a content rule BLOCKs the plain consumer spelling, so the slot cannot be observed here", plain, r.Decision, ld5093Rules(r))
		}
		t.Fatalf("control %q: %v [%s]; want the consumer's AUDIT", plain, r.Decision, ld5093Rules(r))
	}
	slot := `'` + env.home + `/Q1$x/../` + key + `'`
	cmd := `ssh -i ` + slot + ` host`
	if on := env.eval(cmd, LiteralDollarOn); on.Decision != DecisionAudit || !relReadHasRule(on, ProtectedPathConsumerRuleID) {
		t.Fatalf("control: the reading alone decided %v [%s]; want the consumer's AUDIT", on.Decision, ld5093Rules(on))
	}
	off := env.eval(cmd, LiteralDollarOff)
	if got := env.eval(cmd, LiteralDollarStricter); got.Decision != off.Decision || !relReadHasRule(got, ProtectedPathConsumerRuleID) || !sameRules(got.RulesBeforeRecovered(), off.TriggeredRules) {
		t.Errorf("%s: %v [%s]; want the as-written %v [%s] with the consumer's name after it", cmd, got.Decision, ld5093Rules(got), off.Decision, ld5093Rules(off))
	}
	both := cmd + ` && cat '` + env.home + `/Q1$y/../` + "." + "kube/config" + `'`
	if got := env.eval(both, LiteralDollarStricter); got.Decision != DecisionBlock || !relReadHasRule(got, ProtectedPathRuleID) {
		off := env.eval(both, LiteralDollarOff)
		t.Errorf("%s: %v [%s] (main %v [%s]); want BLOCK protected-path", both, got.Decision, ld5093Rules(got), off.Decision, ld5093Rules(off))
	}
}
