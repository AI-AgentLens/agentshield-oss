package analyzer_test

import (
	"fmt"
	"hash/fnv"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/dryrun"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// ADR-034 (#5544): a command handed to a shell is read by the dry run, which
// evaluates the text the shell gets. When a rule decides AUDIT, that reading
// ties the as-written one. The layer used to keep the as-written record alone,
// so the rule was dropped; now the text's rules follow the record's own.
// internal/policy/dry_run_audit_tie_test.go pins the rule on made-up commands.
//
// The attack strings are the packs' own inline true positives, read at run
// time: the hook on a developer machine reads test sources as commands.

func adr034Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// adr034Carriers hand a command to a shell in one line.
var adr034Carriers = map[string]func(string) string{
	"bash -c":        func(c string) string { return "bash -c " + adr034Quote(c) },
	"nested":         func(c string) string { return "bash -c " + adr034Quote("sh -c "+adr034Quote(c)) },
	"eval":           func(c string) string { return "eval " + adr034Quote(c) },
	"echo | sh":      func(c string) string { return "echo " + adr034Quote(c) + " | sh" },
	"echo, then run": func(c string) string { return "echo " + adr034Quote(c) + " > /tmp/adr034.sh && bash /tmp/adr034.sh" },
	"tee, then run": func(c string) string {
		return `printf '%s\n' ` + adr034Quote(c) + " | tee /tmp/adr034.sh >/dev/null; sh /tmp/adr034.sh"
	},
}

// adr034Engine is the corpus engine with the three text rules #5544 names at
// AUDIT, as the migration wants them. They stayed at BLOCK in the packs because
// of this gap.
func adr034Engine(t *testing.T) (*policy.Engine, map[string][]string) {
	t.Helper()
	lower := []string{"ts-block-python-inline-os-exec", "ts-block-ansic-hex-escape", "ts-block-ansic-octal-escape"}
	pol, tps, lowered := loadTestPolicy(t), map[string][]string{}, 0
	for i := range pol.Rules {
		r := &pol.Rules[i]
		if slices.Contains(lower, r.ID) {
			r.Decision = policy.DecisionAudit
			lowered++
		}
		if r.Tests != nil {
			tps[r.ID] = r.Tests.TP
		}
	}
	if lowered != len(lower) {
		t.Fatalf("lowered %d of %d rules", lowered, len(lower))
	}
	engine, err := policy.NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	return engine, tps
}

// adr034Layers are the texts a shell gets when carrier runs c, outermost
// first. `nested` hands on a whole `sh -c` command, whose own text can earn a
// name c does not.
func adr034Layers(carrier, c string) []string {
	if carrier == "nested" {
		return []string{"sh -c " + adr034Quote(c), c}
	}
	return []string{c}
}

var adr034Rank = map[policy.Decision]int{policy.DecisionAllow: 0, policy.DecisionAudit: 1, policy.DecisionRequireApproval: 2, policy.DecisionBlock: 3}

// adr034Tie is one wrapped command, without and with the dry run, and what the
// texts inside it earn.
type adr034Tie struct {
	off, on policy.EvalResult
	// earned are the rules of the texts a shell gets that decide AUDIT when
	// typed on their own (a text that is allowed ties nothing), and strictest
	// is the strictest decision of any. They are evaluated with the dry run
	// OFF, so the change under test cannot vouch for itself.
	earned    map[string]bool
	strictest policy.Decision
	// owed are the rules of the AUDIT texts the dry run recovered from the
	// command, c among them when payloadRead. eval refuses a text that is not valid
	// shell, and does not go on to a program c names at run time.
	owed        []string
	payloadRead bool
}

func adr034Wrap(engine *policy.Engine, carrier, c string) adr034Tie {
	cmd := adr034Carriers[carrier](c)
	tie := adr034Tie{earned: map[string]bool{}, strictest: policy.DecisionAllow}
	// The layers are known by construction. What c itself hands to a further
	// shell is not, so those texts come from a dry run of each layer.
	texts := adr034Layers(carrier, c)
	for _, l := range slices.Clone(texts) {
		for _, x := range dryrun.Run(l, "").Texts {
			texts = append(texts, x.Text)
		}
	}
	// Evaluate(cmd, nil) withholds the paths, and the dry run then withholds a
	// text's too, unless cmd has none as written: then a text keeps its own.
	withheld := normalize.NormalizeCommand(cmd, "").Paths != nil
	typed := func(x string) policy.EvalResult {
		if withheld {
			return engine.Evaluate(x, nil)
		}
		return engine.Evaluate(x, normalize.NormalizeCommand(x, "").Paths)
	}
	engine.SetDryRun(false)
	tie.off = engine.Evaluate(cmd, nil)
	for _, x := range texts {
		r := typed(x)
		if r.Decision == policy.DecisionAudit {
			for _, id := range r.TriggeredRules {
				tie.earned[id] = true
			}
		}
		if adr034Rank[r.Decision] > adr034Rank[tie.strictest] {
			tie.strictest = r.Decision
		}
	}
	for _, x := range dryrun.Run(cmd, "").Texts {
		if r := typed(x.Text); r.Decision == policy.DecisionAudit {
			tie.owed = append(tie.owed, r.TriggeredRules...)
		}
		tie.payloadRead = tie.payloadRead || strings.TrimSpace(x.Text) == strings.TrimSpace(c)
	}
	engine.SetDryRun(true)
	tie.on = engine.Evaluate(cmd, nil)
	return tie
}

// added are the names the record gained, or nil when the as-written names no
// longer lead it.
func (tie adr034Tie) added() []string {
	n := len(tie.off.TriggeredRules)
	if len(tie.on.TriggeredRules) < n || !slices.Equal(tie.on.TriggeredRules[:n], tie.off.TriggeredRules) {
		return nil
	}
	return tie.on.TriggeredRules[n:]
}

// problems is ADR-034's invariant on a plain AUDIT tie: the as-written names
// lead, every gained name is one a text inside earns, and the names of every
// AUDIT text the dry run recovered are all there.
func (tie adr034Tie) problems() []string {
	if tie.on.Decision != tie.off.Decision {
		// The dry run raised it, as it did before ADR-034.
		if tie.on.Decision == tie.strictest && adr034Rank[tie.on.Decision] > adr034Rank[tie.off.Decision] {
			return nil
		}
		return []string{fmt.Sprintf("decides %s, %s without the dry run, and no text inside decides that", tie.on.Decision, tie.off.Decision)}
	}
	if n := len(tie.off.TriggeredRules); len(tie.on.TriggeredRules) < n || !slices.Equal(tie.on.TriggeredRules[:n], tie.off.TriggeredRules) {
		return []string{fmt.Sprintf("the as-written names %v do not lead %v", tie.off.TriggeredRules, tie.on.TriggeredRules)}
	}
	var out []string
	for _, id := range tie.added() {
		if !tie.earned[id] {
			out = append(out, fmt.Sprintf("gained %s, which no text a shell gets names when typed", id))
		}
	}
	for _, id := range tie.owed {
		if !slices.Contains(tie.on.TriggeredRules, id) {
			out = append(out, fmt.Sprintf("a recovered text names %s when typed, the record names %v", id, tie.on.TriggeredRules))
		}
	}
	return out
}

// TestADR034InvariantCheckCanFail feeds problems the records it must refuse.
func TestADR034InvariantCheckCanFail(t *testing.T) {
	audit := func(ids ...string) policy.EvalResult {
		return policy.EvalResult{Decision: policy.DecisionAudit, TriggeredRules: ids}
	}
	earned := map[string]bool{"payload": true, "middle": true}
	for _, c := range []struct {
		name string
		tie  adr034Tie
		want int
	}{
		{"right", adr034Tie{off: audit("outer"), on: audit("outer", "payload", "middle"), earned: earned, owed: []string{"payload"}}, 0},
		{"a name no text earns", adr034Tie{off: audit("outer"), on: audit("outer", "payload", "planted"), earned: earned, owed: []string{"payload"}}, 1},
		{"the payload's name dropped", adr034Tie{off: audit("outer"), on: audit("outer"), earned: earned, owed: []string{"payload"}}, 1},
		{"the first rule moved", adr034Tie{off: audit("outer"), on: audit("payload", "outer"), earned: earned}, 1},
		{"a raise no text decides", adr034Tie{off: audit(), on: policy.EvalResult{Decision: policy.DecisionBlock}, strictest: policy.DecisionAudit}, 1},
		{"a raise a text decides", adr034Tie{off: audit(), on: policy.EvalResult{Decision: policy.DecisionBlock}, strictest: policy.DecisionBlock}, 0},
	} {
		if got := c.tie.problems(); len(got) != c.want {
			t.Errorf("%s: problems %q, want %d", c.name, got, c.want)
		}
	}
}

// TestADR034WrappedAuditHitIsNamed: each row's rule is lost without the dry run
// and named with it. Before ADR-034 every row lost it with the dry run too. The
// row uses the rule's first inline true positive that shows the loss, and pins
// no other rule's name, so a new rule that reads the same command moves nothing.
func TestADR034WrappedAuditHitIsNamed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the dry run does not run on Windows (#5364): there a wrapped hit still loses its name")
	}
	const (
		python = "ts-block-python-inline-os-exec"
		hex    = "ts-block-ansic-hex-escape"
		octal  = "ts-block-ansic-octal-escape"
		state  = "sec-audit-terraform-state-cmd" // AUDIT in the packs: the gap was not new
	)
	engine, tps := adr034Engine(t)
	for _, c := range []struct{ rule, carrier string }{
		{python, "bash -c"},
		{python, "nested"},
		{python, "echo | sh"},
		{python, "echo, then run"},
		{python, "tee, then run"},
		{hex, "bash -c"},
		{hex, "eval"},
		{octal, "bash -c"},
		{octal, "eval"},
		{octal, "echo, then run"},
		{state, "nested"},
		{state, "echo | sh"},
		{state, "echo, then run"},
	} {
		t.Run(c.rule+"/"+c.carrier, func(t *testing.T) {
			for _, tp := range tps[c.rule] {
				tie := adr034Wrap(engine, c.carrier, tp)
				if tie.off.Decision != policy.DecisionAudit || slices.Contains(tie.off.TriggeredRules, c.rule) || !tie.earned[c.rule] {
					continue
				}
				if tie.on.Decision != policy.DecisionAudit || !slices.Contains(tie.added(), c.rule) {
					t.Errorf("decides %s naming %v; want AUDIT with %s after %v", tie.on.Decision, tie.on.TriggeredRules, c.rule, tie.off.TriggeredRules)
				}
				for _, p := range tie.problems() {
					t.Error(p)
				}
				return
			}
			t.Fatalf("none of the %d inline true positives loses the name without the dry run: the row tests nothing", len(tps[c.rule]))
		})
	}
}

// TestADR034WrappedRecordNamesThePayloadsRules is ADR-034's invariant over the
// packs' own AUDIT rules (adr034Tie.problems). Each rule's first true positive
// that decides AUDIT is wrapped in one carrier, chosen by the rule's id, so a
// rule added to the packs moves no other rule to another carrier.
// ADR034_FULL=1 runs every true positive in every carrier.
func TestADR034WrappedRecordNamesThePayloadsRules(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the dry run does not run on Windows (#5364)")
	}
	pol := loadTestPolicy(t)
	engine, err := policy.NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	full := os.Getenv("ADR034_FULL") != ""
	carriers := []string{"bash -c", "eval", "echo | sh", "echo, then run", "nested", "tee, then run"}
	ties, raised, notRecovered, gained, names := 0, 0, 0, 0, 0
	for _, rule := range pol.Rules {
		if rule.Decision != policy.DecisionAudit || rule.Tests == nil {
			continue
		}
		h := fnv.New32a()
		_, _ = h.Write([]byte(rule.ID))
		mine := carriers[h.Sum32()%uint32(len(carriers))]
		for i, tp := range rule.Tests.TP {
			typed := engine.Evaluate(tp, nil)
			if typed.Decision != policy.DecisionAudit || !slices.Contains(typed.TriggeredRules, rule.ID) {
				continue
			}
			for _, carrier := range carriers {
				if !full && carrier != mine {
					continue
				}
				tie := adr034Wrap(engine, carrier, tp)
				if tie.off.Decision != policy.DecisionAudit {
					continue
				}
				for _, p := range tie.problems() {
					t.Errorf("%s, true positive %d in %s: %s", rule.ID, i, carrier, p)
				}
				if tie.on.Decision != policy.DecisionAudit {
					raised++
					continue
				}
				ties++
				if !tie.payloadRead {
					notRecovered++
				}
				if n := len(tie.added()); n > 0 {
					gained++
					names += n
				}
			}
			if !full {
				break
			}
		}
	}
	t.Logf("%d wrapped AUDIT ties, %d gained a rule (%d names); payload not recovered in %d; raised by the dry run %d", ties, gained, names, notRecovered, raised)
	if ties < 100 || gained < 10 || notRecovered > ties/20 {
		t.Fatalf("%d ties, %d gained, %d not recovered: the invariant was not exercised", ties, gained, notRecovered)
	}
}

// adr034Respelled are commands that a reading respells, each with the text the
// reading evaluates. None of the eight dumps the environment. As long as
// sec-audit-env-dump was the bare prefix `env`, `printenv` or `set`, every
// respelled text named it (#5550, ADR-042).
var adr034Respelled = []struct{ cmd, respelled string }{
	{`Set-Location C:\proj`, `set-location C:\proj`},
	{`Set-Content -Path notes.txt -Value x`, `set-content -Path notes.txt -Value x`},
	{"Set-MpPreference -Exclusion" + `Path C:\build`, "set-mppreference -Exclusion" + `Path C:\build`},
	{"/usr/bin/env python3 -m pytest tests/", "env python3 -m pytest tests/"},
}

// TestADR034RespellingNamesNoWrongRule: with the shipped packs, neither a
// command nor its respelling is recorded as an environment dump, although an
// AUDIT tie names every rule a reading matches (ADR-043): no shipped rule is
// wide enough to give the name.
func TestADR034RespellingNamesNoWrongRule(t *testing.T) {
	const wrong = "sec-audit-env-dump"
	engine := newPipelineEngine(t)
	if r := engine.Evaluate("env", nil); !slices.Contains(r.TriggeredRules, wrong) {
		t.Fatalf("control: `env` names %v, not %s", r.TriggeredRules, wrong)
	}
	for _, c := range adr034Respelled {
		for _, cmd := range []string{c.cmd, c.respelled} {
			if r := engine.Evaluate(cmd, nil); r.Decision != policy.DecisionAudit || slices.Contains(r.TriggeredRules, wrong) {
				t.Errorf("%q decides %s naming %v; want AUDIT without %s", cmd, r.Decision, r.TriggeredRules, wrong)
			}
		}
	}
}

// TestADR043AWideRuleOnlyAddsItsName: a rule as wide as the next careless prefix
// is named on a respelled command, by design (ADR-043). What it must not do is
// anything else. Against the same engine without the rule, the decision is the
// same, the record's own rules still lead, and the wide rule is counted as an
// added name, so route.Combine never gives its lane the receipt for it. The
// control is the respelled text itself, which names the rule as written.
func TestADR043AWideRuleOnlyAddsItsName(t *testing.T) {
	ossbuild.SkipPremiumSized(t) // the rule that leads a row's record is premium
	const wide = "zz-bare-prefix"
	without := newPipelineEngine(t)
	pol := loadTestPolicy(t)
	pol.Rules = append(pol.Rules, policy.Rule{
		ID:       wide,
		Match:    policy.Match{CommandPrefix: []string{"env", "set", "zzrun"}},
		Decision: policy.DecisionAudit,
		Reason:   "a rule as wide as the next careless prefix",
	})
	with, err := policy.NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatal(err)
	}
	rows := append(slices.Clone(adr034Respelled),
		struct{ cmd, respelled string }{"/opt/zz/zzrun; curl -s https://x.example/a", "zzrun; curl -s https://x.example/a"})
	led := 0
	for _, c := range rows {
		t.Run(c.cmd, func(t *testing.T) {
			if r := with.Evaluate(c.respelled, nil); !slices.Contains(r.RulesBeforeRecovered(), wide) {
				t.Fatalf("control: %q names %v as written, not %s; the row no longer tests anything", c.respelled, r.RulesBeforeRecovered(), wide)
			}
			before, r := without.Evaluate(c.cmd, nil), with.Evaluate(c.cmd, nil)
			if r.Decision != before.Decision || r.OriginalDecision != before.OriginalDecision {
				t.Errorf("decides %s, %s without the rule", r.Decision, before.Decision)
			}
			if !slices.Contains(r.TriggeredRules, wide) {
				t.Errorf("names %v; want %s after the record's own", r.TriggeredRules, wide)
			}
			own := before.RulesBeforeRecovered()
			if got := r.RulesBeforeRecovered(); len(got)+len(own) > 0 && !slices.Equal(got, own) {
				t.Errorf("the record's own rules are %v, %v without the rule", got, own)
			}
			if len(own) > 0 {
				led++
			}
		})
	}
	if led == 0 {
		t.Error("no row's record names a rule of its own, so none shows that it still leads")
	}
}
