package policy

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer/testdata"
	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// The receipt ratchet (#5304, #5374, #5349's shell half). The SaaS stores one
// rule per event, the record's first (rule_id), and reads its taxonomy node
// first; the attestation receipt maps that node to compliance controls. So a
// BLOCK's record must lead with a finding that decided it, and its first
// taxonomy ref must be that finding's node. And a BLOCK the policy's
// enforce_rules kept must name, among its rules, every listed rule the
// enforce-list line credits with keeping it.
//
// Reviewers are the wrong tool for this: it is a property of every record, so
// it is checked over every corpus command this package can reach cheaply
// (the shell corpus testdata.AllTestCases, every pack rule's inline tp, tn and
// attested commands, and the raise shapes #5304 names), through the pipeline
// engine and the regex-only engine in enforce mode, and through the pipeline
// engine in audit-only mode with an enforce list (every third rule id an
// enforce-mode BLOCK names), where the reading layers' ties keep BLOCKs for a
// listed rule another reading decided (#5374).
//
// What it checks, per BLOCK:
//
//   - lead: the record's first rule is one of its deciders (EvalResult.deciders,
//     which TestEveryBlockRecordsItsDeciders_5302 keeps honest);
//   - node: when the first rule has a known node (a pack rule's taxonomy, a
//     Unicode rule's), the first taxonomy ref is it; when it has none, the
//     first ref is not the node of a rule on the record that did not decide;
//   - listed: a kept record names every id its enforce-list line names.
//
// knownReceiptGaps5304 lists the shapes it does not fix, each with its reason.
// A count may only fall.
func TestEveryBlockReceiptLeadsWithADecider_5304(t *testing.T) {
	pol, _, err := LoadPacks("../../packs", DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	pol.Defaults.ProtectedPaths = append(pol.Defaults.ProtectedPaths, "~/zz5304-secrets/**")
	nodes := map[string]string{}
	for _, r := range pol.Rules {
		nodes[r.ID] = r.Taxonomy
	}
	nodeOf := func(id string) string {
		if n, ok := unicodeTaxonomyRef(id); ok {
			return n
		}
		return nodes[id]
	}
	build := func(mode string, list []string, pipeline bool) *Engine {
		t.Helper()
		p := clonePolicy(pol)
		p.EnforceRules = list
		var e *Engine
		var err error
		if pipeline {
			e, err = NewEngineWithAnalyzers(p, 2)
		} else {
			e, err = NewEngine(p)
		}
		if err != nil {
			t.Fatal(err)
		}
		e.SetMode(mode)
		return e
	}

	cmds := receiptCorpus5304(pol)
	eval := func(e *Engine, cmd string) EvalResult {
		n := normalize.NormalizeCommand(cmd, "/tmp")
		return e.EvaluateWithParsedCwd(cmd, n.Paths, n.Parsed, "/tmp")
	}
	// parallel evaluates each of xs with the engines one worker builds, in
	// workers that each own theirs, and returns the results in xs' order.
	workers := min(runtime.GOMAXPROCS(0), 4)
	parallel := func(xs []string, engines func() []*Engine) [][]EvalResult {
		out := make([][]EvalResult, len(xs))
		var wg sync.WaitGroup
		for w := range workers {
			es := engines()
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := w; i < len(xs); i += workers {
					out[i] = make([]EvalResult, len(es))
					for j, e := range es {
						out[i][j] = eval(e, xs[i])
					}
				}
			}()
		}
		wg.Wait()
		return out
	}

	c := &receiptCheck5304{nodeOf: nodeOf, counts: map[string]int{}, examples: map[string][]string{}}
	seen := map[string]bool{}
	var blocked []string
	enf := parallel(cmds, func() []*Engine { return []*Engine{build("enforce", nil, true), build("enforce", nil, false)} })
	for i, cmd := range cmds {
		r := enf[i][0]
		c.record("pipeline", cmd, r)
		if r.Decision == DecisionBlock {
			blocked = append(blocked, cmd)
			for _, id := range r.TriggeredRules {
				seen[id] = true
			}
		}
		c.record("regex-only", cmd, enf[i][1])
	}
	var all []string
	for id := range seen {
		all = append(all, id)
	}
	sort.Strings(all)
	// Audit-only mode keeps only a BLOCK enforce mode makes, so only the
	// commands enforce mode BLOCKs are read again, three times: with every
	// third id listed, from each offset, so every id is listed once.
	lists := make([][]string, 3)
	for i, id := range all {
		lists[i%3] = append(lists[i%3], id)
	}
	aud := parallel(blocked, func() []*Engine {
		return []*Engine{build("audit-only", lists[0], true), build("audit-only", lists[1], true), build("audit-only", lists[2], true)}
	})
	for i, cmd := range blocked {
		for _, r := range aud[i] {
			c.record("audit-only+list", cmd, r)
		}
	}
	listed := len(all)
	c.checkAll()

	var keys []string
	for k := range c.counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		limit, listed := knownReceiptGaps5304[k]
		if !listed || c.counts[k] > limit {
			t.Errorf("%s: %d BLOCK records (allowed %d); e.g. %q", k, c.counts[k], limit, c.examples[k])
		}
	}
	for k, limit := range knownReceiptGaps5304 {
		if c.counts[k] < limit {
			t.Logf("knownReceiptGaps5304[%q] can fall from %d to %d", k, limit, c.counts[k])
		}
	}
	if os.Getenv("AGENTSHIELD_5304_REPORT") == "1" {
		for _, k := range keys {
			t.Logf("%s: %d", k, c.counts[k])
			for _, ex := range c.examples[k] {
				t.Logf("    %s", ex)
			}
		}
	}
	// Positive controls: the walk met BLOCKs on every shape, BLOCKs whose
	// record carries a rule that did not decide them, and kept BLOCKs.
	if c.blocks["pipeline"] < 1000 || c.blocks["regex-only"] < 1000 || c.blocks["audit-only+list"] == 0 || c.wider == 0 || c.kept == 0 {
		t.Fatalf("checked %v BLOCKs (%d wider than their deciders, %d kept by the list); the walk must reach each", c.blocks, c.wider, c.kept)
	}
	t.Logf("%d commands (%d BLOCK in enforce mode), %d ids listed a third at a time; BLOCKs checked %v, %d wider than their deciders, %d kept by the list (%d naming a listed rule only after the marker or nowhere before it)",
		len(cmds), len(blocked), listed, c.blocks, c.wider, c.kept, c.keptFromOther)
}

// knownReceiptGaps5304 are the record shapes the ratchet counts and this
// change does not fix, each with why. A key not listed must stay at zero.
var knownReceiptGaps5304 = map[string]int{}

// receiptCorpus5304 is every command the ratchet evaluates: the raise shapes
// #5304 names, the shell corpus, and every pack rule's inline commands.
func receiptCorpus5304(pol *Policy) []string {
	home := "$" + "HOME"
	cmds := []string{
		// #5304 row 1: a commit message that mentions a system file (the
		// doc-text downgrade records its rule at AUDIT), then a read of a
		// protected path through a variable (the substitution post-pass).
		`git commit -m "docs: explain /etc/` + `shadow permissions"; D=` + home + `; head -1 $D/.s` + `sh/known_hosts_backup/../config`,
		// #5304 row 3: a cloud credential file through a variable.
		"D=" + home + "; c" + "at $D/.a" + "ws/credentials",
		// The carrier-body raise onto an AUDIT record (#5258).
		`git commit -m "docs: explain /etc/` + `shadow permissions"; bash -c "c` + `at ~/zz5304-secrets/db.env"`,
		`sh -c 'c` + `at ~/zz5304-secrets/db.env'`,
		// The Unicode fold: an audit-severity category before a block one,
		// and the other way round.
		"echo " + "р" + "aste; echo hel" + "​" + "lo",
		"echo hel" + "​" + "lo; echo " + "р" + "aste",
	}
	for _, tc := range testdata.AllTestCases() {
		if strings.TrimSpace(tc.Command) != "" {
			cmds = append(cmds, tc.Command)
		}
	}
	for _, r := range pol.Rules {
		if r.Tests == nil {
			continue
		}
		for _, set := range [][]string{r.Tests.TP, r.Tests.TN, r.Tests.Attested} {
			for _, cmd := range set {
				if strings.TrimSpace(cmd) != "" {
					cmds = append(cmds, cmd)
				}
			}
		}
	}
	return cmds
}

type receiptRecord5304 struct {
	where, cmd string
	r          EvalResult
}

// receiptCheck5304 counts the records that break the receipt properties, by
// surface and property.
type receiptCheck5304 struct {
	nodeOf        func(string) string
	learned       map[string][]string
	records       []receiptRecord5304
	counts        map[string]int
	examples      map[string][]string
	blocks        map[string]int
	wider         int
	kept          int
	keptFromOther int
}

func (c *receiptCheck5304) bad(where, what, cmd string, r EvalResult) {
	k := where + "/" + what
	c.counts[k]++
	if len(c.examples[k]) < 3 {
		c.examples[k] = append(c.examples[k], fmt.Sprintf("%q -> %v %v deciders %v", cmd, r.TriggeredRules, r.TaxonomyRefs, r.deciders))
	}
}

// record notes one evaluation for checking once the walk is done: the nodes
// of rules the oracle does not know (the protected-path checks, Go-built
// findings) are learned from BLOCK records that name that rule alone.
func (c *receiptCheck5304) record(where, cmd string, r EvalResult) {
	if r.Decision != DecisionBlock || len(r.TriggeredRules) == 0 {
		return
	}
	c.records = append(c.records, receiptRecord5304{where, cmd, r})
	var only string
	for _, id := range r.TriggeredRules {
		if recordLabel(id) {
			continue
		}
		if only != "" {
			return
		}
		only = id
	}
	if only == "" || c.nodeOf(only) != "" || len(r.TaxonomyRefs) != 1 {
		return
	}
	if c.learned == nil {
		c.learned = map[string][]string{}
	}
	if !slices.Contains(c.learned[only], r.TaxonomyRefs[0]) {
		c.learned[only] = append(c.learned[only], r.TaxonomyRefs[0])
	}
}

// hasNode reports whether n is id's node: its pack or Unicode node, or one
// learned for it.
func (c *receiptCheck5304) hasNode(id, n string) bool {
	if k := c.nodeOf(id); k != "" {
		return k == n
	}
	return slices.Contains(c.learned[id], n)
}

func (c *receiptCheck5304) checkAll() {
	for _, rec := range c.records {
		c.check(rec.where, rec.cmd, rec.r)
	}
}

func (c *receiptCheck5304) check(where, cmd string, r EvalResult) {
	if c.blocks == nil {
		c.blocks = map[string]int{}
	}
	c.blocks[where]++
	decided := func(id string) bool { return slices.Contains(r.deciders, id) }
	// The rules after the enforce_rules marker are the ones that decided
	// BLOCK beneath a protected-path BLOCK (#5329), not rules that only
	// recorded.
	own := r.TriggeredRules
	marker := slices.Index(own, EnforceRulesRuleID)
	if marker >= 0 {
		own = own[:marker]
	}
	recorder := func(id string) bool { return !decided(id) && !recordLabel(id) && slices.Contains(own, id) }
	if slices.ContainsFunc(own, recorder) {
		c.wider++
	}
	if len(r.Reasons) < len(r.TriggeredRules) {
		c.bad(where, "reasons-do-not-pair", cmd, r)
	}
	lead := r.TriggeredRules[0]
	if !decided(lead) {
		c.bad(where, "lead-did-not-decide", cmd, r)
	}
	if n := c.nodeOf(lead); n != "" {
		if len(r.TaxonomyRefs) == 0 || r.TaxonomyRefs[0] != n {
			c.bad(where, "first-node-not-the-lead's", cmd, r)
		}
	} else if len(r.TaxonomyRefs) > 0 {
		first := r.TaxonomyRefs[0]
		ownedByDecider := slices.ContainsFunc(r.deciders, func(id string) bool { return c.hasNode(id, first) })
		ownedByRecorder := slices.ContainsFunc(own, func(id string) bool { return recorder(id) && c.hasNode(id, first) })
		if ownedByRecorder && !ownedByDecider {
			c.bad(where, "first-node-a-recorder's", cmd, r)
		}
	}
	if marker >= 0 {
		c.kept++
		if marker >= len(r.Reasons) {
			c.bad(where, "marker-without-reason", cmd, r)
			return
		}
		listed := enforceListedIDs5304(r.Reasons[marker])
		if len(listed) == 0 {
			c.bad(where, "marker-names-no-rule", cmd, r)
		}
		for _, id := range listed {
			if !slices.Contains(r.TriggeredRules, id) {
				c.bad(where, "listed-rule-not-on-record", cmd, r)
				break
			}
		}
		if !slices.ContainsFunc(listed, func(id string) bool { return slices.Contains(own, id) }) {
			c.keptFromOther++
		}
	}
}

// enforceListedIDs5304 reads the ids back out of EnforceRulesKeptReason's
// line, independently of remediation (which imports this package).
func enforceListedIDs5304(reason string) []string {
	const tail1, tail2 = " is on the enforce list", " are on the enforce list"
	var body string
	switch {
	case strings.HasPrefix(reason, "Rule ") && strings.Contains(reason, tail1):
		body = strings.TrimPrefix(reason[:strings.Index(reason, tail1)], "Rule ")
	case strings.HasPrefix(reason, "Rules ") && strings.Contains(reason, tail2):
		body = strings.TrimPrefix(reason[:strings.Index(reason, tail2)], "Rules ")
	default:
		return nil
	}
	return strings.Split(body, ", ")
}
