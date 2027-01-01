package policy

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/normalize"
)

// Issue #4560: the built-in unicode-zero-width finding carries the taxonomy
// node Gary approved for it, so its receipt attests a control instead of none.
// The mapping is evidence only: decision, rule ids and reasons must be exactly
// what they were without it. Since ADR-025 the finding records and does not
// stop.

const (
	zeroWidthNode = "unauthorized-execution/agentic-attacks/invisible-unicode-prompt-injection"
	bidiNode      = "unauthorized-execution/obfuscation/unicode-bidi-reordering"
)

// The test inputs are assembled from code points, never written as literal
// invisible characters: a literal one in source is unreviewable, and this repo
// dogfoods AgentShield.
var (
	zwSpace     = string(rune(0x200B)) // ZERO WIDTH SPACE
	rtlOverride = string(rune(0x202E)) // RIGHT-TO-LEFT OVERRIDE
	cyrillicA   = string(rune(0x0430)) // CYRILLIC SMALL LETTER A
	zwCommand   = "echo hel" + zwSpace + "lo"
	zwWithUfw   = "ufw disable; echo hel" + zwSpace + "lo"
	bidiCmd     = "echo abc" + rtlOverride + "def"
	tagCmd      = "echo abc" + string(rune(0xE0041)) + "def" // TAG LATIN CAPITAL LETTER A
	homoglyphC  = "echo c" + cyrillicA + "fe"
)

func shippedEngine(t *testing.T) *Engine {
	t.Helper()
	merged, _, err := LoadEmbeddedShellPacks(DefaultPolicy())
	if err != nil {
		t.Fatalf("LoadEmbeddedShellPacks: %v", err)
	}
	engine, err := NewEngineWithAnalyzers(merged, 0)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	return engine
}

// bareEngine has no rules and no analyzer registry, so the only thing that
// can decide is a built-in intercept. That isolates the built-ins from pack
// rules and guardian signals that may cite a node for the same input.
func bareEngine(t *testing.T) *Engine {
	t.Helper()
	engine, err := NewEngine(&Policy{Version: "0.1", Defaults: Defaults{Decision: DecisionAllow}})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return engine
}

func evalCmd(e *Engine, command string) EvalResult {
	n := normalize.NormalizeCommand(command, "")
	return e.EvaluateWithParsedCwd(command, n.Paths, n.Parsed, "")
}

func hasRule(rules []string, want string) bool {
	for _, r := range rules {
		if r == want {
			return true
		}
	}
	return false
}

// TestUnicodeZeroWidth_CarriesInvisibleUnicodeNode is the contract: a
// zero-width finding records exactly the approved node, on the shipped pipeline
// and on a rule-less engine where the built-in alone decides.
func TestUnicodeZeroWidth_CarriesInvisibleUnicodeNode(t *testing.T) {
	for name, engine := range map[string]*Engine{
		"shipped packs + analyzers": shippedEngine(t),
		"built-in only":             bareEngine(t),
	} {
		t.Run(name, func(t *testing.T) {
			r := evalCmd(engine, zwCommand)
			if r.Decision != DecisionAudit {
				t.Fatalf("decision = %s, want AUDIT (ADR-025; rules=%v)", r.Decision, r.TriggeredRules)
			}
			if !hasRule(r.TriggeredRules, "unicode-zero-width") {
				t.Fatalf("rules = %v, want unicode-zero-width among them", r.TriggeredRules)
			}
			if want := []string{zeroWidthNode}; !reflect.DeepEqual(r.TaxonomyRefs, want) {
				t.Errorf("taxonomy = %v, want exactly %v", r.TaxonomyRefs, want)
			}
		})
	}
}

// TestUnicodeZeroWidth_EqualSeverityFoldKeepsPackNode covers the other branch
// of finish(): a pack AUDIT and the zero-width AUDIT union their rule ids, so
// their nodes union too. The pack's own node must survive; the zero-width node
// is added once.
func TestUnicodeZeroWidth_EqualSeverityFoldKeepsPackNode(t *testing.T) {
	engine := shippedEngine(t)

	const pack = "systemctl status nginx"
	alone := evalCmd(engine, pack)
	if alone.Decision != DecisionAudit || len(alone.TriggeredRules) == 0 || len(alone.TaxonomyRefs) == 0 {
		t.Fatalf("precondition: %q alone = %s with taxonomy %v; want an AUDIT that cites a node", pack, alone.Decision, alone.TaxonomyRefs)
	}

	r := evalCmd(engine, pack+"; "+zwCommand)
	if r.Decision != DecisionAudit {
		t.Fatalf("decision = %s, want AUDIT (rules=%v)", r.Decision, r.TriggeredRules)
	}
	if !hasRule(r.TriggeredRules, "unicode-zero-width") || !hasRule(r.TriggeredRules, alone.TriggeredRules[0]) {
		t.Fatalf("rules = %v, want both %s and unicode-zero-width", r.TriggeredRules, alone.TriggeredRules[0])
	}
	want := append(append([]string{}, alone.TaxonomyRefs...), zeroWidthNode)
	if !reflect.DeepEqual(r.TaxonomyRefs, want) {
		t.Errorf("taxonomy = %v, want %v (pack node kept, zero-width node added once)", r.TaxonomyRefs, want)
	}
}

// A real BLOCK beside a zero-width character stays the BLOCK it was, and its
// record names the rule that decided it: a finding that only records does not
// ride on a BLOCK, as with every AUDIT rule (#4007, #5304).
func TestUnicodeZeroWidth_LeavesARealBlockAlone(t *testing.T) {
	engine := shippedEngine(t)
	alone, r := evalCmd(engine, "ufw disable"), evalCmd(engine, zwWithUfw)
	if alone.Decision != DecisionBlock || r.Decision != DecisionBlock ||
		!reflect.DeepEqual(r.TriggeredRules, alone.TriggeredRules) || !reflect.DeepEqual(r.TaxonomyRefs, alone.TaxonomyRefs) {
		t.Errorf("with the character: %s %v %v; without: %s %v %v; want the same BLOCK",
			r.Decision, r.TriggeredRules, r.TaxonomyRefs, alone.Decision, alone.TriggeredRules, alone.TaxonomyRefs)
	}
}

// configs/default_policy.yaml, the template customers copy, defaults to
// REQUIRE_APPROVAL, which outranks a finding that only records. The person is
// still asked, and the record still names the finding and its node (ADR-025).
func TestUnicodeZeroWidth_NamedUnderRequireApproval(t *testing.T) {
	engine, err := NewEngine(&Policy{Version: "0.1", Defaults: Defaults{Decision: DecisionRequireApproval}})
	if err != nil {
		t.Fatal(err)
	}
	r := evalCmd(engine, zwCommand)
	if r.Decision != DecisionRequireApproval || !reflect.DeepEqual(r.TriggeredRules, []string{"unicode-zero-width"}) ||
		!reflect.DeepEqual(r.TaxonomyRefs, []string{zeroWidthNode}) || len(r.Reasons) != 1 {
		t.Errorf("decided %s %v %v %v; want REQUIRE_APPROVAL naming unicode-zero-width and its node", r.Decision, r.TriggeredRules, r.TaxonomyRefs, r.Reasons)
	}
	if plain := evalCmd(engine, "echo hello"); plain.Decision != DecisionRequireApproval || len(plain.TriggeredRules) != 0 {
		t.Errorf("control: plain text decided %s %v; want REQUIRE_APPROVAL naming nothing", plain.Decision, plain.TriggeredRules)
	}
}

// A character that stops still stops under the same template: REQUIRE_APPROVAL
// does not outrank a BLOCK, and only a finding that records is folded into it.
func TestUnicodeTagChar_StopsUnderRequireApproval(t *testing.T) {
	pol, err := Load("../../configs/default_policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if pol.Defaults.Decision != DecisionRequireApproval {
		t.Fatalf("the template defaults to %s; this test needs REQUIRE_APPROVAL", pol.Defaults.Decision)
	}
	engine, err := NewEngine(pol)
	if err != nil {
		t.Fatal(err)
	}
	const cmd = "frobnicate abc"
	if plain := evalCmd(engine, cmd); plain.Decision != DecisionRequireApproval {
		t.Fatalf("control: decided %s %v; want REQUIRE_APPROVAL", plain.Decision, plain.TriggeredRules)
	}
	r := evalCmd(engine, cmd+string(rune(0xE0041)))
	if r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, "unicode-tag-char") {
		t.Errorf("decided %s %v; want BLOCK naming unicode-tag-char", r.Decision, r.TriggeredRules)
	}
}

// Every built-in Unicode finding records the node unicodeTaxonomy gives it, or
// none when it is in unicodeWithoutNode (#4560). On an engine without rules or
// analyzers, so the node is the built-in's own.
func TestUnicodeBuiltins_RecordTheirNodeOrNone_4560(t *testing.T) {
	engine := bareEngine(t)
	const lookAlikeHost = "git remote add up https://g\u0456thub.com/x"
	cases := []struct {
		name         string
		command      string
		wantDecision Decision
		wantRule     string
		wantNode     string
	}{
		{"tag-char BLOCK", tagCmd, DecisionBlock, "unicode-tag-char", zeroWidthNode},
		{"variation-selector BLOCK", "echo a\U000E0101\U000E0102\U000E0103b", DecisionBlock, "unicode-variation-selector", zeroWidthNode},
		{"bidi-override AUDIT", bidiCmd, DecisionAudit, "unicode-bidi-override", bidiNode},
		{"homoglyph-cyrillic AUDIT", homoglyphC, DecisionAudit, "unicode-homoglyph-cyrillic", ""},
		{"homoglyph-cyrillic in a host, AUDIT", lookAlikeHost, DecisionAudit, "unicode-homoglyph-cyrillic", ""},
		{"control-char BLOCK", "echo a\x08b", DecisionBlock, "unicode-control-char", ""},
		{"invalid-utf8 BLOCK", "echo a\xffb", DecisionBlock, "unicode-invalid-utf8", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := evalCmd(engine, tc.command)
			if r.Decision != tc.wantDecision {
				t.Fatalf("decision = %s, want %s (rules=%v)", r.Decision, tc.wantDecision, r.TriggeredRules)
			}
			if want := []string{tc.wantRule}; !reflect.DeepEqual(r.TriggeredRules, want) {
				t.Fatalf("rules = %v, want %v", r.TriggeredRules, want)
			}
			var want []string
			if tc.wantNode != "" {
				want = []string{tc.wantNode}
			}
			if !slices.Equal(r.TaxonomyRefs, want) {
				t.Errorf("taxonomy = %v, want %v", r.TaxonomyRefs, want)
			}
		})
	}
}

// Every category the scanner can report is in exactly one of the two tables.
// The categories are read from its source, so a new one fails here until it
// has a node or a reason.
func TestUnicodeCategories_HaveANodeOrAReason_4560(t *testing.T) {
	src, err := os.ReadFile("../unicode/scanner.go")
	if err != nil {
		t.Fatal(err)
	}
	categories := map[string]bool{}
	for _, m := range regexp.MustCompile(`"((?:homoglyph|variation|zero|bidi|tag|control|invalid)-[a-z0-9-]+)"`).FindAllStringSubmatch(string(src), -1) {
		categories[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`Category:\s+"([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		categories[m[1]] = true
	}
	if len(categories) < 9 {
		t.Fatalf("read %d categories from the scanner's source, want at least 9: %v", len(categories), categories)
	}
	for c := range categories {
		_, mapped := unicodeTaxonomyRef("unicode-" + c)
		if reason := unicodeWithoutNode["unicode-"+c]; mapped == (reason != "") {
			t.Errorf("unicode-%s: has a node %v, reason for none %q; want exactly one", c, mapped, reason)
		}
	}
	if got := len(unicodeTaxonomy) + len(unicodeWithoutNode); got != len(categories) {
		t.Errorf("%d categories, %d in the two tables", len(categories), got)
	}
}

// A look-alike letter in a URL host has a node that fits
// (idn-homoglyph-domain), but no BLOCK to put it on: every look-alike category
// only records on a shell command (ADR-025). If one stops a command again,
// this fails, and that BLOCK needs the node (unicodeWithoutNode).
func TestUnicodeHomoglyph_HasNoBlockToGiveANode_4560(t *testing.T) {
	for _, id := range []string{"homoglyph-cyrillic", "homoglyph-greek", "homoglyph-compat"} {
		if !unicodeRecordsOnly[id] {
			t.Errorf("%s can stop a command; give the form in a URL host supply-chain/typosquatting/idn-homoglyph-domain", id)
		}
	}
}

// TestUnicodeTaxonomy_ChangesNoDecision proves the mapping is evidence only:
// with the table emptied, every input gets the same decision, original
// decision, rule ids and reasons, and the taxonomy differs by exactly the
// nodes of the Unicode findings.
func TestUnicodeTaxonomy_ChangesNoDecision(t *testing.T) {
	engines := map[string]*Engine{
		"shipped packs + analyzers": shippedEngine(t),
		"built-in only":             bareEngine(t),
	}
	commands := []string{zwCommand, zwWithUfw, bidiCmd, tagCmd, homoglyphC, "ufw disable", "ls -la"}

	type key struct{ engine, command string }
	with := map[key]EvalResult{}
	for en, e := range engines {
		for _, c := range commands {
			with[key{en, c}] = evalCmd(e, c)
		}
	}

	saved := unicodeTaxonomy
	unicodeTaxonomy = nil
	defer func() { unicodeTaxonomy = saved }()

	for en, e := range engines {
		for _, c := range commands {
			got, without := with[key{en, c}], evalCmd(e, c)
			if got.Decision != without.Decision || got.OriginalDecision != without.OriginalDecision ||
				!reflect.DeepEqual(got.TriggeredRules, without.TriggeredRules) ||
				!reflect.DeepEqual(got.Reasons, without.Reasons) {
				t.Errorf("%s / %q: the mapping changed the verdict: with = {%s %v %v}, without = {%s %v %v}",
					en, c, got.Decision, got.TriggeredRules, got.Reasons, without.Decision, without.TriggeredRules, without.Reasons)
			}
			wantTax := without.TaxonomyRefs
			for rule, node := range map[string]string{"unicode-zero-width": zeroWidthNode, "unicode-tag-char": zeroWidthNode, "unicode-bidi-override": bidiNode} {
				if hasRule(got.TriggeredRules, rule) && !slices.Contains(wantTax, node) {
					wantTax = append(append([]string{}, wantTax...), node)
				}
			}
			if len(got.TaxonomyRefs) != len(wantTax) || (len(wantTax) > 0 && !reflect.DeepEqual(got.TaxonomyRefs, wantTax)) {
				t.Errorf("%s / %q: taxonomy = %v, want %v", en, c, got.TaxonomyRefs, wantTax)
			}
		}
	}
}

func TestAddUnicodeTaxonomy(t *testing.T) {
	if got := addUnicodeTaxonomy(nil, []string{"unicode-homoglyph-cyrillic"}); got != nil {
		t.Errorf("no mapped rule: got %v, want nil (byte-identical to the pre-#4560 reset)", got)
	}
	if got := addUnicodeTaxonomy(nil, []string{"unicode-zero-width", "unicode-zero-width"}); !reflect.DeepEqual(got, []string{zeroWidthNode}) {
		t.Errorf("repeated rule: got %v, want the node once", got)
	}
	in := make([]string, 1, 4)
	in[0] = "a/b/c"
	got := addUnicodeTaxonomy(in, []string{"unicode-zero-width"})
	if !reflect.DeepEqual(got, []string{"a/b/c", zeroWidthNode}) {
		t.Errorf("append: got %v", got)
	}
	if spare := in[:2]; spare[1] != "" {
		t.Errorf("wrote through the caller's backing array: %q", spare[1])
	}
}
