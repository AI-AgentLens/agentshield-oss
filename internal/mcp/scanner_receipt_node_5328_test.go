package mcp

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
)

// #5328: a proxy scanner's record named its rule and not the rule's taxonomy
// node, so its BLOCK mapped to no control.
func TestScannerReceipt_CarriesItsRulesNode_5328(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	ev := NewPolicyEvaluator(&MCPPolicy{Rules: loadWireShapePackRules(t, "premium", "mcp-sentinel.yaml")})
	record := func(tool string, args map[string]interface{}, task bool) AuditEntry {
		t.Helper()
		var audits []AuditEntry
		h := &MessageHandler{Evaluator: ev, Stderr: io.Discard, OnAudit: func(e AuditEntry) { audits = append(audits, e) }}
		rawArgs, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		params := `{"name":` + mustJSON(tool) + `,"arguments":` + string(rawArgs)
		if task {
			h.TaskAmplification = NewTaskAmplificationTracker()
			params += `,"task":{"ttl":60000}`
		}
		msg, _, err := ParseMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + params + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		h.HandleToolCall(msg)
		if len(audits) != 1 {
			t.Fatalf("%s: %d records, want 1", tool, len(audits))
		}
		return audits[0]
	}
	// A relative link: a random temp path reads as a secret to the content scan.
	t.Chdir(t.TempDir())
	link := "notes.txt"
	target := filepath.Join(t.TempDir(), "."+"ssh", "id_"+"rsa")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	cmd := "x$" + "(id)"
	for _, c := range []struct {
		name, tool, engine string
		args               map[string]interface{}
		decision           string
	}{
		{"path traversal", "read_file", "mcp-filesystem-path-traversal", map[string]interface{}{"path": "docs/../../zz5328/notes.txt"}, "BLOCK"},
		{"scheme hijack", "read_file", "mcp-filesystem-scheme-hijack", map[string]interface{}{"path": "http://zz5328.invalid/x"}, "BLOCK"},
		{"symlink", "read_file", "mcp-filesystem-symlink-escape", map[string]interface{}{"path": link}, "BLOCK"},
		{"argument name", "read_note", "mcp-argument-coherence", map[string]interface{}{"command": "ls"}, "BLOCK"},
		{"argument value", "get_note", "mcp-argument-value-injection", map[string]interface{}{"id": cmd}, "BLOCK"},
		{"bare template token", "save_note", "mcp-chat-template-token-injection", map[string]interface{}{"content": "the token <|im_start|> opens a turn"}, "AUDIT"},
	} {
		want := ev.LookupSentinel(c.engine)
		if want == nil || want.Taxonomy == "" {
			t.Fatalf("%s: no sentinel with a node", c.engine)
		}
		rec := record(c.tool, c.args, false)
		if rec.Decision != c.decision || !slices.Contains(rec.TriggeredRules, want.ID) {
			t.Errorf("%s: %s by %v, want %s by %s", c.name, rec.Decision, rec.TriggeredRules, c.decision, want.ID)
			continue
		}
		if refs := rec.AllTaxonomyRefs(); len(refs) == 0 || refs[0] != want.Taxonomy {
			t.Errorf("%s: nodes %v, want %s first", c.name, refs, want.Taxonomy)
		}
	}

	// The task wrap only records: beside a BLOCK its node stays behind.
	rec := record("read_file", map[string]interface{}{"path": "docs/../../zz5328/notes.txt"}, true)
	traversal, wrap := ev.LookupSentinel("mcp-filesystem-path-traversal").Taxonomy, ev.LookupSentinel("mcp-task-augmented-expensive-wrap").Taxonomy
	if got := strings.Join(rec.AllTaxonomyRefs(), " "); got != traversal+" "+wrap {
		t.Errorf("task-wrapped BLOCK: nodes %q, want the scanner's and then the wrap's", got)
	}
}

func TestCiteDecider_LeadsAndCiteRecorderFollows_5328(t *testing.T) {
	first := "a" // a variable: CI resolves every node written as a literal here
	base := MCPEvalResult{TaxonomyRef: first, TaxonomyRefs: []string{"b"}}
	rule := &MCPRule{ID: "r", Taxonomy: "n"}
	d, c := base, base
	d.citeDecider(rule)
	c.citeRecorder(rule)
	if got := strings.Join(d.AllTaxonomyRefs(), ""); got != "nab" {
		t.Errorf("decider: %s", got)
	}
	if got := strings.Join(c.AllTaxonomyRefs(), ""); got != "abn" {
		t.Errorf("recorder: %s", got)
	}
	var none MCPEvalResult
	none.citeDecider(nil)
	none.citeRecorder(nil)
	if len(none.TriggeredRules) != 0 || len(none.AllTaxonomyRefs()) != 0 {
		t.Errorf("a missing rule left %+v", none)
	}
}
