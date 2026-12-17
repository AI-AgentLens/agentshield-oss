package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/mcp"
)

// #5320 on the hook's tool path and mcp-eval: a value-limit BLOCK over an
// AUDIT rule leads with the cap. The record's first rule is the one the SaaS
// credits the event to, its first node the one the receipt cites, and the
// hook's "Rule:" line and disable hint read the first rule. Before, the AUDIT
// rule that only recorded came first. Test-local rules only (zz5320-*).

const (
	ordTool      = "zz5320_settle"
	ordRider     = "zz5320-audit-settle"
	ordCap       = "zz5320-cap-settle-amount"
	ordRiderNode = "zz5320/test/settlement-tool-used"
	ordCapNode   = "zz5320/test/unbounded-settlement"
)

const ordPack = `name: zz5320
description: "#5320 test rules"
version: 1.0.0
rules:
  - id: zz5320-audit-settle
    taxonomy: "zz5320/test/settlement-tool-used"
    match:
      tool_name: zz5320_settle
    decision: AUDIT
    reason: "zz5320: a settlement tool was used"
value_limits:
  - id: zz5320-cap-settle-amount
    taxonomy: "zz5320/test/unbounded-settlement"
    tool_name_regex: "zz5320_settle"
    argument: amount
    max: 100
    decision: BLOCK
    reason: "zz5320: settlement over the cap"
`

func ordHome(t *testing.T) string {
	t.Helper()
	home := proxyHome(t, "mode: enforce\n")
	dir := filepath.Join(home, ".agentshield")
	for rel, content := range map[string]string{
		filepath.Join(mcp.DefaultMCPPacksDir, "zz5320.yaml"): ordPack,
		"policy.yaml": "version: \"0.1\"\ndefaults:\n  decision: AUDIT\nrules: []\n",
	} {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func TestValueLimitBlockLeadsWithTheCap_HookAndMCPEval_5320(t *testing.T) {
	home := ordHome(t)
	for _, tool := range []string{ordTool, "mcp__zzsrv__" + ordTool} {
		t.Run(tool, func(t *testing.T) {
			args := map[string]interface{}{"amount": 5000}
			got := vlHookRun(t, home, vlClaude(tool, args))
			want := []string{vlLabel, ordCap, ordRider}
			if got.code != 2 || got.decision != "BLOCK" || !slices.Equal(got.rules, want) ||
				len(got.taxonomy) != 2 || got.taxonomy[0] != ordCapNode || got.taxonomy[1] != ordRiderNode ||
				len(got.reasons) != 2 || !strings.Contains(got.reasons[0], "settlement over the cap") {
				t.Errorf("hook: exit %d %v %v %q %v; want exit 2, BLOCK %v, the cap's reason and node first", got.code, got.decision, got.rules, got.reasons, got.taxonomy, want)
			}
			// The block message names the cap first and offers the way out
			// for the rule that decided, not for the one that only recorded.
			if !strings.Contains(got.stderr, "Rule: "+vlLabel+", "+ordCap+", "+ordRider) || strings.Contains(got.stderr, "rule disable "+ordRider) {
				t.Errorf("hook block message %q; want the cap's rules first and no hint to disable %s", got.stderr, ordRider)
			}
			if mev := vlMCPEval(t, home, tool, args, false); !reflect.DeepEqual(got.verdict(), mev) {
				t.Errorf("mcp-eval %v\nhook     %v", mev, got.verdict())
			}
		})
	}
}
