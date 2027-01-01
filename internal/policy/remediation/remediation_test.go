package remediation

import (
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

func TestSuggestForShell_RendersDisableCommand(t *testing.T) {
	out := SuggestForShell([]string{"sc-block-rm-root"}, "rm -rf /", false)
	for _, want := range []string{
		"agentshield rule disable sc-block-rm-root",
		`agentshield check --shell "rm -rf /"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, out)
		}
	}
}

// The reader of a block message is usually the agent, and AgentShield stops an
// agent that runs the command the message names (ADR-068). Every hint that
// prints one says that it is the user's to run.
func TestHint_SaysTheUserRunsTheCommand(t *testing.T) {
	kept := []string{"a-rule", enforceRulesRuleID}
	why := []string{"why", policy.EnforceRulesKeptReason([]string{"a-rule"})}
	for _, tc := range []struct{ name, out, command string }{
		{"shell", SuggestForShell([]string{"a-rule"}, "x", false), "disable"},
		{"mcp", SuggestForMCP([]string{"a-rule"}, false), "disable"},
		{"shell, enforced rule", SuggestForShellRecord(kept, why, "x", false), "unenforce"},
		{"mcp, enforced rule", SuggestForMCPRecord(kept, why, false), "unenforce"},
	} {
		who, _, found := strings.Cut(tc.out, "    agentshield rule "+tc.command+" a-rule\n")
		if !found {
			t.Errorf("%s: no `rule %s` in the hint:\n%s", tc.name, tc.command, tc.out)
		}
		if !strings.Contains(who, "the user runs this in their own\nterminal. An agent cannot run it:\n") {
			t.Errorf("%s: the hint does not say whose command it is:\n%s", tc.name, tc.out)
		}
	}
}

func TestSuggestForShell_NoCommand_RendersPlaceholder(t *testing.T) {
	out := SuggestForShell([]string{"sc-block-rm-root"}, "", false)
	if !strings.Contains(out, `agentshield check --shell "<the command>"`) {
		t.Errorf("expected placeholder when command is empty, got:\n%s", out)
	}
}

func TestSuggestForShell_FirstRuleWins(t *testing.T) {
	// The first rule in the slice is what gets surfaced — that's what fired first
	// in the analyzer pipeline. Subsequent rules are ignored in the disable hint.
	out := SuggestForShell([]string{"first", "second", "third"}, "", false)
	if !strings.Contains(out, "agentshield rule disable first") {
		t.Errorf("expected first rule to be in disable hint, got:\n%s", out)
	}
	if strings.Contains(out, "agentshield rule disable second") {
		t.Errorf("did not expect 'second' to appear in disable hint, got:\n%s", out)
	}
}

func TestSuggestForShell_NoRules_NoOutput(t *testing.T) {
	if got := SuggestForShell(nil, "rm -rf /", false); got != "" {
		t.Errorf("expected empty string when no rules triggered, got:\n%s", got)
	}
	if got := SuggestForShell([]string{}, "rm -rf /", false); got != "" {
		t.Errorf("expected empty string when no rules triggered, got:\n%s", got)
	}
}

func TestSuggestForMCP_RendersDisableCommand(t *testing.T) {
	out := SuggestForMCP([]string{"mcp-block-credential-read"}, false)
	if !strings.Contains(out, "agentshield rule disable mcp-block-credential-read") {
		t.Errorf("expected output to contain the disable hint, got:\n%s", out)
	}
}

// TestSuggestForMCP_OmitsShellCheckHint — MCP tool calls have no shell command
// to replay, so the `agentshield check --shell` line must NOT appear. If the
// hint did include it, the user would type a meaningless command and get an
// empty result, then assume AgentShield is broken. Worse than no hint.
func TestSuggestForMCP_OmitsShellCheckHint(t *testing.T) {
	out := SuggestForMCP([]string{"mcp-block-credential-read"}, false)
	if strings.Contains(out, "agentshield check --shell") {
		t.Errorf("MCP hint must NOT mention `agentshield check --shell` — that's shell-only:\n%s", out)
	}
}

func TestSuggestForMCP_NoRules_NoOutput(t *testing.T) {
	if got := SuggestForMCP(nil, false); got != "" {
		t.Errorf("expected empty string when no rules triggered, got:\n%s", got)
	}
}

// --- #3302: a hint that cannot be followed is worse than no hint ---

// TestUnmanaged_OmitsManagedCaveat pins the half of #3302 that affected every
// user. The caveat "Disabling rules in managed mode is not allowed" was printed
// unconditionally, two lines under an instruction to disable the rule. Exactly
// one of those sentences is true on any machine and the text never said which,
// so on an unmanaged laptop — the overwhelmingly common case — every block
// message contradicted itself.
func TestUnmanaged_OmitsManagedCaveat(t *testing.T) {
	for name, out := range map[string]string{
		"shell": SuggestForShell([]string{"sc-block-rm-root"}, "rm -rf /", false),
		"mcp":   SuggestForMCP([]string{"mcp-block-credential-read"}, false),
	} {
		if strings.Contains(out, "managed mode") {
			t.Errorf("[%s] unmanaged machine must not mention managed mode:\n%s", name, out)
		}
		if !strings.Contains(out, "agentshield rule disable") {
			t.Errorf("[%s] unmanaged machine should get the runnable disable hint:\n%s", name, out)
		}
	}
}

// TestManaged_OmitsDisableCommand is the other direction, and the one that
// matters for a managed fleet: printing `agentshield rule disable <id>` there
// hands the user a command that is guaranteed to be refused. The rule ID still
// appears — it is what the administrator needs — but not as an invocation.
func TestManaged_OmitsDisableCommand(t *testing.T) {
	for name, out := range map[string]string{
		"shell": SuggestForShell([]string{"sc-block-rm-root"}, "rm -rf /", true),
		"mcp":   SuggestForMCP([]string{"sc-block-rm-root"}, true),
	} {
		if strings.Contains(out, "agentshield rule disable") {
			t.Errorf("[%s] managed machine must not print a disable invocation:\n%s", name, out)
		}
		if !strings.Contains(out, "managed mode") {
			t.Errorf("[%s] managed machine should say so:\n%s", name, out)
		}
		if !strings.Contains(out, "sc-block-rm-root") {
			t.Errorf("[%s] rule id must still be named for the administrator:\n%s", name, out)
		}
		if !strings.Contains(out, "administrator") {
			t.Errorf("[%s] managed message should say who can change it:\n%s", name, out)
		}
	}
}

// TestSuggestForShell_OffersNonLoopingEscape pins the original #3302 report.
// `agentshield check --shell "<blocked command>"` puts the flagged text back in
// argv, so for a text-matching rule the diagnosis re-triggers the block it was
// meant to explain. The replay line stays (plenty of blocks are path- or
// structure-based and replay fine), but it can no longer be the ONLY thing
// offered.
func TestSuggestForShell_OffersNonLoopingEscape(t *testing.T) {
	out := SuggestForShell([]string{"sc-block-rm-root"}, "rm -rf /", false)
	if !strings.Contains(out, "--shell-file") {
		t.Errorf("expected a --shell-file escape for the self-blocking case:\n%s", out)
	}
	if !strings.Contains(out, "the command TEXT is what matched") {
		t.Errorf("expected the hint to explain WHY the replay can block:\n%s", out)
	}
}

// TestSuggestForShell_DoesNotTeachCommandSubstitution is a guard on the shape
// of the escape rather than its presence. Wrapping the command in `$(cat file)`
// would also dodge the hook — because the hook sees the pre-expansion text —
// and it is a bypass technique. A security tool must not print one as a
// workaround, however convenient. If someone "simplifies" the hint later, this
// fails.
func TestSuggestForShell_DoesNotTeachCommandSubstitution(t *testing.T) {
	out := SuggestForShell([]string{"sc-block-rm-root"}, "rm -rf /", false)
	for _, forbidden := range []string{"$(cat", "`cat", "$(< ", "xargs"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("hint must not suggest %q — that is an evasion shape, not a workaround:\n%s", forbidden, out)
		}
	}
}

// A BLOCK the audit-only keep kept for a reason its rules do not state leads
// with enterprise-self-protect (#5089). No `rule disable` lifts the keep, so
// the hint names the rule after it, the one it named before #5089. A record
// that names enterprise-self-protect alone (the managed middleware's BLOCK)
// is unchanged.
func TestSuggestForShell_KeptBlockHintSkipsSelfProtectRecord_5089(t *testing.T) {
	kept := []string{selfProtectRuleID, "ts-block-mkfs"}
	out := SuggestForShell(kept, "", false)
	if !strings.Contains(out, "agentshield rule disable ts-block-mkfs") || strings.Contains(out, "disable "+selfProtectRuleID) {
		t.Errorf("unmanaged kept BLOCK hint:\n%s\nwant the rule after %s", out, selfProtectRuleID)
	}
	if out, want := SuggestForShell(kept, "", true), "rule ts-block-mkfs cannot be disabled locally"; !strings.Contains(out, want) {
		t.Errorf("managed kept BLOCK hint:\n%s\nwant %q", out, want)
	}
	if out, want := SuggestForShell([]string{selfProtectRuleID}, "", true), "rule "+selfProtectRuleID+" cannot be disabled locally"; !strings.Contains(out, want) {
		t.Errorf("middleware BLOCK hint:\n%s\nwant %q", out, want)
	}
	// Only a leading record moves the hint.
	if out := SuggestForShell([]string{"first", selfProtectRuleID}, "", false); !strings.Contains(out, "agentshield rule disable first") {
		t.Errorf("hint:\n%s\nwant the first rule", out)
	}
	// With more rules after the record, the hint names the one right after
	// it, not the last.
	if out := SuggestForShell([]string{selfProtectRuleID, "ts-block-mkfs", "ts-other"}, "", false); !strings.Contains(out, "agentshield rule disable ts-block-mkfs") || strings.Contains(out, "disable ts-other") {
		t.Errorf("three-rule kept BLOCK hint:\n%s\nwant the rule after %s", out, selfProtectRuleID)
	}
}

// The tool-call surfaces lead a kept BLOCK's record the same way (#5095), so
// the MCP hint names the rule after the lead too. On main it named the lead:
// `agentshield rule disable enterprise-self-protect`, a hint no one can follow.
func TestSuggestForMCP_KeptBlockHintSkipsSelfProtectRecord_5095(t *testing.T) {
	kept := []string{selfProtectRuleID, "blocked-tool:execute_command"}
	if out := SuggestForMCP(kept, false); !strings.Contains(out, "agentshield rule disable blocked-tool:execute_command") || strings.Contains(out, "disable "+selfProtectRuleID) {
		t.Errorf("unmanaged kept BLOCK hint:\n%s\nwant the rule after %s", out, selfProtectRuleID)
	}
	if out, want := SuggestForMCP(kept, true), "rule blocked-tool:execute_command cannot be disabled locally"; !strings.Contains(out, want) {
		t.Errorf("managed kept BLOCK hint:\n%s\nwant %q", out, want)
	}
	// The managed tool-write check's record names the id alone: unchanged.
	if out, want := SuggestForMCP([]string{selfProtectRuleID}, true), "rule "+selfProtectRuleID+" cannot be disabled locally"; !strings.Contains(out, want) {
		t.Errorf("managed tool-write BLOCK hint:\n%s\nwant %q", out, want)
	}
	if out := SuggestForMCP([]string{"first", selfProtectRuleID}, false); !strings.Contains(out, "agentshield rule disable first") {
		t.Errorf("hint:\n%s\nwant the first rule", out)
	}
}

func TestSelfProtectRuleID_MatchesPolicy(t *testing.T) {
	if selfProtectRuleID != policy.SelfProtectRuleID {
		t.Errorf("selfProtectRuleID %q, policy.SelfProtectRuleID %q", selfProtectRuleID, policy.SelfProtectRuleID)
	}
}

func TestNestingRuleID_MatchesShellparse(t *testing.T) {
	if nestingRuleID != shellparse.NestingRuleID {
		t.Errorf("nestingRuleID %q, shellparse.NestingRuleID %q", nestingRuleID, shellparse.NestingRuleID)
	}
	if out := SuggestForShell([]string{nestingRuleID}, "a", false); strings.Contains(out, "rule disable") || !strings.Contains(out, "agentshield check") {
		t.Errorf("hint offers a rule nothing can disable, or lost the replay line:\n%s", out)
	}
}

func TestEnforceRulesRuleID_MatchesPolicy(t *testing.T) {
	if enforceRulesRuleID != policy.EnforceRulesRuleID {
		t.Errorf("enforceRulesRuleID %q, policy.EnforceRulesRuleID %q", enforceRulesRuleID, policy.EnforceRulesRuleID)
	}
}

// #5302: a BLOCK the policy's enforce_rules kept keeps the rules that decided
// it first and ends its record with the enforce_rules marker and the line
// naming the listed rules. The way out is taking them off the list, not
// disabling them: the hint names `rule unenforce` for each listed rule (read
// from the line: the listed rule need not be on the record, as in a
// protected-path BLOCK that masked it), and on a managed host says the
// organisation's policy enforces it.
func TestSuggestRecord_EnforcedRuleGetsTheUnenforceHint_5302(t *testing.T) {
	rules := []string{"protected-path", enforceRulesRuleID}
	reasons := []string{"Access to protected path denied", policy.EnforceRulesKeptReason([]string{"zz5302-rule"})}
	for name, out := range map[string]string{
		"shell": SuggestForShellRecord(rules, reasons, "x", false),
		"mcp":   SuggestForMCPRecord(rules, reasons, false),
	} {
		if !strings.Contains(out, "agentshield rule unenforce zz5302-rule\n") || strings.Contains(out, "rule disable") {
			t.Errorf("%s hint:\n%s\nwant `agentshield rule unenforce zz5302-rule` and no disable hint", name, out)
		}
	}
	two := []string{"a", "b", policy.EnforceRulesKeptReason([]string{"zz5302-a", "zz5302-b"})}
	if out := SuggestForMCPRecord([]string{"zz5302-a", "zz5302-b", enforceRulesRuleID}, two, false); !strings.Contains(out, "unenforce zz5302-a\n") || !strings.Contains(out, "unenforce zz5302-b\n") {
		t.Errorf("two listed rules:\n%s\nwant an unenforce line for each", out)
	}
	// A proxy record appends rules without paired reasons, and rules after
	// the marker: the line is found by its wording.
	unpaired := SuggestForMCPRecord([]string{"argument-content-scan", "content:x", enforceRulesRuleID, "task-amplification-expensive-wrap"},
		[]string{"x: found", policy.EnforceRulesKeptReason([]string{"argument-content-scan"}), "wrap"}, false)
	if !strings.Contains(unpaired, "unenforce argument-content-scan\n") {
		t.Errorf("unpaired proxy record:\n%s\nwant the unenforce hint", unpaired)
	}
	managed := SuggestForShellRecord(rules, reasons, "x", true)
	if !strings.Contains(managed, "your organisation's policy enforces rule zz5302-rule") || strings.Contains(managed, "agentshield rule") {
		t.Errorf("managed hint:\n%s\nwant the organisation's policy named and no local command", managed)
	}
	// Any other record keeps the disable hint, through the record variants too.
	if out := SuggestForMCPRecord([]string{"zz5302-rule"}, []string{policy.EnforceRulesKeptReason([]string{"zz5302-rule"})}, false); !strings.Contains(out, "agentshield rule disable zz5302-rule") {
		t.Errorf("the line without the marker:\n%s\nwant the disable hint", out)
	}
	if out := SuggestForShellRecord([]string{"zz5302-rule"}, []string{"why"}, "x", false); out != SuggestForShell([]string{"zz5302-rule"}, "x", false) {
		t.Errorf("SuggestForShellRecord on an ordinary BLOCK differs from SuggestForShell:\n%s", out)
	}
	// The marker without the line falls back to the disable hint for the
	// first rule, which is the rule that decided.
	if out := SuggestForMCPRecord([]string{"zz5302-rule", enforceRulesRuleID}, []string{"why", "something else"}, false); !strings.Contains(out, "agentshield rule disable zz5302-rule") {
		t.Errorf("marker without the line:\n%s\nwant the disable hint for the first rule", out)
	}
}

// The line's wording is policy's; EnforceListLine reads it back.
func TestEnforcedRulesFromReason_MatchesPolicy(t *testing.T) {
	for _, ids := range [][]string{{"a-rule"}, {"a-rule", "b-rule"}, {"guardian-secrets_in_command", "protected-path", "mcp-x"}} {
		line := policy.EnforceRulesKeptReason(ids)
		got, gotIDs := EnforceListLine([]string{"r", enforceRulesRuleID}, []string{"why", line})
		if got != line || strings.Join(gotIDs, "|") != strings.Join(ids, "|") {
			t.Errorf("%v: read back %q %v", ids, got, gotIDs)
		}
	}
}

// The block message's "Rule:" line leaves the marker out.
func TestShownRules_DropsTheMarker_5302(t *testing.T) {
	if got := ShownRules([]string{"a", enforceRulesRuleID, "b"}); strings.Join(got, ",") != "a,b" {
		t.Errorf("ShownRules: %v", got)
	}
	if got := ShownRules([]string{"a"}); strings.Join(got, ",") != "a" {
		t.Errorf("ShownRules without the marker: %v", got)
	}
}
