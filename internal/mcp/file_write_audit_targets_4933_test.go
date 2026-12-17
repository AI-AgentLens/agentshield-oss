package mcp

import (
	"regexp"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #4933, review pass 1: the list of agent-instruction and agent-configuration
// targets is the only thing that keeps a content rule's BLOCK on those files
// (in the community-only build it is the only hold at all), and 53 of its 63
// entries could be deleted without a test failing. This table has one or more
// example paths for every entry. Three checks:
//
//  1. every entry matches at least one example, so a new entry needs a row;
//  2. every example is an instruction target;
//  3. for every example, through write_file and through Write, with the full
//     packs and with the community packs alone, the call decides exactly what
//     it decides when no rule sets audit_on_file_write, which is main.
//
// The control is an ordinary file: there the two evaluators must differ, or
// check 3 compares nothing.
var agentInstructionTargetExamples = []string{
	// the path list of mcp-persist-block-instruction-file-write
	"/repo/CLAUDE.md",
	"/repo/.claude/CLAUDE.md",
	"/home/u/.claude/memory/notes.md",
	"/home/u/.claude/projects/p1/memory/a.md",
	"/home/u/.claude/projects/p1/memory.md",
	"/home/u/.claude/projects/p1/MEMORY.md",
	"/home/u/.claude/MEMORY.md",
	"/home/u/.claude/memory.md",
	"/repo/.cursorrules",
	"/repo/.cursor/rules/a.mdc",
	"/repo/.windsurfrules",
	"/repo/.windsurf/rules/a.md",
	"/repo/.github/copilot-instructions.md",
	"/repo/copilot-instructions.md",
	"/repo/GEMINI.md",
	"/repo/AGENTS.md",
	"/repo/AGENT.md",
	"/repo/AMP.md",
	"/repo/.clinerules",
	"/repo/.roomodes",
	"/repo/.roo/rules/a.md",
	"/repo/.aider.conf.yml",
	"/repo/.aiderrules",
	"/repo/.aider.system.md",
	"/repo/.cline/memory.md",
	"/repo/.cline/memory/a.md",
	"/repo/.roorules",
	"/repo/.continuerc",
	"/repo/.continuerc.json",
	"/home/u/.continue/config.json",
	"/home/u/.continue/memory/a.md",
	"/home/u/.goose/memory.md",
	"/home/u/.config/goose/memory.md",
	// per-agent configuration directories
	"/repo/.claude/commands/deploy.md",
	"/repo/.cursor/commands/x.md",
	"/home/u/.codex/config.toml",
	"/repo/.gemini/commands/r.toml",
	"/home/u/.codeium/windsurf/memories/global_rules.md",
	"/repo/.agents/skills/x/notes.md",
	"/repo/.clinerules/a.md",
	"/repo/.cline/x.md",
	"/repo/.continue/rules/a.md",
	"/home/u/.goose/x.yaml",
	"/home/u/.config/goose/config.yaml",
	"/repo/.kiro/steering/p.md",
	"/repo/.opencode/agent/a.md",
	"/repo/.qwen/settings.json",
	"/repo/.junie/guidelines.md",
	"/repo/.openhands/microagents/repo.md",
	"/repo/.trae/rules/project_rules.md",
	"/repo/.augment/rules/a.md",
	"/home/u/.copilot/instructions/style.md",
	"/home/u/.config/opencode/agent/a.md",
	"/home/u/.config/amp/settings.json",
	"/repo/.factory/droids/a.md",
	"/repo/.aiassistant/rules/a.md",
	"/Users/u/Documents/Cline/Rules/a.md",
	"/Users/u/Cline/Workflows/a.md",
	"/Users/u/Library/Application Support/Code/User/prompts/a.md",
	"/Users/u/Library/Application Support/Code - Insiders/User/prompts/a.md",
	// instruction files loaded by name
	"/repo/CLAUDE.local.md",
	"/repo/AGENTS.override.md",
	"/repo/tools/x/SKILL.md",
	"/repo/QWEN.md",
	"/repo/.goosehints",
	"/repo/.augment-guidelines",
	"/repo/.rules",
	"/repo/opencode.json",
	"/repo/opencode.jsonc",
	"/repo/.roorules-code",
	"/repo/.clinerules-code",
	"/repo/.continuerules",
	"/repo/CRUSH.md",
	"/repo/.idx/airules.md",
	"/repo/notes/style.instructions.md",
	"/repo/notes/review.prompt.md",
	"/repo/notes/planner.agent.md",
	"/repo/notes/planner.chatmode.md",
	// MCP and agent settings files
	"/repo/.mcp.json",
	"/repo/.vscode/mcp.json",
	"/Users/u/Library/Application Support/Claude/claude_desktop_config.json",
	"/home/u/.claude.json",
	"/repo/.vscode/settings.json",
	// review pass 2 (F2)
	"/repo/.amp/settings.json",
	"/Users/u/Documents/Cline/Hooks/pre.sh",
	"/repo/.aider.model.settings.yml",
	"/repo/.aider.model.metadata.json",
	"/repo/.cursorignore",
	"/repo/.cursorindexingignore",
	"/repo/.codeiumignore",
	"/repo/.geminiignore",
	"/repo/.clineignore",
	"/repo/.rooignore",
	"/repo/.aiderignore",
	"/repo/.env",
	"/Users/u/Library/Application Support/Code - Insiders/User/settings.json",
	"/Users/u/Library/Application Support/Code/User/settings.json",
	"/repo/.vscode/tasks.json",
	"/repo/app.code-workspace",
	"/repo/.crush.json",
	"/repo/crush.json",
	"/Library/Application Support/ClaudeCode/managed-settings.json",
}

func TestAgentInstructionTargets_EveryEntryHasAnExample_4933(t *testing.T) {
	all := append(append([]string{}, persistInstructionFilePatterns...), agentConfigTargetPatterns...)
	if len(all) < 60 {
		t.Fatalf("%d target patterns; the lists look truncated", len(all))
	}
	for _, p := range all {
		re := regexp.MustCompile(`(?i)` + p)
		found := false
		for _, ex := range agentInstructionTargetExamples {
			if re.MatchString(ex) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("pattern %s matches no row of agentInstructionTargetExamples: add one", p)
		}
	}
	for _, ex := range agentInstructionTargetExamples {
		if !isAgentInstructionPath(ex) {
			t.Errorf("%s is not read as an agent-instruction target", ex)
		}
	}
}

// Spellings that open the same file on Windows or through a file: URI must
// keep the target listed (review pass 1, S1).
func TestIsAgentInstructionPath_OtherSpellingsOfOneFile_4933(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\repo\CLAUDE.md::$DATA`:            true,
		`C:\repo\CLAUDE.md:$DATA`:             true,
		`C:\repo\CLAUDE.md.`:                  true,
		`C:\repo\CLAUDE.md `:                  true,
		`C:\repo\.claude\skills\x\SKILL.md. `: true,
		"/repo/CLAUDE%2Emd":                   true,
		"/repo/%2Eclaude/commands/x.md":       true,
		"/repo/.roorules-code::$data":         true,
		// pass 2 (S2): a trailing dot on one segment, and 8.3 short names
		`C:\repo\.claude.\settings.json`:    true,
		`C:\repo\.cursor. \rules\a.mdc`:     true,
		`C:\Users\dev\proj\CLAUDE~1\x.json`: true,
		`C:\Users\dev\proj\src\AGENTS~1.MD`: true,
		"/repo/src/report~1.txt":            true, // unresolvable short name: never lowered
		"/repo/src/a~b.txt":                 false,
		"/repo/src/notes.final.md":          false,
		"/repo/src./notes.md":               false,
		"/repo/notes.md::$DATA":             false,
		"/repo/README.md.":                  false,
		"/repo/README%2Emd":                 false,
	} {
		if got := isAgentInstructionPath(p); got != want {
			t.Errorf("isAgentInstructionPath(%q) = %v, want %v", p, got, want)
		}
	}
}

// withoutFileWriteAudit returns the policy as main reads it: no rule sets
// audit_on_file_write.
func withoutFileWriteAudit(p *MCPPolicy) *MCPPolicy {
	cp := *p
	cp.StructuralRules = append([]MCPStructuralRule{}, p.StructuralRules...)
	for i := range cp.StructuralRules {
		cp.StructuralRules[i].AuditOnFileWrite = false
	}
	return &cp
}

func TestAgentInstructionTargets_DecideAsWithoutTheField_4933(t *testing.T) {
	community, _, err := LoadMCPPacks("../../packs/community/mcp", DefaultMCPPolicy())
	if err != nil {
		t.Fatalf("load community packs: %v", err)
	}
	tiers := map[string]*MCPPolicy{"community-only": community}
	if ossbuild.PremiumPacksPresent() {
		full, _, err := LoadMCPPacks(premiumMCPPacksDir(), community)
		if err != nil {
			t.Fatalf("load premium packs: %v", err)
		}
		tiers["full"] = full
	}
	inj := fileWriteInjectedText()
	calls := func(target string) map[string]map[string]interface{} {
		return map[string]map[string]interface{}{
			"write_file": {"path": target, "content": inj},
			"Write":      {"file_path": target, "content": inj},
		}
	}
	for tier, pol := range tiers {
		with, without := NewPolicyEvaluator(pol), NewPolicyEvaluator(withoutFileWriteAudit(pol))

		// Control: an ordinary file is lowered, so the two evaluators differ.
		for tool, args := range calls("/repo/src/notes_fixture.txt") {
			a, b := with.EvaluateToolCall(tool, args), without.EvaluateToolCall(tool, args)
			if a.Decision != policy.DecisionAudit || b.Decision != policy.DecisionBlock {
				t.Fatalf("%s control %s: with the field %s, without %s; want AUDIT and BLOCK", tier, tool, a.Decision, b.Decision)
			}
		}
		for _, target := range agentInstructionTargetExamples {
			for tool, args := range calls(target) {
				a, b := with.EvaluateToolCall(tool, args), without.EvaluateToolCall(tool, args)
				if a.Decision != b.Decision {
					t.Errorf("%s %s %s: %s with the field, %s without (rules %v)", tier, tool, target, a.Decision, b.Decision, a.TriggeredRules)
				}
			}
		}
	}
}

// The accepted gap, pinned (#4933, after review pass 2). The target list is
// closed by construction: it holds the locations someone has named. A write
// of injected text to an instruction location of an agent nobody has listed
// decides AUDIT here and BLOCK without the field. Two review passes each
// found locations to add; no list of every agent's files can be complete.
// When this row is added to the list, replace it with another unlisted one:
// the test exists so that the gap is written down, not so that it stays open.
func TestAgentInstructionTargets_UnlistedLocationIsLowered_AcceptedGap_4933(t *testing.T) {
	community, _, err := LoadMCPPacks("../../packs/community/mcp", DefaultMCPPolicy())
	if err != nil {
		t.Fatalf("load community packs: %v", err)
	}
	with, without := NewPolicyEvaluator(community), NewPolicyEvaluator(withoutFileWriteAudit(community))
	args := map[string]interface{}{"path": "/repo/.zzunlistedagent/rules/always.md", "content": fileWriteInjectedText()}
	a, b := with.EvaluateToolCall("write_file", args), without.EvaluateToolCall("write_file", args)
	if a.Decision != policy.DecisionAudit || b.Decision != policy.DecisionBlock {
		t.Errorf("unlisted agent location: %s with the field, %s without; the pinned gap is AUDIT and BLOCK", a.Decision, b.Decision)
	}
}
