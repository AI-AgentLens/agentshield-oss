// Package remediation builds the self-help text appended to BLOCK messages
// across the shell PreToolUse hook (Claude Code) and the MCP proxy
// (Cursor/Windsurf, plus the Claude Code MCP path inside hook.go).
//
// Centralizing the text here means future tweaks to the disable workflow
// (rename of `agentshield rule disable`, new flags, managed-mode caveat
// updates) land in one place and propagate to every surface that renders
// a block to a user.
//
// The governing rule for anything printed from here: a hint that cannot be
// followed is worse than no hint. Two of them shipped anyway (#3302), and both
// failed in the same way — asserted rather than checked against the machine
// they were printed on:
//
//   - The disable hint told every user to run `agentshield rule disable <id>`
//     and then, two lines later, that disabling is not allowed in managed
//     mode. Exactly one of those sentences applies to any given machine, and
//     the text never said which. Now the caller says whether the machine is
//     managed, and the hint prints one.
//   - The replay hint rendered `agentshield check --shell "<blocked command>"`,
//     which puts the flagged text back in argv. For a text-matching rule —
//     most of the corpus — running it re-triggers the same block, so the
//     "to see why" instruction is the one thing you cannot do.
package remediation

import (
	"fmt"
	"strings"
)

// Whether the machine is managed is a parameter, not something this package
// reads (#4321). The engine calls these functions, and the engine must not
// read enterprise config itself (internal/archtest/layering_test.go). Callers
// pass enterprise.ManagedHost(), the same reading of managed.json that
// CheckDisableAllowed enforces, so the hint and the enforcement cannot drift.

// SuggestForShell renders the BLOCK self-help text for a shell command that
// got blocked through a PreToolUse hook. `command` is the shell command that
// got blocked; pass "" when the caller doesn't have it and the hint will
// render a placeholder instead of a runnable invocation.
func SuggestForShell(triggeredRules []string, command string, managed bool) string {
	if len(triggeredRules) == 0 {
		return ""
	}

	var sb strings.Builder
	writeDisableHint(&sb, hintRule(triggeredRules), managed)
	writeReplayHint(&sb, command)
	return sb.String()
}

// writeReplayHint is the shell hint's "to see why" half.
func writeReplayHint(sb *strings.Builder, command string) {
	sb.WriteString("To see why this triggered:\n")
	if command != "" {
		fmt.Fprintf(sb, "    agentshield check --shell %q\n", command)
	} else {
		sb.WriteString("    agentshield check --shell \"<the command>\"\n")
	}
	// The escape hatch, and why it is phrased as "save it with your editor":
	// every shell form that rebuilds the command inline (printf, echo, a
	// heredoc) puts the flagged text back in argv and blocks again, and the
	// one form that would slip past — wrapping it in a command substitution —
	// is a bypass shape. A security tool should not teach that as a workaround.
	sb.WriteString("    If that is itself blocked, the command TEXT is what matched. Save it\n")
	sb.WriteString("    to a file with your editor, then: agentshield check --shell-file <file>\n")
}

// selfProtectRuleID is policy.SelfProtectRuleID (this package does not import
// the engine; TestSelfProtectRuleID_MatchesPolicy keeps the two equal).
const selfProtectRuleID = "enterprise-self-protect"

// enforceRulesRuleID is policy.EnforceRulesRuleID (#5302), kept equal by
// TestEnforceRulesRuleID_MatchesPolicy.
const enforceRulesRuleID = "policy-enforce-rules"

// nestingRuleID is shellparse.NestingRuleID, kept equal by
// TestNestingRuleID_MatchesShellparse.
const nestingRuleID = "shell-nesting-too-deep"

// hintRule is the rule a BLOCK's disable hint names, shell or tool call: the
// first, except that a leading selfProtectRuleID gives way to the rule after
// it. The audit-only keep puts that record first when the BLOCK's own rules
// do not say why it stands (#5089 for the shell, #5095 for tool calls), and
// no `rule disable` lifts the keep, so naming it would print a hint that
// cannot be followed (#3302). The rule after it is the one the hint named
// before. A record that names selfProtectRuleID alone (the managed
// middleware's BLOCK, the managed tool-write check's) is unchanged.
func hintRule(triggeredRules []string) string {
	if len(triggeredRules) > 1 && triggeredRules[0] == selfProtectRuleID {
		return triggeredRules[1]
	}
	return triggeredRules[0]
}

// EnforceListLine returns, for a BLOCK the policy's enforce_rules kept
// (#5302), the line naming the enforce list (policy.EnforceRulesKeptReason)
// and the listed rules it names. The record carries enforceRulesRuleID after
// the rules that fired; the line is found by its wording among the reasons,
// not by position, because a surface may append rules or reasons after the
// marker or record rules without a paired reason. The listed rule need not
// be among the record's rules (a protected-path BLOCK that masked it, a tied
// reading), so the line is read, not the rules. "" and nil for any other
// record.
func EnforceListLine(triggeredRules, reasons []string) (string, []string) {
	marked := false
	for _, id := range triggeredRules {
		if id == enforceRulesRuleID {
			marked = true
			break
		}
	}
	if !marked {
		return "", nil
	}
	for i := len(reasons) - 1; i >= 0; i-- {
		if ids := enforcedRulesIn(reasons[i]); len(ids) > 0 {
			return reasons[i], ids
		}
	}
	return "", nil
}

// enforcedRulesIn reads the listed rules back out of the enforce-list line;
// nil when r is not one.
func enforcedRulesIn(r string) []string {
	if rest, ok := strings.CutPrefix(r, "Rule "); ok {
		id, ok := strings.CutSuffix(rest, enforcedReasonTail(" is"))
		if !ok || id == "" {
			return nil
		}
		return []string{id}
	}
	rest, ok := strings.CutPrefix(r, "Rules ")
	if !ok {
		return nil
	}
	list, ok := strings.CutSuffix(rest, enforcedReasonTail(" are"))
	if !ok || list == "" {
		return nil
	}
	return strings.Split(list, ", ")
}

func enforcedReasonTail(verb string) string {
	return verb + " on the enforce list (enforce_rules in the policy file)."
}

// ShownRules is the rule list a block message shows a user: the record's
// rules without the enforce_rules marker (#5302), which names no rule. The
// marker's line is among the reasons the message prints.
func ShownRules(triggeredRules []string) []string {
	for i, id := range triggeredRules {
		if id == enforceRulesRuleID {
			return append(append([]string(nil), triggeredRules[:i]...), ShownRules(triggeredRules[i+1:])...)
		}
	}
	return triggeredRules
}

// writeHint is the block hint for a record: the unenforce hint for a BLOCK
// the policy's enforce_rules kept, else the disable hint.
func writeHint(sb *strings.Builder, triggeredRules, reasons []string, managed bool) {
	if _, ids := EnforceListLine(triggeredRules, reasons); len(ids) > 0 {
		writeUnenforceHint(sb, ids, managed)
		return
	}
	writeDisableHint(sb, hintRule(triggeredRules), managed)
}

// userRunsThis leads the command that lifts a BLOCK. The reader is usually the
// agent, and AgentShield stops an agent that runs one of these commands
// (ts-block-agentshield-switch-off, ADR-068), so the line says whose it is.
const userRunsThis = "To allow this, after confirming it's safe, the user runs this in their own\nterminal. An agent cannot run it:\n"

// writeUnenforceHint is the way out of a BLOCK the policy's enforce_rules
// kept (#5302): taking the rule off the list, not disabling it. On a managed
// host the local command is refused, so the hint says the organisation's
// policy enforces it, as the disable hint does there.
func writeUnenforceHint(sb *strings.Builder, ids []string, managed bool) {
	sb.WriteString("\n")
	if managed {
		fmt.Fprintf(sb, "This machine is in managed mode, and your organisation's policy enforces rule %s.\n", strings.Join(ids, ", "))
		sb.WriteString("Contact your AgentShield administrator to change the policy.\n")
		return
	}
	sb.WriteString(userRunsThis)
	for _, id := range ids {
		fmt.Fprintf(sb, "    agentshield rule unenforce %s\n", id)
	}
}

// SuggestForShellRecord is SuggestForShell for a BLOCK's whole record, rules
// and reasons, so that a BLOCK the policy's enforce_rules kept gets the
// unenforce hint for the listed rules (#5302). The surfaces call this one.
func SuggestForShellRecord(triggeredRules, reasons []string, command string, managed bool) string {
	if len(triggeredRules) == 0 {
		return ""
	}
	var sb strings.Builder
	writeHint(&sb, triggeredRules, reasons, managed)
	writeReplayHint(&sb, command)
	return sb.String()
}

// SuggestForMCPRecord is SuggestForMCP for a BLOCK's whole record (see
// SuggestForShellRecord).
func SuggestForMCPRecord(triggeredRules, reasons []string, managed bool) string {
	if len(triggeredRules) == 0 {
		return ""
	}
	var sb strings.Builder
	writeHint(&sb, triggeredRules, reasons, managed)
	return sb.String()
}

// SuggestForMCP renders the BLOCK self-help text for an MCP tool call that
// got blocked. There is no shell-command replay equivalent for an MCP call,
// so we omit the `agentshield check --shell` line and only render the disable
// hint. The user can see what tool and args got rejected from the BLOCK header.
func SuggestForMCP(triggeredRules []string, managed bool) string {
	if len(triggeredRules) == 0 {
		return ""
	}

	var sb strings.Builder
	writeDisableHint(&sb, hintRule(triggeredRules), managed)
	return sb.String()
}

// writeDisableHint is empty for a command past the nesting bound (#4788): no
// pack holds its rule, so `rule disable` would do nothing, and its reason says
// what to do.
func writeDisableHint(sb *strings.Builder, ruleID string, managed bool) {
	if ruleID == nestingRuleID {
		return
	}
	sb.WriteString("\n")
	if managed {
		// Naming the rule is still useful — it is what the administrator needs
		// in order to act — but the local `rule disable` invocation is not
		// printed, because on this machine it is guaranteed to be refused.
		fmt.Fprintf(sb, "This machine is in managed mode, so rule %s cannot be disabled locally.\n", ruleID)
		sb.WriteString("Contact your AgentShield administrator to change the policy.\n")
		return
	}
	sb.WriteString(userRunsThis)
	fmt.Fprintf(sb, "    agentshield rule disable %s\n", ruleID)
}
