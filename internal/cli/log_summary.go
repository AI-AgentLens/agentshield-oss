package cli

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/AI-AgentLens/agentshield/internal/config"
	"github.com/AI-AgentLens/agentshield/internal/logger"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// maxBlockedListed is how many blocked commands --summary lists.
const maxBlockedListed = 10

// logSummaryStats is what `agentshield log --summary` counts, built one record
// at a time.
type logSummaryStats struct {
	total, errors int
	decisions     map[string]int
	first, last   string
	blocked       eventTail

	// auditOnly is set once a record was decided in audit-only mode. Without
	// one, "would have been blocked" says nothing about this log.
	auditOnly  bool
	wouldBlock int
	rules      map[string]*wouldBlockRule
}

// wouldBlockRule counts the would-be blocks whose record names a rule.
type wouldBlockRule struct {
	id string
	// events name the rule, alone or with others; alone name no other rule.
	events, alone int
}

func newLogSummary() *logSummaryStats {
	return &logSummaryStats{decisions: map[string]int{}, rules: map[string]*wouldBlockRule{}}
}

func (s *logSummaryStats) add(e logger.AuditEvent) {
	if s.total == 0 {
		s.first = e.Timestamp
	}
	s.last = e.Timestamp
	s.total++
	s.decisions[e.Decision]++
	if e.Error != "" {
		s.errors++
	}
	if e.Decision == "BLOCK" {
		s.blocked.push(e, maxBlockedListed)
	}
	if e.Mode == config.ModeAuditOnly {
		s.auditOnly = true
	}
	if !wouldBlock(e) {
		return
	}
	s.auditOnly = true
	s.wouldBlock++
	ids := namedRules(e)
	if len(ids) == 0 {
		ids = []string{"(no rule named)"}
	}
	for _, id := range ids {
		r := s.rules[id]
		if r == nil {
			r = &wouldBlockRule{id: id}
			s.rules[id] = r
		}
		r.events++
		if len(ids) == 1 {
			r.alone++
		}
	}
}

// namedRules returns the rules e's record names, each once. The engine also
// writes two notes there that are not rules (the enforce-list marker and the
// designated-consumer note): they are left out.
//
// The record does not say which of its rules decided. Most name only the
// rules that did, but a BLOCK raised onto a lower record also keeps the rules
// that only recorded (policy.EnforcedDeciders). So nothing here may be printed
// as "this rule would have blocked".
func namedRules(e logger.AuditEvent) []string {
	var ids []string
	for _, id := range e.TriggeredRules {
		switch id {
		case "", policy.EnforceRulesRuleID, policy.ProtectedPathConsumerRuleID:
			continue
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// wouldBlockRules returns the per-rule counts, most would-be blocks first.
func (s *logSummaryStats) wouldBlockRules() []wouldBlockRule {
	rules := make([]wouldBlockRule, 0, len(s.rules))
	for _, r := range s.rules {
		rules = append(rules, *r)
	}
	slices.SortFunc(rules, func(a, b wouldBlockRule) int {
		if a.events != b.events {
			return b.events - a.events
		}
		if a.alone != b.alone {
			return b.alone - a.alone
		}
		return strings.Compare(a.id, b.id)
	})
	return rules
}

// print writes the summary. older is the path of the previous, rotated log
// file, or "" when there is none.
func (s *logSummaryStats) print(w io.Writer, older string) {
	line := func(format string, args ...any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }

	line("═══════════════════════════════════════════")
	line("  AgentShield Audit Summary")
	line("═══════════════════════════════════════════")
	line("  Total events:    %d", s.total)
	line("  ALLOW:           %d", s.decisions["ALLOW"])
	line("  AUDIT:           %d", s.decisions["AUDIT"])
	line("  BLOCK:           %d", s.decisions["BLOCK"])
	line("  Errors:          %d", s.errors)
	line("═══════════════════════════════════════════")
	line("  First event:     %s", formatTimestamp(s.first))
	line("  Last event:      %s", formatTimestamp(s.last))

	if blocked := s.blocked.inOrder(); len(blocked) > 0 {
		line("")
		line("  Blocked commands:")
		for _, e := range blocked {
			line("    %s %s", formatTimestamp(e.Timestamp), e.Command)
		}
	}

	if s.auditOnly {
		s.printWouldBlock(line, older)
	}
	line("")
}

func (s *logSummaryStats) printWouldBlock(line func(string, ...any), older string) {
	line("")
	line("  Would have been blocked: %d of the %d AUDIT events", s.wouldBlock, s.decisions["AUDIT"])
	if s.wouldBlock > 0 {
		line("  AgentShield was in audit-only mode, so it recorded these and did not stop")
		line("  them. Enforce mode would have.")
		line("")
		line("    Events  Only rule  Rule")
		for _, r := range s.wouldBlockRules() {
			line("    %6d  %9d  %s", r.events, r.alone, r.id)
		}
		line("")
		line("  Events:    would-be blocks whose record names the rule. A record can name")
		line("             several rules, so this column can add up to more than %d.", s.wouldBlock)
		line("  Only rule: how many of those name no other rule. When a record names")
		line("             several, it does not say which of them decided.")
		line("")
		line("  See the actions:         agentshield log --would-block")
		line("  Start blocking with one: agentshield rule enforce <rule-id>")
	}
	if older != "" {
		line("")
		line("  Older records are in another file and are not counted here. To count them:")
		line("    agentshield log --summary --log \"%s\"", older)
	}
}

// olderLog returns the path the logger rotates the log at path to, when that
// file exists.
func olderLog(path string) string {
	older := path + ".1"
	if _, err := os.Stat(older); err != nil {
		return ""
	}
	return older
}
