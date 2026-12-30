package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/config"
	"github.com/AI-AgentLens/agentshield/internal/logger"
	"github.com/spf13/cobra"
)

var (
	logFilterDecision   string
	logFilterFlagged    bool
	logFilterWouldBlock bool
	logLast             int
	logSummary          bool
)

var logCmd = &cobra.Command{
	Use:   "log",
	Short: "View and filter the audit log",
	Long: `View the AgentShield audit log with filtering and summary options.

In audit-only mode, an action that enforce mode would have stopped is recorded
as AUDIT and not stopped. This command marks such an entry [WOULD BLOCK]. Use
--would-block to list only those, and --summary to count them per rule before
you choose which rules to enforce.

Examples:
  agentshield log                        # Show all entries
  agentshield log --last 20              # Show last 20 entries
  agentshield log --decision BLOCK       # Show only blocked commands
  agentshield log --would-block          # Show only what enforce mode would have blocked
  agentshield log --flagged              # Show only flagged (AUDIT) entries
  agentshield log --summary              # Show session summary stats`,
	RunE: logCommand,
}

func init() {
	logCmd.Flags().StringVar(&logFilterDecision, "decision", "", "Filter by decision (ALLOW, AUDIT, BLOCK)")
	logCmd.Flags().BoolVar(&logFilterFlagged, "flagged", false, "Show only flagged entries")
	logCmd.Flags().BoolVar(&logFilterWouldBlock, "would-block", false, "Show only entries audit-only mode recorded and enforce mode would have blocked")
	logCmd.Flags().IntVar(&logLast, "last", 0, "Show last N entries")
	logCmd.Flags().BoolVar(&logSummary, "summary", false, "Show summary statistics for the whole log (the filters above do not apply)")
	rootCmd.AddCommand(logCmd)
}

func logCommand(cmd *cobra.Command, args []string) error {
	if logFilterWouldBlock && logFilterDecision != "" && !strings.EqualFold(logFilterDecision, "AUDIT") {
		// Every would-be block is recorded as AUDIT, so the two filters
		// together match nothing. An empty list would read as "nothing would
		// have been blocked".
		return fmt.Errorf("--would-block cannot be combined with --decision %s: an action that would have been blocked is recorded as AUDIT. Use --would-block alone", logFilterDecision)
	}

	cfg, err := config.Load(policyPath, logPath, mode)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	out := bufio.NewWriter(os.Stdout)
	defer func() { _ = out.Flush() }()

	total, shown := 0, 0
	summary := newLogSummary()
	var tail eventTail
	err = scanAuditLog(cfg.LogPath, func(e logger.AuditEvent) {
		total++
		if logSummary {
			summary.add(e)
			return
		}
		if !matchesLogFilters(e) {
			return
		}
		shown++
		if logLast > 0 {
			tail.push(e, logLast)
			return
		}
		printEvent(out, e)
	})
	if err != nil {
		return fmt.Errorf("failed to read audit log: %w", err)
	}

	if total == 0 {
		_, _ = fmt.Fprintln(out, "No audit log entries yet.")
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintln(out, "Decisions are logged when an agent (Claude Code, Cursor, etc.) actually")
		_, _ = fmt.Fprintln(out, "invokes a tool that fires a rule. To test a rule without execution, use:")
		_, _ = fmt.Fprintln(out, "  agentshield check --shell \"<command>\"")
		_, _ = fmt.Fprintln(out, "  agentshield mcp-eval --tool <name> --arg key=value")
		return nil
	}

	if logSummary {
		summary.print(out, olderLog(cfg.LogPath))
		return nil
	}

	for _, e := range tail.inOrder() {
		printEvent(out, e)
	}
	if logFilterWouldBlock && shown == 0 {
		// On stderr, so stdout holds entries and nothing else.
		fmt.Fprintf(os.Stderr, "None of the %d entries in this log is a would-be block. They are recorded only while AgentShield runs in audit-only mode; `agentshield status` shows the mode.\n", total)
	}
	return nil
}

// scanAuditLog calls visit for each record of the log at path, in file order.
// One record is in memory at a time, so the size of the log does not matter,
// and neither does the length of a line. A missing file has no records, and a
// line that is not a record is skipped.
func scanAuditLog(path string, visit func(logger.AuditEvent)) error {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer func() {
		_ = file.Close()
	}()

	r := bufio.NewReaderSize(file, 64*1024)
	for {
		line, err := r.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 {
			var event logger.AuditEvent
			if json.Unmarshal(line, &event) == nil {
				visit(event)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// eventTail keeps the last n events pushed to it.
type eventTail struct {
	events []logger.AuditEvent
	next   int // the oldest event's index once n are held
}

func (t *eventTail) push(e logger.AuditEvent, n int) {
	if len(t.events) < n {
		t.events = append(t.events, e)
		return
	}
	t.events[t.next] = e
	t.next = (t.next + 1) % n
}

// inOrder returns the held events, oldest first.
func (t *eventTail) inOrder() []logger.AuditEvent {
	return append(append([]logger.AuditEvent{}, t.events[t.next:]...), t.events[:t.next]...)
}

// wouldBlock reports whether e is an action that audit-only mode recorded and
// enforce mode would have blocked (#5348).
//
// It is only what the record says. A BLOCK that audit-only mode kept
// (self-protection, or a rule on the enforce list) is a BLOCK and carries no
// original_decision, so it is not one. A record written before the field
// existed cannot say, so it is not one either. Nor is original_decision
// REQUIRE_APPROVAL: that is a prompt, not a block.
func wouldBlock(e logger.AuditEvent) bool {
	return e.Decision == "AUDIT" && e.OriginalDecision == "BLOCK"
}

func matchesLogFilters(e logger.AuditEvent) bool {
	if logFilterDecision != "" && !strings.EqualFold(e.Decision, logFilterDecision) {
		return false
	}
	if logFilterFlagged && !e.Flagged {
		return false
	}
	return !logFilterWouldBlock || wouldBlock(e)
}

func printEvent(w io.Writer, e logger.AuditEvent) {
	marks := ""
	if e.Flagged {
		marks = " [FLAGGED]"
	}
	if wouldBlock(e) {
		marks += " [WOULD BLOCK]"
	}

	_, _ = fmt.Fprintf(w, "%s %s %s%s\n", decisionIcon(e.Decision), formatTimestamp(e.Timestamp), e.DisplayLabel(), marks)

	if len(e.TriggeredRules) > 0 {
		_, _ = fmt.Fprintf(w, "     Rules: %s\n", strings.Join(e.TriggeredRules, ", "))
	}
	for _, r := range e.Reasons {
		_, _ = fmt.Fprintf(w, "     Reason: %s\n", r)
	}
	if e.Source != "" {
		_, _ = fmt.Fprintf(w, "     Source: %s\n", e.Source)
	}
	if e.Error != "" {
		_, _ = fmt.Fprintf(w, "     Error: %s\n", e.Error)
	}
	if e.Cwd != "" {
		_, _ = fmt.Fprintf(w, "     Cwd: %s\n", e.Cwd)
	}
	for k, v := range e.MCPArguments {
		_, _ = fmt.Fprintf(w, "     %s: %v\n", k, v)
	}
	_, _ = fmt.Fprintln(w)
}

func decisionIcon(decision string) string {
	switch decision {
	case "BLOCK":
		return "\xf0\x9f\x9b\x91" // shield
	case "AUDIT":
		return "\xf0\x9f\x94\x8d" // magnifying glass
	case "ALLOW":
		return "\xe2\x9c\x85" // check mark
	default:
		return "\xe2\x9d\x93" // question mark
	}
}

func formatTimestamp(ts string) string {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return ts
	}
	return t.Local().Format("2006-01-02 15:04:05")
}
