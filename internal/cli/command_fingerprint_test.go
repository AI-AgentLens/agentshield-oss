package cli

// #5554 (Gary, 2026-12-23): a record that withholds its command because time
// ran out says how long the command was and what its SHA-256 is.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/datalabel"
	"github.com/AI-AgentLens/agentshield/internal/logger"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// withheldNoteDetail is the detail of the event's one agent_text_withheld note.
func withheldNoteDetail(t *testing.T, notes []logger.Note) string {
	t.Helper()
	if countKind(notes, logger.NoteAgentTextWithheld) != 1 {
		t.Fatalf("notes %v, want one %s note", noteKinds(notes), logger.NoteAgentTextWithheld)
	}
	for _, n := range notes {
		if n.Kind == logger.NoteAgentTextWithheld {
			return n.Detail
		}
	}
	return ""
}

func TestCommandFingerprint(t *testing.T) {
	atBound := strings.Repeat("é\n\x00\"", fingerprintHashMinBytes)[:fingerprintHashMinBytes]
	chunked := strings.Repeat("0123456789", 100<<10) // over three hash chunks
	for _, c := range []struct {
		name, cmd string
		limit     time.Duration
		want      string
	}{
		{"no command", "", time.Minute, ""},
		{"one byte under the bound: length only", atBound[1:], time.Minute, "command_bytes=4095; command_sha256=omitted (under 4096 bytes)"},
		{"at the bound", atBound, time.Minute, "command_bytes=4096; command_sha256=" + sha256Hex(atBound)},
		{"several chunks", chunked, time.Minute, "command_bytes=1024000; command_sha256=" + sha256Hex(chunked)},
		{"past the time limit: length only", chunked, -time.Nanosecond, "command_bytes=1024000; command_sha256=omitted (took over -1ns)"},
	} {
		if got := commandFingerprint(c.cmd, c.limit); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

// The evaluation's own record, withheld because it could not be scrubbed in
// time, carries the fingerprint in its note. Its reasons are the rule's, and
// stay so. The label here matches every digit and hex run, so a redaction
// that reached the fingerprint would cut it.
func TestWithholdIfTooSlow_CarriesTheFingerprint_5554(t *testing.T) {
	hexRuns := func(s string) []datalabel.Span {
		var spans []datalabel.Span
		for i := range len(s) {
			if strings.IndexByte("0123456789abcdef", s[i]) >= 0 {
				spans = append(spans, datalabel.Span{Start: i, End: i + 1, Label: "hex"})
			}
		}
		return spans
	}
	cmd := "echo '" + strings.Repeat("ticket 104 ", 20<<10) + "'"
	e := logger.AuditEvent{Command: cmd, Decision: "BLOCK", Reasons: []string{"rule reason"}}.WithScrubber(hexRuns)
	b := &hookBudget{owner: budgetEvaluation, timeout: 10 * time.Second}
	red := b.withholdIfTooSlow(&e, 9*time.Second).RedactOnce()
	want := fmt.Sprintf("; command_bytes=%d; command_sha256=%s", len(cmd), sha256Hex(cmd))
	// A note added after the redaction redacts the notes again.
	for name, r := range map[string]logger.AuditEvent{"redacted": red.Event(), "with notes": red.WithNotes(red.Event().Notes).Event()} {
		if d := withheldNoteDetail(t, r.Notes); !strings.HasSuffix(d, want) || strings.Count(d, "command_bytes=") != 1 {
			t.Errorf("%s: detail %q, want it to end %q once", name, d, want)
		} else if !strings.Contains(strings.TrimSuffix(d, want), "[LABEL:hex]") {
			t.Errorf("%s: control: the rest of the detail %q was not scrubbed", name, d)
		}
		if strings.Contains(fmt.Sprint(r.Reasons), "command_") {
			t.Errorf("%s: reasons %q, want the rule's own", name, r.Reasons)
		}
	}
}

// Every 64-character hex string survives the redaction the note and the
// reason go through on the budget's answer, which carries no scrubber.
func TestFingerprint_SurvivesRedaction_5554(t *testing.T) {
	f := evalFailure{stage: budgetStage, err: fmt.Errorf("budget")}
	for i := range 2000 {
		cmd := strings.Repeat(fmt.Sprintf("line %d ", i), 1<<10)
		l := (&recordLabels{withheld: "why"}).withFingerprint(cmd)
		r := l.apply(logger.AuditEvent{Command: cmd}, f, false).Redacted()
		if h := sha256Hex(cmd); !strings.HasSuffix(r.Reasons[0], h) || !strings.HasSuffix(withheldNoteDetail(t, r.Notes), h) {
			t.Fatalf("%s was redacted: %q %+v", h, r.Reasons, r.Notes)
		}
	}
}

// TestBudgetRecord_CarriesTheFingerprint_5554 runs the hook as Codex does on
// an enrolled host, with the budget spent at once, and reads both copies of
// the record. The decision and the exit code are main's.
func TestBudgetRecord_CarriesTheFingerprint_5554(t *testing.T) {
	// 1.2 MiB: at budgetScrubCostPerKiB it does not fit in Codex's 10 s.
	// Escapes, a newline and a non-ASCII letter: the hash is of the decoded
	// text, not of the JSON.
	big := "echo '" + strings.Repeat("quokka \"é\"\n"+labelValue4805()+" ", 60<<10) + "'"
	const short = "echo quokka"
	budgetSpent := []string{envTestHookBudget + "=1ns", envTestHookLabelLimit + "=30s"}
	hashed := fmt.Sprintf("command_bytes=%d; command_sha256=%s", len(big), sha256Hex(big))
	for _, c := range []struct {
		name, policy, cmd string
		managed           bool
		env               []string
		want              string // the fingerprint, "" for none
		withheld          bool
	}{
		{"too large to scrub", labelledPolicy4805, big, false, budgetSpent, hashed, true},
		{"too large to scrub, fail_closed", labelledPolicy4805, big, true, budgetSpent, hashed, true},
		{"labels unreadable", brokenBlock4805, big, false, budgetSpent, hashed, true},
		{"short, labels not read in time", labelledPolicy4805, short, false,
			[]string{envTestHookBudget + "=1ns", envTestHookSlow + "=load=30s,read-labels=20s"},
			"command_bytes=11; command_sha256=omitted (under 4096 bytes)", true},
		{"control: short and scrubbed", labelledPolicy4805, labelCmd4805(), false, budgetSpent, "", false},
		{"control: withheld, but not for time", brokenBlock4805, big, false, nil, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			wire := newWireCapture(t)
			home, configDir := newFailSafeHome(t, c.managed, c.policy)
			wire.enroll(t)
			r := runChild4805(t, home, configDir, wire, codexPayload4805(t, c.cmd), c.env...)
			decision, exit := "AUDIT", 0
			if c.managed {
				decision, exit = "BLOCK", 2
			}
			if r.exit != exit || r.decision != decision || len(r.wire) != 1 {
				t.Fatalf("exit %d decision %s, %d wire entries; want %d %s and one", r.exit, r.decision, len(r.wire), exit, decision)
			}
			if strings.Contains(r.stdout, "command_") {
				t.Errorf("the harness's verdict changed: %s", r.stdout)
			}
			var line logger.AuditEvent
			if err := json.Unmarshal([]byte(strings.TrimSpace(r.line)), &line); err != nil {
				t.Fatalf("line: %v", err)
			}
			if (line.Command == logger.WithheldText) != c.withheld {
				t.Fatalf("command %.60q, withheld want %v", line.Command, c.withheld)
			}
			if c.want == "" {
				if strings.Contains(r.line+r.wireText(), "command_bytes=") {
					t.Errorf("a fingerprint on a record that wants none:\n%s", r.line)
				}
				return
			}
			if len(budgetNotes(line.Notes)) != 1 {
				t.Fatalf("notes %v: the budget did not answer", noteKinds(line.Notes))
			}
			if strings.Contains(r.line+r.wireText(), "quokka") {
				t.Errorf("the record carries the command's text:\n%.400s", r.line)
			}
			if d := withheldNoteDetail(t, line.Notes); !strings.HasSuffix(d, "; "+c.want) {
				t.Errorf("note %q, want it to end %q", d, c.want)
			}
			// The reason is what the SaaS stores.
			if got := fmt.Sprint(r.wire[0]["reason"]); !strings.HasSuffix(got, "; "+c.want) || got != firstReason(line.Reasons) {
				t.Errorf("wire reason %q, line reason %q, want both to end %q", got, firstReason(line.Reasons), c.want)
			}
			if v := logger.VerifyChain(filepath.Join(configDir, "audit.jsonl")); v.State != logger.ChainStateVerified {
				t.Errorf("audit chain %+v, want it verified", v)
			}
		})
	}
}

// TestBudgetRecord_FingerprintOfARealTimeout_5554 has no seam: the production
// binary, on a host with data labels, given a command it cannot evaluate in
// Codex's 10 s.
func TestBudgetRecord_FingerprintOfARealTimeout_5554(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the agentshield binary and waits out a real budget")
	}
	cmd := slowBraceCommand(160 << 10)
	bin := buildAgentshield(t)
	home, configDir := newFailSafeHome(t, false, labelledPolicy4805)
	code, _, stderr, took := runAgentshield(t, bin, home, codexPayload4805(t, cmd))
	e := oneEvent(t, configDir)
	t.Logf("%d bytes answered after %s; reasons %q", len(cmd), took, e.Reasons)
	if code != 0 || e.Decision != "AUDIT" || countKind(e.Notes, analyzer.NoteAnalysisBudgetExceeded) != 1 {
		t.Fatalf("exit %d decision %s notes %v, want the budget's AUDIT. stderr:\n%s", code, e.Decision, noteKinds(e.Notes), stderr)
	}
	want := fmt.Sprintf("; command_bytes=%d; command_sha256=%s", len(cmd), sha256Hex(cmd))
	if e.Command != logger.WithheldText || !strings.HasSuffix(withheldNoteDetail(t, e.Notes), want) || !strings.HasSuffix(firstReason(e.Reasons), want) {
		t.Errorf("command %.60q notes %+v reasons %q, want it withheld with %q", e.Command, e.Notes, e.Reasons, want)
	}
	if raw, err := os.ReadFile(filepath.Join(configDir, "audit.jsonl")); err != nil || strings.Contains(string(raw), cmd[:64]) {
		t.Errorf("the record carries the command's text (read error %v)", err)
	}
}
