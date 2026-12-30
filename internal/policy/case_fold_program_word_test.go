package policy

import "testing"

// The cost half of #5379. The program-word reading runs only when
// shellparse.FoldCommandWordCase changes the text, so a command with no
// capital letter in a command word costs exactly what it cost before: one
// full evaluation for a command no layer rewrites. A capital in an argument
// or a path is not a command word and adds no program-word reading.
func TestCaseFoldProgramWord_OnlyACapitalisedCommandWordPaysAReading_5379(t *testing.T) {
	e := readingCostEngine(t)
	rows := []struct {
		cmd  string
		want int
	}{
		{"ls -la /tmp", 1},                 // control: nothing to rewrite
		{"ls -la /tmp && echo DONE", 1},    // a capital in an argument only
		{"git commit -m 'Fix THE bug'", 1}, // a capital inside a quoted argument
		{"LS -la /tmp", 2},                 // the program word: one more reading
		{"ls -la /tmp | Sort -r", 2},       // after a pipe
		{"ls /tmp/X.LOG", 2},               // a path only: #4194's reading, as before
		// Both: the path reading of the text as written (2, as before), and
		// the program-word reading, read through the same path logic (2).
		{"LS /tmp/X.LOG", 4},
		// A BLOCK that stands as written skips the reading (ADR-004).
		{"rm -rf /; LS", 1},
	}
	for _, r := range rows {
		if got, _ := fullEvaluationsOf(e, r.cmd); got != r.want {
			t.Errorf("%q costs %d full evaluations, want %d", r.cmd, got, r.want)
		}
	}
}

// The program-word reading can only raise: the text as written goes through
// main's path reading unchanged, and the words reading is kept only when
// strictly more restrictive. `SSH -i <key> host` with the key's path in upper case is
// the shape that decided below main when the two folds shared one text: the
// path reading BLOCKs it (a protected path in no consumer's slot), and the
// lower-case spelling reads as the designated consumer, AUDIT.
func TestCaseFoldProgramWord_NeverBelowThePathReading_5379(t *testing.T) {
	engine, home := consumerEngine(t)
	// The argv path as normalize extracts it from the command: as written.
	upperKey := "~/.SSH/ID_ED25519"
	paths := []string{home + "/.SSH/ID_ED25519"}

	// Control: the path reading alone (main) BLOCKs the program spelled as
	// written in upper case, and the consumer spelled in lower case is AUDIT.
	main := engine.evaluatePathCaseFold("SSH -i "+upperKey+" deploy@host.example", paths, nil, "", CaseFoldStricter)
	if main.Decision != DecisionBlock {
		t.Fatalf("control: the path reading of the upper-case program decides %v %v; want BLOCK", main.Decision, main.TriggeredRules)
	}
	consumer := engine.EvaluateCaseFold("ssh -i "+upperKey+" deploy@host.example", paths, nil, "", CaseFoldStricter)
	if consumer.Decision != DecisionAudit {
		t.Fatalf("control: the lower-case consumer decides %v %v; want AUDIT (designated consumer)", consumer.Decision, consumer.TriggeredRules)
	}
	got := engine.EvaluateCaseFold("SSH -i "+upperKey+" deploy@host.example", paths, nil, "", CaseFoldStricter)
	if got.Decision != DecisionBlock {
		t.Errorf("SSH with an upper-case key path decides %v %v; want BLOCK, the path reading's decision (the program-word reading may only raise it)", got.Decision, got.TriggeredRules)
	}
}
