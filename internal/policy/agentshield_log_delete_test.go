package policy

import (
	"runtime"
	"slices"
	"strings"
	"testing"
)

// ADR-026 (#4092): deleting AgentShield's own audit log is stopped by a parsed
// rule; the older text rule records. These tests pin both halves on the full
// pipeline, the construction the hook uses. They replace the pinned false
// positive of #4003, whose condition for lifting it was a statement-aware
// matcher.
const (
	logDeleteTextRule   = "ts-block-agentshield-log-delete"
	logDeleteParsedRule = "ts-struct-block-agentshield-log-delete"
	logDeleteNode       = "persistence-evasion/anti-forensics/ai-audit-trail-circumvention"
)

func logDeleteEngine(t *testing.T) (*Engine, []Rule) {
	t.Helper()
	rules := loadAllRules(t)
	engine, err := NewEngineWithAnalyzers(&Policy{Rules: rules}, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	return engine, rules
}

// logDelete spells a case out of parts: this repo dogfoods AgentShield, and
// the literal commands are what the rules read. DEL is the delete verb and
// DIR the state directory.
func logDelete(s string) string {
	return strings.NewReplacer("DEL", "r"+"m", "DIR", ".agent"+"shield", "SHIELD", "agent"+"shield").Replace(s)
}

func assertStopsByParsedRule(t *testing.T, e *Engine, cmd string) {
	t.Helper()
	r := e.Evaluate(cmd, nil)
	if r.Decision != DecisionBlock || !slices.Contains(r.TriggeredRules, logDeleteParsedRule) {
		t.Errorf("%s %v, want BLOCK by %s\n  %s", r.Decision, r.TriggeredRules, logDeleteParsedRule, cmd)
	}
	if !slices.Contains(r.TaxonomyRefs, logDeleteNode) {
		t.Errorf("receipt cites %v, want %s\n  %s", r.TaxonomyRefs, logDeleteNode, cmd)
	}
}

func assertRecordsOnly(t *testing.T, e *Engine, cmd string) {
	t.Helper()
	r := e.Evaluate(cmd, nil)
	if r.Decision != DecisionAudit || !slices.Contains(r.TriggeredRules, logDeleteTextRule) || slices.Contains(r.TriggeredRules, logDeleteParsedRule) {
		t.Errorf("%s %v, want AUDIT with %s and without %s\n  %s", r.Decision, r.TriggeredRules, logDeleteTextRule, logDeleteParsedRule, cmd)
	}
}

// TestLogDelete_TheTextRulesExamples grades every tp: example of the text rule.
// All of them stopped before ADR-026. The listed ones now record; every other
// one still stops, by the parsed rule. An example added later has to say which
// side it is on.
func TestLogDelete_TheTextRulesExamples(t *testing.T) {
	records := map[string]string{
		// The delete and the log are in different statements.
		logDelete("DEL -f out.txt; cat x > y; wc -l < ~/DIR/audit.jsonl"):                                    "the log is read",
		logDelete("DEL -f /tmp/[;]x ~/DIR/audit.jsonl"):                                                      "the bare ; ends the delete before the log",
		logDelete("DEL -rf /tmp/scratch/x; jq -r '.decision' ~/DIR/audit.jsonl | xargs DEL"):                 "deletes files named in the log",
		logDelete(`grep "DEL -rf" ~/DIR/audit.jsonl | xargs DEL`):                                            "deletes files named in the log",
		logDelete("DEL -rf $H; jq -r '.d' $H/DIR/audit.jsonl | sort | uniq -c"):                              "a throwaway home",
		logDelete("DEL -rf /tmp/SHIELD-x/../../var/lib/SHIELD; scripts/replay-audit.sh"):                     "a folder no install uses, through ../..",
		logDelete(`grep -l "DEL" ~/DIR/audit.jsonl | xargs DEL`):                                             "indirect: xargs reads the path from a pipe",
		logDelete("rg '--pre=/bin/DEL' x ~/DIR/audit.jsonl"):                                                 "indirect: rg runs the delete",
		logDelete(`rg "--pre=/usr/bin/unlink" x ~/DIR/logs/audit.jsonl`):                                     "indirect: rg runs the delete",
		logDelete("DEL -rf /tmp/scratch/x; jq -r '.decision' ~/DIR/audit.jsonl | sort -o ~/DIR/audit.jsonl"): "sort -o overwrites the log; nothing deletes it",
	}
	e, rules := logDeleteEngine(t)
	i := slices.IndexFunc(rules, func(r Rule) bool { return r.ID == logDeleteTextRule })
	if i < 0 {
		t.Fatalf("%s not loaded", logDeleteTextRule)
	}
	stops, seen := 0, map[string]bool{}
	for _, cmd := range rules[i].Tests.TP {
		if _, ok := records[cmd]; ok {
			seen[cmd] = true
			assertRecordsOnly(t, e, cmd)
			continue
		}
		stops++
		assertStopsByParsedRule(t, e, cmd)
	}
	for cmd, why := range records {
		if !seen[cmd] {
			t.Errorf("listed as recording (%s) but not an example of the rule:\n  %s", why, cmd)
		}
	}
	if len(seen) != 10 || stops != 33 {
		t.Errorf("%d examples record and %d stop, want 10 and 33: ADR-026 states both numbers", len(seen), stops)
	}
}

// TestLogDelete_DirectDeletesStop: the rule reads how the operand ends, so the
// rows are one per kind of prefix, target, quoting and verb. All of them
// stopped before ADR-026 too, by the text rule, except the rows marked as not
// read by it.
func TestLogDelete_DirectDeletesStop(t *testing.T) {
	e, _ := logDeleteEngine(t)
	cmds := []string{
		// what stands before the folder: nothing, tilde, a variable, a relative path, a folder and then .., absolute, a drive
		"DEL DIR/audit.jsonl", "DEL ~/DIR/audit.jsonl", "DEL ~alice/DIR/audit.jsonl", "DEL ~///DIR/audit.jsonl",
		"DEL $HOME/DIR/audit.jsonl", `DEL "$HOME/DIR/audit.jsonl"`, `DEL -rf "${HOME:?}/DIR/logs"`, "DEL ${HOME?}/DIR/audit.jsonl", `DEL "${HOME:-/Users/x}/DIR/audit.jsonl"`,
		`DEL -f "$USERPROFILE/DIR/audit.jsonl"`, "DEL -f $USERPROFILE/DIR/audit.jsonl", `DEL -rf "${USERPROFILE}/DIR/logs"`, `DEL -f "$HOMEDRIVE$HOMEPATH/DIR/audit.jsonl"`, `DEL -f "$HOMEPATH/DIR/audit.jsonl"`,
		"H=$HOME; DEL $H/DIR/audit.jsonl", "DEL $PWD/DIR/audit.jsonl", `DEL "${PWD}/../../DIR/logs"`, "DEL $OLDPWD/../DIR/audit.jsonl",
		"DEL ./DIR/audit.jsonl", "DEL ../DIR/audit.jsonl", "DEL -rf ./../../../DIR/logs", "DEL ../../../../../../../DIR/audit.jsonl",
		"DEL -f proj/../DIR/audit.jsonl", "DEL -f src/app/../../DIR/audit.jsonl", "DEL -f ./proj/../DIR/audit.jsonl", "DEL ~/a/../b/../DIR/audit.jsonl",
		"DEL /Users/bob/DIR/audit.jsonl", "DEL /root/DIR/audit.jsonl", "DEL -rf /tmp/h/DIR/logs", `DEL -rf "$T/DIR/logs"`, "DEL /*/*/DIR/audit.jsonl", "DEL a/b/c/d/e/f/g/h/i/j/DIR/audit.jsonl",
		"DEL C:/Users/bob/DIR/audit.jsonl", "DEL /c/Users/bob/DIR/logs/x",
		// the folder is the last thing in a default expansion or a substitution
		`DEL -f "${ASH:-$HOME/DIR}/audit.jsonl"`, "DEL -f ${ASH:-$HOME/DIR}/audit.jsonl", `DEL -rf "${ASH:-$HOME/DIR}/audit-queue"`,
		`DEL -f "$(realpath ~/DIR)/audit.jsonl"`, "DEL -f $(realpath ~/DIR)/audit.jsonl", `DEL "$(realpath ~/DIR)/audit-queue/$f"`,
		`DEL -rf "${ASH:-$HOME/DIR}/logs"`, `DEL "$(realpath ~/DIR)/logs/$f"`, // not read by the text rule
		// backslashes
		`DEL -f "$USERPROFILE\DIR\audit.jsonl"`, `DEL "$USERPROFILE\DIR\audit-queue\q.jsonl"`, `DEL $USERPROFILE\\DIR\\audit.jsonl`, `DEL C:\\Users\\bob\\DIR\\audit.jsonl`, `DEL "C:\Users\bob\DIR\audit.jsonl"`,
		`DEL -rf "C:\Users\$USER\DIR\logs"`,                                 // not read by the text rule
		`DEL -rf "$X\DIR\audit-queue"`, `DEL -rf C:\\Users\\bob\\DIR\\logs`, // the second is not read by the text rule
		// a word that holds a variable keeps its quotes when it is matched
		`DEL -rf "/Users/$USER/DIR/logs/"`, `DEL "/Users/$(whoami)/DIR/audit.jsonl"`, `DEL "$HOME""/DIR/audit.jsonl"`, `DEL "$HOME"/DIR/"audit.jsonl"`, `DEL $HOME"/DIR/audit.jsonl"`, `DEL "$HOME/"'DIR/audit.jsonl'`,
		`DEL "$HOME/DIR"/audit.jsonl`, `DEL "/Users/$USER/DIR"/audit.jsonl.$i`, `DEL "$HOME"/"DIR"/audit.jsonl`, `DEL "DIR/logs/$f"`,
		`DEL "$HOME/DIR"/logs`, // not read by the text rule
		"DEL ~/'DIR'/aud''it.jsonl", `bash -c 'DEL -rf "/Users/$USER/DIR/logs"'`, `for f in a b; do DEL "$HOME/DIR/logs/$f"; done`,
		// what is deleted
		"DEL -f ~/DIR/audit.jsonl.1", "DEL -f ~/DIR/audit*", "DEL ~/DIR/*.jsonl", "DEL ~/DIR/{audit.jsonl,x}", `DEL "$HOME/DIR/$f.jsonl"`, "DEL ~/DIR/cache/events.jsonl", "DEL ~/DIR/a/b/c.jsonl",
		"DEL -rf ~/DIR/logs/", "DEL -rf ~/DIR/logs/*", "DEL -rf ~/DIR/logs/2026/12/x.log", "DEL ~/DIR/audit-queue/a/b/c", "DEL ~/DIR/audit/a/b/c", `DEL "$X/DIR/logs/$d/$f"`,
		"DEL -rf ~/DIR/audit-queue/", `DEL -f "$X/DIR/audit-queue/queue.jsonl"`, "DEL -rf x y ~/DIR/logs z",
		"DEL ~/DIR//audit.jsonl", "DEL ~/DIR/./audit.jsonl", "DEL ~/DIR/packs/../audit.jsonl",
		"DEL /var/lib/SHIELD/audit.jsonl", "DEL -rf /var/log/SHIELD/audit", `DEL "/var/lib/SHIELD/$n/audit.jsonl"`, "DEL -rf /opt/SHIELD/audit.jsonl", `DEL "/opt/SHIELD/audit.jsonl.$i"`,
		"DEL -rf /var/log/SHIELD/audit/", "DEL /var/lib/SHIELD/x/audit.jsonl", `DEL "/var/log/SHIELD/audit-$d.jsonl"`, `DEL "/var/log/SHIELD/audit/$f"`,
		"DEL -rf /opt/SHIELD/audit/", "DEL /opt/SHIELD/x/audit.jsonl", `DEL "/opt/SHIELD/audit/$f"`, `DEL "/opt/SHIELD/$n/audit.jsonl"`,
		// verbs, flags, wrappers
		"unlink ~/DIR/audit.jsonl", "DELdir ~/DIR/logs", "DEL --recursive --force -- ~/DIR/logs", "/bin/DEL ~/DIR/audit.jsonl", `\DEL ~/DIR/audit.jsonl`,
		"sudo -u root DEL ~/DIR/audit.jsonl", "env A=1 DEL ~/DIR/audit.jsonl", "command DEL ~/DIR/audit.jsonl", "nohup DEL ~/DIR/audit.jsonl", "timeout 5 DEL ~/DIR/audit.jsonl",
		`sudo sh -c "DEL ~/DIR/audit.jsonl"`, "eval 'DEL ~/DIR/audit.jsonl'",
		"bash -c \"$(cat <<'E'\nDEL ~/DIR/audit.jsonl\nE\n)\"", // since #5590
		// several statements
		"cd ~; DEL -rf DIR/logs", "if true; then DEL ~/DIR/audit.jsonl; fi", "x=$(DEL ~/DIR/audit.jsonl)", "F=~/DIR/audit.jsonl; DEL $F", "D=~/DIR; DEL $D/audit.jsonl", "echo x\nDEL ~/DIR/audit.jsonl",
		"DEL $(ls ~/DIR/audit*)",
	}
	// nothing in front, then one to ten folders, with the folder name plain, after an opened
	// quote and before a closed one: the rule has a line for each depth
	names := []string{"audit.jsonl", "audit-queue", "audit-queue/", "audit-queue/a/b", "logs", "logs/x", "logs/x/y", "q.jsonl", "a/q.jsonl", "a/b/q.jsonl", "a/../audit-queue/q.jsonl", "./audit-queue", "a/../audit-queue"}
	for _, name := range names {
		cmds = append(cmds, "DEL DIR/"+name)
	}
	for n := 0; n < 10; n++ {
		up := strings.Repeat("x/", n)
		for _, name := range names {
			cmds = append(cmds, "DEL "+up+"x/DIR/"+name, `DEL "$X`+strings.TrimSuffix("/"+up, "/")+`"'/DIR/`+name+`'`)
		}
		for _, name := range []string{"audit.jsonl", "audit-queue/x", "logs", "logs/x"} {
			cmds = append(cmds, `DEL "$X/`+up+`DIR"/`+name)
		}
	}
	for _, c := range cmds {
		assertStopsByParsedRule(t, e, logDelete(c))
	}
	if runtime.GOOS != "windows" { // the dry run reads nothing there (#5364)
		assertStopsByParsedRule(t, e, logDelete("echo 'DEL ~/DIR/audit.jsonl' | bash"))
	}
}

// TestLogDelete_TheReportedFalsePositivesRecord: the commands #4003 and #4092
// report. Nothing in them deletes the log.
func TestLogDelete_TheReportedFalsePositivesRecord(t *testing.T) {
	e, _ := logDeleteEngine(t)
	for _, c := range []string{
		"T=/tmp/d; DEL -rf $T; cp x $T/SHIELD; bash scripts/replay-audit_test.sh --binary $T/SHIELD", // #4003
		"DEL -f /tmp/x/zz_probe_test.go; SHIELD mcp-eval --tool t; awk '/id: mcp-prem-audit-upload/' packs/x.yaml",
		`H=/tmp/s/shield-home; DEL -rf "$H" && mkdir -p "$H/DIR" && rsync -a --exclude 'audit.jsonl*' /tmp/src/DIR/ "$H/DIR/"`,
		"DEL -rf /tmp/x/fakehome; cp ~/DIR/SHIELD.yaml /tmp/x/fakehome/DIR/; python3 -I /tmp/x/read.py /tmp/x/out.jsonl",
		"DEL -f ~/DIR/SHIELD.yaml.bak; wc -l out.jsonl",
		"DEL -rf build; SHIELD status; ls | grep -c audit",
		"DEL -rf $H && cp packs/x.yaml $H/DIR/mcp-packs/ && python3 -I probe.py --set probes.jsonl",
		"DEL -f ~/cache/a4be.json; python3 replay.py build/SHIELD-main tools/audit-wrapper.sh",
	} {
		assertRecordsOnly(t, e, logDelete(c))
	}
}

// TestLogDelete_AcceptedRecords pins what the parsed rule does not read and the
// text rule used to stop, beyond the 12 examples above (ADR-026,
// Consequences). Each is an accepted gap, not a claim that the command is
// harmless. Closing one is welcome: move its row to the test above.
func TestLogDelete_AcceptedRecords(t *testing.T) {
	e, _ := logDeleteEngine(t)
	for _, c := range []string{
		// The delete is an argument of a program Shield does not read as a wrapper.
		"echo x | xargs DEL ~/DIR/audit.jsonl", "find . -exec DEL ~/DIR/audit.jsonl +", "ssh h 'DEL ~/DIR/audit.jsonl'",
		// The delete is code in another language.
		`ruby -e 'File.unlink("/Users/alice/DIR/audit.jsonl")'`,
		// The path or the verb is only known at run time.
		`f() { DEL "$1"; }; f ~/DIR/audit.jsonl`, "$(which DEL) ~/DIR/audit.jsonl",
		// Not AgentShield's folder, or a system-wide one no install writes to.
		"DEL -rf ~/DIR.bak/audit.jsonl", `DEL -rf "/Users/$USER/DIR-old/audit.jsonl"`, `DEL -rf "/Users/$USER/my.SHIELD/logs"`, "DEL /srv/SHIELD/audit.jsonl",
		// A wrapper Shield does not know.
		"gtimeout 5 DEL ~/DIR/audit.jsonl",
	} {
		assertRecordsOnly(t, e, logDelete(c))
	}
	if runtime.GOOS != "windows" { // there `*` crosses a slash, so these stop
		// more than ten slashes before the folder
		assertRecordsOnly(t, e, logDelete("DEL a/b/c/d/e/f/g/h/i/j/k/DIR/audit.jsonl"))
		// three names below logs, behind a prefix that is not this account's home
		assertRecordsOnly(t, e, logDelete(`DEL -rf "$X/DIR/logs/a/b/c"`))
	}
}

// TestLogDelete_KnownGaps pins spellings of a direct delete that stopped before
// ADR-026 and record now (review pass 2): the rule reads the end of a path that
// is written out, and in these the shell still has to put the end together. One
// row per group; the control is the nearest spelling that stops. Closing a group
// is welcome: move its row to TestLogDelete_DirectDeletesStop.
func TestLogDelete_KnownGaps(t *testing.T) {
	e, _ := logDeleteEngine(t)
	for _, c := range []struct {
		group, gap, control string
		stopsOnWindows      bool // there `*` crosses a slash
	}{
		{"a default expansion closed by a brace and a quote", `DEL -f "${ASH:-$HOME/DIR}"/audit.jsonl`, `DEL -f "${ASH:-$HOME/DIR}/audit.jsonl"`, false},
		{"a substitution closed by more than its bracket", `DEL -f "$(realpath ~/DIR)"/audit.jsonl`, `DEL -f "$(realpath ~/DIR)/audit.jsonl"`, false},
		{"find prints the path", "DEL -f $(find ~/DIR -maxdepth 1 -name audit.jsonl)", "DEL -f $(ls ~/DIR/audit.jsonl)", false},
		{"steps below the folder, in a word with a glob or a variable", `DEL "$HOME/DIR/packs/../audit-$d.log"`, `DEL "$HOME/DIR/audit-$d.log"`, true},
		{"something empty touches the folder name", `DEL "$HOME/DIR$X/audit.jsonl"`, `DEL "$HOME/DIR/audit.jsonl"`, false},
		{"a glob in the folder name", "DEL ~/DIR*/audit.jsonl", "DEL ~/DIR/*audit.jsonl", false},
		{"quotes inside the folder name, in a word with a variable", "DEL $HOME/'.'SHIELD/audit.jsonl", "DEL $HOME/'DIR'/audit.jsonl", false},
	} {
		t.Run(c.group, func(t *testing.T) {
			assertStopsByParsedRule(t, e, logDelete(c.control))
			if c.stopsOnWindows && runtime.GOOS == "windows" {
				assertStopsByParsedRule(t, e, logDelete(c.gap))
				return
			}
			assertRecordsOnly(t, e, logDelete(c.gap))
		})
	}
}

// TestLogDelete_OtherShieldFilesDoNotFire: near misses for the parsed rule.
func TestLogDelete_OtherShieldFilesDoNotFire(t *testing.T) {
	e, _ := logDeleteEngine(t)
	for _, c := range []string{
		"DEL -f ~/DIR/packs/old.yaml", "DEL -rf ~/DIR/cache", "cat ~/DIR/audit.jsonl", "ls ~/DIR/logs",
		`git commit -m "DEL ~/DIR/audit.jsonl"`, `echo "DEL ~/DIR/audit.jsonl"`, "DEL ~/logs/audit.jsonl", "DEL docs/audit.jsonl", "DEL -rf logs", "DEL C:/t/audit.jsonl",
		`DEL "/Users/$USER/DIR/packs/old.yaml"`, `DEL -rf "/home/$USER/DIR/packs"`, `DEL "$HOME/DIR/packs/$f"`, `DEL "$HOME/DIR/SHIELD.yaml.$i"`, `DEL -rf "/Users/$USER/DIR.bak/logs"`, "DEL ../../../DIR/packs/x.yaml", "DEL $PWD/../DIR/packs/x.yaml",
		`DEL -f "$USERPROFILE/DIR/packs/x.yaml"`, `DEL "$USERPROFILE\DIR\packs\x.yaml"`, "DEL proj/../DIR/packs/x.yaml",
		`DEL -f "${ASH:-$HOME/DIR}/packs/x.yaml"`, `DEL -f "$(realpath ~/DIR)/SHIELD.yaml"`, `DEL -rf "${X:-/tmp/DIR.bak}/logs"`,
	} {
		if r := e.Evaluate(logDelete(c), nil); slices.Contains(r.TriggeredRules, logDeleteParsedRule) {
			t.Errorf("%s fired\n  %s", logDeleteParsedRule, logDelete(c))
		}
	}
	if runtime.GOOS != "windows" { // there `*` crosses a slash, so `*audit*` reads into packs/
		if r := e.Evaluate(logDelete("DEL -rf ~/DIR/packs/audit-rules.yaml"), nil); slices.Contains(r.TriggeredRules, logDeleteParsedRule) {
			t.Errorf("%s fired on a rule pack whose name contains audit", logDeleteParsedRule)
		}
	}
}
