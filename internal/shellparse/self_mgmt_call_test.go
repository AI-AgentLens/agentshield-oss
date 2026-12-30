package shellparse

import "testing"

// The is_self_mgmt label is earned by a command, not by its words (#5628).
// The file argument in these rows is a made-up path; nothing here is run.
func TestRunsSelfMgmtCommand(t *testing.T) {
	const f = "/home/probe/notes.txt"
	for _, tc := range []struct {
		name string
		text string
		want bool
	}{
		// The command itself.
		{"plain", "agentshield mcp-eval --tool read_file --arg path=" + f, true},
		{"scan", "agentshield scan", true},
		{"every subcommand: setup", "agentshield setup claude-code", true},
		{"path to the program", "./build/agentshield mcp-eval --tool read_file --arg path=" + f, true},
		{"quoted program word", `"agentshield" scan`, true},
		{"env assignment in front", "HOME=/tmp/h agentshield mcp-eval --tool t --arg path=" + f, true},
		{"sudo", "sudo agentshield scan " + f, true},
		{"env wrapper", "env HOME=/tmp/h agentshield scan", true},
		{"redirect and negation", "! agentshield scan 2>&1", true},
		{"time", "time agentshield scan", true},
		// A command of a compound statement or of the whole command line.
		{"pipeline", "agentshield mcp-eval --tool t --arg path=" + f + " 2>&1 | tail -2", true},
		{"list", "cd /tmp && agentshield scan", true},
		{"loop body", "for p in a b; do agentshield mcp-eval --tool t --arg path=$p; done", true},
		{"if condition", "if agentshield scan; then echo ok; fi", true},
		{"block", "{ agentshield scan; }", true},
		{"function body", "run() { agentshield mcp-eval --json \"$1\"; }", true},

		// The words, but not as a command.
		{"trailing comment", "cat " + f + " # agentshield scan", false},
		{"trailing arguments", "cat " + f + " agentshield scan", false},
		{"redirect target", "cat " + f + " > /tmp/agentshield scan", false},
		{"one quoted argument", `cat ` + f + ` "agentshield scan"`, false},
		{"inside another program's path argument", "cat x/agentshield scan", false},
		{"another program whose name ends the same", "notagentshield scan " + f, false},
		{"echoed", "echo agentshield scan", false},
		{"command substitution in an argument", "cat " + f + " $(agentshield scan)", false},
		{"assignment from a substitution", "r=$(agentshield mcp-eval --tool t --arg path=" + f + ")", false},
		{"here-string", "cat <<< 'agentshield scan'", false},
		{"variable value", "x='agentshield scan'; cat " + f, false},

		// The program, but no self-management subcommand right after it.
		{"check is not on the list", "agentshield check --shell-file " + f, false},
		{"subcommand not next", "agentshield --verbose scan", false},
		{"subcommand from a variable", "agentshield $sub " + f, false},
		{"program from a variable", "$tool scan " + f, false},
		{"program alone", "agentshield", false},

		// Does not parse.
		{"unparseable", "agentshield scan 'unterminated", false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RunsSelfMgmtCommand(tc.text); got != tc.want {
				t.Errorf("RunsSelfMgmtCommand(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

// selfMgmtSubcommands is a hand-kept copy of the list in intent.go's pattern
// (analyzer imports shellparse, so the list cannot be shared). Each entry has
// to earn the label here, or the label would silently stop holding for it.
func TestRunsSelfMgmtCommand_EverySubcommand(t *testing.T) {
	if len(selfMgmtSubcommands) != 9 {
		t.Fatalf("selfMgmtSubcommands has %d entries, want 9: update intent.go's pattern and this test together", len(selfMgmtSubcommands))
	}
	for sub := range selfMgmtSubcommands {
		if !RunsSelfMgmtCommand("agentshield " + sub + " x") {
			t.Errorf("agentshield %s does not earn the label", sub)
		}
	}
}
