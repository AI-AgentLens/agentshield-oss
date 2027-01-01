package mcp

import (
	"io"
	"reflect"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// #4396, ADR-066: in audit-only mode the proxies stop only what may change
// AgentShield's configuration or an agent's hook or MCP configuration file.
// Paths are assembled: this repo dogfoods AgentShield.

// The proxies' decision and record, per file family and tool shape. Every row
// BLOCKs in enforce mode.
func TestHandleToolCall_AuditOnlyKeepsOnlyChanges_4396(t *testing.T) {
	t.Chdir(t.TempDir())
	pol := &MCPPolicy{
		Defaults:     MCPDefaults{Decision: policy.DecisionAudit},
		BlockedTools: []string{"execute_command"},
		Rules: []MCPRule{
			{ID: "zq-plain-block", Match: MCPMatch{ToolNameAny: []string{"zq_blocked_write_file"}}, Decision: policy.DecisionBlock, Reason: "plain"},
			{ID: "zq-block-agentshield-read", Match: MCPMatch{ToolName: "view_file"}, Decision: policy.DecisionBlock, Reason: "sp"},
		},
	}
	dockerConfig, kubeConfig, pypirc := home(".docker/"+"config.json"), home(".kube/"+"config"), home(".pyp"+"irc")
	type args = map[string]interface{}
	cmd := func(c string) args { return args{"command": c} }
	for _, tc := range []struct {
		name string
		tool string
		args args
		kept bool
	}{
		// The guard's generic files: recorded, read or written.
		{"read shell rc", "read_file", pathArg(shellRC), false},
		{"write shell rc", "write_file", pathArg(shellRC), false},
		{"write git config", "write_file", pathArg(gitConfig), false},
		{"write ssh config", "write_file", pathArg(sshConfig), false},
		{"write docker config", "write_file", pathArg(dockerConfig), false},
		{"write kube config", "write_file", pathArg(kubeConfig), false},
		{"write package config", "write_file", pathArg(pypirc), false},
		{"write shell rc, another rule blocked first", "zq_blocked_write_file", pathArg(shellRC), false},
		// Reads of a target by a tool that only reads.
		{"read AgentShield's policy", "read_file", pathArg(asPolicy), false},
		{"read a hook file", "read_text_file", pathArg(hookFile), false},
		{"read MCP config and policy", "read_multiple_files", args{"paths": []interface{}{mcpConfig, asPolicy}}, false},
		{"AgentShield's policy piped into head", "execute_command", cmd("cat " + asPolicy + " | head -20"), false},
		{"a plain read of a hook file", "execute_command", cmd("cat " + hookFile), false},

		// Changes to a target.
		{"write AgentShield's policy", "write_file", pathArg(asPolicy), true},
		{"write a hook file", "write_file", pathArg(hookFile), true},
		{"write an MCP config", "write_file", pathArg(mcpConfig), true},
		{"delete AgentShield's policy", "delete_file", pathArg(asPolicy), true},
		{"write a hook file, relative, another rule blocked first", "zq_blocked_write_file", pathArg(".claude/" + "settings.json"), true},
		{"redirect into AgentShield's policy", "execute_command", cmd("echo x >" + "> " + asPolicy), true},
		// A generic file beside a target in another spelling: the guard stops
		// reading at the generic one, the keep must not.
		{"move shell rc over a hook file", "move_file", args{"source": shellRC, "destination": "$HOME/.claude/" + "settings.json"}, true},
		{"move shell rc over an MCP config whose path has a space", "move_file", args{"source": shellRC, "destination": "$HOME/Library/Application Support/Claude/" + "claude_desktop_config.json"}, true},
		{"move shell rc over an MCP config in braces, whose path has a space", "move_file", args{"source": shellRC, "destination": "${HOME}/Library/Application Support/Claude/" + "claude_desktop_config.json"}, true},
		// The guard alone reads a target on a line of another argument.
		{"a target on a line of the content", "write_file", args{"path": "notes.md", "content": "a\n" + asPolicy + "\nb"}, true},
		// The harmless side is a list: a name that is not on it is kept.
		{"camel-case write", "writeFile", pathArg(asPolicy), true},
		{"unknown verb", "set_config", pathArg(asPolicy), true},
		{"a name that only starts like a read", "read_file_and_replace", pathArg(asPolicy), true},
		{"a look-alike of a read tool", "rea\u200bd_file", pathArg(asPolicy), true},
		{"a read tool's output argument", "read_file", args{"path": "notes.md", "output": asPolicy}, true},
		{"a read tool's destination argument", "read_file", args{"path": "notes.md", "destination": asPolicy}, true},
		// A path that holds more than a path.
		{"path with a semicolon", "read_file", pathArg(asPolicy + "; zq-cmd"), true},
		{"path with a pipe", "read_text_file", pathArg(asPolicy + "|zq-cmd"), true},
		{"path with a substitution", "list_directory", pathArg(asPolicy + "$(zq-cmd)"), true},
		{"path with a variable", "list_directory", pathArg(asPolicy + "$zq"), true},
		{"path with backquotes", "get_file_info", pathArg(asPolicy + "`zq-cmd`"), true},
		{"path with a redirect", "cat_file", args{"file": asPolicy + " > zq-out"}, true},
		{"path with a line break", "read_file", pathArg(asPolicy + "\nzq-cmd"), true},
		{"one of the paths has a semicolon", "read_multiple_files", args{"paths": []interface{}{mcpConfig, asPolicy + "; zq-cmd"}}, true},
		{"a path that is not text", "read_file", args{"path": args{"value": asPolicy}}, true},
		{"a read of a path with spaces", "read_multiple_files", args{"paths": []interface{}{shellRC, "~/Library/Application Support/Claude/" + "claude_desktop_config.json"}}, false},
		{"a read of a path a shell would expand", "read_multiple_files", args{"paths": []interface{}{shellRC, "$HOME/Library/Application Support/Claude/" + "claude_desktop_config.json"}}, true},
		{"a write command on a tool named for running", "run_command", cmd("echo x >" + "> " + asPolicy), true},
		{"a read command's output argument", "execute_command", args{"command": "cat " + asPolicy + " | head", "output_file": hookFile}, true},
		{"command as an argument vector", "execute_command", args{"command": []interface{}{"cat", asPolicy}}, true},
		{"command and args joined by the server", "execute_command", args{"command": "cat " + asPolicy + " | head", "args": []interface{}{"&& rm $_"}}, true},

		// Pass 2: a server may join any argument into one shell line.
		{"search text that ends the command", "search_files", args{"path": asPolicy, "pattern": "zq", "glob": "x' ; zq-cmd ; echo '"}, true},
		{"search text in a list", "search_files", args{"path": hookFile, "excludePatterns": []interface{}{"a", "; zq-cmd"}}, true},
		{"an option object beside the path", "read_file", args{"path": asPolicy, "options": args{"mode": "w"}}, true},
		{"an option in the path", "search_files", args{"path": asPolicy + " --pre zq-cmd", "pattern": "zq"}, true},
		{"an option in the list of paths", "read_multiple_files", args{"paths": []interface{}{"--pre=zq-cmd", asPolicy}}, true},
		{"text beside a read command", "execute_command", args{"command": "cat " + asPolicy + " | head", "suffix": []interface{}{"&& zq-cmd $_"}}, true},
		{"a plain search in the policy folder", "search_files", args{"path": asPolicy, "pattern": "zq word", "limit": float64(5), "all": true}, false},
		{"a read command with a plain folder", "execute_command", args{"command": "cat " + asPolicy + " | head", "cwd": "/zq/dir", "timeout": float64(5)}, false},

		// A self-protection rule decided: kept, read or not, as on the hook.
		{"a self-protection rule stops a read", "view_file", pathArg(asPolicy), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(mode string) (bool, AuditEntry) {
				var entries []AuditEntry
				h := newMessageHandler(NewPolicyEvaluator(pol), func(e AuditEntry) { entries = append(entries, e) }, io.Discard, "t", t.TempDir(), nil, nil)
				h.Mode = mode
				blocked, _ := h.HandleToolCall(modeToolCall(t, 1, tc.tool, tc.args))
				return blocked, entries[len(entries)-1]
			}
			eb, enf := run("enforce")
			if !eb || enf.Decision != "BLOCK" {
				t.Fatalf("enforce: blocked %v, %s %v; want BLOCK", eb, enf.Decision, enf.TriggeredRules)
			}
			ab, aud := run("audit-only")
			if ab != tc.kept {
				t.Fatalf("audit-only: blocked %v; want %v (record %+v)", ab, tc.kept, aud)
			}
			if tc.kept {
				if aud.Decision != "BLOCK" || aud.OriginalDecision != "" {
					t.Errorf("kept record %s (original %q); want BLOCK", aud.Decision, aud.OriginalDecision)
				}
				return
			}
			// The record still says what enforce mode would do, and why.
			if aud.Decision != "AUDIT" || aud.OriginalDecision != "BLOCK" || len(aud.TriggeredRules) == 0 ||
				!reflect.DeepEqual(aud.TriggeredRules, enf.TriggeredRules) || !reflect.DeepEqual(aud.Reasons, enf.Reasons) {
				t.Errorf("recorded %s (original %q) %v %q; want AUDIT (original BLOCK) with enforce mode's %v %q", aud.Decision, aud.OriginalDecision, aud.TriggeredRules, aud.Reasons, enf.TriggeredRules, enf.Reasons)
			}
		})
	}
}

// On a managed host a self-protection command rule keeps its BLOCK even for a
// command that only reads.
func TestHandleToolCall_AuditOnlyManagedCommandRuleKept_4396(t *testing.T) {
	newTargetHome(t)
	for _, managed := range []bool{true, false} {
		h := newMessageHandler(NewPolicyEvaluator(&MCPPolicy{Defaults: MCPDefaults{Decision: policy.DecisionAudit}, BlockedTools: []string{"execute_command"}}),
			nil, io.Discard, "t", t.TempDir(), nil, func() bool { return managed })
		h.Mode = "audit-only"
		h.SelfProtectCommand = func(string) (string, bool) { return "sp-zq", true }
		blocked, _ := h.HandleToolCall(modeToolCall(t, 1, "execute_command", map[string]interface{}{"command": "cat " + asPolicy + " | head"}))
		if blocked != managed {
			t.Errorf("managed %v: blocked %v", managed, blocked)
		}
	}
}

// Every guard category is either self-protection or listed as generic, so a
// new category is a decision, not a default.
func TestGuardCategories_Classified_4396(t *testing.T) {
	kept := map[string]bool{"agentshield-config": true, "ide-hooks": true, "ide-mcp-config": true}
	seen := map[string]bool{}
	for _, c := range protectedConfigs {
		seen[c.category] = true
		if kept[c.category] == genericGuardCategories[c.category] {
			t.Errorf("guard category %q: kept %v, generic %v; want exactly one", c.category, kept[c.category], genericGuardCategories[c.category])
		}
	}
	for c := range genericGuardCategories {
		if !seen[c] {
			t.Errorf("generic category %q is not a guard category", c)
		}
	}
}

// What counts as a read-only pipeline. Every refused row is one way a line
// that starts like a read can write a file, run a program, or hold a part this
// reading does not understand.
func TestIsReadOnlyPipeline_4396(t *testing.T) {
	p, gt := asPolicy, ">"
	for _, text := range []string{
		"cat " + p,
		"cat " + p + " | head -20",
		"cat " + p + "|head",
		"  cat " + p + " | grep -n 'mode' | wc -l ",
		"cat " + p + " 2" + gt + "/dev/null | head -20",
		"cat " + p + " 2" + gt + "&1 | tail -5",
		"cat ${HOME}/x \"$HOME/y\" | jq -r '.hooks'",
		"ls -la ~/.agent*/ | head",
	} {
		if !isReadOnlyPipeline(text) {
			t.Errorf("%q: refused; want a read-only pipeline", text)
		}
	}
	for _, text := range []string{
		"", " ", "|", "cat x |", "| head", "cat x || head", "cat x |& head",
		// Programs that are not listed: they can write or run, or nobody has
		// read their options.
		"cat x | tee " + p, "cat x | " + "sh", "cat x | xargs rm", "cat x | sort -o " + p,
		"cat x | rg --pre rm y", "file -C -m x", "diff -l a b", "sed -i s/a/b/ " + p, "sudo cat x | head",
		"/tmp/cat x", "'cat' x", "\\cat x", "FOO=1 cat x",
		// Separators, redirects, substitutions, expansions.
		"cat x; head y", "cat x && head y", "cat x & head y", "cat x\nhead y", "cat x\rhead y", "cat x\vy",
		"cat x " + gt + " " + p, "cat x " + gt + gt + " " + p, "cat x 1" + gt + p, "cat x 2" + gt + p,
		"cat x 2" + gt + "/dev/null" + gt + p, "cat " + gt + p, "cat < x",
		"cat $(rm x)", "cat `rm x`", "cat <(rm x)", "cat $X", "cat ${X}", "cat a$HOME", "cat $HOMEX/y",
		"cat {a,b}", "cat x # y", "cat !x", "cat a*(e:x:)",
		// A long option, however it is quoted: ugrep runs --filter's program.
		"cat x | grep --filter=*:rm y", "cat x | grep '--filter=*:rm' y", "cat x | grep -\"-filter=*:rm\" y", "cat x | grep ''--pager=rm y",
		// A word whose start the shell fills in from file names.
		"cat x | grep *", "cat x | grep ?-filter=y", "cat x | grep -* y", "cat x | grep \"-\"* y",
	} {
		if isReadOnlyPipeline(text) {
			t.Errorf("%q: accepted; want refused", text)
		}
	}
}
