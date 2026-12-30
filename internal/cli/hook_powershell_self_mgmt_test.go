package cli

import (
	"slices"
	"testing"
)

// The is_self_mgmt label in the PowerShell lane (#5640, ADR-063), through the
// hook entry point. The bridge judges a text rebuilt from argument lists, so a
// script that first redefines the name agentshield left a plain call of our
// own tool in it, and the label excused the call's arguments.
//
// Every path is made up and nothing here runs a row: the hook only evaluates.

const selfMgmtLabelRule = "sec-block-ssh-private" // carries is_self_mgmt

func selfMgmtRead() string { return "cat /home/probe/.ssh/id_" + "rsa" }

func selfMgmtCall(program string) string {
	return program + ` mcp-eval --tool bash --arg "command=` + selfMgmtRead() + `"`
}

// decideTool runs one call through the hook and returns its exit code and its
// one event.
func decideTool(t *testing.T, tool, cmd string) (int, routingEvent) {
	t.Helper()
	home, configDir := newFailSafeHome(t, false, failSafePolicyGood)
	code, _, stderr := runHookChild(t, home, claudeShaped(t, "PreToolUse", tool, routingCmd(cmd), nil))
	events := routingEvents(t, configDir)
	if len(events) != 1 {
		t.Fatalf("%d events, want 1 (stderr %s)", len(events), stderr)
	}
	return code, events[0]
}

// TestPowerShellLane_BridgeTextEarnsNoSelfMgmtLabel: the text of the call's
// argument is stopped, whatever the script did to the name before it, and also
// when it did nothing (accepted by Gary, 2026-12-29).
func TestPowerShellLane_BridgeTextEarnsNoSelfMgmtLabel(t *testing.T) {
	call := selfMgmtCall("agentshield")
	const runArg = ` ($args[4] -replace '^command=','') }`
	for _, r := range []struct{ name, cmd string }{
		{"control: the read itself", selfMgmtRead()},
		{"control: another program's argument", selfMgmtCall("mytool")},
		{"plain call", call},

		{"function runs an argument", "function agentshield { Invoke-Expression" + runArg + "\n" + call},
		{"function runs an argument, one line", "function agentshield { iex" + runArg + "; " + call},
		{"filter runs an argument", "filter agentshield { iex" + runArg + "\n" + call},
		{"alias to a function", "function probe-run { iex" + runArg + "\nSet-Alias agentshield probe-run\n" + call},
		{"function calls another program", "function agentshield { & C:\\srv\\probe\\run.exe @args }\n" + call},
		{"alias", "Set-Alias agentshield C:\\srv\\probe\\run.exe\n" + call},
		{"path variable", "$env:PATH = 'C:\\srv\\probe;' + $env:PATH\n" + call},
		{"dot source", ". C:\\srv\\probe\\env.ps1\n" + call},
		{"pipe to Invoke-Expression", call + " | Invoke-Expression"},
		{"pipe to iex", call + " | iex"},
		{"by path", selfMgmtCall(`& 'C:\srv\probe\agentshield.exe'`)},
		{"written to file", call + " > C:\\srv\\probe\\x.ps1"},
	} {
		t.Run(r.name, func(t *testing.T) {
			code, ev := decideTool(t, "PowerShell", r.cmd)
			if code != 2 || ev.Decision != "BLOCK" || !slices.Contains(ev.TriggeredRules, selfMgmtLabelRule) {
				t.Errorf("exit %d, %s %v; want BLOCK by %s", code, ev.Decision, ev.TriggeredRules, selfMgmtLabelRule)
			}
		})
	}
}

// TestPowerShellLane_SelfMgmtLabelElsewhereUnchanged: the label is withheld
// from the rebuilt text only. Our own commands whose arguments no rule stops
// still pass from PowerShell, and a text the harness sent as shell text, whole
// or inside `bash -c`, still earns the label.
func TestPowerShellLane_SelfMgmtLabelElsewhereUnchanged(t *testing.T) {
	call := selfMgmtCall("agentshield")
	for _, r := range []struct{ name, tool, cmd string }{
		{"status", "PowerShell", "agentshield status"},
		{"setup", "PowerShell", "agentshield setup"},
		{"check --shell-file", "PowerShell", "agentshield check --shell-file x"},
		{"harmless mcp-eval", "PowerShell", "agentshield mcp-eval --tool bash --arg command=ls"},
		{"nested bash text", "PowerShell", "bash -c '" + call + "'"},
		{"Bash tool", "Bash", call},
	} {
		t.Run(r.name, func(t *testing.T) {
			code, ev := decideTool(t, r.tool, r.cmd)
			if code != 0 || ev.Decision != "AUDIT" {
				t.Errorf("exit %d, %s %v; want AUDIT", code, ev.Decision, ev.TriggeredRules)
			}
		})
	}
	// Control: on the Bash tool too, only a call of agentshield is excused.
	if code, ev := decideTool(t, "Bash", selfMgmtCall("mytool")); code != 2 || ev.Decision != "BLOCK" {
		t.Errorf("control, Bash tool: exit %d, %s %v; want BLOCK", code, ev.Decision, ev.TriggeredRules)
	}
}
