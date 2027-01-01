package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// TestRemoteHooks_UnreadableInputHonoursFailClosed: with the client's own
// fail-closed setting, a call the client cannot read, or cannot send on, is
// stopped like a call the server never answered. Without it the call runs with
// a warning. A deep argument once ended the Python client in a traceback and
// the PowerShell client in a plain allow, setting or not (#4996).
func TestRemoteHooks_UnreadableInputHonoursFailClosed(t *testing.T) {
	nested := func(n int) []byte {
		return []byte(fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"mcp__x__y","session_id":"deep","cwd":"/tmp","tool_input":{"a":%s%s}}`,
			strings.Repeat("[", n), strings.Repeat("]", n)))
	}
	type run func(*testing.T, map[string]string, []byte) (int, string)
	clients := map[string]run{
		"python": func(t *testing.T, env map[string]string, in []byte) (int, string) {
			code, _, stderr := runClientProcess(t, []string{python3(t), clientScript}, env, in)
			return code, stderr
		},
		"powershell": func(t *testing.T, env map[string]string, in []byte) (int, string) {
			code, _, stderr := runPwshClient(t, env, in)
			return code, stderr
		},
	}
	for name, client := range clients {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, in := range []struct {
				name string
				body []byte
			}{
				{"not JSON", []byte("not json {")},
				{"900 levels", nested(900)},
				{"2,000 levels", nested(2000)},
				{"100,000 levels", nested(100000)},
				{"a shell call with no command", []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","session_id":"deep","cwd":"/tmp","tool_input":{"script":"ls"}}`)},
				{"shell arguments that are no object", []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","session_id":"deep","cwd":"/tmp","tool_input":"{\"command\": "}`)},
			} {
				env := map[string]string{"AGENTSHIELD_SERVER_URL": "http://127.0.0.1:1", "AGENTSHIELD_REMOTE_TIMEOUT_SECONDS": "1"}
				if code, stderr := client(t, env, in.body); code != 0 || !strings.Contains(stderr, "fail open") || strings.Contains(stderr, "Traceback") {
					t.Errorf("%s, default: exit %d, want 0 with the fail-open warning: %.300s", in.name, code, stderr)
				}
				env["AGENTSHIELD_REMOTE_FAIL_CLOSED"] = "1"
				if code, stderr := client(t, env, in.body); code != 2 || !strings.Contains(stderr, "fail-closed is enabled") {
					t.Errorf("%s, fail-closed: exit %d, want 2: %.300s", in.name, code, stderr)
				}
			}
		})
	}
}

// TestRemoteHooks_NativeShellArgumentsThatDoNotParse: Copilot's native format
// can carry the arguments as JSON text. Text that does not parse has no command
// to send, so the client's setting decides.
func TestRemoteHooks_NativeShellArgumentsThatDoNotParse(t *testing.T) {
	in := []byte(`{"sessionId":"deep","cwd":"/tmp","toolName":"bash","toolArgs":"{\"command\": "}`)
	env := map[string]string{"AGENTSHIELD_SERVER_URL": "http://127.0.0.1:1", "AGENTSHIELD_REMOTE_TIMEOUT_SECONDS": "1"}
	if code, _, stderr := runPwshClient(t, env, in); code != 0 || !strings.Contains(stderr, "fail open") {
		t.Errorf("default: exit %d, want 0 with the fail-open warning: %.300s", code, stderr)
	}
	env["AGENTSHIELD_REMOTE_FAIL_CLOSED"] = "1"
	if code, _, stderr := runPwshClient(t, env, in); code != 2 {
		t.Errorf("fail-closed: exit %d, want 2: %.300s", code, stderr)
	}
}

// TestPythonHook_StdinItCannotRead: a stdin that is closed, or open for writing
// only, is input the client cannot read. Both once ended in a traceback, which
// the harness takes as "go on".
func TestPythonHook_StdinItCannotRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the redirections are a POSIX shell's")
	}
	for _, redirect := range []string{"<&-", "0>/dev/null"} {
		for setting, want := range map[string]int{"": 0, "1": 2} {
			cmd := exec.Command("/bin/sh", "-c", `exec "$0" "$1" `+redirect, python3(t), clientScript)
			cmd.Env = append(os.Environ(), "AGENTSHIELD_REMOTE_FAIL_CLOSED="+setting)
			out, _ := cmd.CombinedOutput()
			if got := cmd.ProcessState.ExitCode(); got != want || strings.Contains(string(out), "Traceback") {
				t.Errorf("stdin %s, setting %q: exit %d, want %d: %.300s", redirect, setting, got, want, out)
			}
		}
	}
}
