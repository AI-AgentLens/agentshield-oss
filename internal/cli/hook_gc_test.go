package cli

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// TestHelperHookGCProcess is the re-exec target for the tests below. It runs
// the real `agentshield hook` entry point on stdin and reports the collector
// target the process had before and has after. It is a no-op unless invoked
// by the parent.
func TestHelperHookGCProcess(t *testing.T) {
	if os.Getenv("AGENTSHIELD_HOOK_GC_HELPER") != "1" {
		return
	}
	before := debug.SetGCPercent(100)
	debug.SetGCPercent(before)
	err := hookCommand(nil, nil)
	after := debug.SetGCPercent(before)
	fmt.Printf("\nhook-gc before=%d after=%d err=%v\n", before, after, err)
	os.Exit(0)
}

// hookGCTargets runs the hook in a child process on a payload with nothing
// to evaluate and returns the collector target before and after the call.
func hookGCTargets(t *testing.T, gogc string) (before, after string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHookGCProcess$")
	env := []string{"AGENTSHIELD_HOOK_GC_HELPER=1", "HOME=" + t.TempDir()}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOGC=") && !strings.HasPrefix(kv, "HOME=") {
			env = append(env, kv)
		}
	}
	if gogc != "" {
		env = append(env, "GOGC="+gogc)
	}
	cmd.Env = testhome.ChildEnv(env)
	cmd.Stdin = strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","session_id":"hook-gc-test","tool_input":{"command":""}}`)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running the hook helper: %v\n%s", err, out)
	}
	m := regexp.MustCompile(`hook-gc before=(-?\d+) after=(-?\d+) err=<nil>`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("the helper did not report the collector target; the hook may have exited the process:\n%s", out)
	}
	return m[1], m[2]
}

// The hook raises the collector target for its own short-lived process
// (#5389). Removing the call from hookCommand leaves "after" at 100.
func TestHook_RaisesTheCollectorTarget(t *testing.T) {
	before, after := hookGCTargets(t, "")
	if before != "100" {
		t.Fatalf("control: the process started at target %s; want Go's default 100", before)
	}
	if want := fmt.Sprint(hookGCPercent); after != want {
		t.Errorf("collector target after the hook call = %s; want %s", after, want)
	}
}

// An operator's GOGC is left as it is.
func TestHook_KeepsAnOperatorsCollectorTarget(t *testing.T) {
	before, after := hookGCTargets(t, "50")
	if before != "50" || after != "50" {
		t.Errorf("with GOGC=50 the target was %s before and %s after the hook call; want 50 and 50", before, after)
	}
}
