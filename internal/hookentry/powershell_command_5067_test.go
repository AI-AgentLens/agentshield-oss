package hookentry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// #5067: Copilot CLI on Windows runs a hook's "powershell" command, so setup
// writes PowerShellCommand there. Its text is spelled out here, not taken from
// the code under test.
const (
	psClear = "$LASTEXITCODE = $null; "
	psCheck = "; if ($null -eq $LASTEXITCODE) { exit 1 }"
	psExit  = "; exit $LASTEXITCODE"
	psHead  = psClear + "& '"
	psTail  = "' hook" + psCheck + psExit
)

func TestPowerShellCommand_RoundTrips(t *testing.T) {
	const whole = `$LASTEXITCODE = $null; & 'C:\x\agentshield.exe' hook; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE`
	if got := PowerShellCommand(`C:\x\agentshield.exe`); got != whole {
		t.Errorf("PowerShellCommand =\n %s\nwant\n %s", got, whole)
	}
	// quoted is the path as it stands between the quotes.
	for _, tc := range []struct{ name, bin, quoted string }{
		{"the installer's path", setupWindowsPath, setupWindowsPath},
		{"a space", `C:\Users\John Smith\agentshield.exe`, `C:\Users\John Smith\agentshield.exe`},
		{"a quote", `C:\Users\O'Brien\agentshield.exe`, `C:\Users\O''Brien\agentshield.exe`},
		{"a curly quote, which PowerShell reads as a quote", "C:\\Users\\O\u2019Brien\\agentshield.exe", "C:\\Users\\O\u2019\u2019Brien\\agentshield.exe"},
		{"every single quote PowerShell knows", "a'b\u2018c\u2019d\u201ae\u201bf", "a''b\u2018\u2018c\u2019\u2019d\u201a\u201ae\u201b\u201bf"},
		{"two different quotes side by side", "a'\u2019b", "a''\u2019\u2019b"},
		{"what PowerShell expands outside quotes", "C:\\$env:X `n;&\"\\agentshield.exe", "C:\\$env:X `n;&\"\\agentshield.exe"},
	} {
		got := PowerShellCommand(tc.bin)
		if want := psHead + tc.quoted + psTail; got != want {
			t.Errorf("%s: PowerShellCommand(%q) =\n %s\nwant\n %s", tc.name, tc.bin, got, want)
		}
		if prog, ok := PowerShellProgram(got); !ok || prog != tc.bin {
			t.Errorf("%s: PowerShellProgram(%q) = %q, %v; want %q", tc.name, got, prog, ok, tc.bin)
		}
	}
}

// Which PowerShell texts are AgentShield's hook on Windows: only the exact
// text setup writes, for agentshield at an absolute path.
func TestIsWindowsPowerShellCommand(t *testing.T) {
	const ours = psHead + `C:\x\agentshield.exe` + psTail
	for _, tc := range []struct {
		name, cmd string
		want      bool
	}{
		{"setup's", ours, true},
		{"the installer's path", PowerShellCommand(setupWindowsPath), true},
		{"a space in the path", psHead + `C:\Users\John Smith\agentshield.exe` + psTail, true},
		{"a doubled quote in the path", psHead + `C:\Users\O''Brien\agentshield.exe` + psTail, true},
		{"forward slashes, any case", psHead + `c:/Tools/AgentShield.EXE` + psTail, true},

		{"the bash text", setupWindowsPath + " hook", false},
		{"no exit clause", psHead + `C:\x\agentshield.exe' hook` + psCheck, false},
		{"no check for an unset code", psHead + `C:\x\agentshield.exe' hook` + psExit, false},
		{"an unset code allows", psHead + `C:\x\agentshield.exe' hook; if ($null -eq $LASTEXITCODE) { exit 0 }` + psExit, false},
		{"$LASTEXITCODE not cleared", strings.TrimPrefix(ours, psClear), false},
		{"neither cleared nor checked", `& 'C:\x\agentshield.exe' hook` + psExit, false},
		{"exit 0 instead", psHead + `C:\x\agentshield.exe' hook` + psCheck + `; exit 0`, false},
		{"more after it", ours + `; exit 0`, false},
		{"something before it", `exit 0; ` + ours, false},
		{"commented out", `# ` + ours, false},
		{"another subcommand", strings.Replace(ours, "' hook;", "' version;", 1), false},
		{"an extra argument", strings.Replace(ours, "' hook;", "' hook --help;", 1), false},
		{"double quotes, which expand", strings.ReplaceAll(ours, "'", `"`), false},
		{"echo", strings.Replace(ours, "& '", "echo '", 1), false},
		{"the string ends early and exits", psHead + `C:\x\a.exe'; exit 0; 'agentshield.exe` + psTail, false},
		{"the string ends early at a curly quote", psHead + "C:\\x\\a.exe\u2019; exit 0; '\\agentshield.exe" + psTail, false},
		{"two different quotes are not a doubled one", psHead + "C:\\x'\u2019y\\agentshield.exe" + psTail, false},
		{"a quote before the end", psHead + `C:\x\agentshield.exe'` + psTail, false},
		{"empty path", psHead + psTail, false},

		{"lookalike", psHead + `C:\x\notagentshield.exe` + psTail, false},
		{"lookalike, second extension", psHead + `C:\x\agentshield.exe.bat` + psTail, false},
		{"lookalike, long s", psHead + "C:\\x\\agent\u017fhield.exe" + psTail, false},
		{"another program in agentshield's directory", psHead + `C:\agentshield.exe\other.exe` + psTail, false},
		{"alternate data stream", psHead + `C:\x\notes.txt:agentshield.exe` + psTail, false},
		{"alternate data stream in a directory name", psHead + `C:\x\a:b\agentshield.exe` + psTail, false},
		{"wildcard", psHead + `C:\*\agentshield.exe` + psTail, false},
		{"newline in the path", psHead + "C:\\x\n\\agentshield.exe" + psTail, false},
		{"bare name", psHead + `agentshield` + psTail, false},
		{"relative", psHead + `.\agentshield.exe` + psTail, false},
		{"UNC", psHead + `\\server\share\agentshield.exe` + psTail, false},
		{"POSIX path", psHead + `/usr/local/bin/agentshield` + psTail, false},
	} {
		if got := isWindowsPowerShellCommand(tc.cmd, anyProgram); got != tc.want {
			t.Errorf("%s: %q accepted = %v, want %v", tc.name, tc.cmd, got, tc.want)
		}
		if isWindowsPowerShellCommand(tc.cmd, noFile) {
			t.Errorf("%s: %q accepted with no program file", tc.name, tc.cmd)
		}
		if got, want := MatchesPowerShellCommand(tc.cmd), tc.want && runtime.GOOS == "windows"; got != want {
			t.Errorf("%s: MatchesPowerShellCommand(%q) = %v on %s, want %v", tc.name, tc.cmd, got, runtime.GOOS, want)
		}
	}
}

// CopilotCLIHookFile, the test of status and the watchdog, on the files setup
// and others write. On Windows the command that counts is the one Copilot CLI
// runs there: "powershell" when the hook has one, else "bash".
func TestCopilotHookFile_PowerShellKey(t *testing.T) {
	const spaced = `C:\Users\John O'Brien\agentshield.exe`
	ours, bash := PowerShellCommand(spaced), setupWindowsPath+" hook"
	entry := func(kv ...interface{}) string {
		m := map[string]interface{}{"type": "command"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	file := func(event, entries string) string {
		return `{"version":1,"hooks":{"` + event + `":[` + entries + `]}}`
	}
	for _, tc := range []struct {
		name, data string
		posix      bool // macOS and Linux: main's substring
		windows    bool
		program    string // what a reporter must find on disk
	}{
		{"what setup writes", file("PreToolUse", entry("powershell", ours)), false, true, spaced},
		{"with a UTF-8 BOM", "\xef\xbb\xbf" + file("PreToolUse", entry("powershell", ours)), false, true, spaced},
		{"after the user's own hook", file("PreToolUse", entry("powershell", "lint.ps1")+","+entry("powershell", ours)), false, true, spaced},
		{"beside a bash command Windows does not run", file("PreToolUse", entry("bash", "lint", "powershell", ours)), false, true, spaced},
		{"main's bash-only file", file("PreToolUse", entry("bash", bash)), false, true, setupWindowsPath},
		{"powershell null is no powershell command", file("PreToolUse", entry("bash", bash, "powershell", nil)), false, true, setupWindowsPath},

		{"replaced: Windows runs the powershell command, not our bash one", file("PreToolUse", entry("bash", bash, "powershell", "exit 0")), false, false, ""},
		{"replaced by an empty one", file("PreToolUse", entry("bash", bash, "powershell", "")), false, false, ""},
		{"no exit clause", file("PreToolUse", entry("powershell", psHead+setupWindowsPath+"' hook"+psCheck)), false, false, ""},
		{"in the bash key", file("PreToolUse", entry("bash", ours)), false, false, ""},
		{"only in a note", file("PreToolUse", entry("powershell", "exit 0", "note", ours)), false, false, ""},
		{"under another event", file("PostToolUse", entry("powershell", ours)), false, false, ""},
		{"commented out", file("PreToolUse", entry("powershell", "# "+ours)), false, false, ""},
	} {
		for goos, want := range map[string]bool{"linux": tc.posix, "darwin": tc.posix, "windows": tc.windows} {
			if got := CopilotCLIHookFile.hasOn(goos, anyProgram, []byte(tc.data)); got != want {
				t.Errorf("%s on %s: Has = %v, want %v\n%s", tc.name, goos, got, want, tc.data)
			}
			onlyThat := func(p string) bool { return p == tc.program }
			if got := CopilotCLIHookFile.hasOn(goos, onlyThat, []byte(tc.data)); got != want {
				t.Errorf("%s on %s, only %q a file: Present = %v, want %v", tc.name, goos, tc.program, got, want)
			}
			if CopilotCLIHookFile.hasOn(goos, noFile, []byte(tc.data)) {
				t.Errorf("%s on %s: Present with no program file", tc.name, goos)
			}
		}
	}
	// The other surfaces have no such key: a "powershell" value is metadata.
	for _, f := range []HookFile{WindsurfHookFile, CursorHookFile} {
		if f.hasOn("windows", anyProgram, []byte(file(f.Event, entry("powershell", ours)))) {
			t.Errorf("%+v took a powershell key", f)
		}
	}
}

// The environment that turns this test binary into the stand-in for
// agentshield: it records its arguments and stdin, then exits with a code.
const (
	envStandInExit = "HOOKENTRY_STANDIN_EXIT"
	envStandInLog  = "HOOKENTRY_STANDIN_LOG"
)

func TestMain(m *testing.M) {
	if v, ok := os.LookupEnv(envStandInExit); ok {
		in, _ := io.ReadAll(os.Stdin)
		log, _ := json.Marshal(map[string]interface{}{"args": os.Args[1:], "stdin": string(in), "agent": os.Getenv("AGENTSHIELD_AGENT_ID")})
		if err := os.WriteFile(os.Getenv(envStandInLog), log, 0o600); err != nil {
			os.Exit(99)
		}
		_, _ = os.Stdout.WriteString("verdict")
		_, _ = os.Stderr.WriteString("a warning on stderr\n")
		code, _ := strconv.Atoi(v)
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// TestPowerShellCommand_RunsTheHook runs the text PowerShellCommand writes
// through every PowerShell on this machine, started as Copilot CLI 1.0.93
// starts one (`pwsh -nop -nol -c <text>`, payload on stdin), against a
// stand-in in a folder with a space and quotes in its name. The exit code,
// stdin, stdout and the environment must all pass through, stderr text on a
// success must not become a failure, and a program that cannot start must be
// exit 1, never 0, because Copilot CLI reads 0 as "allow". On Windows
// `powershell` is Windows PowerShell 5.1.
func TestPowerShellCommand_RunsTheHook(t *testing.T) {
	var shells []string
	for _, name := range []string{"pwsh", "powershell"} {
		if p, err := exec.LookPath(name); err == nil {
			shells = append(shells, p)
		}
	}
	if len(shells) == 0 {
		if os.Getenv("AGENTSHIELD_REQUIRE_PWSH") == "1" {
			t.Fatal("AGENTSHIELD_REQUIRE_PWSH=1 but no PowerShell is on PATH")
		}
		t.Skip("no PowerShell on PATH")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "John O'Brien \u2019x", "agentshield.exe")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, image, 0o755); err != nil {
		t.Fatal(err)
	}
	const payload = `{"hook_event_name":"PreToolUse","tool_input":{"command":"echo \"$HOME\" 'é' ✓"}}`
	run := func(t *testing.T, shell, cmd string, exit int) (int, string, []byte) {
		t.Helper()
		logPath := filepath.Join(t.TempDir(), "log.json")
		// A bound, so that a dialog about a broken program cannot hang a run.
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		c := exec.CommandContext(ctx, shell, "-nop", "-nol", "-c", cmd)
		c.Env = append(os.Environ(), envStandInExit+"="+strconv.Itoa(exit), envStandInLog+"="+logPath, "AGENTSHIELD_AGENT_ID=copilot-cli")
		c.Stdin = bytes.NewReader([]byte(payload))
		out, err := c.Output()
		if _, isExit := err.(*exec.ExitError); err != nil && !isExit {
			t.Fatal(err)
		}
		log, _ := os.ReadFile(logPath)
		return c.ProcessState.ExitCode(), string(out), log
	}
	for _, shell := range shells {
		t.Run(filepath.Base(shell), func(t *testing.T) {
			for _, want := range []int{0, 2, 1} {
				code, out, log := run(t, shell, PowerShellCommand(bin), want)
				if code != want {
					t.Errorf("the hook exits %d, PowerShell exits %d", want, code)
				}
				if strings.TrimSpace(out) != "verdict" {
					t.Errorf("exit %d: stdout = %q, want the hook's own", want, out)
				}
				var got struct {
					Args         []string
					Stdin, Agent string
				}
				if err := json.Unmarshal(log, &got); err != nil {
					t.Fatalf("exit %d: the stand-in did not run: %v (%q)", want, err, log)
				}
				if len(got.Args) != 1 || got.Args[0] != "hook" || got.Stdin != payload || got.Agent != "copilot-cli" {
					t.Errorf("exit %d: the hook got args %q, agent %q, stdin %q", want, got.Args, got.Agent, got.Stdin)
				}
			}
			// Controls: each clause is needed. Without the exit the block
			// code is lost; without the check a missing program is exit 0.
			if code, _, log := run(t, shell, strings.TrimSuffix(PowerShellCommand(bin), psCheck+psExit), 2); code == 2 || log == nil {
				t.Errorf("control, no exit clause: exit %d, log %q; want the stand-in run and its 2 lost", code, log)
			}
			gone := bin + ".gone.exe"
			if code, _, _ := run(t, shell, strings.Replace(PowerShellCommand(gone), psCheck, "", 1), 2); code != 0 {
				t.Errorf("control, no check for an unset code: exit %d, want 0", code)
			}

			dir := filepath.Dir(bin)
			broken := func(name string, data []byte, mode os.FileMode) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, data, mode); err != nil {
					t.Fatal(err)
				}
				return p
			}
			asDir := filepath.Join(dir, "dir.exe")
			if err := os.MkdirAll(asDir, 0o755); err != nil {
				t.Fatal(err)
			}
			for name, p := range map[string]string{
				"missing":        gone,
				"missing folder": filepath.Join(dir, "no", "agentshield.exe"),
				"not a program":  broken("junk.exe", bytes.Repeat([]byte("MZ\x00\x01junk\xff"), 40), 0o755),
				"empty file":     broken("empty.exe", nil, 0o755),
				"a directory":    asDir,
			} {
				if code, _, log := run(t, shell, PowerShellCommand(p), 0); code != 1 || log != nil {
					t.Errorf("%s: exit %d, log %q; want exit 1, a refusal, and no run", name, code, log)
				}
			}
			if runtime.GOOS != "windows" { // Windows has no execute bit
				if code, _, _ := run(t, shell, PowerShellCommand(broken("noexec.exe", image, 0o644)), 0); code != 1 {
					t.Errorf("not executable: exit %d, want 1", code)
				}
			}
			// A code left by an earlier program, as a profile could leave one.
			for _, before := range []string{"$global:LASTEXITCODE = 0; ", "$global:LASTEXITCODE = 2; "} {
				if code, _, _ := run(t, shell, before+PowerShellCommand(gone), 0); code != 1 {
					t.Errorf("%smissing program: exit %d, want 1", before, code)
				}
			}
		})
	}
}
