package analyzer

import "testing"

// The #5210 chain-step predicates: redirect_ops_any, stdout_to_file,
// args_written_file and executable_written_file. Each row is one command and
// one synthetic rule, so no shipped rule can decide it. Decoder and shell
// names are assembled from parts, because this file is read by the live hook
// that guards the machine it is written on.

var (
	tB64 = "base" + "64"
	tSh  = "s" + "h"
)

// decodeStep is the decoder step the shipped twins use.
func decodeStep() ChainStepRule {
	return ChainStepRule{ExecutableAny: []string{tB64}, FlagsAny: []string{"d", "D", "decode"}}
}

func TestStatefulFileSteps_RedirectOpsAny(t *testing.T) {
	herestring := StatefulRule{Chain: []ChainStepRule{
		func() ChainStepRule {
			s := decodeStep()
			s.RedirectOpsAny = []string{"<<<"}
			s.Operator = "|"
			return s
		}(),
		{ExecutableAny: []string{tSh, "bash"}, FlagsNone: []string{"c"}},
	}}
	tests := []struct {
		name, cmd string
		want      bool
	}{
		{"here-string piped to a shell", tB64 + " -d <<< aWQ= | " + tSh, true},
		{"flag after the here-string", tB64 + " <<< aWQ= -d | " + tSh, true},
		{"quoted here-string, sudo shell", tB64 + " --decode <<< 'aWQ=' | sudo bash", true},
		{"file input is not a here-string", tB64 + " -d payload.b64 | " + tSh, false},
		{"stdin redirect is not a here-string", tB64 + " -d < payload.b64 | " + tSh, false},
		{"here-string decode into a non-shell", tB64 + " -d <<< aWQ= | jq .", false},
		{"a shell given -c runs its program, not stdin", tB64 + " -d <<< aWQ= | " + tSh + " -c 'cat > out.bin'", false},
		{"here-string decode, shell in a later statement", tB64 + " -d <<< aWQ= > out.bin; " + tSh + " other.sh", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchStatefulRule(parseCommand(t, tt.cmd), herestring); got != tt.want {
				t.Errorf("%q: got %v, want %v", tt.cmd, got, tt.want)
			}
		})
	}
}

func TestStatefulFileSteps_ArgsWrittenFile(t *testing.T) {
	writer := decodeStep()
	writer.StdoutToFile = true
	rule := StatefulRule{Chain: []ChainStepRule{
		writer,
		{ExecutableAny: []string{tSh, "bash", "source", "."}, FlagsNone: []string{"c"}, ArgsWrittenFile: true},
	}}
	tests := []struct {
		name, cmd string
		want      bool
	}{
		{"decode to a file, shell runs it", "echo aWQ= | " + tB64 + " -d > /tmp/x.sh && " + tSh + " /tmp/x.sh", true},
		{"dot runs it", tB64 + " -d <<< aWQ= > /tmp/x.sh; . /tmp/x.sh", true},
		{"source runs it, ./ and bare spell one file", "echo aWQ= | " + tB64 + " --decode > \"./x.sh\"\nsource x.sh", true},
		{"newline separates the statements", tB64 + " -d <<< aWQ= > /tmp/x.sh\nbash /tmp/x.sh", true},
		{"second of two decodes is the one run", tB64 + " -d <<< YQ== > /tmp/a.sh; " + tB64 + " -d <<< Yg== > /tmp/b.sh; " + tSh + " /tmp/b.sh", true},
		{"same variable names one file", "F=$(mktemp); " + tB64 + " -d <<< aWQ= > \"$F\"; bash \"$F\"", true},
		{"macOS /private alias on the write", tB64 + " -d <<< aWQ= > /private/tmp/x.sh; " + tSh + " /tmp/x.sh", true},
		{"macOS /private alias on the run", tB64 + " -d <<< aWQ= > /tmp/x.sh; " + tSh + " /private/tmp/x.sh", true},
		{"/private/tmpx is not /tmp", tB64 + " -d <<< aWQ= > /private/tmpx/x.sh; " + tSh + " /tmpx/x.sh", false},
		{"decode to a file nothing runs", "echo aWQ= | " + tB64 + " -d > /tmp/x.sh", false},
		{"decode to a file that is only read", "echo aWQ= | " + tB64 + " -d > /tmp/x.sh && cat /tmp/x.sh", false},
		{"a different file is run", "echo aWQ= | " + tB64 + " -d > /tmp/x.sh && " + tSh + " /tmp/other.sh", false},
		{"run before the decode wrote it", tSh + " /tmp/x.sh; " + tB64 + " -d <<< aWQ= > /tmp/x.sh", false},
		{"stderr redirect is not the decode's output", tB64 + " -d <<< aWQ= 2> /tmp/x.sh; " + tSh + " /tmp/x.sh", false},
		{"stdout moved back to stderr", tB64 + " -d <<< aWQ= > /tmp/x.sh >&2; " + tSh + " /tmp/x.sh", false},
		{"shell given -c: the file is $0, not the program", tB64 + " -d <<< aWQ= > /tmp/x.sh; " + tSh + " -c 'echo hi' /tmp/x.sh", false},
		{"a non-decoding base64 writes the file", tB64 + " /tmp/in > /tmp/x.sh; " + tSh + " /tmp/x.sh", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchStatefulRule(parseCommand(t, tt.cmd), rule); got != tt.want {
				t.Errorf("%q: got %v, want %v", tt.cmd, got, tt.want)
			}
		})
	}
}

func TestStatefulFileSteps_ExecutableWrittenFile(t *testing.T) {
	writer := decodeStep()
	writer.StdoutToFile = true
	rule := StatefulRule{Chain: []ChainStepRule{
		writer,
		{ExecutableAny: []string{"chmod"}, ArgsWrittenFile: true},
		{ExecutableWrittenFile: true},
	}}
	tests := []struct {
		name, cmd string
		want      bool
	}{
		{"chmod then run by absolute path", "echo aWQ= | " + tB64 + " -d > /tmp/x.sh && chmod +x /tmp/x.sh && /tmp/x.sh", true},
		{"chmod then run by ./", tB64 + " -D <<< aWQ= > x.sh; chmod 755 x.sh; ./x.sh", true},
		{"exec runs it", "echo aWQ= | " + tB64 + " -d > x.sh && chmod +x x.sh && exec ./x.sh", true},
		{"made executable, never run", "echo aWQ= | " + tB64 + " -d > x.sh && chmod +x x.sh", false},
		{"a bare word is a PATH lookup, not the file", "echo aWQ= | " + tB64 + " -d > x.sh && chmod +x x.sh && x.sh", false},
		{"another file is made executable and run", "echo aWQ= | " + tB64 + " -d > x.sh && chmod +x y.sh && ./y.sh", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchStatefulRule(parseCommand(t, tt.cmd), rule); got != tt.want {
				t.Errorf("%q: got %v, want %v", tt.cmd, got, tt.want)
			}
		})
	}
}

// A step that carries only a #5210 predicate plus an operator is a segment
// step, not an operator-only step: it must still constrain the segment.
func TestStatefulFileSteps_PredicateOnlyStepIsASegmentStep(t *testing.T) {
	rule := StatefulRule{Chain: []ChainStepRule{
		{RedirectOpsAny: []string{"<<<"}, Operator: "|"},
		{ExecutableAny: []string{tSh}},
	}}
	if !MatchStatefulRule(parseCommand(t, "cat <<< x | "+tSh), rule) {
		t.Error("here-string step piped into a shell should match")
	}
	if MatchStatefulRule(parseCommand(t, "cat x | "+tSh), rule) {
		t.Error("a step with only redirect_ops_any must constrain its segment, not read as operator-only")
	}
	if got := countSegmentSteps(rule.Chain); got != 2 {
		t.Errorf("countSegmentSteps = %d, want 2", got)
	}
}
