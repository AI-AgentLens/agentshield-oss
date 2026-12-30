package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
)

// widePrefixes are the shipped command_prefix entries that match more than the
// command they were written for: a bare word also matches every longer word
// (`batch` matches `batch-report.sh`), and a program that runs another matches
// whatever it runs. Each is accepted as it is. Take an entry out when its rule
// changes.
var widePrefixes = map[string][]string{
	"sec-audit-clipboard":        {"pbcopy", "pbpaste", "xclip", "xsel"},
	"ts-block-batch-schedule":    {"batch"},
	"ts-block-shutdown":          {"shutdown", "reboot", "halt", "poweroff"},
	"ne-block-dns-enum-tools":    {"dnsrecon", "fierce", "dnsenum", "dnsmap"},
	"ts-audit-sudo":              {"sudo "}, // the wrapper is what these two record
	"ts-audit-sudo-alternatives": {"pkexec ", "doas ", "runuser "},
}

// widePrefix says why prefix names commands its rule was not written for, or "".
func widePrefix(prefix string) string {
	word, rest, spaced := strings.Cut(prefix, " ")
	switch {
	case !spaced:
		return "a bare word: it matches every longer word too; end it with a space, or use action:"
	case rest == "" && shellparse.ExecWrappers[word]:
		return "a program that runs another: it matches whatever that is; use action:"
	}
	return ""
}

// TestShippedPrefixes_NameTheirOwnCommand: on an AUDIT tie a rule is named from
// every reading of a command (ADR-043), so a careless prefix now reaches the
// respelled commands too. sec-audit-env-dump was `env`, `printenv` and `set`
// (ADR-042); both reasons below refuse it. This gate reads command_prefix only:
// a command_regex or a structural rule can be as wide.
func TestShippedPrefixes_NameTheirOwnCommand(t *testing.T) {
	ossbuild.SkipPremiumSized(t) // widePrefixes and the count name premium rules
	for prefix, wide := range map[string]bool{"set": true, "env": true, "env ": true, "curl ": false, "git push": false} {
		if got := widePrefix(prefix) != ""; got != wide {
			t.Errorf("control: widePrefix(%q) = %v, want %v", prefix, got, wide)
		}
	}
	_, pol := packsEngine(t)
	read, seen := 0, map[string]bool{}
	for _, r := range pol.Rules {
		if r.Decision == DecisionAllow {
			continue
		}
		for _, p := range r.Match.CommandPrefix {
			read++
			why := widePrefix(p)
			if why == "" {
				continue
			}
			if !slices.Contains(widePrefixes[r.ID], p) {
				t.Errorf("%s: command_prefix %q is %s", r.ID, p, why)
			}
			seen[r.ID+"\x00"+p] = true
		}
	}
	for id, ps := range widePrefixes {
		for _, p := range ps {
			if !seen[id+"\x00"+p] {
				t.Errorf("widePrefixes lists %s %q, which no shipped rule has: take it out", id, p)
			}
		}
	}
	if read < 40 {
		t.Fatalf("read %d prefixes; the packs were not loaded", read)
	}
}
