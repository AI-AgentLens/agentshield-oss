package policy

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// dryRunCrashPayload is a pipeline whose stage panics inside mvdan.cc/sh's
// own pattern translation (internal/dryrun crashers_test.go).
const dryRunCrashPayload = `{ case x in ["0-*]") ;; esac; } | :`

// dryRunParseSiteShapes put the payload behind each of the interpreter's
// run-time parse sites (internal/dryrun parsesites_test.go has the full
// matrix of spellings; these are one or two per site, as an engine sees
// them).
func dryRunParseSiteShapes() map[string]string {
	p, q := dryRunCrashPayload, sq(dryRunCrashPayload)
	return map[string]string{
		"eval":                   "eval " + q,
		"command -- eval":        "command -- eval " + q,
		"trap -- EXIT":           "trap -- " + q + " EXIT",
		"trap - EXIT":            "trap - " + q + " EXIT",
		"source ./stdin in /dev": "cd /dev; echo " + q + " | . ./stdin",
		"source stdin on PATH":   "PATH=/dev; echo " + q + " | source stdin",
		"source a pipe file":     "echo " + q + " > /dev/null/agentshield-dry-run/agentshield-pipe-77; . /dev/null/agentshield-dry-run/agentshield-pipe-77",
		"alias":                  "alias zq=" + sq("$( "+p+" )") + "; zq",
		"unset subscript":        "a=(1 2); unset " + sq("a[$( "+p+" )]"),
		"a plain pipeline":       p,
		// A pattern word whose `;`, `&` or `|` the printed text would read
		// back as an operator (#5364 Opus pass 2).
		"eval: pattern word as a left stage": "eval " + sq(`y=1; z=${y#x;case x in ["0-*]") ;; esac|:}`),
		"trap: pattern word as a job":        "trap " + sq(`y=1; z=${y#x&case x in ["0-*]") ;; esac&}; wait`) + " EXIT",
	}
}

// TestDryRun_ParseSiteShapesDecideAsWritten: each shape, evaluated by the
// engine with the dry run on, leaves the process alive and decides exactly
// as with it off. Child processes: a panic on an interpreter goroutine
// would end this one (the hook would exit 2 and lose its record).
func TestDryRun_ParseSiteShapesDecideAsWritten(t *testing.T) {
	if os.Getenv("DRYRUN_ENGINE_CHILD") != "" {
		t.Skip("child")
	}
	for name, cmd := range dryRunParseSiteShapes() {
		c := exec.Command(os.Args[0], "-test.run=^TestDryRun_ParseSiteChild$", "-test.v")
		c.Env = append(os.Environ(), "DRYRUN_ENGINE_CHILD="+cmd)
		b, _ := c.CombinedOutput()
		out := string(b)
		switch {
		case !strings.Contains(out, "ENGINE-CHILD-SURVIVED"):
			t.Errorf("%s: the process died: %s", name, firstLine(out, "panic"))
		case !strings.Contains(out, "same=true"):
			t.Errorf("%s: the decision differs from the as-written one: %s", name, firstLine(out, "ENGINE-CHILD"))
		}
	}
}

func TestDryRun_ParseSiteChild(t *testing.T) {
	cmd := os.Getenv("DRYRUN_ENGINE_CHILD")
	if cmd == "" {
		t.Skip("child only")
	}
	pipeline, _ := dryRunEngines(t)
	off := dryRunEval(pipeline, cmd, DryRunOff)
	on := dryRunEval(pipeline, cmd, DryRunStricter)
	same := on.Decision == off.Decision && strings.Join(on.TriggeredRules, ",") == strings.Join(off.TriggeredRules, ",")
	t.Logf("ENGINE-CHILD-SURVIVED same=%v off=%s %v on=%s %v", same, off.Decision, off.TriggeredRules, on.Decision, on.TriggeredRules)
}

func firstLine(out, prefix string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, prefix) {
			return strings.TrimSpace(l)
		}
	}
	return "(none)"
}
