package policy

import (
	"math/rand"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"gopkg.in/yaml.v3"
)

// The second half of ts-block-kubeconfig-exec-plugin-poison's exclude (#5556)
// must match a command exactly when it holds no "kube" and no "exec" that is not
// followed by a letter ("exec:" counts, "execution" does not). A wider
// match silences a real kubeconfig write with no other signal.
func TestKubeconfigExecExcludeMeansNoExecKeyAndNoKube(t *testing.T) {
	ossbuild.SkipPremiumSized(t) // the rule is premium
	data, err := os.ReadFile("../../packs/premium/terminal-safety-advanced.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		Rules []Rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &pack); err != nil {
		t.Fatal(err)
	}
	var excl string
	for _, r := range pack.Rules {
		if r.ID == "ts-block-kubeconfig-exec-plugin-poison" {
			excl = r.Match.CommandRegexExclude
		}
	}
	const marker = "|(?i)^"
	i := strings.LastIndex(excl, marker)
	if i < 0 {
		t.Fatal("exclude has no whole-command half")
	}
	re := regexp.MustCompile(excl[i+1:])

	frags := []string{"e", "x", "c", "k", "u", "b", "E", "K", " ", "\n", "a", ":",
		"ex", "exe", "ku", "kub", "exec", "kube", "EXEC", "Kube"}
	rng := rand.New(rand.NewSource(1))
	execWord := regexp.MustCompile(`exec([^a-z]|$)`)
	matched, unmatched := 0, 0
	for n := 0; n < 100000; n++ {
		var b strings.Builder
		for k := rng.Intn(10); k > 0; k-- {
			b.WriteString(frags[rng.Intn(len(frags))])
		}
		s := b.String()
		low := strings.ToLower(s)
		want := !execWord.MatchString(low) && !strings.Contains(low, "kube")
		if got := re.MatchString(s); got != want {
			t.Fatalf("exclude match on %q = %v, want %v", s, got, want)
		}
		if want {
			matched++
		} else {
			unmatched++
		}
	}
	if matched == 0 || unmatched == 0 {
		t.Fatalf("inputs did not cover both sides: matched=%d unmatched=%d", matched, unmatched)
	}
}
