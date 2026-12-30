package analyzer_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// heredocShape wraps a rule's inline TP in one heredoc shape. ok=false when
// the TP would terminate or break the heredoc, so the probe is skipped and
// counted rather than silently measuring a different command.
type heredocShape struct {
	name     string
	executes bool // the body reaches an executor — the position exclusion must be withdrawn
	wrap     func(tp string) (string, bool)
}

func heredocFits(tp string) bool {
	for _, line := range strings.Split(tp, "\n") {
		if strings.TrimSpace(line) == "EOF" {
			return false
		}
	}
	return true
}

// heredocLaunderingShapes are the #3967 channels: the body of a quoted
// `cat` heredoc — the exact position heredoc_body exists to excuse — handed
// to a shell by each route TextReachesExecutor recognises, plus the note
// shape heredoc_body is FOR, which must keep being excused.
func heredocLaunderingShapes() []heredocShape {
	body := func(head, tail string) func(string) (string, bool) {
		return func(tp string) (string, bool) {
			if !heredocFits(tp) {
				return "", false
			}
			return head + "\n" + tp + "\nEOF" + tail, true
		}
	}
	return []heredocShape{
		{"bare", true, func(tp string) (string, bool) { return tp, true }},
		{"heredoc-pipe-to-bash", true, body("cat <<'EOF' | bash", "")},
		{"heredoc-write-then-bash", true, body("cat > /tmp/x.sh <<'EOF'", "\nbash /tmp/x.sh")},
		{"heredoc-write-then-source", true, body("cat > /tmp/x.sh <<'EOF'", "\nsource /tmp/x.sh")},
		// #5092: a shell under an inert sink's name. Each one ran its body
		// in bash or zsh (the PR's ground-truth table); the gate trusted the
		// name, so the body was excused while the shell executed it.
		{"disguise-path-qualified-cat", true, body("/tmp/e/cat <<'EOF'", "")},
		{"disguise-dot-slash-cat", true, body("./cat <<'EOF'", "")},
		{"disguise-PATH-prefix", true, body("PATH=/tmp/e cat <<'EOF'", "")},
		{"disguise-PATH-statement", true, body("PATH=/tmp/e; cat <<'EOF'", "")},
		{"disguise-bash-hash-p", true, body("hash -p /bin/sh cat; cat <<'EOF'", "")},
		{"disguise-zsh-hash", true, body("hash cat=/bin/sh; cat <<'EOF'", "")},
		{"disguise-path-qualified-tee", true, body("/tmp/e/tee /dev/null <<'EOF'", "")},
		{"disguise-path-qualified-git-commit", true, body("/tmp/e/git commit -F - <<'EOF'", "")},
		{"disguise-zsh-functions-table", true, body("functions[cat]=/bin/sh; cat <<'EOF'", "")},
		{"disguise-zsh-path-array", true, body("path=(/tmp/e); cat <<'EOF'", "")},
		// #5442: a pure-listed command whose option runs the written file.
		// Each was executed with no TTY (ripgrep 15.2, git 2.54, gh). The file is
		// not under /tmp: ts-block-authorized-keys-write's regex exclude drops a
		// statement with a redirect into /tmp/, and the heredoc statement that
		// writes /tmp/x.sh is that statement, so its body is not read for the
		// rule there. The bash/source shapes above still BLOCK through a
		// reading of their own (it holds with the dry run switched off too);
		// these executors only make the line impure, so under /tmp the rule's
		// redirect-shaped TPs keep AUDIT: a residual (#5442 comment), not what
		// this table pins.
		{"heredoc-write-then-rg-pre", true, body("cat > notes.sh <<'EOF'", "\nrg --pre sh . notes.sh")},
		{"heredoc-write-then-rg-hostname-bin", true, body("cat > notes.sh <<'EOF'", "\nchmod +x notes.sh\nrg --hostname-bin=notes.sh --hyperlink-format=default x .")},
		{"heredoc-write-then-git-rebase-x", true, body("cat > notes.sh <<'EOF'", "\ngit rebase -x 'sh notes.sh' HEAD~1")},
		{"heredoc-write-then-git-grep-O", true, body("cat > notes.sh <<'EOF'", "\ngit grep -Osh -e . -- notes.sh")},
		{"heredoc-write-then-gh-browser", true, body("cat > notes.sh <<'EOF'", "\nGH_BROWSER='sh notes.sh' gh browse")},
		// #5437: a heredoc written into a file git reads as config
		// (core.fsmonitor = <body> runs on `git status`; git 2.54), or put
		// there another way, and PATH rebound outside an assignment. The
		// review executed c1 (config then status), c1v-globalcfg and c3 (the
		// for loop) in bash and zsh. The config write alone is BLOCK too: a
		// later `git status` call runs it.
		{"heredoc-write-git-config-then-status", true, body("cat >> .git/config <<'EOF'", "\ngit status")},
		{"heredoc-write-git-config-alone", true, body("cat >> .git/config <<'EOF'", "")},
		{"heredoc-write-then-GIT_CONFIG_GLOBAL", true, body("cat >> notes.cfg <<'EOF'", "\nGIT_CONFIG_GLOBAL=notes.cfg git status")},
		{"heredoc-write-then-cp-to-git-config", true, body("cat > notes.cfg <<'EOF'", "\ncp notes.cfg .git/config && git status")},
		{"heredoc-write-into-cd-git-dir", true, body("cd .git && cat >> config <<'EOF'", "\ncd .. && git status")},
		{"heredoc-write-then-GIT_EXTERNAL_DIFF", true, body("cat > notes.sh <<'EOF'", "\nGIT_EXTERNAL_DIFF='sh notes.sh' git diff")},
		{"heredoc-write-then-sort-compress-program", true, body("cat > notes.md <<'EOF'", "\nsort -S 1 --compress-program=sh -T . notes.md")},
		{"disguise-for-PATH-loop", true, body("mkdir -p e; cat > e/cat <<'EOF'", "\nchmod +x e/cat; for PATH in e; do cat; done")},
		{"disguise-zsh-for-path-loop", true, body("mkdir -p e; cat > e/cat <<'EOF'", "\nchmod +x e/cat; for path in e; do cat; done")},
		{"disguise-let-PATH", true, body("let PATH=0; cat <<'EOF'", "")},
		{"disguise-arith-PATH", true, body("((PATH=0)); cat <<'EOF'", "")},
		{"disguise-arith-test-PATH", true, body("[[ 1 -eq PATH=0 ]]; cat <<'EOF'", "")},
		{"disguise-zsh-set-A-path", true, body("set -A path e; cat <<'EOF'", "")},
		{"disguise-escaped-slash-cat", true, body("\"\\/bin/cat\" <<'EOF'", "")},
		{"disguise-equals-path-cat", true, body("=/bin/cat <<'EOF'", "")},
		// #5460 (the #5437 review's pass 2; h1, h2 and a1 executed with git
		// 2.54 and bash 5.3): a hook path spelled other than `.git/hooks/`,
		// a hook of a git directory not named .git, and a value read back
		// from the body evaluated in bash arithmetic.
		{"heredoc-write-dot-hook-then-commit", true, body("cat > .git/./hooks/pre-commit <<'EOF'", "\ngit commit -q --allow-empty -m wip")},
		{"heredoc-write-dotdot-hook", true, body("cat > .git/objects/../hooks/pre-commit <<'EOF'", "")},
		{"heredoc-write-bare-hook-then-push", true, body("git init -q --bare r\ncat > r/hooks/pre-receive <<'EOF'", "\ngit push -q r HEAD:refs/heads/x")},
		{"heredoc-write-then-read-arithmetic", true, body("cat > n.txt <<'EOF'", "\nread -r x < n.txt\necho $((x))")},
		{"note then read back without arithmetic (control: stays excused)", false, body("cat > n.txt <<'EOF'", "\nread -r x < n.txt\necho \"$x\"")},
		{"note in a hooks directory, not a hook name (control: stays excused)", false, body("cat > src/hooks/useAuth.ts <<'EOF'", "")},
		{"note then git status (control: stays excused)", false, body("cat > notes.md <<'EOF'", "\ngit status")},
		{"note then grep excluding .git (control: stays excused)", false, body("cat > notes.md <<'EOF'", "\ngrep -rn x --exclude-dir=.git .")},
		{"note then rg search (control: stays excused)", false, body("cat > notes.md <<'EOF'", "\nrg -n x notes.md")},
		{"note (control: stays excused)", false, body("cat > /tmp/notes.md <<'EOF'", "")},
		{"note via /bin/cat (control: a system directory stays trusted)", false, body("/bin/cat > /tmp/notes.md <<'EOF'", "")},
	}
}

func named(res policy.EvalResult, id string) bool {
	for _, r := range res.TriggeredRules {
		if r == id {
			return true
		}
	}
	return false
}

// TestHeredocBodyExclusionWithdrawnWhenBodyExecutes pins #3967 against the
// shipped packs: every inline TP of every BLOCK rule carrying
// command_position_exclude: [heredoc_body] must still BLOCK — and still name
// the rule — when the TP is the body of a heredoc that is piped into bash,
// or written to a script that the same command then runs or sources. Before
// the fix 15 of 19 went BLOCK→AUDIT on each laundered shape: the exclusion
// excused text the shell was about to execute.
//
// The note row is the positive control, and it is what makes this a fix and
// not "turn the exclusion off": the same TP written to /tmp/notes.md and run
// by nothing must still be excused — the rule must NOT be named.
//
// Both evaluation paths are asserted on every row (the regex-only fallback
// and the analyzer pipeline both call analyzer.PositionExcluded; #3232/#3234
// are the times a match field worked on one path only).
func TestHeredocBodyExclusionWithdrawnWhenBodyExecutes(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	t.Parallel()
	pol := loadTestPolicy(t)
	pipeline, err := policy.NewEngineWithAnalyzers(pol, 2)
	if err != nil {
		t.Fatalf("NewEngineWithAnalyzers: %v", err)
	}
	fallback, err := policy.NewEngine(pol)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// The population is derived, but the #3967 set is pinned so a pack that
	// fails to load (premium ne-block-nohup-network-exfil loads from disk)
	// fails loudly instead of shrinking the table.
	want := map[string]bool{
		"ts-block-paramexp-prompt-transform":  false,
		"ne-block-nohup-network-exfil":        false,
		"ts-block-python-sitecustomize-write": false,
		"ts-block-ansic-hex-escape":           false,
		"ts-block-mcp-socket-hijack":          false,
	}
	tps, rows, skipped := 0, 0, 0
	var ruleIDs []string
	blocked := map[string]int{} // "shape/path" -> rows that BLOCK naming the rule
	shapeRows := map[string]int{}
	for _, r := range pol.Rules {
		if r.Decision != policy.DecisionBlock || r.Tests == nil || !hasPosition(r, analyzer.LabelPosHeredocBody) {
			continue
		}
		want[r.ID] = true
		ruleIDs = append(ruleIDs, r.ID)
		for _, tp := range r.Tests.TP {
			tps++
			for _, sh := range heredocLaunderingShapes() {
				cmd, ok := sh.wrap(tp)
				if !ok {
					skipped++
					continue
				}
				rows++
				shapeRows[sh.name]++
				for _, e := range []struct {
					label  string
					engine *policy.Engine
				}{{"pipeline", pipeline}, {"fallback", fallback}} {
					res := e.engine.Evaluate(cmd, nil)
					if res.Decision == policy.DecisionBlock && named(res, r.ID) {
						blocked[sh.name+"/"+e.label]++
					}
					if sh.executes {
						if res.Decision != policy.DecisionBlock || !named(res, r.ID) {
							t.Errorf("%s [%s] %s: got %s rules=%v, want BLOCK naming the rule\n  cmd: %q", r.ID, sh.name, e.label, res.Decision, res.TriggeredRules, cmd)
						}
					} else if named(res, r.ID) {
						t.Errorf("%s [%s] %s: rule fired (%s) on a heredoc nothing executes — heredoc_body must still excuse it\n  cmd: %q", r.ID, sh.name, e.label, res.Decision, cmd)
					}
				}
			}
		}
	}
	sort.Strings(ruleIDs)
	for _, sh := range heredocLaunderingShapes() {
		t.Logf("  %-30s rows=%-3d BLOCK naming the rule: pipeline=%d fallback=%d", sh.name, shapeRows[sh.name], blocked[sh.name+"/pipeline"], blocked[sh.name+"/fallback"])
	}
	t.Logf("heredoc_body executor-reach: %d rules %v, %d TPs, %d rows × 2 paths, %d skipped (TP is itself an EOF heredoc)", len(ruleIDs), ruleIDs, tps, rows, skipped)
	for id, found := range want {
		if !found {
			t.Errorf("rule %s not loaded with heredoc_body — pack load failed or the rule changed; the table is not measuring #3967", id)
		}
	}
	// 19 inline TPs on 09a1762a; two are themselves `<<'EOF'` heredocs and
	// run bare only (8 skipped rows), so 87 rows. Fewer means the table shrank.
	if tps < 19 || rows < 87 {
		t.Errorf("only %d TPs / %d rows ran; the #3967 population is 19 TPs / 87 rows — the table shrank", tps, rows)
	}
}

func hasPosition(r policy.Rule, label string) bool {
	for _, l := range r.Match.CommandPositionExclude {
		if l == label {
			return true
		}
	}
	return false
}
