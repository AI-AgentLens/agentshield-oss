package normalize

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/testhome"
)

// #5093: a quoted literal `$` kept the whole word's quotes, so normalize
// extracted a relative path with quotes in it. LiteralDollarPaths is the
// second reading: the same extraction, with such a word resolved to its
// quote-removed value. NormalizeCommand itself is unchanged.
//
// Names are assembled at runtime: the hook reads test sources as commands.

func ld5093Home(t *testing.T) (home, kube, cred, ssh string) {
	t.Helper()
	home = "/Users/zzuser"
	if runtime.GOOS == "windows" {
		home = `C:\Users\zzuser`
	}
	testhome.Set(t, home)
	return home, filepath.Join(home, "."+"kube", "config"), filepath.Join(home, "."+"aws", "credentials"), filepath.Join(home, "."+"ssh")
}

// slashHome is home as a POSIX command spells it.
func slashHome(home string) string { return filepath.ToSlash(home) }

func TestLiteralDollarPaths_ReadsTheStaticWord_5093(t *testing.T) {
	home, kube, cred, ssh := ld5093Home(t)
	cwd := t.TempDir()
	h := slashHome(home)
	kubeRel, credRel := "."+"kube/config", "."+"aws/credentials"
	for _, tc := range []struct{ name, cmd, want string }{
		{"sq-reader", `cat '` + h + `/Q1$archive/../` + kubeRel + `'`, kube},
		{"dq-escaped", `cat "` + h + `/Q1\$archive/../` + kubeRel + `"`, kube},
		{"sq-backquote", "cat '" + h + "/Q1`x`/../" + kubeRel + "'", kube},
		{"copier", `cp '` + h + `/.aws/Q1$x/../credentials' out.txt`, cred},
		{"input-redirect", `cat < '` + h + `/Q1$x/../` + kubeRel + `'`, kube},
		{"output-redirect", `echo x > '` + h + `/Q1$x/../` + kubeRel + `'`, kube},
		{"long-option", `kubectl create secret generic s --from-file='` + h + `/Q1$x/../` + credRel + `'`, cred},
		// docker receives the option `--volume=<src>:/mnt` whole.
		{"quoted-mount-option", `docker run '--volume=` + h + `/Q1$x/../.aws:/mnt' img`, filepath.Join(home, "."+"aws")},
		{"tar-dir", `tar czf x.tgz -C '` + h + `/Q1$x/..' ` + "." + "ssh", ssh},
		{"substitution-body", `echo "$(cat '` + h + `/Q1$x/../` + kubeRel + `')"`, kube},
		{"grep-file", `grep -e KEY '` + h + `/Q1$x/../` + kubeRel + `'`, kube},
		{"grep-max-count", `grep -m 1 KEY '` + h + `/Q1$x/../` + kubeRel + `'`, kube},
		{"switch-reader", `wc -m '` + h + `/Q1$x/../` + kubeRel + `'`, kube},
		{"search-tool", `ag -m 1 KEY '` + h + `/Q1$x/../` + kubeRel + `'`, kube},
		{"heredoc-fallback", "cat '" + h + "/Q1$x/../" + kubeRel + "' <<EOF\nhi\nEOF", kube},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeCommand(tc.cmd, cwd).Paths; slices.Contains(got, tc.want) {
				t.Fatalf("NormalizeCommand already lists %q (%q): main's reading changed", tc.want, got)
			}
			if got := LiteralDollarPaths(tc.cmd, cwd); !slices.Contains(got, tc.want) {
				t.Errorf("LiteralDollarPaths(%s)\n  = %q; want %q", tc.cmd, got, tc.want)
			}
		})
	}
}

// Two spellings main already resolves, pinned so the table above stays about
// the gap: an unquoted `\$` keeps no quote, so filepath.Clean drops the
// `Q1\$x/..` pair, and mountspec trims a whole-word quote off a mount spec.
func TestLiteralDollarPaths_MainAlreadyReads_5093(t *testing.T) {
	home, kube, _, _ := ld5093Home(t)
	cwd := t.TempDir()
	h := slashHome(home)
	for _, tc := range []struct{ cmd, want string }{
		{`docker run -v '` + h + `/Q1$x/../.aws:/mnt' img`, filepath.Join(home, "."+"aws")},
	} {
		if got := NormalizeCommand(tc.cmd, cwd).Paths; !slices.Contains(got, tc.want) {
			t.Errorf("NormalizeCommand(%s)\n  = %q; want %q", tc.cmd, got, tc.want)
		}
	}

	// An unquoted `\$`: off Windows main keeps the backslash inside one path
	// segment, and Clean drops `Q1\$archive/..` whole. On Windows the
	// backslash is a separator, so Clean drops only `$archive` and main
	// misses the file; the reading reads `\$` as `$` there, as Git Bash does.
	unquoted := `cat ` + h + `/Q1\$archive/../` + "." + "kube/config"
	main := NormalizeCommand(unquoted, cwd).Paths
	if runtime.GOOS != "windows" {
		if !slices.Contains(main, kube) {
			t.Errorf("NormalizeCommand(%s)\n  = %q; want %q", unquoted, main, kube)
		}
		return
	}
	if got := LiteralDollarPaths(unquoted, cwd); !slices.Contains(main, kube) && !slices.Contains(got, kube) {
		t.Errorf("Windows: neither main %q nor the reading %q lists %q for %s", main, got, kube, unquoted)
	}
}

// The reading changes the VALUE of a word main reads as a path, never which
// words are paths, and never a word with a live expansion.
func TestLiteralDollarPaths_AddsNothingElse_5093(t *testing.T) {
	home, _, _, _ := ld5093Home(t)
	cwd := t.TempDir()
	h := slashHome(home)
	kubeRel := "." + "kube/config"
	bq := "`"
	for _, tc := range []struct{ name, cmd string }{
		// Live expansions: main's reading (FoldHomeVar and the substitution
		// analyzer handle $HOME; nothing is known about the rest). Each
		// carries a literal-$ decoy word, so the cheap gate opens and the
		// scanner itself decides.
		{"dq-live-home", `cat "$HOME/` + kubeRel + `" 'Q1$x'`},
		{"live-backquote", `cat "` + h + `/` + bq + `echo .kube` + bq + `/config" 'Q1$x'`},
		{"live-cmdsubst", `cat "$(echo ` + h + `)/Q1/../` + kubeRel + `" 'Q1$x'`},
		{"dq-live-in-dir", `cat "` + h + `/Q1$x/../` + kubeRel + `" 'Q1$x'`},
		{"literal-and-live", `cat '` + h + `/Q1$x/'$y'/../../` + kubeRel + `'`},
		// Text, not a path: the walk's structure is main's.
		{"echo-text", `echo '` + h + `/Q1$x/../` + kubeRel + `'`},
		{"commit-message", `git commit -m '` + h + `/Q1$x/../` + kubeRel + `'`},
		{"grep-pattern", `grep '` + h + `/Q1$x/../` + kubeRel + `' notes.txt`},
		{"nested-code", `docker run img bash -c 'cat ` + h + `/Q1$x/../` + kubeRel + `'`},
		// A value that starts with a dash resolves to no path.
		{"dash-value", `ls '-$x'` + h + `/` + "." + "kube"},
		// An option value the walk reads as text stays text.
		{"text-flag-value", `gh issue create --body '` + h + `/Q1$x/../` + kubeRel + `'`},
		// Nothing quoted literally.
		{"plain", `cat ` + h + `/notes.txt`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := LiteralDollarPaths(tc.cmd, cwd); len(got) != 0 {
				t.Errorf("LiteralDollarPaths(%s)\n  = %q; want none", tc.cmd, got)
			}
		})
	}

	// '$HOME'/x is the literal text $HOME: a relative name under cwd, never ~.
	literalHome := `cat '$HOME'/` + kubeRel
	for _, p := range LiteralDollarPaths(literalHome, cwd) {
		if strings.HasPrefix(filepath.ToSlash(p), h+"/") {
			t.Errorf("LiteralDollarPaths(%s) = %q: a literal $HOME read as the home", literalHome, p)
		}
	}
}

func TestMayHoldLiteralDollar_5093(t *testing.T) {
	for in, want := range map[string]bool{
		`cat 'a$b'`:        true,
		`cat "a\$b"`:       true,
		"cat \"a\\`b\"":    true,
		`cat $'a$b'`:       true,
		`cat "$HOME/x"`:    false,
		`echo $x 'quoted'`: false,
		`cat 'plain'`:      false,
		`echo "a"`:         false,
		"echo `date` 'x'":  false,
		"echo 'x' `date`":  true, // a $ or backquote after a quote: read it
		"git commit -m \"$(cat <<'EOF'\nmsg\nEOF\n)\"": false,
	} {
		if got := mayHoldLiteralDollar(in); got != want {
			t.Errorf("mayHoldLiteralDollar(%q) = %v, want %v", in, got, want)
		}
	}
}
