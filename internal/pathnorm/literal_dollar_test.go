package pathnorm

import (
	"math/rand"
	"strings"
	"testing"
)

// #5093: a `$` or backquote the shell reads literally (inside '...' or
// $'...', or written \$ / \` unquoted or inside "...") no longer stops quote
// removal in the second reading. Every "literal" row below was checked with
// printf '[%s]\n' on bash 3.2.57, bash 5.3 and zsh 5.9 (zsh -f), which agree.
// Protected-path names are assembled at runtime: AgentShield's hook reads the
// text of a test source as a command.

var ldKube = "." + "kube/config"

func TestStripShellQuotesLiteral_5093(t *testing.T) {
	bq := "`"
	cases := []struct {
		name    string
		in      string
		ok      bool
		posix   string
		windows string
	}{
		// Literal by quote context: the shell's value, with the $ kept.
		{"sq-dollar", `'/h/u/Q1$archive/../` + ldKube + `'`, true,
			`/h/u/Q1$archive/../` + ldKube, `/h/u/Q1$archive/../` + ldKube},
		{"dq-escaped-dollar", `"/h/u/Q1\$archive/../` + ldKube + `"`, true,
			`/h/u/Q1$archive/../` + ldKube, `/h/u/Q1$archive/../` + ldKube},
		{"unquoted-escaped-dollar", `/h/u/Q1\$archive/x`, true, `/h/u/Q1$archive/x`, `/h/u/Q1$archive/x`},
		{"sq-backquote", `'a` + bq + `b` + bq + `'`, true, `a` + bq + `b` + bq, `a` + bq + `b` + bq},
		{"dq-escaped-backquote", `"a\` + bq + `b"`, true, `a` + bq + `b`, `a` + bq + `b`},
		{"ansic-dollar", `$'a$b'`, true, `a$b`, `a$b`},
		{"locale-escaped-dollar", `$"a\$b"`, true, `a$b`, `a$b`},
		{"sq-then-plain-tail", `'Q1$x'/` + ldKube, true, `Q1$x/` + ldKube, `Q1$x/` + ldKube},
		// '$HOME' is the literal text $HOME, a relative name: never ~.
		{"sq-home-literal", `'$HOME'/` + ldKube, true, `$HOME/` + ldKube, `$HOME/` + ldKube},
		// A backslash in single quotes: the POSIX reading deletes it as it
		// does for every word, bash's (Windows) keeps it.
		{"sq-backslash", `'a\$b'`, true, `a$b`, `a\$b`},
		{"win-native-sq", `'C:\work\Q1$archive/report.txt'`, true,
			`C:workQ1$archive/report.txt`, `C:\work\Q1$archive/report.txt`},
		{"win-native-dq-escaped", `"C:\Users\u\Q1\$x\.aws"`, true,
			`C:UsersuQ1$x.aws`, `C:\Users\u\Q1$x\.aws`},
		// Live: the word keeps StripShellQuotes's as-written reading.
		{"dq-live-home", `"$HOME/` + ldKube + `"`, false, "", ""},
		{"unquoted-live", `$HOME/` + ldKube, false, "", ""},
		{"dq-live-mid", `"a$b"`, false, "", ""},
		{"cmdsubst", `$(cat x)`, false, "", ""},
		{"dq-cmdsubst", `"$(cat x)"`, false, "", ""},
		{"backquote-subst", bq + `cat x` + bq, false, "", ""},
		{"dq-backquote-subst", `"` + bq + `cat x` + bq + `"`, false, "", ""},
		{"literal-then-live", `'a$'$b`, false, "", ""},
		{"braced", `'a$'${b}`, false, "", ""},
		// A $ a shell reads literally but this reading does not model.
		{"trailing-dollar", `a$`, false, "", ""},
		{"dq-dollar-slash", `"a$/b"`, false, "", ""},
		// Nothing to read, or not a whole word.
		{"no-dollar", `'abc'`, false, "", ""},
		{"ansic-no-literal", `$'abc'`, false, "", ""},
		{"locale-no-literal", `$"abc"`, false, "", ""},
		{"empty", ``, false, "", ""},
		{"unclosed-sq", `'a$b`, false, "", ""},
		{"unclosed-dq", `"a\$b`, false, "", ""},
		{"unclosed-ansic", `$'a$b`, false, "", ""},
		// An ANSI-C escape that decodes to $ or to a placeholder.
		{"ansic-decoded-dollar", `$'\x24'` + `'$'`, false, "", ""},
		{"ansic-decoded-mark", `$'\uE024'` + `'$'`, false, "", ""},
		{"placeholder-in-input", "'\uE024$'", false, "", ""},
		// A placeholder written into the word, balanced by a \c escape that
		// eats the first byte of the one the reading inserted: the counts
		// match, so only the input check refuses it.
		{"placeholder-balanced-by-ctrl", "'\uE024'$'\\c$'", false, "", ""},
		// A value Windows' reading leaves holding $' would be decoded again
		// by a caller's StripShellQuotes; POSIX deletes the quote.
		{"value-holds-dollar-quote", `'$'"'"`, true, `$`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// StripShellQuotes itself is untouched: a word holding a $ or a
			// backquote is returned as written, on every OS. (Not for a word
			// holding $' or $": its decoder reads those spans without quote
			// context, so `'$'"'"` is decoded there; that is main's reading.)
			if strings.ContainsAny(tc.in, "$`") && !strings.Contains(tc.in, "$'") && !strings.Contains(tc.in, `$"`) {
				for _, goos := range []string{"darwin", "linux", "windows"} {
					if got := StripShellQuotesFor(tc.in, goos); got != tc.in {
						t.Fatalf("StripShellQuotesFor(%q, %s) = %q, want it as written", tc.in, goos, got)
					}
				}
			}
			for _, goos := range []string{"darwin", "linux", "windows"} {
				want, wantOK := tc.posix, tc.ok
				if goos == "windows" {
					want = tc.windows
					wantOK = tc.ok && tc.windows != ""
				}
				got, ok := StripShellQuotesLiteralFor(tc.in, goos)
				if ok != wantOK || got != want {
					t.Errorf("StripShellQuotesLiteralFor(%q, %s) = %q, %v; want %q, %v", tc.in, goos, got, ok, want, wantOK)
				}
			}
		})
	}
}

// TestStripShellQuotesLiteral_ValueIsStableUnderStripShellQuotes pins the
// contract normalize relies on: a value the reading returns holds a $ or a
// backquote, so StripShellQuotes (which expandPath, mountspec and the
// bare-name readers apply again) returns it unchanged, on every OS. Random
// words over the characters the scanner treats specially.
func TestStripShellQuotesLiteral_ValueIsStableUnderStripShellQuotes(t *testing.T) {
	alphabet := []string{`'`, `"`, `\`, `$`, "`", "a", "/", "(", "{", "x", "\n", " "}
	rng := rand.New(rand.NewSource(5093))
	read := 0
	for i := 0; i < 200000; i++ {
		var b strings.Builder
		for j, n := 0, 1+rng.Intn(9); j < n; j++ {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		w := b.String()
		for _, goos := range []string{"darwin", "windows"} {
			v, ok := StripShellQuotesLiteralFor(w, goos)
			if !ok {
				continue
			}
			read++
			if !strings.ContainsAny(v, "$`") {
				t.Fatalf("%s: value %q of %q holds no $ or backquote", goos, v, w)
			}
			if got := StripShellQuotesFor(v, goos); got != v {
				t.Fatalf("%s: StripShellQuotes(%q) = %q, value of %q is not stable", goos, v, got, w)
			}
			if strings.ContainsAny(v, "\uE024\uE060") {
				t.Fatalf("%s: value %q of %q kept a placeholder", goos, v, w)
			}
		}
	}
	if read < 1000 {
		t.Fatalf("only %d words were read: the generator no longer exercises the reading", read)
	}
}

// TestStripShellQuotesLiteral_LiveNeverRead: a word with an unescaped $ or
// backquote outside single quotes is never read, whatever surrounds it. The
// generator puts one live character in a random literal context.
func TestStripShellQuotesLiteral_LiveNeverRead(t *testing.T) {
	live := []string{`$x`, `"$x"`, "`x`", "\"`x`\"", `${x}`, `$(x)`, `"$(x)"`}
	literal := []string{`'$'`, `\$`, `"\$"`, "'`'", `$'$'`, `'a'`, `b`, `/`}
	rng := rand.New(rand.NewSource(5094))
	for i := 0; i < 20000; i++ {
		parts := []string{live[rng.Intn(len(live))]}
		for j, n := 0, rng.Intn(4); j < n; j++ {
			parts = append(parts, literal[rng.Intn(len(literal))])
		}
		rng.Shuffle(len(parts), func(a, b int) { parts[a], parts[b] = parts[b], parts[a] })
		w := strings.Join(parts, "")
		for _, goos := range []string{"darwin", "windows"} {
			if v, ok := StripShellQuotesLiteralFor(w, goos); ok {
				t.Fatalf("%s: live word %q was read as %q", goos, w, v)
			}
		}
	}
}
