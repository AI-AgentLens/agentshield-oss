package shellparse

import (
	"strings"
	"testing"
)

// TestSearchToolNeedles_OneInertWord pins which word of a search is taken for
// its pattern, the one word the search_needle position excuses. FILE stands for
// a guarded path. An empty needle means every rule reads the whole command.
//
// Each refused row was run with a harmless name in bash or zsh: the word runs
// something, or the search opens FILE.
func TestSearchToolNeedles_OneInertWord(t *testing.T) {
	for _, tc := range []struct{ cmd, needle string }{
		// One word that runs nothing.
		{`grep KEY f`, `KEY`},
		{`grep "KEY one" f`, `"KEY one"`},
		{`grep "$p" f`, `"$p"`},
		{`grep "${x:-KEY}" f`, `"${x:-KEY}"`},
		{`grep "${f%.md}" f`, `"${f%.md}"`},
		{`grep "$p-x" f`, ``}, // an unset p leaves -x
		{`grep -E x{2} f`, `x{2}`},
		{`grep a\.b f`, `a\.b`},
		{`grep a[b f`, `a[b`},
		{`grep -e"$p" f`, `"$p"`},
		{`grep $'\xc2\xa0' f`, `$'\xc2\xa0'`},
		{`grep $'\tKEY' f`, `$'\tKEY'`},
		{`grep $'\x2DfFILE' f`, ``},
		{`grep $'\055fFILE' f`, ``},
		{`grep $'\u002dfFILE' f`, ``},
		// It runs something first.
		{`grep "$(cat FILE)" f`, ``},
		{`grep "${x:-$(cat FILE)}" f`, ``},
		{`grep -- "${x:-$(cat FILE)}" f`, ``},
		{`grep -e"${x:-$(cat FILE)}" f`, ``},
		{`grep --regexp="${x:-$(cat FILE)}" f`, ``},
		// It is more than one word, and the later ones are files.
		{`grep $p f`, ``},
		{`grep ${x:-KEY FILE}`, ``},
		{`grep {KEY,FILE}`, ``},
		{`grep {KEY,"FILE"}`, ``},
		{`grep -- {KEY,FILE}`, ``},
		{`grep FILE{1..3}`, ``},
		{`grep FILE* f`, ``},
		{`grep FILE["-b"] f`, ``},
		{`grep FILE@(a|b) f`, ``},
		{`grep "$@"`, ``},
		{`grep "${@/x/FILE}"`, ``},
		{`grep "${a[@]}"`, ``},
		{`grep "${a[@]/x/FILE}"`, ``},
		{`grep -e"$@"`, ``},
		{`grep "${!x}" f`, ``},
		// It reaches grep as an option.
		{`grep \-fFILE f`, ``},
		{`grep $'\x2dfFILE' f`, ``},
		{`grep ""-fFILE f`, ``},
		{`grep "${x}-fFILE" f`, ``},
		{`grep "${x:--fFILE}" f`, ``},
		// A later word supplies the pattern, so FILE is a file.
		{`grep FILE -e KEY`, ``},
		{`grep "$p" -e KEY`, ``},
		{`grep "${x:-FILE}" -e KEY`, ``},
		{`grep FILE \-eKEY`, ``},
		{`grep FILE $'\x2deKEY'`, ``},
		{`grep FILE ""-eKEY`, ``},
		{`grep FILE $x-eKEY`, ``},
		{`grep FILE "${x:--eKEY}"`, ``},
		{`grep FILE "${x:-$y}"`, ``},
		{`grep FILE "${x/#/-eKEY}"`, ``},
		{`grep FILE {-e,KEY}`, ``},
		{`grep FILE {x,-eKEY}`, ``},
		{`grep FILE {a,\-eKEY}`, ``},
		{`grep FILE {,x}-eKEY`, ``},
		{`grep FILE ""{-e,KEY}`, ``},
		{`grep FILE {$x,KEY}`, ``},
		// A later word that is a file, however it is spelled.
		{`grep KEY {src,docs}/a.md`, `KEY`},
		{`grep KEY src/{$a,b}.md`, `KEY`},
		{`grep KEY "$dir/a.md" $files "${dir:-src}" "${f%.md}"`, `KEY`},
		{`grep KEY $(git ls-files)`, `KEY`},
		{`grep KEY *.md 'a b' "a-b" ./-x`, `KEY`},
		{`grep KEY -- {-e,x}`, `KEY`},
	} {
		items, _ := SearchToolNeedles(tc.cmd)
		if got := strings.Join(items, " "); got != tc.needle {
			t.Errorf("%s\n  needles %q, want %q", tc.cmd, items, tc.needle)
		}
	}
}
