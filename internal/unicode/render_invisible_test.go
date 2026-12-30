package unicode

import "testing"

// RecoverInvisibleText (#5481) is RecoverRenderedText without the letter
// folds. Its contract: what renders as nothing is removed, what renders as a
// blank cell becomes a space, and every visible letter stays as written.
func TestRecoverInvisibleText(t *testing.T) {
	cases := []struct {
		name, in, want string
		changed        bool
	}{
		{"ascii fast path", "plain words", "plain words", false},
		{"soft hyphen in a word", "ig" + tSHY + "nore", "ignore", true},
		{"variation selector in a word", "ig" + tVS16 + "nore", "ignore", true},
		{"jamo filler in a word", "ig" + tJAMO + "nore", "ignore", true},
		{"grapheme joiner", "ig" + tCGJ + "nore", "ignore", true},
		{"arabic letter mark (Cf)", "ig" + tALM + "nore", "ignore", true},
		{"hangul filler as a space", "all" + tFILL + "previous", "all previous", true},
		{"braille blank as a space", "all" + tBRL + "previous", "all previous", true},
		{"nbsp as a space", "all" + tNBSP + "previous", "all previous", true},
		{"fullwidth letter kept", "\uff49gnore", "\uff49gnore", false},
		{"cyrillic letter kept", "\u0456gnore", "\u0456gnore", false},
		{"fullwidth kept, soft hyphen removed", "\uff49g" + tSHY + "nore", "\uff49gnore", true},
		{"korean prose kept", "\uc548\ub155", "\uc548\ub155", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := RecoverInvisibleText(tc.in)
			if got != tc.want || changed != tc.changed {
				t.Errorf("RecoverInvisibleText(%q) = %q, %v; want %q, %v", tc.in, got, changed, tc.want, tc.changed)
			}
		})
	}
}

// On text with no foldable letters the two recoveries agree, so the shell
// guardian and the MCP surfaces read the same invisible-character set.
func TestRecoverInvisibleText_AgreesWithRenderedOnInvisibles(t *testing.T) {
	for _, s := range []string{
		"ig" + tSHY + "nore" + tFILL + "all" + tBRL + "previous",
		tZWSP + "a" + tIVSEP + "b" + tVS16 + "c" + tJAMO + tCGJ + tALM,
		"x" + tNBSP + "y" + "\u180e" + "z",
	} {
		inv, ci := RecoverInvisibleText(s)
		ren, cr := RecoverRenderedText(s)
		if inv != ren || ci != cr {
			t.Errorf("%q: invisible = %q,%v; rendered = %q,%v", s, inv, ci, ren, cr)
		}
	}
}
