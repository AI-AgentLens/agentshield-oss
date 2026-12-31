package mcp

import (
	"math/rand"
	"testing"
)

// TestFieldNameIs_AgreesWithNormalizeFieldName compares the two on names built
// from separators, both cases, look-alike letters and invisible characters.
func TestFieldNameIs_AgreesWithNormalizeFieldName(t *testing.T) {
	alphabet := []string{"a", "A", "b", "B", "p", "_", "-", " ", "1", ".", "\u0430", "\u0410", "\uff41", "\uff21", "\u00a0", "\u200b", "\u0130", "\u212a", "k", "\xff", ""}
	word := func(r *rand.Rand) string {
		s := ""
		for n := r.Intn(5); n >= 0; n-- {
			s += alphabet[r.Intn(len(alphabet))]
		}
		return s
	}
	r := rand.New(rand.NewSource(4784))
	same, different := 0, 0
	for range 300_000 {
		name, norm := word(r), normalizeFieldName(word(r))
		want := normalizeFieldName(name) == norm
		if got := fieldNameIs(name, norm); got != want {
			t.Fatalf("fieldNameIs(%q, %q) = %v, normalizeFieldName says %v", name, norm, got, want)
		}
		if want {
			same++
		} else {
			different++
		}
	}
	if same < 1000 || different < 1000 {
		t.Fatalf("the names prove little: %d equal, %d different", same, different)
	}
}

// TestFieldNameIs_DoesNotAllocate holds the point of the function (#4784).
func TestFieldNameIs_DoesNotAllocate(t *testing.T) {
	if n := testing.AllocsPerRun(100, func() { fieldNameIs("Branch_Name-extra", "branchname") }); n != 0 {
		t.Errorf("an ASCII name allocates %v times", n)
	}
}

// TestResolveField_CaseBeatsConvention holds the order of the two fallbacks:
// a key that differs only in case wins over one that differs in separators,
// whichever the map gives first.
func TestResolveField_CaseBeatsConvention(t *testing.T) {
	for range 200 {
		args := map[string]interface{}{"Branch_Name": "case", "branchName": "convention", "branch-name": "convention", "x": "other"}
		if v, ok := resolveField(args, "branch_name"); !ok || v != "case" {
			t.Fatalf("resolveField = %v, %v; want the key that differs only in case", v, ok)
		}
		delete(args, "Branch_Name")
		if v, ok := resolveField(args, "branch_name"); !ok || v != "convention" {
			t.Fatalf("resolveField = %v, %v; want a key in another convention", v, ok)
		}
	}
	if _, ok := resolveField(map[string]interface{}{"branch": 1, "names": 2}, "branch_name"); ok {
		t.Error("resolveField found a field that is not there")
	}
}
