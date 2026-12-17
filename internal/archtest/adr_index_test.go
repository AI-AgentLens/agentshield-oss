package archtest

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Gary, 2026-12-15: decisions get an ADR from now on, in
// docs/architecture/adr-NNN-<slug>.md, indexed in docs/architecture/decisions.md.
// A decision nobody can find is a decision that gets reopened, so the index
// is checked: every ADR file has a row, every row names a file that exists,
// and no number is used twice.

var (
	adrFileRe = regexp.MustCompile(`^adr-(\d{3})-[a-z0-9-]+\.md$`)
	adrRowRe  = regexp.MustCompile(`(?m)^\| \[ADR-(\d{3})\]\((adr-\d{3}-[a-z0-9-]+\.md)\) \|`)
)

// adrIndexProblems compares the ADR files in a folder with the index rows.
func adrIndexProblems(files []string, index string) []string {
	var problems []string
	onDisk := map[string]bool{}
	numbers := map[string]string{}
	for _, f := range files {
		m := adrFileRe.FindStringSubmatch(f)
		if m == nil {
			continue
		}
		onDisk[f] = true
		if prev, ok := numbers[m[1]]; ok {
			problems = append(problems, "ADR-"+m[1]+" is used by both "+prev+" and "+f)
		}
		numbers[m[1]] = f
	}
	listed := map[string]bool{}
	for _, m := range adrRowRe.FindAllStringSubmatch(index, -1) {
		num, file := m[1], m[2]
		listed[file] = true
		if !strings.HasPrefix(file, "adr-"+num+"-") {
			problems = append(problems, "the row for ADR-"+num+" links "+file)
		}
		if !onDisk[file] {
			problems = append(problems, "the index lists "+file+", which does not exist")
		}
	}
	for f := range onDisk {
		if !listed[f] {
			problems = append(problems, f+" has no row in docs/architecture/decisions.md: add one in the same PR")
		}
	}
	sort.Strings(problems)
	return problems
}

func TestADRIndex(t *testing.T) {
	dir := filepath.Join(moduleRoot(t), "docs", "architecture")
	index, err := os.ReadFile(filepath.Join(dir, "decisions.md"))
	if os.IsNotExist(err) {
		t.Skip("no docs/architecture/decisions.md in this tree")
	}
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		files = append(files, e.Name())
	}
	for _, p := range adrIndexProblems(files, string(index)) {
		t.Error(p)
	}
	if n := len(adrRowRe.FindAllString(string(index), -1)); n < 4 {
		t.Errorf("the index has %d ADR rows; ADR-001 to ADR-004 exist, so the row pattern no longer matches the table", n)
	}
}

// TestADRIndex_SelfTest: each problem the check exists for must be reported,
// or TestADRIndex passes over a broken index.
func TestADRIndex_SelfTest(t *testing.T) {
	files := []string{"adr-001-a.md", "adr-002-b.md", "adr-002-dup.md", "README.md"}
	index := "| ADR | Decision | Status |\n|---|---|---|\n" +
		"| [ADR-001](adr-001-a.md) | a | Accepted |\n" +
		"| [ADR-003](adr-003-gone.md) | gone | Accepted |\n" +
		"| [ADR-004](adr-002-b.md) | wrong number | Accepted |\n"
	got := strings.Join(adrIndexProblems(files, index), "\n")
	for _, want := range []string{
		"ADR-002 is used by both",
		"the index lists adr-003-gone.md, which does not exist",
		"the row for ADR-004 links adr-002-b.md",
		"adr-002-dup.md has no row",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("problems %q lack %q", got, want)
		}
	}
	if strings.Contains(got, "README.md") {
		t.Errorf("a file that is not an ADR was reported: %q", got)
	}
}
