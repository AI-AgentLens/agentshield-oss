package redact

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

// TestLate5322c_KeepsWhatIsNoKey: what stands behind a placeholder and is not
// the rest of a key stays readable.
func TestLate5322c_KeepsWhatIsNoKey(t *testing.T) {
	for _, tail := range []string{
		"web-primary-01.zz5322.invalid:8443/app", // the host of a URL with a password
		"localhost:8080/app",
		"PRODUCTION-CLUSTER-01",
		".json",
		".Example.invalid/path",
		" git push origin Main2025Release",
		"/Users/zz5322/ProjectFile1",
	} {
		in := "[REDACTED]" + tail
		if got := stage5322c(in); got != in {
			t.Errorf("%q became %q", in, got)
		}
	}
	in := "curl https://reader:" + "zz5322pass" + "@web-primary-01.zz5322.invalid:8443/app"
	if got := Redact(in); !strings.Contains(got, "web-primary-01.zz5322.invalid:8443/app") {
		t.Errorf("the host is gone: %q", got)
	}
}

// TestLate5322c_Minimum pins the shortest tail that goes: 12 characters.
func TestLate5322c_Minimum(t *testing.T) {
	if got := stage5322c("[REDACTED]abcdefGHIJKL end"); got != "[REDACTED] end" {
		t.Errorf("12 characters: %q", got)
	}
	if in := "[REDACTED]abcdefGHIJK end"; stage5322c(in) != in {
		t.Errorf("11 characters: %q", stage5322c(in))
	}
}

// before5322cStages is the late stage as main ran it before stage5322c.
var before5322cStages = []lateStage{stage5294, stage5306, stage5322, stage5322b}

// TestLate5322c_NeverShowsMoreThanMain is the package's invariant for this
// stage: on generated inputs, at every text entry point, with and without data
// labels, the record never shows a character main's record hides.
func TestLate5322c_NeverShowsMoreThanMain(t *testing.T) {
	r := rand.New(rand.NewPCG(5322, 99))
	eng := labelEngine(t, fixedLabels()...)
	splice, text := text5322b(r)
	changed := map[string]int{}
	check := func(form, in, ref, out string) {
		if ref != out {
			changed[form]++
		}
		if why := showsMore(in, ref, out); why != "" {
			t.Fatalf("%s %s\n  input: %q\n  main:  %q\n  new:   %q", form, why, in, ref, out)
		}
	}
	line := func(a []string) string { return strings.Join(strings.Fields(strings.Join(a, " ")), " ") }
	jsonOf := func(v interface{}) string { b, _ := json.Marshal(v); return string(b) }
	for i := 0; i < 12000; i++ {
		in := text()
		if i%3 == 0 {
			for _, k := range longKeys5322c(r) { // one of them
				in = splice(3) + k + splice(3)
				break
			}
		}
		check("Redact", in, lateText(before5322cStages, redactEarly(in)), Redact(in))
		check("RedactWithLabels", in, lateText(before5322cStages, redactWithLabelsEarly(in, eng.Spans)), RedactWithLabels(in, eng.Spans))
		args := strings.Fields(in)
		check("RedactArgs", line(args), line(lateArgsIn(before5322cStages, redactArgsEarly(args))), line(RedactArgs(args)))
		check("RedactArgsWithLabels", line(args), line(lateArgsIn(before5322cStages, redactArgsWithLabelsEarly(args, eng.Spans))),
			line(RedactArgsWithLabels(args, eng.Spans)))
		o := map[string]interface{}{"note": in, "env": map[string]interface{}{"nested": in}, "list": []interface{}{in, splice(2)}}
		check("RedactArguments", jsonOf(o), jsonOf(lateObjectIn(before5322cStages, redactArgumentsEarly(o))), jsonOf(RedactArguments(o)))
	}
	t.Logf("records that differ from main's: %v", changed)
	for _, form := range []string{"Redact", "RedactWithLabels", "RedactArgs", "RedactArgsWithLabels", "RedactArguments"} {
		if changed[form] < 300 {
			t.Errorf("%s: only %d generated inputs reach the new stage; the property says little", form, changed[form])
		}
	}
}
