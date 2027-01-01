package policy

import "github.com/AI-AgentLens/agentshield/internal/analyzer"

// crashSeen is the first analyzer panic of one call (#4334).
type crashSeen struct {
	first *analyzer.PanicError
	// written: one happened while a text of the command itself was read, and
	// not only in a text the dry run recovered.
	written bool
}

// noteCrash remembers that an analyzer panicked in one reading. The other
// readings still run: most BLOCKs of an unusual spelling (/bin/rm, rm "-rf")
// come from a later reading, and the crash must not cancel it. An entry point
// that judges one reading alone has nobody to settle the crash, so it panics
// here.
func (e *Engine) noteCrash(p *analyzer.PanicError) {
	if p == nil {
		return
	}
	if e.crash == nil {
		panic(p)
	}
	e.crash.written = e.crash.written || !e.recoveredText
	if e.crash.first == nil {
		e.crash.first = p
	}
}

// settleCrash is r, the call's result over every reading, when no analyzer
// panicked. When one did and the others BLOCKed, r stands, with a
// policy_degraded note naming the analyzer (never the panic's text, which can
// quote the command). A BLOCK that audit-only mode lowered stands as well, and
// so does every decision when only a recovered text's reading crashed: the
// command as written was judged in full, and a dry run that fails has always
// left that judgement standing (dryRunReadings). An ALLOW is recorded as AUDIT.
// Otherwise nobody can say the command is fine: it panics with the
// *analyzer.PanicError, which the surface turns into its fail-safe decision.
func (e *Engine) settleCrash(r EvalResult) EvalResult {
	p := e.crash.first
	if p == nil {
		return r
	}
	blocks := r.Decision == DecisionBlock || r.OriginalDecision == DecisionBlock
	if e.crashDecides || (e.crash.written && !blocks) {
		panic(p)
	}
	if r.Decision == DecisionAllow {
		r.Decision = DecisionAudit
	}
	r.Notes = analyzer.AppendNote(r.Notes, analyzer.Note{Kind: analyzer.NotePolicyDegraded,
		Detail: "the " + p.Analyzer + " analyzer panicked; the other analyzers decided"})
	return r
}
