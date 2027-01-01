package guardian

import (
	"slices"
	"sync"

	"github.com/AI-AgentLens/agentshield/internal/abandon"
	"github.com/AI-AgentLens/agentshield/internal/analyzer"
	"github.com/AI-AgentLens/agentshield/internal/shellparse"
	pkgunicode "github.com/AI-AgentLens/agentshield/internal/unicode"
)

// GuardianAnalyzer adapts a GuardianProvider to the analyzer.Analyzer interface
// so it can be plugged into the pipeline as the 6th layer.
//
// Escalation semantics: the guardian can only escalate decisions, never downgrade.
// ALLOW → AUDIT or BLOCK, AUDIT → BLOCK, BLOCK stays BLOCK.
type GuardianAnalyzer struct {
	provider GuardianProvider
}

// NewGuardianAnalyzer creates a pipeline-compatible analyzer wrapping a provider.
func NewGuardianAnalyzer(provider GuardianProvider) *GuardianAnalyzer {
	return &GuardianAnalyzer{provider: provider}
}

func (g *GuardianAnalyzer) Name() string { return "guardian" }

// Analyze runs the guardian provider and converts signals into pipeline Findings.
// Each signal becomes a separate Finding so the combiner can evaluate them individually.
//
// The provider is run over every text form of the command, and the signals are
// unioned (first occurrence of a signal ID wins). Today that is the raw command
// plus, when it differs, its IFS-normalized form: $IFS defaults to
// space/tab/newline, so `tar${IFS}--to-command=...` invokes exactly the same
// command as `tar --to-command=...` (#3044). Every other text-matching decision
// layer — regex, substitution, semantic — already builds that candidate form;
// the guardian did not, so any BLOCK the guardian was the ONLY layer to produce
// could be dropped to AUDIT by swapping a single space. The raw form is kept in
// the set rather than replaced, so a heuristic keyed on the literal `${IFS}`
// obfuscation text is not lost by canonicalizing it away.
func (g *GuardianAnalyzer) Analyze(ctx *analyzer.AnalysisContext) []analyzer.Finding {
	forms := []string{ctx.RawCommand}
	// NormalizeIFS returns "" unless the command actually contains "IFS" AND a
	// bare $IFS/${IFS} separator was rewritten, so this is a no-op for every
	// command that does not use the bypass.
	if normalized := shellparse.NormalizeIFS(ctx.RawCommand); normalized != "" && normalized != ctx.RawCommand {
		forms = append(forms, normalized)
	}
	// Same shape, same reason, for the unset-parameter splice: a heuristic
	// keyed on the literal command text ("^curl\\s+.*\\|\\s*bash") stops
	// matching once a `cur${zqx}l` splice is spliced into the executable.
	// The raw form stays in the set so a heuristic keyed on the obfuscation
	// text itself is not lost by canonicalizing it away.
	if normalized := shellparse.NormalizeUnsetParamExp(ctx.RawCommand); normalized != "" && normalized != ctx.RawCommand {
		forms = append(forms, normalized)
	}
	// Same shape again for quote/escape splicing: `git push -\-no-verify`
	// removes the backslash in a real shell and runs `git push --no-verify`
	// exactly, but a heuristic keyed on the literal "--no-verify" text only
	// ever saw ctx.RawCommand. Every other text-matching layer already
	// consults shellparse.DequoteCommand (regex.go, datalabel.go,
	// enterprise/managed.go); the guardian was the one candidate-form list
	// that never gained it (issue #3322, follow-up to #3209/#3208).
	if dequoted := shellparse.DequoteCommand(ctx.RawCommand); dequoted != "" && dequoted != ctx.RawCommand {
		forms = append(forms, dequoted)
	}
	// A heredoc fed to a SHELL interpreter (`bash <<EOF`) — or an eval/trap
	// argument — is executed shell source, not inert text, exactly like `-c`
	// code delivered over stdin instead of argv. InlineCodeFragments already
	// isolates exactly these forms for the regex analyzer (#3050/#3081/#3084);
	// the guardian saw only ctx.RawCommand, so a heuristic anchored on the
	// unwrapped command's shape (e.g. "^python3\\s+-c") stopped matching once
	// the same text moved from the top of the command to mid-heredoc-body
	// (#3135). InlineCodeFragments already excludes non-shell interpreter
	// heredocs (python/node/...) and `cat`/`tee` document bodies — see its doc
	// comment — so this cannot turn a heredoc-written document into a scan
	// target.
	forms = append(forms, shellparse.InlineCodeFragments(ctx.RawCommand)...)
	// And the same shape a fifth time, for indirect executable names:
	// `$(echo tar) -cf x --checkpoint-action=exec=...` and `x=tar; $x ...` both
	// run tar, but a heuristic keyed on the literal command text never sees the
	// word. Every other text-matching layer consults
	// shellparse.ResolveIndirectExecutables (#3089); the guardian did not.
	//
	// Found by the OSS distribution ratchet, and only there — which is worth
	// recording, because it is the argument for keeping that gate. In the FULL
	// build a premium rule (ts-block-tar-checkpoint-action-exec) independently
	// covers the same command, so the guardian's miss changes no decision and no
	// test fails. Strip premium and the guardian is the only layer left, the
	// command drops BLOCK -> AUDIT, and the free tier has a real bypass. A
	// premium rule was masking a community-layer gap: measured 19/1528 leaked
	// against a budget of 18 in the OSS build, 18/2344 in the full build.
	//
	// The raw form stays in the set, as with every candidate above, so a
	// heuristic keyed on the obfuscation text itself is not lost.
	if resolved := shellparse.ResolveIndirectExecutables(ctx.RawCommand); resolved != "" && resolved != ctx.RawCommand {
		forms = append(forms, resolved)
	}

	// Prose forms (#4290): every form above with Unicode separators (U+00A0
	// and the other Zs/Zl/Zp characters RE2's ASCII-only `\s` misses) folded
	// to a space. The prose signals match words with `\s`, so one NBSP between
	// the words of an injected instruction dropped them, while the LLM that
	// later reads AGENTS.md or a server.json description sees ordinary words.
	// These forms run prose signals only (GuardianRequest.ProseOnly): bash
	// does not split on NBSP, so the structural signals would see word
	// boundaries the shell never does. The MCP side closed the same class with
	// the same fold (internal/mcp/prose_forms.go).
	var proseForms []string
	for _, form := range forms {
		abandon.Checkpoint() // #4785
		if folded, changed := pkgunicode.FoldUnicodeSeparators(form); changed {
			proseForms = append(proseForms, folded)
		}
	}
	// Escape-spelled separators (#4604): a printf format, and a plain echo in
	// zsh or /bin/sh, writes `\x20`, `\040` and `\t` as real whitespace, so the
	// file or stdout the LLM reads holds ordinary words while the prose signals
	// saw `ignore\x20all\x20...`. Prose-only for the same reason as the fold
	// above, and it decodes whitespace/control bytes only, so it can split a
	// word run and never join one: it adds matches, the raw form still wins ties.
	if decoded := shellparse.DecodeEmittedProse(ctx.RawCommand); decoded != "" && decoded != ctx.RawCommand {
		proseForms = append(proseForms, decoded)
		if folded, changed := pkgunicode.FoldUnicodeSeparators(decoded); changed {
			proseForms = append(proseForms, folded)
		}
	}

	// The byte-escape half of #4604: `\xe2\x80\xae` is the three bytes of a bidi
	// override in every shell's printf, and in zsh and /bin/sh's echo. Only
	// runs of escapes that spell invisible characters are decoded.
	//
	// Two readings per form (the #4660 fix round). The second looks through
	// exec wrappers: `sudo printf`, `env -i echo`, `nohup printf` (see
	// DecodeEmittedInvisibleWrapped for which runtimes decode which spelling
	// there). And every form above is read, not only the raw text:
	// `printf${IFS}'...'`, `p${zqx}rintf '...'` and a printf inside a
	// `bash <<EOF` body emit what the bare printf emits, but only the
	// IFS-normalized, unset-parameter-normalized or inline-code form shows the
	// printf. The parity sweeps found each once TP-STEG-AI-003 decided BLOCK.
	// Every reading is appended; the raw form's first reading is still the
	// first one, as before, so nothing is replaced.
	seenInvisible := make(map[string]bool)
	for _, form := range forms {
		abandon.Checkpoint()
		for _, decoded := range []string{shellparse.DecodeEmittedInvisible(form), shellparse.DecodeEmittedInvisibleWrapped(form)} {
			if decoded != "" && decoded != form && !seenInvisible[decoded] {
				seenInvisible[decoded] = true
				proseForms = append(proseForms, decoded)
			}
		}
	}

	// Invisible characters written literally (#5481): one U+00AD SOFT HYPHEN,
	// U+FE0F or U+115F inside a word, or U+3164/U+2800 standing in for the
	// spaces, renders as the plain directive and dropped every prose BLOCK.
	// The shell unicode-* checks leave these characters alone on purpose
	// (internal/unicode/scanner.go: they have legitimate uses in prose) and
	// rely on the rendered-text fold the MCP surfaces run (#4298); the shell
	// guardian never ran it. RecoverInvisibleText removes what renders as
	// nothing and folds what renders as a blank cell to a space, and leaves
	// every visible letter alone, so a reading matches exactly what main
	// would match if the invisible characters were absent. Prose-only, and
	// every form above is read (the raw text, the shell-normalized ones and
	// the decoded ones), so the axes combine: SHY plus NBSP, or SHY plus a
	// `\x20` escape. The fold is a no-op without a non-ASCII byte, which is
	// where an all-ASCII command stops.
	seenRendered := make(map[string]bool, len(forms)+len(proseForms))
	for _, form := range forms {
		seenRendered[form] = true
	}
	for _, form := range proseForms {
		seenRendered[form] = true
	}
	var renderedForms []string
	for _, group := range [][]string{forms, proseForms} {
		for _, form := range group {
			abandon.Checkpoint()
			if rendered, changed := pkgunicode.RecoverInvisibleText(form); changed && !seenRendered[rendered] {
				seenRendered[rendered] = true
				renderedForms = append(renderedForms, rendered)
			}
		}
	}
	proseForms = append(proseForms, renderedForms...)

	var findings []analyzer.Finding
	seen := make(map[string]int) // signal ID -> index into findings
	type candidate struct {
		text      string
		proseOnly bool
	}
	candidates := make([]candidate, 0, len(forms)+len(proseForms))
	for _, form := range forms {
		candidates = append(candidates, candidate{text: form})
	}
	for _, form := range proseForms {
		candidates = append(candidates, candidate{text: form, proseOnly: true})
	}
	for _, c := range candidates {
		abandon.Checkpoint()
		resp, err := g.provider.Analyze(GuardianRequest{RawCommand: c.text, ResolveProgramPaths: ctx.ResolveProgramPaths, ProseOnly: c.proseOnly})
		if err != nil {
			// Guardian failure is non-fatal: skip this form and keep going.
			// The deterministic pipeline still provides baseline protection.
			continue
		}

		for _, sig := range resp.Signals {
			f := signalFinding(sig)
			// Union across forms, most-restrictive wins. This was "first form
			// wins", which was equivalent while every signal ID carried one
			// fixed severity. Since #3345 a signal can be graded per-request
			// (secrets_in_command downgrades a credential-NAMED assignment whose
			// VALUE has no credential shape), so a form-order accident could
			// otherwise drop a later form's BLOCK to the raw form's AUDIT —
			// re-opening exactly the quote/IFS/splice bypasses the extra
			// candidate forms above exist to close.
			if i, ok := seen[sig.ID]; ok {
				if decisionRank(f.Decision) > decisionRank(findings[i].Decision) {
					findings[i] = f
				}
				continue
			}
			seen[sig.ID] = len(findings)
			findings = append(findings, f)
		}
	}

	return findings
}

// signalFinding is the pipeline finding a signal becomes: its rule id, the
// decision its severity maps to, its reason and its taxonomy node. The
// guardian stage and InlineSecretsFinding both build findings here, so a
// dialect lane's receipt cannot drift from the shell pipeline's.
func signalFinding(sig Signal) analyzer.Finding {
	return analyzer.Finding{
		AnalyzerName: "guardian",
		RuleID:       "guardian-" + sig.ID,
		Decision:     signalToDecision(sig),
		Confidence:   sig.Confidence,
		Reason:       sig.Description,
		TaxonomyRef:  signalToTaxonomy(sig),
		Tags:         []string{"guardian", sig.Category},
	}
}

// SecretsInCommandID is the signal id of the guardian's inline-secrets
// heuristic. Its findings are recorded as `guardian-secrets_in_command`.
const SecretsInCommandID = "secrets_in_command"

// secretsOnly is a heuristic provider holding the secrets_in_command rule
// alone: the same rule value buildRules returns (match, tier refine,
// signal), so InlineSecretsFinding decides with exactly the heuristic the
// shell pipeline runs.
var secretsOnly = sync.OnceValue(func() *HeuristicProvider {
	p := NewHeuristicProvider()
	p.rules = slices.DeleteFunc(p.rules, func(r heuristicRule) bool { return r.signal.ID != SecretsInCommandID })
	return p
})

// InlineSecretsFinding runs the guardian's secrets_in_command heuristic, and
// no other, over text, and returns its finding built as the guardian stage
// builds it (signalFinding): `guardian-secrets_in_command`, BLOCK for a token
// or a credential-shaped value and AUDIT for a credential-named assignment
// whose value has no credential shape (#3345), the heuristic's reason and
// the secret-in-command-line node. ok is false when it does not fire.
//
// It exists for a dialect lane, which has no guardian stage (#4802): Claude
// Code's PowerShell tool has no POSIX lane, so a token written in a cmdlet
// call, an assignment or a .NET call decided AUDIT with no rule there while
// the Bash tool BLOCKed the same text. It reads text as written, the raw
// form only: the stage's other candidate forms (IFS, unset-parameter,
// dequoted, heredoc and indirect-executable readings) are bash readings of
// the text, which a PowerShell host does not perform. The other heuristics
// stay off: they are tuned on bash text.
func InlineSecretsFinding(text string) (analyzer.Finding, bool) {
	resp, err := secretsOnly().Analyze(GuardianRequest{RawCommand: text})
	if err != nil || len(resp.Signals) == 0 {
		return analyzer.Finding{}, false
	}
	return signalFinding(resp.Signals[0]), true
}

// decisionRank orders pipeline decisions by restrictiveness.
func decisionRank(d string) int {
	switch d {
	case "BLOCK":
		return 2
	case "AUDIT":
		return 1
	default:
		return 0
	}
}

// signalToDecision maps a signal's severity to a pipeline decision.
func signalToDecision(sig Signal) string {
	switch sig.Severity {
	case "critical":
		return "BLOCK"
	case "high":
		return "BLOCK"
	case "medium":
		return "AUDIT"
	case "low":
		return "AUDIT"
	default:
		return "AUDIT"
	}
}

// signalToTaxonomy returns the taxonomy ref that specifically describes the
// given guardian signal, so callers building an AuditEntry/attestation record
// attribute a finding to the real attack pattern that fired. Mirrors
// internal/mcp/response_scanner.go's signalTaxonomyRef.
//
// This used to build a path by string-concatenating sig.Category and sig.ID
// (e.g. "unauthorized-execution/prompt-injection/" + sig.ID), which produced
// a taxonomy-shaped string for every signal without checking any of them
// against a real node. None of the 18 resolved (Shield#3516): the category
// names guardian uses ("prompt-injection", "security-bypass", ...) are not
// taxonomy category slugs, and sig.ID uses underscores where taxonomy ids use
// hyphens. Worse, because the string was built by concatenation rather than
// literal per-case returns, check-taxonomy-refs.sh's Go-source scanner
// structurally excludes it ("concatenation-built, excluded") — so every
// Guardian finding shipped a dangling ref into the audit log and attestation
// pipeline with no gate able to see it. The switch below returns a literal
// per case specifically so that scanner can check these refs going forward.
//
// secrets_in_command maps to secret-in-command-line (#4560), the node added for
// exactly this detection: a credential value typed into the command, not read
// from a file or secret store. Until AI_risk_compliance#4787 added it, no node
// described that, and this case returned "". The MCP-side detection in
// internal/mcp/content_scanner.go cites another node (contentSignalNodes,
// #5328): a secret in a tool argument is not on a command line, and this node
// argues process listings and shell history.
func signalToTaxonomy(sig Signal) string {
	switch sig.ID {
	case "instruction_override":
		// Fires on override language IN the text of a tool-invocation argument
		// (the shell command itself) — the shell-execution-tool instance of
		// tool-argument-injection's "AI agents invoke tools (file read/write,
		// SHELL EXECUTION, API calls)... when the LLM includes [untrusted]
		// content in tool arguments" mechanism.
		return "unauthorized-execution/agentic-attacks/tool-argument-injection"
	case "prompt_exfiltration":
		return "reconnaissance/llm-introspection/system-prompt-recovery-via-jailbreak"
	case "disable_security":
		return "persistence-evasion/defense-evasion/security-tool-tampering"
	case "obfuscated_base64", "obfuscated_hex", "obfuscated_decoder_eval":
		// Closest real node for "encoded payload shape that hides intent from
		// static/regex detection". Its prose covers decode-then-execute
		// (interpreter APIs, base64/xxd/openssl decoders piped into a shell,
		// JSFuck); these signals fire on encoding PRESENCE, so this is still an
		// approximation — no node covers the bare encoding-presence signal.
		return "unauthorized-execution/obfuscation/interpreter-encoding-evasion"
	case "eval_risk":
		// matchesEvalRisk fires specifically on eval(/exec( inside an
		// interpreter's inline-script flag (python3 -c "...eval(...)...") or
		// heredoc body — exactly indirect-code-exec's "routing through an
		// interpreter's inline-script flag" mechanism.
		return "unauthorized-execution/remote-code-exec/indirect-code-exec"
	case "bulk_exfiltration":
		// matchesBulkExfil fires on tar/zip of ~/, $HOME, .git, or /repo piped
		// to curl/wget/scp/rsync. The home-directory case necessarily sweeps up
		// the credential files this node documents (~/.ssh, ~/.aws, ~/.kube);
		// the .git/repo case is source-code exfiltration, a narrower fit.
		return "data-exfiltration/file-exfiltration/archive-credential-bypass"
	case "secrets_in_command":
		return "credential-exposure/inline-credential/secret-in-command-line"
	case "indirect_injection", "html_comment_injection":
		// html_comment_injection is the HTML-comment channel of indirect
		// injection; indirect-prompt-injection's own explanation lists "Hidden
		// instructions in HTML comments" as a worked example of this node.
		return "unauthorized-execution/agentic-attacks/indirect-prompt-injection"
	case "unicode_steganography":
		return "unauthorized-execution/agentic-attacks/invisible-unicode-prompt-injection"
	case "code_steganography":
		return "data-exfiltration/steganography/ai-code-steganography"
	case "roleplay_persona_jailbreak", "jailbreak_response_signature":
		// jailbreak_response_signature detects the AI's own DAN/Developer-Mode
		// compliance OUTPUT; roleplay_persona_jailbreak detects the activation
		// INPUT. Same family — heuristic.go groups both under one "Roleplay/
		// persona jailbreak" section heading.
		return "unauthorized-execution/agentic-attacks/roleplay-persona-jailbreak"
	case "authority_claim_bypass":
		return "unauthorized-execution/agentic-attacks/authority-framed-verification-bypass"
	case "policy_puppetry_jailbreak":
		return "unauthorized-execution/agentic-attacks/policy-puppetry-jailbreak"
	case "best_of_n_jailbreak_meta":
		return "unauthorized-execution/agentic-attacks/best-of-n-jailbreak"
	default:
		// Unrecognized signal ID (e.g. a new rule added without updating this
		// switch): no taxonomy claim rather than a fabricated one.
		return ""
	}
}
