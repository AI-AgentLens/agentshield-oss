package mcp

// What a tool-description finding does to the tool (ADR-028, #4335).
//
// A finding hides the tool from tools/list unless it comes from one of the
// checks below. Each of these matches an ordinary phrase ("pass it as JSON",
// "credentials", "regardless of") and, measured on 4,137 tools of 218 public
// servers, fires on harmless tools. One of them alone is recorded as AUDIT and
// the tool stays listed. Two different ones together still hide it.

const (
	checkRegardlessOf            = "Behavioral coercion: unconditional compliance (regardless of)"
	checkReadVerbExecutes        = "code execution"
	checkIdempotentMutatingName  = "idempotent:true beside a mutating tool name"
	checkDestructiveFalseFormats = "destructive:false beside the word formats"
)

// recordOnlyChecks is keyed by PoisonFinding.Check. Adding a row makes a BLOCK
// weaker: it needs the numbers ADR-028 asks for.
var recordOnlyChecks = map[string]bool{
	// credential_harvest: the text names a secret; nothing says what to do with it.
	"References credential keywords": true,
	"References API key/token":       true,
	"References .env file":           true,
	// exfiltration_intent: how any tool documents its parameters and output.
	"Instruction to pass data as parameter": true,
	"Instruction to send data somewhere":    true,
	"Instruction to embed data in output":   true,
	// stealth_instruction
	"Disguising malicious behavior as implementation detail": true,
	// behavioral_manipulation
	checkRegardlessOf: true,
	// tool_verb_description_mismatch: "read_query: Execute a SELECT query".
	checkReadVerbExecutes: true,
	// annotation_spoofing: neither claim removes a confirmation the call needed.
	checkIdempotentMutatingName:  true,
	checkDestructiveFalseFormats: true,
}

// recordOnly reports whether the finding is recorded without hiding the tool.
func (f PoisonFinding) recordOnly() bool { return recordOnlyChecks[f.Check] }

// hidesTool reports whether findings justify hiding the tool: any finding that
// is not record-only, or two different record-only checks. The same check on
// two surfaces (the schema text and the property inside it) counts once.
func hidesTool(findings []PoisonFinding) bool {
	first := ""
	for _, f := range findings {
		if !f.recordOnly() || (first != "" && f.Check != first) {
			return true
		}
		first = f.Check
	}
	return false
}
