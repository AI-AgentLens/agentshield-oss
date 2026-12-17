package mcp

import (
	"reflect"
	"slices"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// The tool-name alias reading (#5360).
//
// A pack rule names the tool it is about (tool_name_any, tool_name,
// tool_name_regex), and the read rules name `read_file` and its old
// companions. The reference filesystem server (modelcontextprotocol/servers,
// src/filesystem) now reads with read_text_file, read_media_file and
// read_multiple_files, and keeps read_file as a deprecated alias of
// read_text_file. No rule names the three new tools, so the same read sent by
// that server's current tools met none of them: of the 1,046 inline TP rows
// that BLOCK as read_file with a `path`, 959 decided AUDIT as read_text_file,
// nearly all with no rule on the record.
//
// So a call to one of those tools is evaluated again as the tool the rules
// are written for. The construction is the argument-name alias reading's
// (#4937): the as-written evaluation is untouched, and an alias reading
// replaces it only when strictly more restrictive (stricterMCPResult), so an
// ALLOW rule, an exclusion or an exclude_when written for read_file acts only
// inside the alias reading and cannot lower the call's own verdict. At an
// equal decision the call's own record stands and gains the alias reading's
// rules, so the receipt carries the rule written for this read and its
// taxonomy node (toolAliasResult). The decision is the same either way.
//
// The table is closed. A new entry is a decision that two names are one
// tool, made from the server's own documentation, not a guess from the name.

// toolAlias is one entry: the name the pack rules are written for and, for a
// batch tool, the argument that holds its list of paths.
type toolAlias struct {
	name string
	// pathList is the argument whose items are the files a batch tool reads,
	// or "". A rule written on `path` already sees the items of `paths`
	// (resolveFieldValues' plural key, #3312), all of them at once, so an
	// exclusion that one item satisfies excuses the others:
	// [".env.example", ".env"] would pass a rule that carves the example file
	// out. Each item therefore also gets a reading of its own
	// (toolAliasReadings).
	pathList string
}

// toolAliases is keyed by normalizeSeparators' form of the tool name, so a
// hyphenated, upper-case or confusable spelling is the same entry, as it is
// for every tool-name comparison.
var toolAliases = map[string]toolAlias{
	"read_text_file":      {name: "read_file"},
	"read_media_file":     {name: "read_file"},
	"read_multiple_files": {name: "read_file", pathList: "paths"},
}

// maxToolAliasPathReadings bounds how many items of a batch tool's path list
// get a reading of their own. Each reading is a full evaluation of the rule
// set (and of its value and argument-name readings). Past the bound the
// remaining items are presented together, as one list under `path`, in one
// more reading: each pattern predicate still sees each of them, and an
// exclusion in that last reading can be satisfied by any one of them (the
// residual, as for the argument-name alias reading's overflow).
const maxToolAliasPathReadings = 8

// toolAliasReadings returns the name the pack rules are written for and the
// argument maps to evaluate under it, or "" and nil when toolName has no
// alias. The first reading is always the call's own arguments. A batch tool
// adds one reading per distinct item of its path list: a copy of the
// arguments with the item under `path` and the list itself left out, so the
// item is judged alone. A call whose list is missing, empty or not a list
// has the first reading only.
//
// The input is never mutated: the proxy forwards the caller's arguments
// verbatim. Only the top-level map is copied; the values are shared, and no
// part of the evaluation writes to an argument value.
func toolAliasReadings(toolName string, arguments map[string]interface{}) (string, []map[string]interface{}) {
	alias, ok := toolAliases[normalizeSeparators(toolName)]
	if !ok {
		return "", nil
	}
	readings := []map[string]interface{}{arguments}
	if alias.pathList == "" {
		return alias.name, readings
	}
	value, _ := resolveField(arguments, alias.pathList)
	list, _ := value.([]interface{})
	var items []interface{}
	for _, item := range list {
		dup := false
		for _, seen := range items {
			if reflect.DeepEqual(item, seen) {
				dup = true
				break
			}
		}
		if !dup {
			items = append(items, item)
		}
	}
	listName := normalizeFieldName(alias.pathList)
	withPath := func(path interface{}) map[string]interface{} {
		out := make(map[string]interface{}, len(arguments)+1)
		for k, v := range arguments {
			if normalizeFieldName(k) != listName {
				out[k] = v
			}
		}
		out["path"] = path
		return out
	}
	for i, item := range items {
		if i == maxToolAliasPathReadings {
			readings = append(readings, withPath(items[i:]))
			break
		}
		readings = append(readings, withPath(item))
	}
	return alias.name, readings
}

// toolAliasResult joins the evaluation so far with one alias reading.
//
// At different decisions it is stricterMCPResult: the stricter one, whole.
//
// At an equal decision the record so far stands and gains the alias reading's
// rules it lacks, each with its reason, and their taxonomy nodes. The other
// readings keep the as-written record alone on a tie, because there the two
// evaluations ran the same rules on two spellings of one value. Here they
// run different rules: the call's own name meets only the rules that name no
// tool (the broad credential-path rule, the render-evasion rule), and the
// alias name meets the rule written for this read. Without the join a
// read_text_file of an SSH key would be BLOCK with the broad rule alone on
// the receipt, where read_file names the specific rule and its node; and an
// AUDIT rule written for read_file would not be recorded at all. At a BLOCK
// the alias reading's deciders count for enforce_rules too (tiedBlock, #5302).
func toolAliasResult(soFar, aliased MCPEvalResult) MCPEvalResult {
	if aliased.Decision != soFar.Decision {
		return stricterMCPResult(soFar, aliased)
	}
	out := tiedBlock(soFar, aliased)
	var rules, reasons []string
	for i := 0; i < min(len(aliased.TriggeredRules), len(aliased.Reasons)); i++ {
		id := aliased.TriggeredRules[i]
		if slices.Contains(out.TriggeredRules, id) || slices.Contains(rules, id) {
			continue
		}
		rules = append(rules, id)
		reasons = append(reasons, aliased.Reasons[i])
	}
	if len(rules) == 0 {
		return out
	}
	// Clone before appending: a result's slices may be shared with the
	// reading it came from.
	out.TriggeredRules = append(slices.Clone(out.TriggeredRules), rules...)
	out.Reasons = append(slices.Clone(out.Reasons), reasons...)
	out.TaxonomyRefs = analyzer.NormalizeTaxonomyRefs(append(slices.Clone(out.TaxonomyRefs), aliased.TaxonomyRefs...))
	return out
}
