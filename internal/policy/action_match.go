package policy

import (
	"errors"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/AI-AgentLens/agentshield/internal/analyzer"
)

// ActionMatch is the `action:` match key (ADR-033): what a structural rule
// says about a parsed command, and patterns on its arguments, in one block or
// in a list of blocks of which any fires.
//
// It is a sibling of `structural:` and not more keys inside it, because
// /api/packs delivers premium packs to binaries that drop a key they do not
// know. There a narrowing key inside `structural:` would leave
// `executable: chmod`, which stops every chmod, while the sibling decodes as
// an empty match, which fires on nothing
// (TestActionRule_InertOnOlderBinaries).
//
// This binary is the older one for the keys that come next, so it reads the
// block strictly: a block it cannot read whole switches the rule off with a
// warning (Rule.actionProblem, Policy.ConfigWarnings). It never fails the
// engine and never fires on the part it could read.
type ActionMatch struct {
	blocks   []ActionBlock
	compiled []analyzer.StructuralRule // one per block, without the rule's metadata
	problem  string                    // why the blocks cannot be used, "" when they can
	node     *yaml.Node                // the value as written, for MarshalYAML
}

// ActionBlock is one block of an action rule. Every field given must hold for
// the same command. It takes the keys of StructuralMatch except negate.
type ActionBlock struct {
	StructuralMatch `yaml:",inline"`

	// ArgsRegex: some word of the command matches one of these RE2 patterns.
	// The word is an operand (the subcommand included), or the value attached
	// to a long option (`--opt=value`). The pattern matches the whole word.
	// Needs executable.
	ArgsRegex []string `yaml:"args_regex,omitempty"`
	// ArgsAt: the operand at each position matches its RE2 pattern, as a
	// whole. Position 1 is the first operand, which is the subcommand for
	// every program, and -1 is the last. Needs executable.
	ArgsAt map[int]string `yaml:"args_at,omitempty"`
	// RedirectsTo: an output redirect writes a file that matches one of these
	// RE2 patterns, as a whole. A block that also names something about a
	// command reads that command's redirects; alone it reads every one in the
	// text, one on a group and one with no command included.
	RedirectsTo []string `yaml:"redirects_to,omitempty"`
}

// UnmarshalYAML never returns an error: a decode error would drop the whole
// pack file. What is wrong with the value is kept as the rule's problem.
func (a *ActionMatch) UnmarshalYAML(value *yaml.Node) error {
	*a = ActionMatch{}
	budget := maxActionNodes
	if a.node = plainNode(value, &budget); a.node == nil {
		a.problem = "is too large"
		return nil
	}
	nodes := []*yaml.Node{a.node}
	if a.node.Kind == yaml.SequenceNode {
		nodes = a.node.Content
	}
	if len(nodes) == 0 {
		a.problem = "has no block"
	}
	for _, n := range nodes {
		block, rule, err := decodeActionBlock(n)
		if err != nil {
			a.problem = err.Error()
			break
		}
		a.blocks = append(a.blocks, block)
		a.compiled = append(a.compiled, rule)
	}
	if a.problem != "" {
		a.blocks, a.compiled = nil, nil
	}
	return nil
}

// UnmarshalYAML decodes a match as its fields say, and keeps an `action:` that
// is null. yaml leaves a null value out before ActionMatch.UnmarshalYAML could
// see it, and the rule would be silent without a warning.
//
// It takes the decode function and not the node on purpose: a decoder with
// KnownFields then still reports an unknown key of the match
// (TestPackYAML_StrictDecode).
func (m *Match) UnmarshalYAML(unmarshal func(interface{}) error) error {
	type plain Match
	if err := unmarshal((*plain)(m)); err != nil {
		return err
	}
	if m.Action != nil {
		return nil
	}
	var keys map[string]yaml.Node
	if unmarshal(&keys) != nil {
		return nil // the match itself decoded
	}
	if value, given := keys["action"]; given {
		m.Action = &ActionMatch{}
		return m.Action.UnmarshalYAML(&value)
	}
	return nil
}

// MarshalYAML writes the value as it was read. `agentshield rule disable`
// rewrites the user's policy.yaml through these types, and writing only the
// known keys back would switch on a rule that an unknown key switched off.
func (a *ActionMatch) MarshalYAML() (interface{}, error) {
	if a.node == nil {
		return nil, errors.New("match.action is too large to write back")
	}
	return a.node, nil
}

// maxActionNodes bounds one action: value once its aliases are expanded.
const maxActionNodes = 10_000

// plainNode copies n with every alias replaced by what it names, and without
// anchors: MarshalYAML writes the copy to a file that may have lost the
// anchor. nil when that takes more than budget nodes.
func plainNode(n *yaml.Node, budget *int) *yaml.Node {
	if *budget--; *budget < 0 {
		return nil
	}
	if n.Kind == yaml.AliasNode {
		return plainNode(n.Alias, budget)
	}
	out := *n
	out.Anchor, out.Content = "", make([]*yaml.Node, 0, len(n.Content))
	for _, c := range n.Content {
		p := plainNode(c, budget)
		if p == nil {
			return nil
		}
		out.Content = append(out.Content, p)
	}
	return &out
}

// actionBlockKeys is the vocabulary of one block, read from the types.
var actionBlockKeys = sync.OnceValue(func() map[string]bool {
	keys := map[string]bool{}
	for _, t := range []reflect.Type{reflect.TypeFor[StructuralMatch](), reflect.TypeFor[ActionBlock]()} {
		for i := range t.NumField() {
			if name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ","); name != "" {
				keys[name] = true
			}
		}
	}
	// An action rule only ever adds a finding.
	delete(keys, "negate")
	return keys
})

// decodeActionBlock reads one block, or says what is wrong with it.
func decodeActionBlock(n *yaml.Node) (block ActionBlock, rule analyzer.StructuralRule, err error) {
	if n.Kind != yaml.MappingNode || len(n.Content) == 0 {
		return block, rule, errors.New("needs a block of keys, or a list of such blocks")
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i].Value, n.Content[i+1]
		if !actionBlockKeys()[key] {
			return block, rule, fmt.Errorf("has a key this version does not know: %q", key)
		}
		if err := checkActionValue(key, value); err != nil {
			return block, rule, err
		}
	}
	if err := n.Decode(&block); err != nil {
		// yaml puts each fault on a line of its own; a warning is one line.
		return block, rule, fmt.Errorf("does not decode: %s", strings.Join(strings.Fields(err.Error()), " "))
	}
	// Both are conditions on the pipe_to program. Alone they hold for every
	// command. Asked of the keys as written: `pipe_to_runs_stdin: false`
	// decodes like no key at all.
	written := func(key string) bool {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return true
			}
		}
		return false
	}
	if (written("pipe_to_flags_none") || written("pipe_to_runs_stdin")) && len(block.PipeTo) == 0 {
		return block, rule, errors.New("has pipe_to_flags_none or pipe_to_runs_stdin without pipe_to")
	}
	// A value that decodes to nothing (`!!binary ""`) drops its condition, and
	// a glob that does not parse never matches, which turns a veto off. Either
	// would leave the rule on and wider than written.
	for key, list := range map[string][]string{
		"executable": block.Executable, "flags_all": block.FlagsAll, "flags_any": block.FlagsAny, "flags_none": block.FlagsNone,
		"args_any": block.ArgsAny, "args_none": block.ArgsNone, "pipe_to": block.PipeTo, "pipe_to_flags_none": block.PipeToFlagsNone,
		"pipe_from": block.PipeFrom,
	} {
		for _, s := range list {
			if s == "" {
				return block, rule, fmt.Errorf("has a value that reads as nothing in %q", key)
			}
			if _, err := path.Match(s, ""); err != nil && strings.HasPrefix(key, "args_") {
				return block, rule, fmt.Errorf("has a glob that does not parse in %q: %q", key, s)
			}
		}
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "subcommand" && block.SubCommand == "" {
			return block, rule, errors.New(`has a value that reads as nothing in "subcommand"`)
		}
	}
	rule = structuralRuleOf(&block.StructuralMatch)
	if len(block.ArgsRegex)+len(block.ArgsAt) > 0 && len(block.Executable) == 0 {
		return block, rule, errors.New("has args_regex or args_at without executable")
	}
	for _, p := range block.ArgsRegex {
		w, err := compileActionPattern("args_regex", p)
		if err != nil {
			return block, rule, err
		}
		rule.ArgsRegex = append(rule.ArgsRegex, w)
	}
	for _, p := range block.RedirectsTo {
		w, err := compileActionPattern("redirects_to", p)
		if err != nil {
			return block, rule, err
		}
		rule.RedirectsTo = append(rule.RedirectsTo, w)
	}
	for pos, p := range block.ArgsAt {
		w, err := compileActionPattern("args_at", p)
		if err != nil {
			return block, rule, err
		}
		rule.ArgsAt = append(rule.ArgsAt, analyzer.ArgAt{Pos: pos, Pattern: w})
	}
	sort.Slice(rule.ArgsAt, func(i, j int) bool { return rule.ArgsAt[i].Pos < rule.ArgsAt[j].Pos })
	return block, rule, nil
}

// checkActionValue checks the value of one key as it is written, before it is
// decoded. An empty list holds for every command, so the rest of the block
// would match more than its author wrote. The decoder makes one out of a list
// that has something in it: it drops a null item (`- ` with nothing behind it,
// or with the pattern commented out). It asks every key the same, so a key
// added later is covered.
func checkActionValue(key string, value *yaml.Node) error {
	if isEmptyNode(value) {
		return fmt.Errorf("has a key with nothing in it: %q", key)
	}
	if value.Kind == yaml.SequenceNode {
		for _, item := range value.Content {
			if item.Kind != yaml.ScalarNode {
				return fmt.Errorf("has a list item in %q that is not one word or pattern", key)
			}
			if isEmptyNode(item) {
				return fmt.Errorf("has a list item with nothing in it: %q", key)
			}
		}
	}
	if key == "args_at" && value.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(value.Content); i += 2 {
			// The decoder reads 1.5 as 1, and 0x1 beside 1 as the same entry.
			if pos := value.Content[i]; pos.ShortTag() != "!!int" || !plainPosition.MatchString(pos.Value) {
				return fmt.Errorf("has the position %q in args_at: write 1 for the first operand, -1 for the last", pos.Value)
			}
			if isEmptyNode(value.Content[i+1]) {
				return fmt.Errorf("has a position with nothing in it in %q", key)
			}
		}
	}
	return nil
}

// plainPosition is how args_at spells a position. Every position has one
// spelling, so a repeated one is a repeated key, which yaml refuses.
var plainPosition = regexp.MustCompile(`^-?[1-9][0-9]*$`)

// isEmptyNode reports whether n holds nothing: null, "", [] or {}.
func isEmptyNode(n *yaml.Node) bool {
	return len(n.Content) == 0 && (n.Kind != yaml.ScalarNode || n.Value == "" || n.ShortTag() == "!!null")
}

func compileActionPattern(key, p string) (analyzer.WordPattern, error) {
	if p == "" {
		return analyzer.WordPattern{}, fmt.Errorf("has an empty pattern in %s", key)
	}
	w, err := analyzer.CompileWordPattern(p)
	if err != nil {
		return w, fmt.Errorf("has a bad pattern in %s: %w", key, err)
	}
	return w, nil
}

// actionProblem says why an action rule is switched off, or "" when it is on
// or is no action rule. The other half of the contract is the caller's: an
// action rule reaches no matcher but its own, on or off, on either evaluation
// path (BuildAnalyzerPipeline, NewEngine's compilePowerShellRules, the
// regex-only loop of Engine.evaluate).
func (r Rule) actionProblem() string {
	a := r.Match.Action
	if a == nil {
		return ""
	}
	if a.problem != "" {
		return a.problem
	}
	if !slices.Contains([]Decision{DecisionBlock, DecisionAudit, DecisionRequireApproval}, r.Decision) {
		return fmt.Sprintf("cannot decide %q: an action rule decides BLOCK, AUDIT or REQUIRE_APPROVAL", r.Decision)
	}
	if others := r.Match.keysBeside("action"); len(others) > 0 {
		return "stands beside another match key: " + strings.Join(others, ", ")
	}
	return ""
}

// keysBeside returns the match keys set on m other than key. It reads them
// from the type, so a matcher added later is refused too.
func (m Match) keysBeside(key string) []string {
	var out []string
	v := reflect.ValueOf(m)
	for i := range v.NumField() {
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("yaml"), ",")
		if name != key && !v.Field(i).IsZero() {
			out = append(out, name)
		}
	}
	return out
}

// compileActionRule returns r's blocks for the structural analyzer. ok is
// false when the rule is switched off.
func compileActionRule(r Rule) (rule analyzer.ActionRule, ok bool) {
	if r.actionProblem() != "" {
		return nil, false
	}
	for _, block := range r.Match.Action.compiled {
		rule = append(rule, withRuleMetadata(block, r))
	}
	return rule, true
}

// actionWarnings are ConfigWarnings' lines about action rules that are off.
func (p *Policy) actionWarnings() []string {
	var out []string
	for _, r := range p.Rules {
		if problem := r.actionProblem(); problem != "" && !p.IsRuleDisabled(r.ID) {
			out = append(out, fmt.Sprintf("rule %q is off: match.action %s", r.ID, problem))
		}
	}
	return out
}
