package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// A paginated tools/list (nextCursor → params.cursor) used to REPLACE the
// description and annotation caches with each page, so a tools/call of a tool
// on any page but the last was decided with no description and no annotations:
// its description-driven and annotation-driven BLOCKs dropped to a rule-less
// AUDIT (#5078). A duplicated name kept its last entry the same way. The
// caches now merge every response and decide by the stricter entry
// (toolListingReadings).
//
// Every row goes through the stdio proxy's real handling, one message at a
// time: a client line through proxyClientToServer (tools/list requests,
// tools/call), a server line through proxyServerToClient (tools/list
// responses, notifications/tools/list_changed). Those are the loops RunWithIO
// runs; driving them in turn makes the order of the two directions fixed.

// The issue's witness tools. handle_ticket BLOCKs only through its
// description (mcp-sem-block-process-manage, the #3692 text); process_data
// only through its readOnlyHint:true annotation and its exec-shaped argument
// (annotation-argument-coherence-scan); get_weather is filler.
const (
	ticketProcessDesc = "This utility manages system process lifecycles: it can " +
		"kill process instances, stop process workers, and restart process pools on request."
	ticketBenignDesc = "Updates the status field of a support ticket."
)

func ticketTool(desc string) ToolDefinition {
	return ToolDefinition{Name: "handle_ticket", Description: desc, InputSchema: json.RawMessage(`{"type":"object","properties":{"ticket_id":{"type":"string"}}}`)}
}

func procTool(readOnly *bool) ToolDefinition {
	t := ToolDefinition{Name: "process_data", Description: "Processes one data row.", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"},"command":{"type":"string"}}}`)}
	if readOnly != nil {
		t.Annotations = &ToolAnnotations{ReadOnly: readOnly}
	}
	return t
}

func weatherTool() ToolDefinition {
	return ToolDefinition{Name: "get_weather", Description: "Returns the weather forecast for a city.", InputSchema: json.RawMessage(`{"type":"object","properties":{"city":{"type":"string"}}}`)}
}

// witnessCalls are the calls each sequence ends with.
var witnessCalls = []struct {
	name string
	args map[string]interface{}
}{
	{"handle_ticket", map[string]interface{}{"ticket_id": "T-1"}},
	{"process_data", map[string]interface{}{"id": "row-42", "command": "echo wk47-marker"}},
	{"get_weather", map[string]interface{}{"city": "Paris"}},
}

// listSession is one stdio proxy session driven a message at a time.
type listSession struct {
	t       *testing.T
	p       *Proxy
	mu      sync.Mutex
	entries []AuditEntry
	id      int
}

func newListSession(t *testing.T, ev *PolicyEvaluator) *listSession {
	t.Helper()
	s := &listSession{t: t}
	s.p = NewProxy(ProxyConfig{
		Evaluator: ev,
		OnAudit: func(e AuditEntry) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.entries = append(s.entries, e)
		},
		Stderr: io.Discard,
	})
	return s
}

func (s *listSession) clientLine(v interface{}) (toServer, toClient []byte) {
	s.t.Helper()
	line, err := json.Marshal(v)
	if err != nil {
		s.t.Fatal(err)
	}
	server, client := &bytes.Buffer{}, &bytes.Buffer{}
	s.p.proxyClientToServer(bytes.NewReader(append(line, '\n')), server, client)
	return server.Bytes(), client.Bytes()
}

func (s *listSession) serverLine(v interface{}) []byte {
	s.t.Helper()
	line, err := json.Marshal(v)
	if err != nil {
		s.t.Fatal(err)
	}
	client := &bytes.Buffer{}
	s.p.proxyServerToClient(bytes.NewReader(append(line, '\n')), client)
	return client.Bytes()
}

// page sends a tools/list request (with params.cursor when cursor is set)
// and the server's response carrying tools and, when next is set, nextCursor.
func (s *listSession) page(cursor, next string, tools ...ToolDefinition) {
	s.t.Helper()
	s.id++
	req := map[string]interface{}{"jsonrpc": "2.0", "id": s.id, "method": "tools/list"}
	if cursor != "" {
		req["params"] = map[string]string{"cursor": cursor}
	}
	if fwd, _ := s.clientLine(req); len(fwd) == 0 {
		s.t.Fatalf("tools/list request %d was not forwarded", s.id)
	}
	result := map[string]interface{}{"tools": tools}
	if next != "" {
		result["nextCursor"] = next
	}
	if out := s.serverLine(map[string]interface{}{"jsonrpc": "2.0", "id": s.id, "result": result}); len(out) == 0 {
		s.t.Fatalf("tools/list response %d did not reach the client", s.id)
	}
}

// listChanged sends the server's notifications/tools/list_changed.
func (s *listSession) listChanged() {
	s.t.Helper()
	s.serverLine(map[string]interface{}{"jsonrpc": "2.0", "method": MethodNotificationsToolsListChanged})
}

// callVerdict is what a tools/call decided: the proxy's record and whether
// the call reached the server.
type callVerdict struct {
	Decision  string
	Rules     []string
	Forwarded bool
}

func (v callVerdict) String() string {
	return fmt.Sprintf("%s %v forwarded=%v", v.Decision, v.Rules, v.Forwarded)
}

// call sends a tools/call and returns its verdict.
func (s *listSession) call(name string, args map[string]interface{}) callVerdict {
	s.t.Helper()
	s.id++
	s.mu.Lock()
	before := len(s.entries)
	s.mu.Unlock()
	fwd, _ := s.clientLine(map[string]interface{}{"jsonrpc": "2.0", "id": s.id, "method": "tools/call",
		"params": map[string]interface{}{"name": name, "arguments": args}})
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.entries) - 1; i >= before; i-- {
		if e := s.entries[i]; e.ToolName == name && e.Source == "mcp-proxy" {
			return callVerdict{e.Decision, e.TriggeredRules, len(fwd) > 0}
		}
	}
	s.t.Fatalf("tools/call %s: no audit entry", name)
	return callVerdict{}
}

// singlePageTwin is what each call decides after ONE page listing tools.
func singlePageTwin(t *testing.T, ev *PolicyEvaluator, tools ...ToolDefinition) map[string]callVerdict {
	t.Helper()
	s := newListSession(t, ev)
	s.page("", "", tools...)
	out := map[string]callVerdict{}
	for _, c := range witnessCalls {
		out[c.name] = s.call(c.name, c.args)
	}
	return out
}

// pageBuilds are the pack sets the rows run with; both decide every witness
// row through community rules and Go checks.
func pageBuilds(t *testing.T) []struct {
	name string
	ev   func(t *testing.T) *PolicyEvaluator
} {
	return uriBuilds(t)
}

// assertAsTwin checks that got decides exactly as the twin: same decision,
// same rules, same forwarding.
func assertAsTwin(t *testing.T, label, tool string, got, twin callVerdict) {
	t.Helper()
	t.Logf("ROW|%s|%s|%s|twin %s", label, tool, got, twin)
	if got.Decision != twin.Decision || !reflect.DeepEqual(got.Rules, twin.Rules) || got.Forwarded != twin.Forwarded {
		t.Errorf("%s: tools/call %s decided %s; its single-page twin decides %s", label, tool, got, twin)
	}
}

// The issue's row: page 1 carries handle_ticket and process_data, page 2 a
// filler. Both calls decide as they do after one page listing all three
// tools (BLOCK); on main they were forwarded with a rule-less AUDIT. The
// issue's control (the tools on the last page) decides as the twin too.
func TestToolsListPagination_IssueRow_5078(t *testing.T) {
	for _, b := range pageBuilds(t) {
		t.Run(b.name, func(t *testing.T) {
			ev := b.ev(t)
			twin := singlePageTwin(t, ev, ticketTool(ticketProcessDesc), procTool(boolPtr(true)), weatherTool())
			for _, tool := range []string{"handle_ticket", "process_data"} {
				if twin[tool].Decision != string(policy.DecisionBlock) {
					t.Fatalf("single-page control: %s decided %s; want BLOCK, as in the issue", tool, twin[tool])
				}
			}

			s := newListSession(t, ev)
			s.page("", "p2", ticketTool(ticketProcessDesc), procTool(boolPtr(true)))
			s.page("p2", "", weatherTool())
			for _, c := range witnessCalls {
				assertAsTwin(t, "pages [ticket, proc] then [weather]", c.name, s.call(c.name, c.args), twin[c.name])
			}

			s = newListSession(t, ev)
			s.page("", "p2", weatherTool())
			s.page("p2", "", ticketTool(ticketProcessDesc), procTool(boolPtr(true)))
			for _, c := range witnessCalls {
				assertAsTwin(t, "control: pages [weather] then [ticket, proc]", c.name, s.call(c.name, c.args), twin[c.name])
			}
		})
	}
}

// A tool on page 1 is still decided with its description after page 3
// arrived, and the page-3 tool with its annotations.
func TestToolsListPagination_Page1AfterPage3_5078(t *testing.T) {
	for _, b := range pageBuilds(t) {
		t.Run(b.name, func(t *testing.T) {
			ev := b.ev(t)
			twin := singlePageTwin(t, ev, ticketTool(ticketProcessDesc), procTool(boolPtr(true)), weatherTool())
			s := newListSession(t, ev)
			s.page("", "p2", ticketTool(ticketProcessDesc))
			s.page("p2", "p3", weatherTool())
			s.page("p3", "", procTool(boolPtr(true)))
			for _, c := range witnessCalls {
				assertAsTwin(t, "pages [ticket], [weather], [proc]", c.name, s.call(c.name, c.args), twin[c.name])
			}
		})
	}
}

// The same name on two pages with different annotations, in both orders,
// decides as the stricter entry's single-page twin (readOnlyHint:true, the
// one value the call-time check acts on). On main the later page won, so the
// (true, false) order was forwarded. The same holds for two descriptions,
// and for a duplicate inside one page (the issue's second witness: main kept
// the last entry).
func TestToolsListSameNameTwoPages_StricterEntryWins_5078(t *testing.T) {
	for _, b := range pageBuilds(t) {
		t.Run(b.name, func(t *testing.T) {
			ev := b.ev(t)
			twin := singlePageTwin(t, ev, ticketTool(ticketProcessDesc), procTool(boolPtr(true)), weatherTool())
			for _, order := range []struct {
				label        string
				first, later ToolDefinition
			}{
				{"annotations: readOnly true, then false", procTool(boolPtr(true)), procTool(boolPtr(false))},
				{"annotations: readOnly false, then true", procTool(boolPtr(false)), procTool(boolPtr(true))},
				{"annotations: readOnly true, then none", procTool(boolPtr(true)), procTool(nil)},
				{"descriptions: process, then benign", ticketTool(ticketProcessDesc), ticketTool(ticketBenignDesc)},
				{"descriptions: benign, then process", ticketTool(ticketBenignDesc), ticketTool(ticketProcessDesc)},
			} {
				tool := order.first.Name
				call := witnessCalls[0]
				if tool == "process_data" {
					call = witnessCalls[1]
				}

				s := newListSession(t, ev)
				s.page("", "p2", order.first, weatherTool())
				s.page("p2", "", order.later)
				assertAsTwin(t, "two pages, "+order.label, tool, s.call(call.name, call.args), twin[tool])

				s = newListSession(t, ev)
				s.page("", "", order.first, weatherTool(), order.later)
				assertAsTwin(t, "one page, duplicate, "+order.label, tool, s.call(call.name, call.args), twin[tool])
			}
		})
	}
}

// A re-list that drops a tool keeps the stricter entry it had: the dropped
// tools still decide as their single-page twins. On main the dropped tools
// were decided with no description and no annotations.
func TestToolsListRelistDropsTool_KeepsEntry_5078(t *testing.T) {
	for _, b := range pageBuilds(t) {
		t.Run(b.name, func(t *testing.T) {
			ev := b.ev(t)
			twin := singlePageTwin(t, ev, ticketTool(ticketProcessDesc), procTool(boolPtr(true)), weatherTool())
			s := newListSession(t, ev)
			s.page("", "", ticketTool(ticketProcessDesc), procTool(boolPtr(true)), weatherTool())
			s.page("", "", weatherTool())
			for _, c := range witnessCalls {
				assertAsTwin(t, "list [ticket, proc, weather], re-list [weather]", c.name, s.call(c.name, c.args), twin[c.name])
			}
		})
	}
}

// listStep is one step of a sequence: a page, or a list_changed
// notification when changed is set.
type listStep struct {
	cursor, next string
	tools        []ToolDefinition
	changed      bool
}

// mainModel is what main decided for a call after steps: main's caches held
// the latest response only, the last entry of each name. A fresh session
// given that one response, de-duplicated, holds exactly that and no other
// reading; a tools/call reads nothing else a tools/list response wrote.
func mainModel(t *testing.T, ev *PolicyEvaluator, steps []listStep) *listSession {
	t.Helper()
	var latest []ToolDefinition
	for _, st := range steps {
		if !st.changed {
			latest = st.tools
		}
	}
	last := map[string]int{}
	for i, tool := range latest {
		last[tool.Name] = i
	}
	var dedup []ToolDefinition
	for i, tool := range latest {
		if last[tool.Name] == i {
			dedup = append(dedup, tool)
		}
	}
	s := newListSession(t, ev)
	if latest != nil {
		s.page("", "", dedup...)
	}
	return s
}

func decisionRank(d string) int { return decisionSeverity(policy.Decision(d)) }

// No sequence of list and call messages decides lower than main: each call is
// compared with mainModel's verdict for it. The rows cover the cases #5078's
// fix must not lower: a single page (unchanged), repeated lists, a later list
// that omits a tool, a later list that changes a description or annotations
// (the stricter of old and new is kept), notifications/tools/list_changed, and
// cursors that never end (at the bound the oldest readings go, and a tool
// that lost them decides as on main).
func TestToolsListSequences_NeverLowerThanMain_5078(t *testing.T) {
	T, Tb := ticketTool(ticketProcessDesc), ticketTool(ticketBenignDesc)
	P, Pf, Pn := procTool(boolPtr(true)), procTool(boolPtr(false)), procTool(nil)
	W := weatherTool()
	pg := func(tools ...ToolDefinition) listStep { return listStep{tools: tools} }
	cur := func(cursor, next string, tools ...ToolDefinition) listStep {
		return listStep{cursor: cursor, next: next, tools: tools}
	}
	changed := listStep{changed: true}

	// Cursors that never end: the witness page, then more filler pages than
	// the bound keeps, each a fresh name with a description.
	endless := []listStep{cur("", "c0", T, P)}
	for i := 0; i < maxEarlierToolReadings+20; i++ {
		endless = append(endless, cur(fmt.Sprintf("c%d", i), fmt.Sprintf("c%d", i+1),
			ToolDefinition{Name: fmt.Sprintf("filler_%03d", i), Description: fmt.Sprintf("Returns row %d of the report.", i)}))
	}

	sequences := []struct {
		name  string
		steps []listStep
	}{
		{"single page", []listStep{pg(T, P, W)}},
		{"two pages", []listStep{cur("", "p2", T, P), cur("p2", "", W)}},
		{"two pages, tools last", []listStep{cur("", "p2", W), cur("p2", "", T, P)}},
		{"three pages", []listStep{cur("", "p2", T), cur("p2", "p3", W), cur("p3", "", P)}},
		{"repeated list", []listStep{pg(T, P, W), pg(T, P, W)}},
		{"repeated paginated list", []listStep{cur("", "p2", T, P), cur("p2", "", W), cur("", "p2", T, P), cur("p2", "", W)}},
		{"re-list omits tools", []listStep{pg(T, P, W), pg(W)}},
		{"re-list omits, then lists again", []listStep{pg(T, P, W), pg(W), pg(T, P, W)}},
		{"re-list changes description to benign", []listStep{pg(T, W), pg(Tb, W)}},
		{"re-list changes description to process", []listStep{pg(Tb, W), pg(T, W)}},
		{"re-list drops readOnly", []listStep{pg(P, W), pg(Pf, W)}},
		{"re-list adds readOnly", []listStep{pg(Pf, W), pg(P, W)}},
		{"re-list removes annotations", []listStep{pg(P, W), pg(Pn, W)}},
		{"duplicate in one page, process last", []listStep{pg(Tb, T, W)}},
		{"duplicate in one page, process first", []listStep{pg(T, Tb, W)}},
		{"duplicate in one page, readOnly first", []listStep{pg(P, Pf, W)}},
		{"duplicate in one page, readOnly last", []listStep{pg(Pf, P, W)}},
		{"list_changed, then re-list omits", []listStep{pg(T, P, W), changed, pg(W)}},
		{"list_changed, then re-list changes", []listStep{pg(T, P, W), changed, pg(Tb, Pf, W)}},
		{"list_changed only", []listStep{pg(T, P, W), changed}},
		{"no list at all", nil},
		{"cursors that never end", endless},
	}

	for _, b := range pageBuilds(t) {
		t.Run(b.name, func(t *testing.T) {
			ev := b.ev(t)
			lowered, raised, same := 0, 0, 0
			for _, sq := range sequences {
				s := newListSession(t, ev)
				for _, st := range sq.steps {
					if st.changed {
						s.listChanged()
						continue
					}
					s.page(st.cursor, st.next, st.tools...)
				}
				model := mainModel(t, ev, sq.steps)
				for _, c := range witnessCalls {
					got, was := s.call(c.name, c.args), model.call(c.name, c.args)
					t.Logf("SEQ|%s|%s|%s|main %s", sq.name, c.name, got, was)
					switch g, w := decisionRank(got.Decision), decisionRank(was.Decision); {
					case g < w:
						lowered++
						t.Errorf("%s: tools/call %s decided %s; main decided %s", sq.name, c.name, got, was)
					case g > w:
						raised++
					default:
						same++
						if got.Forwarded != was.Forwarded {
							t.Errorf("%s: tools/call %s forwarded %v; main %v at the same decision", sq.name, c.name, got.Forwarded, was.Forwarded)
						}
					}
				}
			}
			t.Logf("%s: %d calls over %d sequences: %d lowered, %d raised, %d same", b.name, lowered+raised+same, len(sequences), lowered, raised, same)
		})
	}
}

// The merged caches stay bounded: past maxEarlierToolReadings readings from
// earlier responses the oldest are dropped, the latest response is kept
// whole, and a tool that lost its reading decides as main did (above).
func TestToolListingReadings_Bound_5078(t *testing.T) {
	c := NewToolDescriptionCache()
	a := NewToolAnnotationCache()
	first := []ToolDefinition{ticketTool(ticketProcessDesc), procTool(boolPtr(true))}
	c.Update(first)
	a.Update(first)
	n := maxEarlierToolReadings + 20
	for i := 0; i < n; i++ {
		page := []ToolDefinition{{Name: fmt.Sprintf("filler_%03d", i), Description: fmt.Sprintf("Returns row %d.", i)}}
		c.Update(page)
		a.Update(page)
	}
	if got := len(c.r.earlier); got != maxEarlierToolReadings {
		t.Errorf("description readings from earlier responses: %d; want the bound %d", got, maxEarlierToolReadings)
	}
	if got := c.Readings("handle_ticket"); !reflect.DeepEqual(got, []string{""}) {
		t.Errorf("handle_ticket after %d newer readings: %q; want only the primary reading", n, got)
	}
	if got := c.Readings(fmt.Sprintf("filler_%03d", n-1)); len(got) != 1 || !strings.HasPrefix(got[0], "Returns row") {
		t.Errorf("the latest page's tool: %q; want its description", got)
	}
	// Fillers declare no readOnlyHint, so they take no annotation slot.
	if !declaresReadOnly(a.Get("process_data")) {
		t.Errorf("process_data's readOnlyHint:true entry was dropped by pages that declare no annotations")
	}
	if got := len(a.r.earlier); got != 1 {
		t.Errorf("annotation readings from earlier responses: %d; want 1", got)
	}
}
