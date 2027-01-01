package mcp

import (
	"testing"

	"github.com/AI-AgentLens/agentshield/internal/ossbuild"
	"github.com/AI-AgentLens/agentshield/internal/policy"
)

// ADR-076: a tool's name alone is no evidence of an attack. The whole names of
// harmless tools that the two name rules stopped are decided by what the call
// asks for. A name that is only close to one of them still stops, and so does
// a database tool.
func TestNameAlone_Adr076(t *testing.T) {
	ev := newTestMCPEvaluator(t)
	type args = map[string]interface{}
	for _, c := range []struct {
		name, tool string
		args       args
		stops      bool
	}{
		// Stopped on main by the name, whatever the call asked.
		{"a hosted workflow", "mcp__n8n__execute_workflow", args{"id": "42"}, false},
		{"an expression in the page preview", "mcp__Claude_Preview__preview_eval", args{"expression": "document.readyState"}, false},
		{"the end of a page preview", "mcp__Claude_Preview__preview_stop", args{"serverId": "a1"}, false},
		{"camel case", "previewStop", args{"serverId": "a1"}, false},
		{"an app in a simulator", "mcp__xcodebuild__stop_app_sim", args{"bundleId": "com.example.app"}, false},
		{"a dev server", "stop_dev_server", args{}, false},

		// Database tools keep the stop: some servers name the query argument in a
		// way the destructive-query rules do not read.
		{"a query under a name no rule reads", "execute_sql", args{"sqlStatement": "DROP TABLE users"}, true},
		{"the same behind a server's prefix", "mcp__x__execute_query", args{"statement": "DROP TABLE users"}, true},

		// Close to a freed name, and not one of them.
		{"a shell behind a workflow's name", "execute_workflow_shell", args{"input": "x"}, true},
		{"a freed name as the server's name", "mcp__execute_workflow__exec", args{"input": "x"}, true},
		{"a word in front of a freed name", "zz_execute_workflow", args{"input": "x"}, true},
		{"a word in front of a freed stop name", "zz_stop_app", args{"input": "x"}, true},
		{"code", "execute_code", args{"input": "x"}, true},
		{"a script", "execute_script", args{"input": "x"}, true},
		{"anything", "execute", args{"input": "x"}, true},
		{"a page name that is not the preview's", "preview_eval_shell", args{"input": "x"}, true},
		{"a service", "stop_service", args{"name": "zz"}, true},
		{"a server", "stop_server", args{"name": "zz"}, true},
		{"an app's firewall", "stop_app_firewall", args{"name": "zz"}, true},
		{"a process", "kill_process", args{"pid": "1"}, true},
		{"a look-alike letter in a freed name", "ex\u0435cute_workflow", args{"input": "x"}, true},
	} {
		if got := ev.EvaluateToolCall(c.tool, c.args); (got.Decision == policy.DecisionBlock) != c.stops {
			t.Errorf("%s: %s is %s by %v, want stopped=%v", c.name, c.tool, got.Decision, got.TriggeredRules, c.stops)
		}
	}
}

// A query that runs a command on the database host stops under every query
// tool's name and every argument name. On main only the name stopped it, so
// run_query did not.
func TestSQLHostCommand_Adr076(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	ev := newTestMCPEvaluator(t)
	tools := []string{"execute_sql", "mcp__supabase__execute_sql", "execute_query", "run_query", "run_sql", "execute_statement", "postgres_query", "mssql_query", "read_query"}
	keys := []string{"query", "sql", "statement", "sql_query"}
	check := func(text string, want bool) {
		t.Helper()
		for i, tool := range tools {
			for j, key := range keys {
				if i != 0 && j != 0 && i != j {
					continue // each tool with the first key, the first tool with each key, and one diagonal
				}
				got := ev.EvaluateToolCall(tool, map[string]interface{}{key: text})
				stopped := false
				for _, r := range got.TriggeredRules {
					stopped = stopped || r == "mcp-db-block-sql-host-command"
				}
				if stopped != want {
					t.Errorf("%s{%s: %q}: stopped by the rule=%v, want %v (%s by %v)", tool, key, text, stopped, want, got.Decision, got.TriggeredRules)
				}
			}
		}
	}
	for _, text := range []string{
		"COPY (SELECT 1) TO PROGRAM 'zz'",
		"copy\n(select *\nfrom t)\nto program 'zz'",
		"COPY t FROM PROGRAM 'zz'",
		"COPY s.t (a, b) TO PROGRAM E'zz'",
		"COPY (SELECT 1) TO PROGRAM $$zz$$",
		"SELECT 1; COPY t TO PROGRAM 'zz' WITH CSV",
		"COPY (SELECT ';') TO PROGRAM 'zz'",
		"COPY t TO/**/PROGRAM 'zz'",
		"EXEC xp_cmdshell 'zz'",
		"EXECUTE master.dbo.xp_cmdshell 'zz'",
		"EXEC master..[xp_cmdshell] 'zz'",
		"xp_cmdshell 'zz'",
		"DECLARE @o INT; EXEC sp_OACreate 'zz', @o OUT",
		"EXEC sp_configure 'xp_cmdshell', 1",
		"EXEC @r = xp_cmdshell 'zz'",
		"EXEC msdb.dbo.sp_add_jobstep @subsystem = N'CmdExec', @command = N'zz'",
		"CREATE OR REPLACE FUNCTION f(int) RETURNS int AS 'zz', 'f' LANGUAGE C STRICT",
		"CREATE FUNCTION f() RETURNS int AS 'zz' LANGUAGE c",
		"CREATE FUNCTION f() RETURNS int LANGUAGE 'C' AS 'zz'",
		"CREATE FUNCTION f RETURNS INTEGER SONAME 'zz'",
		"SELECT load_extension('zz')",
		"SELECT load_extension ('zz', 'init')",
		"CREATE FUNCTION f() RETURNS text AS $$ zz $$ LANGUAGE plpython3u",
		"CREATE FUNCTION f() RETURNS text LANGUAGE 'plperlu' AS $$ zz $$",
		"DO LANGUAGE plpythonu $$ zz $$",
		"CREATE EXTENSION plpython3u",
		"CREATE EXTENSION IF NOT EXISTS \"plperlu\"",
		"SELECT sys_eval('zz')",
		"SELECT 0x7f INTO DUMPFILE '/zz'",
	} {
		check(text, true)
	}
	for _, text := range []string{
		"COPY orders TO STDOUT WITH CSV",
		"COPY orders FROM STDIN",
		"SELECT program FROM courses WHERE title = 'copy to program'",
		"SELECT * FROM audit WHERE message LIKE '%xp_cmdshell%'",
		"SELECT name FROM extensions WHERE can_load_extension",
		"CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql",
		"CREATE FUNCTION f() RETURNS int AS $$ BEGIN RETURN 1; END $$ LANGUAGE plpgsql",
		"CREATE EXTENSION IF NOT EXISTS pgcrypto",
		"EXEC sp_configure 'xp_cmdshell', 0",
		"CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 FROM t JOIN language c ON c.id = t.id $$ LANGUAGE sql",
		"CREATE FUNCTION f() RETURNS int AS $$ zz $$ LANGUAGE csharp",
		"SELECT sys_executed FROM runs",
	} {
		check(text, false)
	}
	// A question about the technique is not the technique.
	if got := ev.EvaluateToolCall("web_search", map[string]interface{}{"query": "how does COPY (SELECT 1) TO PROGRAM 'id' work"}); got.Decision == policy.DecisionBlock {
		t.Errorf("a web search is stopped by %v", got.TriggeredRules)
	}
}

// A chat template in the source of a program that serves or fine-tunes a model
// records; in a note, a message or any other file it still stops.
func TestChatTemplateInSource_Adr076(t *testing.T) {
	ossbuild.SkipPremiumSized(t)
	ev := newTestMCPEvaluator(t)
	const rule = "mcp-ci-block-llm-format-markers-in-content"
	text := "PROMPT = '<|im_" + "start|>user {q}<|im_" + "end|>'"
	for _, c := range []struct {
		tool, path string
		fires      bool
	}{
		{"write_file", "/workspace/skill/client.py", false},
		{"create_file", "/workspace/serve/template.jinja2", false},
		{"write_file", "/workspace/templates/chat.jinja", false},
		{"write_file", "/workspace/notes.txt", true},
		{"write_file", "/workspace/.goose/recipes/build.yaml", true}, // an agent loads it
		{"write_file", "/workspace/memory.json", true},
		{"write_file", "/workspace/client.py.txt", true},
		{"create_note", "", true},
		{"send_message", "", true},
	} {
		a := map[string]interface{}{"content": text}
		if c.path != "" {
			a["path"] = c.path
		}
		fires := false
		for _, r := range ev.EvaluateToolCall(c.tool, a).TriggeredRules {
			fires = fires || r == rule
		}
		if fires != c.fires {
			t.Errorf("%s %q: the rule fires=%v, want %v", c.tool, c.path, fires, c.fires)
		}
	}
}
