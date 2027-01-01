package httpmcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/just-an-oldsalt/proto-mcp/internal/approval"
	"github.com/just-an-oldsalt/proto-mcp/internal/caller"
	"github.com/just-an-oldsalt/proto-mcp/internal/httpconfig"
	"github.com/just-an-oldsalt/proto-mcp/internal/mcp"
	"github.com/just-an-oldsalt/proto-mcp/internal/store"
)

func TestHTTPToolsListMatchesRemoteAllowlist(t *testing.T) {
	s, _, text, _ := testService(t)
	s.MCP.Register(mcp.Tool{
		Name:        "mail_move",
		Description: "move",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	s.MCP.Register(mcp.Tool{
		Name:        "mail_sync",
		Description: "sync",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	host := "127.0.0.1:4765"
	sid := sessionOf(t, s, text, host)
	rec := post(s, text, host, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	body := rec.Body.String()
	if !strings.Contains(body, `"mail_read"`) || !strings.Contains(body, `"mail_sync"`) {
		t.Fatalf("default list missing allowed tools: %s", body)
	}
	if strings.Contains(body, `"mail_move"`) {
		t.Fatalf("default list included mail_move: %s", body)
	}

	listed := toolNamesFromList(t, rec.Body.Bytes())
	for _, name := range listed {
		if !s.Allows(name) {
			t.Errorf("listed tool %s is not on the remote allowlist", name)
		}
	}
	for _, name := range httpconfig.DefaultRemoteTools {
		found := false
		for _, got := range listed {
			if got == name {
				found = true
				break
			}
		}
		if name == "mail_read" || name == "mail_sync" {
			if !found {
				t.Errorf("registered default tool %s missing from list", name)
			}
		}
	}

	call := post(s, text, host, sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mail_move","arguments":{}}}`)
	if !strings.Contains(call.Body.String(), "not available on the remote door") {
		t.Fatalf("unlisted call was not refused: %s", call.Body.String())
	}
	ok := post(s, text, host, sid, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mail_read","arguments":{}}}`)
	if strings.Contains(ok.Body.String(), `"isError":true`) {
		t.Fatalf("listed tool call failed: %s", ok.Body.String())
	}
}

func TestHTTPToolsListHonorsExplicitRemoteTools(t *testing.T) {
	s, _, text, _ := testService(t)
	s.cfg.RemoteTools = []string{"mail_read", "mail_move"}
	s.cfg.RemoteToolsSet = true
	s.MCP.UseFilingGuard(func(context.Context, string, json.RawMessage) error { return nil })
	s.MCP.UseFilingCap(func(context.Context, string) (uint64, error) { return 1, nil }, func(string) {})
	s.MCP.Register(mcp.Tool{
		Name:        "mail_move",
		Description: "move",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	host := "127.0.0.1:4765"
	sid := sessionOf(t, s, text, host)
	rec := post(s, text, host, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	listed := toolNamesFromList(t, rec.Body.Bytes())
	if len(listed) != 2 {
		t.Fatalf("listed %v, want mail_read and mail_move", listed)
	}
	for _, name := range listed {
		call := post(s, text, host, sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"`+name+`","arguments":{}}}`)
		if strings.Contains(call.Body.String(), "not available on the remote door") {
			t.Errorf("listed tool %s was refused on call: %s", name, call.Body.String())
		}
	}
}

func TestUnixToolsListStillReturnsEveryRegisteredTool(t *testing.T) {
	s, _, _, _ := testService(t)
	s.MCP.Register(mcp.Tool{
		Name:        "mail_move",
		Description: "move",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	ctx := caller.WithCaller(context.Background(), caller.Caller{
		Transport: caller.TransportUnix, PID: 42, UID: 501, Binary: "/synthetic/client",
	})
	conn := &mcp.Conn{}
	init := s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}`)})
	if init.Error != nil {
		t.Fatal(init.Error)
	}
	_ = s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", Method: "notifications/initialized"})
	resp := s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`2`), Method: "tools/list"})
	raw, _ := json.Marshal(resp.Result)
	if !strings.Contains(string(raw), `"mail_move"`) || !strings.Contains(string(raw), `"mail_read"`) {
		t.Fatalf("unix list = %s", raw)
	}
}

func TestHTTPMailMoveGuardRunsBeforeHandler(t *testing.T) {
	s, st, text, _ := testService(t)
	seedInbox(t, st, "msg-1", "inbox")
	s.cfg.RemoteTools = append(append([]string(nil), s.cfg.RemoteTools...), "mail_move")
	var ran int
	s.MCP.UseFilingGuard(func(ctx context.Context, tool string, args json.RawMessage) error {
		return FilingRefused(ctx, st, tool, args)
	})
	s.MCP.UseFilingCap(func(context.Context, string) (uint64, error) { return 1, nil }, func(string) {})
	s.MCP.Register(mcp.Tool{
		Name:        "mail_move",
		Description: "move",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			ran++
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	host := "127.0.0.1:4765"
	sid := sessionOf(t, s, text, host)
	rec := post(s, text, host, sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mail_move","arguments":{"message_id":"msg-1","destination":"Trash"}}}`)
	if ran != 0 || !strings.Contains(strings.ToLower(rec.Body.String()), "trash") {
		t.Fatalf("ran %d body %s", ran, rec.Body.String())
	}
}

func TestHTTPMailMoveSkipsPerCallTouchIDUntilDailyCap(t *testing.T) {
	s, st, text, _ := testService(t)
	seedInbox(t, st, "msg-1", "inbox")
	s.cfg.RemoteTools = append(append([]string(nil), s.cfg.RemoteTools...), "mail_move", "mail_label", "mail_mark_read")
	dir := filepath.Dir(s.Path)
	cap := NewFilingCap(filepath.Join(dir, "http-filing.json"), time.Now)
	s.MCP.UseFilingGuard(func(ctx context.Context, tool string, args json.RawMessage) error {
		return FilingRefused(ctx, st, tool, args)
	})
	cap.Prompt = func(context.Context, string, string) error { return nil }
	cap.Notify = func(string) error { return nil }
	s.MCP.UseFilingCap(cap.AuthorizeCall, func(tool string) { _ = cap.RecordSuccess(tool) })
	s.MCP.UseFilingRelease(cap.ReleaseCall)
	s.MCP.UseFilingCanon(CanonicalFilingArgs)

	helperOut := filepath.Join(t.TempDir(), "prompts")
	helper := filepath.Join(t.TempDir(), "fake-touchid")
	script := "#!/bin/sh\necho prompt >> '" + helperOut + "'\ncat >/dev/null\nexit 0\n"
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	broker, err := approval.New(helper, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.MCP.UseApproval(broker)

	var moves int
	s.MCP.Register(mcp.Tool{
		Name:        "mail_move",
		Description: "move",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			moves++
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	s.MCP.Register(mcp.Tool{
		Name:        "mail_mark_read",
		Description: "read",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})

	host := "127.0.0.1:4765"
	sid := sessionOf(t, s, text, host)
	rec := post(s, text, host, sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mail_move","arguments":{"message_id":"msg-1","destination":"archive"}}}`)
	if moves != 1 || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("move failed: moves=%d body=%s", moves, rec.Body.String())
	}
	if _, err := os.Stat(helperOut); err == nil {
		t.Fatal("remote mail_move raised a per-call Touch ID prompt")
	}
	post(s, text, host, sid, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mail_mark_read","arguments":{"message_id":"msg-1"}}}`)
	if cap.Count() != 1 {
		t.Fatalf("count = %d, want 1 after one move and one mark_read", cap.Count())
	}
}

func TestHTTPCRUDWindowSharesApprovalAcrossTools(t *testing.T) {
	s, st, text, _ := testService(t)
	seedLabel(t, st, "user-label-1", "Bills", 1)
	s.cfg.RemoteTools = append(append([]string(nil), s.cfg.RemoteTools...), "labels_create", "labels_update", "folders_create", "folders_update")
	now := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	window := NewCRUDWindow(func() time.Time { return now })
	s.MCP.UseFilingGuard(func(ctx context.Context, tool string, args json.RawMessage) error {
		return FilingRefused(ctx, st, tool, args)
	})
	s.MCP.UseCRUDWindow(window.Hit, window.Grant)

	var prompts int
	helper := filepath.Join(t.TempDir(), "fake-touchid")
	countFile := filepath.Join(t.TempDir(), "n")
	script := "#!/bin/sh\necho x >> '" + countFile + "'\ncat >/dev/null\nexit 0\n"
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	broker, err := approval.New(helper, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.MCP.UseApproval(broker)

	for _, name := range []string{"labels_create", "labels_update", "folders_create", "folders_update"} {
		tool := name
		s.MCP.Register(mcp.Tool{
			Name:        tool,
			Description: tool,
			InputSchema: []byte(`{"type":"object"}`),
			Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
				return mcp.StructuredResult(map[string]string{"ok": "yes"})
			},
		})
	}

	host := "127.0.0.1:4765"
	sid := sessionOf(t, s, text, host)
	post(s, text, host, sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"labels_create","arguments":{"name":"New"}}}`)
	post(s, text, host, sid, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"labels_update","arguments":{"id":"user-label-1","name":"Paid"}}}`)
	post(s, text, host, sid, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"folders_create","arguments":{"name":"Box"}}}`)
	data, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	prompts = strings.Count(string(data), "x")
	if prompts != 1 {
		t.Fatalf("Touch ID prompts = %d, want 1 for the shared 5-minute window", prompts)
	}

	now = now.Add(6 * time.Minute)
	post(s, text, host, sid, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"folders_update","arguments":{"id":"missing"}}}`)
	// missing id is refused by the guard before approval; use a real folder
	seedLabel(t, st, "user-folder-1", "Receipts", 3)
	post(s, text, host, sid, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"folders_update","arguments":{"id":"user-folder-1","name":"Files"}}}`)
	data, err = os.ReadFile(countFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "x") != 2 {
		t.Fatalf("after expiry prompts = %d, want 2", strings.Count(string(data), "x"))
	}
}

func TestHTTPFilingAuditAppendsMove(t *testing.T) {
	s, st, text, _ := testService(t)
	seedInbox(t, st, "msg-1", "inbox")
	s.cfg.RemoteTools = append(append([]string(nil), s.cfg.RemoteTools...), "mail_move")
	auditPath := filepath.Join(filepath.Dir(s.Path), "audit.log")
	s.MCP.UseFilingGuard(func(ctx context.Context, tool string, args json.RawMessage) error {
		return FilingRefused(ctx, st, tool, args)
	})
	s.MCP.UseFilingFrom(func(tool string, args json.RawMessage) string {
		return FilingSource(st, tool, args)
	})
	s.MCP.UseFilingAudit(func(tool string, args json.RawMessage, result *mcp.ToolResult) {
		_ = RecordFilingAudit(auditPath, st, tool, args, result)
	})
	s.MCP.UseFilingCap(func(context.Context, string) (uint64, error) { return 1, nil }, func(string) {})
	s.MCP.Register(mcp.Tool{
		Name:        "mail_move",
		Description: "move",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	host := "127.0.0.1:4765"
	sid := sessionOf(t, s, text, host)
	post(s, text, host, sid, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mail_move","arguments":{"message_id":"msg-1","destination":"archive"}}}`)
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"tool":"mail_move"`) || !strings.Contains(string(data), `"from":"inbox"`) || !strings.Contains(string(data), `"to":"archive"`) {
		t.Fatalf("audit.log = %s", data)
	}
}

func TestStdioMailMoveStillRequiresApproval(t *testing.T) {
	s, st, _, _ := testService(t)
	seedInbox(t, st, "msg-1", "inbox")
	helperOut := filepath.Join(t.TempDir(), "prompts")
	helper := filepath.Join(t.TempDir(), "fake-touchid")
	script := "#!/bin/sh\necho prompt >> '" + helperOut + "'\ncat >/dev/null\nexit 1\n"
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	broker, err := approval.New(helper, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.MCP.UseApproval(broker)
	var ran int
	s.MCP.Register(mcp.Tool{
		Name:        "mail_move",
		Description: "move",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			ran++
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	ctx := caller.WithCaller(context.Background(), caller.Caller{
		Transport: caller.TransportUnix, PID: 42, UID: 501, Binary: "/synthetic/client",
	})
	conn := &mcp.Conn{}
	init := s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}`)})
	if init.Error != nil {
		t.Fatal(init.Error)
	}
	_ = s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", Method: "notifications/initialized"})
	resp := s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`2`), Method: "tools/call", Params: json.RawMessage(`{"name":"mail_move","arguments":{"message_id":"msg-1","destination":"archive"}}`)})
	raw, _ := json.Marshal(resp.Result)
	if ran != 0 {
		t.Fatalf("stdio mail_move ran without approval: %s", raw)
	}
	if _, err := os.Stat(helperOut); err != nil {
		t.Fatal("stdio mail_move did not raise a Touch ID prompt")
	}
}

func TestEmptyStdioTransportMailMoveStillRequiresApproval(t *testing.T) {
	s, st, _, _ := testService(t)
	seedInbox(t, st, "msg-1", "inbox")
	helperOut := filepath.Join(t.TempDir(), "prompts")
	helper := filepath.Join(t.TempDir(), "fake-touchid")
	script := "#!/bin/sh\necho prompt >> '" + helperOut + "'\ncat >/dev/null\nexit 1\n"
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	broker, err := approval.New(helper, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.MCP.UseApproval(broker)
	var ran int
	s.MCP.Register(mcp.Tool{
		Name:        "mail_move",
		Description: "move",
		InputSchema: []byte(`{"type":"object"}`),
		Handler: func(mcp.Context, json.RawMessage) (*mcp.ToolResult, error) {
			ran++
			return mcp.StructuredResult(map[string]string{"ok": "yes"})
		},
	})
	ctx := caller.WithCaller(context.Background(), caller.Caller{
		Transport: "", PID: 42, UID: 501, Binary: "/synthetic/client",
	})
	conn := &mcp.Conn{}
	init := s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}`)})
	if init.Error != nil {
		t.Fatal(init.Error)
	}
	_ = s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", Method: "notifications/initialized"})
	resp := s.MCP.Dispatch(ctx, conn, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`2`), Method: "tools/call", Params: json.RawMessage(`{"name":"mail_move","arguments":{"message_id":"msg-1","destination":"archive"}}`)})
	raw, _ := json.Marshal(resp.Result)
	if ran != 0 {
		t.Fatalf("empty-transport mail_move ran without approval: %s", raw)
	}
	if _, err := os.Stat(helperOut); err != nil {
		t.Fatal("empty-transport mail_move did not raise a Touch ID prompt")
	}

	ran = 0
	_ = os.Remove(helperOut)
	conn = &mcp.Conn{}
	init = s.MCP.Dispatch(context.Background(), conn, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}`)})
	if init.Error != nil {
		t.Fatal(init.Error)
	}
	_ = s.MCP.Dispatch(context.Background(), conn, &mcp.Request{JSONRPC: "2.0", Method: "notifications/initialized"})
	resp = s.MCP.Dispatch(context.Background(), conn, &mcp.Request{JSONRPC: "2.0", ID: json.RawMessage(`2`), Method: "tools/call", Params: json.RawMessage(`{"name":"mail_move","arguments":{"message_id":"msg-1","destination":"archive"}}`)})
	raw, _ = json.Marshal(resp.Result)
	if ran != 0 {
		t.Fatalf("default stdio mail_move ran without approval: %s", raw)
	}
	if _, err := os.Stat(helperOut); err != nil {
		t.Fatal("default stdio mail_move did not raise a Touch ID prompt")
	}
}

func toolNamesFromList(t *testing.T, body []byte) []string {
	t.Helper()
	var resp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("list json: %v body %s", err, body)
	}
	var names []string
	for _, tool := range resp.Result.Tools {
		names = append(names, tool.Name)
	}
	return names
}

var _ = store.Message{}
