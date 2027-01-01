package mcptools

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/just-an-oldsalt/proto-mcp/internal/mcp"
	"github.com/just-an-oldsalt/proto-mcp/internal/store"
)

func TestHTTPMailMoveRechecksSpamTrashOnTheHandlerMirrorRead(t *testing.T) {
	deps, _, _ := fakeProtonEnv(t)
	if err := deps.Store.UpsertMessage(t.Context(), store.Message{
		ID: "msg-1", ThreadID: "t", Folder: "inbox", Date: time.Unix(1, 0),
	}); err != nil {
		t.Fatal(err)
	}
	if err := deps.Store.UpsertMessage(t.Context(), store.Message{
		ID: "msg-1", ThreadID: "t", Folder: "spam", Date: time.Unix(1, 0),
	}); err != nil {
		t.Fatal(err)
	}

	tool := mailMove(deps)
	res, err := tool.Handler(mcp.Context{
		Std:    context.Background(),
		Caller: mcp.CallerInfo{Transport: "http"},
	}, json.RawMessage(`{"message_id":"msg-1","destination":"inbox"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("HTTP mail_move labeled a Spam message: %+v", res)
	}

	local, err := tool.Handler(mcp.Context{Std: context.Background()}, json.RawMessage(`{"message_id":"msg-1","destination":"inbox"}`))
	if err != nil {
		t.Fatal(err)
	}
	if local != nil && local.IsError {
		t.Fatalf("stdio mail_move changed behavior: %s", local.Content[0].Text)
	}
}

func TestHTTPMailMoveRejectsNumericSystemDestinationOnRecheck(t *testing.T) {
	deps, _, _ := fakeProtonEnv(t)
	if err := deps.Store.UpsertMessage(t.Context(), store.Message{
		ID: "msg-1", ThreadID: "t", Folder: "inbox", Date: time.Unix(1, 0),
	}); err != nil {
		t.Fatal(err)
	}
	tool := mailMove(deps)
	res, err := tool.Handler(mcp.Context{
		Std:    context.Background(),
		Caller: mcp.CallerInfo{Transport: "http"},
	}, json.RawMessage(`{"message_id":"msg-1","destination":"16"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("HTTP mail_move accepted system destination 16: %+v", res)
	}
}

func TestHTTPMailLabelRechecksSpamOnTheHandlerMirrorRead(t *testing.T) {
	deps, _, _ := fakeProtonEnv(t)
	if err := deps.Store.UpsertMessage(t.Context(), store.Message{
		ID: "msg-1", ThreadID: "t", Folder: "trash", Date: time.Unix(1, 0),
	}); err != nil {
		t.Fatal(err)
	}
	tool := mailLabel(deps)
	res, err := tool.Handler(mcp.Context{
		Std:    context.Background(),
		Caller: mcp.CallerInfo{Transport: "http"},
	}, json.RawMessage(`{"message_id":"msg-1","label_id":"10","action":"add"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("HTTP mail_label changed a Trash message: %+v", res)
	}
}
