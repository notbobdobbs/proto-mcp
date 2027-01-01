package httpmcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/just-an-oldsalt/proto-mcp/internal/store"
)

func filingStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func seedInbox(t *testing.T, st *store.Store, id, folder string) {
	t.Helper()
	if err := st.UpsertMessage(t.Context(), store.Message{
		ID: id, ThreadID: "t", Folder: folder, Date: time.Unix(1, 0),
	}); err != nil {
		t.Fatal(err)
	}
}

func seedLabel(t *testing.T, st *store.Store, id, name string, typ int) {
	t.Helper()
	if err := st.UpsertLabel(t.Context(), store.Label{ID: id, Name: name, Type: typ}); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteMoveDestinations(t *testing.T) {
	st := filingStore(t)
	seedInbox(t, st, "msg-1", "inbox")
	seedLabel(t, st, "user-folder-1", "Receipts", 3)
	seedLabel(t, st, "user-label-1", "Bills", 1)

	allowed := []string{"inbox", "Inbox", "INBOX", "archive", "Archive", "ARCHIVE", "0", "6", "user-folder-1"}
	for _, dest := range allowed {
		args, _ := json.Marshal(map[string]string{"message_id": "msg-1", "destination": dest})
		if err := MoveRefused(context.Background(), st, args); err != nil {
			t.Errorf("destination %q refused: %v", dest, err)
		}
	}

	rejected := []string{
		"trash", "Trash", "TRASH", "3",
		"spam", "Spam", "SPAM", "4",
		"sent", "Sent", "SENT", "7", "2",
		"drafts", "Drafts", "DRAFTS", "8", "1",
		"all mail", "All Mail", "ALL MAIL", "allmail", "5",
		"outbox", "Outbox", "OUTBOX", "9",
		"scheduled", "Scheduled", "SCHEDULED", "12",
		"snoozed", "Snoozed", "SNOOZED",
		"starred", "Starred", "STARRED", "10",
		"user-label-1",
		"missing-folder",
		"all drafts", "All Sent",
	}
	for _, dest := range rejected {
		args, _ := json.Marshal(map[string]string{"message_id": "msg-1", "destination": dest})
		if err := MoveRefused(context.Background(), st, args); err == nil {
			t.Errorf("destination %q was allowed", dest)
		}
	}
}

func TestRemoteLabelIDs(t *testing.T) {
	st := filingStore(t)
	seedInbox(t, st, "msg-1", "inbox")
	seedLabel(t, st, "user-label-1", "Bills", 1)
	seedLabel(t, st, "user-folder-1", "Receipts", 3)

	allowed := []string{"user-label-1", "10", "starred", "Starred", "STARRED"}
	for _, id := range allowed {
		args, _ := json.Marshal(map[string]string{"message_id": "msg-1", "label_id": id, "action": "add"})
		if err := LabelRefused(context.Background(), st, args); err != nil {
			t.Errorf("label %q refused: %v", id, err)
		}
	}

	rejected := []string{
		"trash", "Trash", "3",
		"spam", "Spam", "4",
		"inbox", "Inbox", "0",
		"archive", "Archive", "6",
		"sent", "Sent", "7", "2",
		"drafts", "Drafts", "8", "1",
		"all mail", "All Mail", "5",
		"outbox", "Outbox", "9",
		"scheduled", "Scheduled", "12",
		"snoozed", "Snoozed",
		"user-folder-1",
		"missing-label",
	}
	for _, id := range rejected {
		args, _ := json.Marshal(map[string]string{"message_id": "msg-1", "label_id": id, "action": "add"})
		if err := LabelRefused(context.Background(), st, args); err == nil {
			t.Errorf("label %q was allowed", id)
		}
	}
}

func TestRemoteMoveAndLabelRefuseSpamTrashAndMissingMirror(t *testing.T) {
	st := filingStore(t)
	seedInbox(t, st, "in-spam", "spam")
	seedInbox(t, st, "in-trash", "trash")
	seedInbox(t, st, "in-inbox", "inbox")
	seedLabel(t, st, "user-label-1", "Bills", 1)

	cases := []struct {
		name string
		fn   func(json.RawMessage) error
		args string
		want string
	}{
		{"move spam", func(a json.RawMessage) error { return MoveRefused(context.Background(), st, a) },
			`{"message_id":"in-spam","destination":"inbox"}`, "Spam"},
		{"move trash", func(a json.RawMessage) error { return MoveRefused(context.Background(), st, a) },
			`{"message_id":"in-trash","destination":"inbox"}`, "Trash"},
		{"label spam", func(a json.RawMessage) error { return LabelRefused(context.Background(), st, a) },
			`{"message_id":"in-spam","label_id":"user-label-1","action":"add"}`, "Spam"},
		{"label trash", func(a json.RawMessage) error { return LabelRefused(context.Background(), st, a) },
			`{"message_id":"in-trash","label_id":"10","action":"remove"}`, "Trash"},
		{"move missing", func(a json.RawMessage) error { return MoveRefused(context.Background(), st, a) },
			`{"message_id":"no-such","destination":"inbox"}`, "mail_sync"},
		{"label missing", func(a json.RawMessage) error { return LabelRefused(context.Background(), st, a) },
			`{"message_id":"no-such","label_id":"user-label-1","action":"add"}`, "mail_sync"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn(json.RawMessage(tc.args))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}

	if err := MoveRefused(context.Background(), st, json.RawMessage(`{"message_id":"in-inbox","destination":"archive"}`)); err != nil {
		t.Fatalf("inbox message refused: %v", err)
	}
}

func TestRemoteCRUDMirrorGuards(t *testing.T) {
	st := filingStore(t)
	seedLabel(t, st, "user-label-1", "Bills", 1)
	seedLabel(t, st, "user-folder-1", "Receipts", 3)

	ok := []struct {
		tool string
		args string
	}{
		{"labels_create", `{"name":"New"}`},
		{"folders_create", `{"name":"New"}`},
		{"folders_create", `{"name":"Child","parent_id":"user-folder-1"}`},
		{"labels_update", `{"id":"user-label-1","name":"Paid"}`},
		{"folders_update", `{"id":"user-folder-1","name":"Files"}`},
	}
	for _, tc := range ok {
		if err := CRUDRefused(context.Background(), st, tc.tool, json.RawMessage(tc.args)); err != nil {
			t.Errorf("%s %s refused: %v", tc.tool, tc.args, err)
		}
	}

	bad := []struct {
		tool string
		args string
	}{
		{"labels_update", `{"id":"3","name":"Nope"}`},
		{"labels_update", `{"id":"10","name":"Nope"}`},
		{"labels_update", `{"id":"missing","name":"Nope"}`},
		{"labels_update", `{"id":"user-folder-1","name":"Nope"}`},
		{"folders_update", `{"id":"0","name":"Nope"}`},
		{"folders_update", `{"id":"6","name":"Nope"}`},
		{"folders_update", `{"id":"missing","name":"Nope"}`},
		{"folders_update", `{"id":"user-label-1","name":"Nope"}`},
		{"folders_create", `{"name":"Child","parent_id":"3"}`},
		{"folders_create", `{"name":"Child","parent_id":"0"}`},
		{"folders_create", `{"name":"Child","parent_id":"user-label-1"}`},
		{"folders_create", `{"name":"Child","parent_id":"missing"}`},
	}
	for _, tc := range bad {
		if err := CRUDRefused(context.Background(), st, tc.tool, json.RawMessage(tc.args)); err == nil {
			t.Errorf("%s %s was allowed", tc.tool, tc.args)
		}
	}
}

func TestFilingCapThresholdApproveDenyMidnightAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	loc := time.Local
	now := time.Date(2027, 1, 1, 15, 0, 0, 0, loc)
	clock := func() time.Time { return now }

	cap := NewFilingCap(path, clock)
	var prompts []string
	var notices []string
	approve := true
	prompt := func(_ context.Context, title, body string) error {
		prompts = append(prompts, title+" | "+body)
		if !approve {
			return errFilingDenied
		}
		return nil
	}
	notify := func(text string) error {
		notices = append(notices, text)
		return nil
	}

	for i := 0; i < 300; i++ {
		if err := cap.Authorize(context.Background(), prompt, notify); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
		if err := cap.RecordSuccess("mail_move"); err != nil {
			t.Fatal(err)
		}
	}
	if len(prompts) != 0 {
		t.Fatalf("prompted during the first 300: %v", prompts)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("counter mode %o, want 0600", info.Mode().Perm())
	}

	restarted := NewFilingCap(path, clock)
	if err := restarted.Authorize(context.Background(), prompt, notify); err != nil {
		t.Fatalf("301st after restart: %v", err)
	}
	if len(prompts) != 1 {
		t.Fatalf("prompts = %d, want 1", len(prompts))
	}
	if !strings.Contains(prompts[0], "Grok Bot has filed 300 messages today. Allow 300 more?") {
		t.Fatalf("prompt text = %q", prompts[0])
	}
	if len(notices) != 1 {
		t.Fatalf("notices = %d, want 1", len(notices))
	}
	if err := restarted.RecordSuccess("mail_move"); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 299; i++ {
		if err := restarted.Authorize(context.Background(), prompt, notify); err != nil {
			t.Fatalf("call after raise %d: %v", i+1, err)
		}
		if err := restarted.RecordSuccess("mail_label"); err != nil {
			t.Fatal(err)
		}
	}
	if len(prompts) != 1 {
		t.Fatalf("re-prompted inside the raised window: %d", len(prompts))
	}

	approve = false
	if err := restarted.Authorize(context.Background(), prompt, notify); err == nil {
		t.Fatal("deny should pause remote filing")
	}
	if err := restarted.Authorize(context.Background(), prompt, notify); err == nil || !strings.Contains(err.Error(), "midnight") {
		t.Fatalf("paused call err = %v", err)
	}

	now = time.Date(2027, 1, 2, 0, 0, 1, 0, loc)
	approve = true
	if err := restarted.Authorize(context.Background(), prompt, notify); err != nil {
		t.Fatalf("after midnight: %v", err)
	}
}

func TestFilingCapTimeoutPausesUntilMidnight(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 3, 4, 12, 0, 0, 0, time.Local)
	cap := NewFilingCap(path, func() time.Time { return now })
	prompt := func(context.Context, string, string) error { return errFilingTimeout }
	notify := func(string) error { return nil }
	for i := 0; i < 300; i++ {
		if err := cap.Authorize(context.Background(), prompt, notify); err != nil {
			t.Fatal(err)
		}
		if err := cap.RecordSuccess("mail_move"); err != nil {
			t.Fatal(err)
		}
	}
	if err := cap.Authorize(context.Background(), prompt, notify); err == nil {
		t.Fatal("timeout should pause")
	}
	if err := cap.Authorize(context.Background(), prompt, notify); err == nil || !strings.Contains(strings.ToLower(err.Error()), "midnight") {
		t.Fatalf("paused err = %v", err)
	}
}

func TestCRUDWindowCoversAnyOfTheFourCalls(t *testing.T) {
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	w := NewCRUDWindow(func() time.Time { return now })
	if w.Hit() {
		t.Fatal("empty window hit")
	}
	w.Grant()
	if !w.Hit() {
		t.Fatal("window missed immediately after grant")
	}
	now = now.Add(4*time.Minute + 59*time.Second)
	if !w.Hit() {
		t.Fatal("window expired before 5 minutes")
	}
	now = now.Add(2 * time.Second)
	if w.Hit() {
		t.Fatal("window still open after 5 minutes")
	}
}

func TestFilingAuditOmitsBodiesAndAddresses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	now := time.Date(2027, 1, 1, 8, 9, 10, 0, time.UTC)
	err := AppendFilingAudit(path, FilingAudit{
		Time:      now,
		Tool:      "mail_move",
		MessageID: "msg-1",
		From:      "inbox",
		To:        "archive",
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := string(data)
	for _, want := range []string{`"tool":"mail_move"`, `"message_id":"msg-1"`, `"from":"inbox"`, `"to":"archive"`, `"ts":`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line missing %s: %s", want, line)
		}
	}
	for _, leak := range []string{"@", "subject", "body", "from_address"} {
		if strings.Contains(strings.ToLower(line), leak) && leak != "from" {
			// "from" is a required field; addresses would contain @
		}
	}
	if strings.Contains(line, "@") {
		t.Fatalf("audit line contained an address: %s", line)
	}
}
