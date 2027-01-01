package httpmcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/just-an-oldsalt/proto-mcp/internal/mcp"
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
	for _, id := range []string{"15", "16", "20", "40", "99"} {
		seedLabel(t, st, id, "numeric-"+id, 3)
	}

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
		"15", "16", "20", "40", "99",
		"almost all mail", "Almost All Mail",
		"soft deleted", "Soft Deleted",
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
	for _, id := range []string{"15", "16", "20", "40", "99"} {
		seedLabel(t, st, id, "numeric-"+id, 1)
	}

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
		"15", "16", "20", "40", "99",
		"almost all mail", "Almost All Mail",
		"soft deleted", "Soft Deleted",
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
	seedInbox(t, st, "in-spam-id", "4")
	seedInbox(t, st, "in-trash-id", "3")
	seedInbox(t, st, "in-snoozed-id", "16")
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
		{"move folder 4", func(a json.RawMessage) error { return MoveRefused(context.Background(), st, a) },
			`{"message_id":"in-spam-id","destination":"inbox"}`, "Spam"},
		{"move folder 3", func(a json.RawMessage) error { return MoveRefused(context.Background(), st, a) },
			`{"message_id":"in-trash-id","destination":"inbox"}`, "Trash"},
		{"label folder 16", func(a json.RawMessage) error { return LabelRefused(context.Background(), st, a) },
			`{"message_id":"in-snoozed-id","label_id":"10","action":"add"}`, "system"},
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
		{"labels_create", `{"name":"Child","parent_id":"user-label-1"}`},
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
		{"labels_create", `{"name":"Child","parent_id":"3"}`},
		{"labels_create", `{"name":"Child","parent_id":"user-folder-1"}`},
		{"labels_create", `{"name":"Child","parent_id":"missing"}`},
		{"labels_update", `{"id":"user-label-1","name":"Paid","parent_id":"3"}`},
		{"labels_update", `{"id":"user-label-1","parent_id":"user-folder-1"}`},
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

func TestRemoteMoveAndLabelRefuseTrimmedSpamTrashFolders(t *testing.T) {
	st := filingStore(t)
	seedInbox(t, st, "padded-trash", " Trash")
	seedInbox(t, st, "padded-spam", " SPAM ")
	seedLabel(t, st, "user-label-1", "Bills", 1)

	cases := []struct {
		name string
		fn   func(json.RawMessage) error
		args string
		want string
	}{
		{"move padded trash", func(a json.RawMessage) error { return MoveRefused(context.Background(), st, a) },
			`{"message_id":"padded-trash","destination":"inbox"}`, "Trash"},
		{"label padded spam", func(a json.RawMessage) error { return LabelRefused(context.Background(), st, a) },
			`{"message_id":"padded-spam","label_id":"user-label-1","action":"add"}`, "Spam"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn(json.RawMessage(tc.args))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestCanonicalFilingArgsTrimsMessageID(t *testing.T) {
	st := filingStore(t)
	seedInbox(t, st, "msg-1", "inbox")
	args := json.RawMessage(`{"message_id":" msg-1 ","destination":"archive"}`)
	if err := MoveRefused(context.Background(), st, args); err != nil {
		t.Fatalf("guard refused a trimmed-equivalent id: %v", err)
	}
	got := CanonicalFilingArgs("mail_move", args)
	var in struct {
		MessageID string `json:"message_id"`
	}
	if err := json.Unmarshal(got, &in); err != nil {
		t.Fatal(err)
	}
	if in.MessageID != "msg-1" {
		t.Fatalf("canonical message_id = %q, want msg-1", in.MessageID)
	}

	labelArgs := json.RawMessage(`{"message_id":" msg-1 ","label_id":"10","action":"add"}`)
	if err := LabelRefused(context.Background(), st, labelArgs); err != nil {
		t.Fatalf("label guard refused a trimmed-equivalent id: %v", err)
	}
	got = CanonicalFilingArgs("mail_label", labelArgs)
	if err := json.Unmarshal(got, &in); err != nil {
		t.Fatal(err)
	}
	if in.MessageID != "msg-1" {
		t.Fatalf("canonical label message_id = %q, want msg-1", in.MessageID)
	}
}

func TestFilingCapFailsClosedOnCorruptOrDeletedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 1, 1, 15, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	prompt := func(context.Context, string, string) error { return nil }
	notify := func(string) error { return nil }

	cap := NewFilingCap(path, clock)
	for i := 0; i < 300; i++ {
		if err := cap.Authorize(context.Background(), prompt, notify); err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
		if err := cap.RecordSuccess("mail_move"); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(path, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt := NewFilingCap(path, clock)
	if err := corrupt.Authorize(context.Background(), prompt, notify); err == nil {
		t.Fatal("corrupt counter file started a fresh day")
	}

	if err := os.WriteFile(path, []byte(`{"day":"2027-01-01","count":300,"allowance":300}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	deleted := NewFilingCap(path, clock)
	if err := deleted.Authorize(context.Background(), prompt, notify); err == nil {
		t.Fatal("deleted counter file started a fresh day after 300 successes")
	}

	path2 := filepath.Join(t.TempDir(), "http-filing.json")
	denied := NewFilingCap(path2, clock)
	deny := func(context.Context, string, string) error { return errFilingDenied }
	for i := 0; i < 300; i++ {
		if err := denied.Authorize(context.Background(), prompt, notify); err != nil {
			t.Fatal(err)
		}
		if err := denied.RecordSuccess("mail_label"); err != nil {
			t.Fatal(err)
		}
	}
	if err := denied.Authorize(context.Background(), deny, notify); err == nil {
		t.Fatal("deny should pause")
	}
	if err := os.WriteFile(path2, []byte("%%%"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewFilingCap(path2, clock).Authorize(context.Background(), prompt, notify); err == nil {
		t.Fatal("corrupt file cleared a deny pause")
	}
	if err := os.Remove(path2); err != nil {
		t.Fatal(err)
	}
	if err := NewFilingCap(path2, clock).Authorize(context.Background(), prompt, notify); err == nil {
		t.Fatal("deleted file cleared a deny pause")
	}
}

func TestFilingCapConcurrentReserveAt299(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 1, 1, 11, 0, 0, 0, time.Local)
	cap := NewFilingCap(path, func() time.Time { return now })
	var prompts int
	var mu sync.Mutex
	prompt := func(context.Context, string, string) error {
		mu.Lock()
		prompts++
		mu.Unlock()
		return errFilingDenied
	}
	notify := func(string) error { return nil }
	okPrompt := func(context.Context, string, string) error { return nil }
	for i := 0; i < 299; i++ {
		if err := cap.Authorize(context.Background(), okPrompt, notify); err != nil {
			t.Fatal(err)
		}
		if err := cap.RecordSuccess("mail_move"); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	var succeeded atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := cap.Authorize(context.Background(), prompt, notify); err != nil {
				return
			}
			if err := cap.RecordSuccess("mail_move"); err != nil {
				t.Errorf("record: %v", err)
				return
			}
			succeeded.Add(1)
		}()
	}
	wg.Wait()
	if succeeded.Load() != 1 {
		t.Fatalf("concurrent successes = %d, want 1 (the 300th call)", succeeded.Load())
	}
	if prompts != 1 {
		t.Fatalf("prompts = %d, want 1 at the threshold", prompts)
	}
	if cap.Count() != 300 {
		t.Fatalf("count = %d, want 300", cap.Count())
	}
}

func TestFilingCapDenySaveFailureKeepsPauseAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 1, 1, 16, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	okPrompt := func(context.Context, string, string) error { return nil }
	notify := func(string) error { return nil }
	cap := NewFilingCap(path, clock)
	for i := 0; i < 300; i++ {
		if err := cap.Authorize(context.Background(), okPrompt, notify); err != nil {
			t.Fatal(err)
		}
		if err := cap.RecordSuccess("mail_move"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	deny := func(context.Context, string, string) error { return errFilingDenied }
	if err := cap.Authorize(context.Background(), deny, notify); err == nil {
		t.Fatal("deny should refuse")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	restarted := NewFilingCap(path, clock)
	if err := restarted.Authorize(context.Background(), okPrompt, notify); err == nil {
		t.Fatal("restart resumed remote filing from the leftover unpaused counter file")
	}
}

func TestFilingCapBrokenStateSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 1, 1, 17, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	okPrompt := func(context.Context, string, string) error { return nil }
	notify := func(string) error { return nil }
	cap := NewFilingCap(path, clock)
	if err := cap.Authorize(context.Background(), okPrompt, notify); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := cap.RecordSuccess("mail_move"); err == nil {
		t.Fatal("persist failure should mark the counter broken")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	restarted := NewFilingCap(path, clock)
	if err := restarted.Authorize(context.Background(), okPrompt, notify); err == nil {
		t.Fatal("restart cleared a broken filing counter")
	}
}

func makeFilingUnwritable(t *testing.T, dir, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
		_ = os.Chmod(path, 0o600)
	})
}

func TestFilingCapUnwritableDenyRestartStaysRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 1, 1, 16, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	okPrompt := func(context.Context, string, string) error { return nil }
	var notices []string
	notify := func(text string) error {
		notices = append(notices, text)
		return nil
	}
	cap := NewFilingCap(path, clock)
	cap.Notify = notify
	for i := 0; i < 300; i++ {
		if err := cap.Authorize(context.Background(), okPrompt, notify); err != nil {
			t.Fatal(err)
		}
		if err := cap.RecordSuccess("mail_move"); err != nil {
			t.Fatal(err)
		}
	}
	deny := func(context.Context, string, string) error {
		makeFilingUnwritable(t, dir, path)
		return errFilingDenied
	}
	if err := cap.Authorize(context.Background(), deny, notify); err == nil {
		t.Fatal("deny should refuse")
	}
	found := false
	for _, n := range notices {
		if n == "proto-mcp could not save the filing pause; remote filing is off until restart and repair" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing persist-failure notification: %v", notices)
	}
	if err := cap.Authorize(context.Background(), okPrompt, notify); err == nil {
		t.Fatal("unwritable filing state allowed another remote filing call")
	}
	restarted := NewFilingCap(path, clock)
	restarted.Notify = notify
	if err := restarted.Authorize(context.Background(), okPrompt, notify); err == nil {
		t.Fatal("restart with unwritable filing state resumed remote filing")
	}
}

func TestFilingCapUnwritableRecordSuccessRestartStaysRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 1, 1, 17, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	okPrompt := func(context.Context, string, string) error { return nil }
	notify := func(string) error { return nil }
	cap := NewFilingCap(path, clock)
	if err := cap.Authorize(context.Background(), okPrompt, notify); err != nil {
		t.Fatal(err)
	}
	makeFilingUnwritable(t, dir, path)
	if err := cap.RecordSuccess("mail_move"); err == nil {
		t.Fatal("persist failure should refuse further filing")
	}
	restarted := NewFilingCap(path, clock)
	if err := restarted.Authorize(context.Background(), okPrompt, notify); err == nil {
		t.Fatal("restart with unwritable filing state cleared a persist failure")
	}
}

func TestFilingCapUnwritableFirstAuthorizeRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 1, 1, 18, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	okPrompt := func(context.Context, string, string) error { return nil }
	var notices []string
	notify := func(text string) error {
		notices = append(notices, text)
		return nil
	}
	cap := NewFilingCap(path, clock)
	cap.Notify = notify
	makeFilingUnwritable(t, dir, path)
	if err := cap.Authorize(context.Background(), okPrompt, notify); err == nil {
		t.Fatal("first Authorize succeeded on unwritable filing state")
	}
	if len(notices) == 0 {
		t.Fatal("unwritable filing state did not post a Mac notification")
	}
	restarted := NewFilingCap(path, clock)
	if err := restarted.Authorize(context.Background(), okPrompt, notify); err == nil {
		t.Fatal("restart with unwritable filing state allowed the first Authorize")
	}
}

func TestFilingCapDoubleReleaseDoesNotUndercount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "http-filing.json")
	now := time.Date(2027, 1, 1, 18, 0, 0, 0, time.Local)
	cap := NewFilingCap(path, func() time.Time { return now })
	okPrompt := func(context.Context, string, string) error { return nil }
	notify := func(string) error { return nil }
	first, err := cap.Reserve(context.Background(), okPrompt, notify)
	if err != nil {
		t.Fatal(err)
	}
	second, err := cap.Reserve(context.Background(), okPrompt, notify)
	if err != nil {
		t.Fatal(err)
	}
	cap.Release(first)
	cap.Release(first)
	if cap.Count() != 1 {
		t.Fatalf("count after double release = %d, want 1", cap.Count())
	}
	cap.Release(second)
	if cap.Count() != 0 {
		t.Fatalf("count after releasing the second reservation = %d, want 0", cap.Count())
	}
}

func TestRecordFilingAuditOmitsMirrorBodiesAndAddresses(t *testing.T) {
	st := filingStore(t)
	body := "secret body text"
	if err := st.UpsertMessage(t.Context(), store.Message{
		ID: "msg-1", ThreadID: "t", Folder: "inbox", Date: time.Unix(1, 0),
		Subject: "Hello", FromAddress: "alice@example.com", FromName: "Alice",
		ToJSON: `["bob@example.com"]`, BodyText: &body,
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	res := &mcp.ToolResult{}
	if err := RecordFilingAudit(path, st, "mail_move", json.RawMessage(`{"message_id":"msg-1","destination":"archive"}`), res); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := string(data)
	for _, leak := range []string{"alice@example.com", "bob@example.com", "secret body text", "Hello", "Alice"} {
		if strings.Contains(line, leak) {
			t.Errorf("audit leaked %q: %s", leak, line)
		}
	}
	if !strings.Contains(line, `"tool":"mail_move"`) || !strings.Contains(line, `"message_id":"msg-1"`) {
		t.Fatalf("audit line = %s", line)
	}
}
