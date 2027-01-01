package httpmcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	gpa "github.com/ProtonMail/go-proton-api"

	"github.com/just-an-oldsalt/proto-mcp/internal/mcp"
	"github.com/just-an-oldsalt/proto-mcp/internal/store"
)

const (
	userLabelType  = 1
	userFolderType = 3
	filingStep     = 300
	crudWindowTTL  = 5 * time.Minute
)

var (
	errFilingDenied  = errors.New("remote filing approval was denied")
	errFilingTimeout = errors.New("remote filing approval timed out")
)

// systemLabelIDs are Proton's built-in label and folder IDs. User
// labels and folders never use these values.
var systemLabelIDs = map[string]string{
	gpa.InboxLabel:        "inbox",
	gpa.AllDraftsLabel:    "all drafts",
	gpa.AllSentLabel:      "all sent",
	gpa.TrashLabel:        "trash",
	gpa.SpamLabel:         "spam",
	gpa.AllMailLabel:      "all mail",
	gpa.ArchiveLabel:      "archive",
	gpa.SentLabel:         "sent",
	gpa.DraftsLabel:       "drafts",
	gpa.OutboxLabel:       "outbox",
	gpa.StarredLabel:      "starred",
	gpa.AllScheduledLabel: "scheduled",
}

var systemLabelNames = map[string]string{
	"inbox":           gpa.InboxLabel,
	"all drafts":      gpa.AllDraftsLabel,
	"alldrafts":       gpa.AllDraftsLabel,
	"all sent":        gpa.AllSentLabel,
	"allsent":         gpa.AllSentLabel,
	"trash":           gpa.TrashLabel,
	"spam":            gpa.SpamLabel,
	"all mail":        gpa.AllMailLabel,
	"allmail":         gpa.AllMailLabel,
	"archive":         gpa.ArchiveLabel,
	"sent":            gpa.SentLabel,
	"drafts":          gpa.DraftsLabel,
	"outbox":          gpa.OutboxLabel,
	"starred":         gpa.StarredLabel,
	"scheduled":       gpa.AllScheduledLabel,
	"all scheduled":   gpa.AllScheduledLabel,
	"snoozed":         "16",
	"almost all mail": "15",
	"almostallmail":   "15",
	"soft deleted":    "40",
	"softdeleted":     "40",
}

func FilingRefused(ctx context.Context, st *store.Store, tool string, args json.RawMessage) error {
	switch tool {
	case "mail_move":
		return MoveRefused(ctx, st, args)
	case "mail_label":
		return LabelRefused(ctx, st, args)
	case "labels_create", "labels_update", "folders_create", "folders_update":
		return CRUDRefused(ctx, st, tool, args)
	default:
		return nil
	}
}

func MoveRefused(ctx context.Context, st *store.Store, args json.RawMessage) error {
	var in struct {
		MessageID   string `json:"message_id"`
		Destination string `json:"destination"`
	}
	_ = json.Unmarshal(args, &in)
	msg, err := mirroredMessage(ctx, st, "mail_move", in.MessageID)
	if err != nil {
		return err
	}
	if err := refuseSpamOrTrash("mail_move", msg); err != nil {
		return err
	}
	dest := strings.TrimSpace(in.Destination)
	if dest == "" {
		return errors.New("mail_move refused: destination is required")
	}
	if allowedMoveDest(ctx, st, dest) {
		return nil
	}
	return fmt.Errorf("mail_move refused: destination %q is not allowed on the remote door", dest)
}

func LabelRefused(ctx context.Context, st *store.Store, args json.RawMessage) error {
	var in struct {
		MessageID string `json:"message_id"`
		LabelID   string `json:"label_id"`
	}
	_ = json.Unmarshal(args, &in)
	msg, err := mirroredMessage(ctx, st, "mail_label", in.MessageID)
	if err != nil {
		return err
	}
	if err := refuseSpamOrTrash("mail_label", msg); err != nil {
		return err
	}
	id := strings.TrimSpace(in.LabelID)
	if id == "" {
		return errors.New("mail_label refused: label_id is required")
	}
	if allowedRemoteLabel(ctx, st, id) {
		return nil
	}
	return fmt.Errorf("mail_label refused: label %q is not allowed on the remote door", id)
}

func CRUDRefused(ctx context.Context, st *store.Store, tool string, args json.RawMessage) error {
	if st == nil {
		return fmt.Errorf("%s refused: the local mirror is not available", tool)
	}
	switch tool {
	case "labels_create":
		var in struct {
			ParentID string `json:"parent_id"`
		}
		_ = json.Unmarshal(args, &in)
		parent := strings.TrimSpace(in.ParentID)
		if parent == "" {
			return nil
		}
		if !mirroredUserLabel(ctx, st, parent) {
			return fmt.Errorf("labels_create refused: parent_id %q is not a user label in the local mirror", parent)
		}
		return nil
	case "folders_create":
		var in struct {
			ParentID string `json:"parent_id"`
		}
		_ = json.Unmarshal(args, &in)
		parent := strings.TrimSpace(in.ParentID)
		if parent == "" {
			return nil
		}
		if !mirroredUserFolder(ctx, st, parent) {
			return fmt.Errorf("folders_create refused: parent_id %q is not a user folder in the local mirror", parent)
		}
		return nil
	case "labels_update":
		var in struct {
			ID       string `json:"id"`
			ParentID string `json:"parent_id"`
		}
		_ = json.Unmarshal(args, &in)
		if !mirroredUserLabel(ctx, st, strings.TrimSpace(in.ID)) {
			return fmt.Errorf("labels_update refused: id %q is not a user label in the local mirror", in.ID)
		}
		parent := strings.TrimSpace(in.ParentID)
		if parent != "" && !mirroredUserLabel(ctx, st, parent) {
			return fmt.Errorf("labels_update refused: parent_id %q is not a user label in the local mirror", parent)
		}
		return nil
	case "folders_update":
		var in struct {
			ID       string `json:"id"`
			ParentID string `json:"parent_id"`
		}
		_ = json.Unmarshal(args, &in)
		if !mirroredUserFolder(ctx, st, strings.TrimSpace(in.ID)) {
			return fmt.Errorf("folders_update refused: id %q is not a user folder in the local mirror", in.ID)
		}
		parent := strings.TrimSpace(in.ParentID)
		if parent != "" && !mirroredUserFolder(ctx, st, parent) {
			return fmt.Errorf("folders_update refused: parent_id %q is not a user folder in the local mirror", parent)
		}
		return nil
	default:
		return nil
	}
}

func FilingSource(st *store.Store, tool string, args json.RawMessage) string {
	if st == nil {
		return ""
	}
	switch tool {
	case "mail_move", "mail_label":
		var in struct {
			MessageID string `json:"message_id"`
		}
		_ = json.Unmarshal(args, &in)
		if m, err := st.GetMessage(context.Background(), in.MessageID); err == nil {
			return m.Folder
		}
	case "labels_update", "folders_update":
		var in struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(args, &in)
		return in.ID
	}
	return ""
}

func CanonicalFilingArgs(tool string, args json.RawMessage) json.RawMessage {
	switch tool {
	case "mail_move":
		var in map[string]any
		if err := json.Unmarshal(args, &in); err != nil {
			return args
		}
		if id, _ := in["message_id"].(string); id != "" {
			in["message_id"] = strings.TrimSpace(id)
		}
		dest, _ := in["destination"].(string)
		in["destination"] = canonicalMoveDest(dest)
		out, err := json.Marshal(in)
		if err != nil {
			return args
		}
		return out
	case "mail_label":
		var in map[string]any
		if err := json.Unmarshal(args, &in); err != nil {
			return args
		}
		if msgID, _ := in["message_id"].(string); msgID != "" {
			in["message_id"] = strings.TrimSpace(msgID)
		}
		id, _ := in["label_id"].(string)
		in["label_id"] = canonicalLabelID(id)
		out, err := json.Marshal(in)
		if err != nil {
			return args
		}
		return out
	default:
		return args
	}
}

func mirroredMessage(ctx context.Context, st *store.Store, tool, id string) (store.Message, error) {
	id = strings.TrimSpace(id)
	if st == nil || id == "" {
		return store.Message{}, fmt.Errorf("%s refused: message_id is not in the local mirror; run mail_sync first", tool)
	}
	m, err := st.GetMessage(ctx, id)
	if err != nil {
		return store.Message{}, fmt.Errorf("%s refused: message_id is not in the local mirror; run mail_sync first", tool)
	}
	return m, nil
}

func refuseSpamOrTrash(tool string, m store.Message) error {
	switch strings.ToLower(strings.TrimSpace(m.Folder)) {
	case "spam":
		return fmt.Errorf("%s refused: the message is in Spam", tool)
	case "trash":
		return fmt.Errorf("%s refused: the message is in Trash", tool)
	}
	return nil
}

// RecheckMoveOnMessage repeats the HTTP mail_move guards against the
// mirror row the handler just read, immediately before the Proton call.
func RecheckMoveOnMessage(ctx context.Context, st *store.Store, msg store.Message, dest string) error {
	if err := refuseSpamOrTrash("mail_move", msg); err != nil {
		return err
	}
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return errors.New("mail_move refused: destination is required")
	}
	if allowedMoveDest(ctx, st, dest) {
		return nil
	}
	return fmt.Errorf("mail_move refused: destination %q is not allowed on the remote door", dest)
}

// RecheckLabelOnMessage repeats the HTTP mail_label guards against the
// mirror row the handler just read, immediately before the Proton call.
func RecheckLabelOnMessage(ctx context.Context, st *store.Store, msg store.Message, labelID string) error {
	if err := refuseSpamOrTrash("mail_label", msg); err != nil {
		return err
	}
	id := strings.TrimSpace(labelID)
	if id == "" {
		return errors.New("mail_label refused: label_id is required")
	}
	if allowedRemoteLabel(ctx, st, id) {
		return nil
	}
	return fmt.Errorf("mail_label refused: label %q is not allowed on the remote door", id)
}

func allowedMoveDest(ctx context.Context, st *store.Store, dest string) bool {
	if id, ok := systemNameOrID(dest); ok {
		return id == gpa.InboxLabel || id == gpa.ArchiveLabel
	}
	return mirroredUserFolder(ctx, st, dest)
}

func allowedRemoteLabel(ctx context.Context, st *store.Store, id string) bool {
	if sys, ok := systemNameOrID(id); ok {
		return sys == gpa.StarredLabel
	}
	return mirroredUserLabel(ctx, st, id)
}

func systemNameOrID(value string) (string, bool) {
	trim := strings.TrimSpace(value)
	if purelyNumericID(trim) {
		return trim, true
	}
	if _, ok := systemLabelIDs[trim]; ok {
		return trim, true
	}
	if id, ok := systemLabelNames[strings.ToLower(trim)]; ok {
		return id, true
	}
	return "", false
}

func purelyNumericID(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func canonicalMoveDest(dest string) string {
	trim := strings.TrimSpace(dest)
	if id, ok := systemNameOrID(trim); ok {
		if id == gpa.InboxLabel {
			return "inbox"
		}
		if id == gpa.ArchiveLabel {
			return "archive"
		}
	}
	return trim
}

func canonicalLabelID(id string) string {
	trim := strings.TrimSpace(id)
	if sys, ok := systemNameOrID(trim); ok && sys == gpa.StarredLabel {
		return gpa.StarredLabel
	}
	return trim
}

func mirroredUserLabel(ctx context.Context, st *store.Store, id string) bool {
	if st == nil || id == "" {
		return false
	}
	if _, system := systemNameOrID(id); system {
		return false
	}
	l, err := st.GetLabel(ctx, id)
	return err == nil && l.Type == userLabelType
}

func mirroredUserFolder(ctx context.Context, st *store.Store, id string) bool {
	if st == nil || id == "" {
		return false
	}
	if _, system := systemNameOrID(id); system {
		return false
	}
	l, err := st.GetLabel(ctx, id)
	return err == nil && l.Type == userFolderType
}

// FilingCap is the persistent daily counter of remote mail_move and
// mail_label calls. Local midnight starts a new day. A missing file
// is a fresh start only on first-ever creation; any later read or
// parse error fails closed.
type FilingCap struct {
	path    string
	now     func() time.Time
	mu      sync.Mutex
	st      filingState
	loadErr error
	broken  error

	Prompt func(context.Context, string, string) error
	Notify func(string) error
}

type filingState struct {
	Day       string `json:"day"`
	Count     int    `json:"count"`
	Allowance int    `json:"allowance"`
	Paused    bool   `json:"paused"`
}

func NewFilingCap(path string, now func() time.Time) *FilingCap {
	if now == nil {
		now = time.Now
	}
	c := &FilingCap{path: path, now: now}
	c.mu.Lock()
	c.loadLocked()
	c.mu.Unlock()
	return c
}

func filingCreatedPath(path string) string {
	if path == "" {
		return ""
	}
	return path + ".created"
}

func FilingStatePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "http-filing.json")
}

func (c *FilingCap) Count() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rollLocked()
	return c.st.Count
}

func (c *FilingCap) AuthorizeCall(ctx context.Context, _ string) error {
	return c.Authorize(ctx, c.prompt, c.notify)
}

func (c *FilingCap) prompt(ctx context.Context, title, body string) error {
	if c.Prompt == nil {
		return errors.New("remote filing approval is not configured")
	}
	return c.Prompt(ctx, title, body)
}

func (c *FilingCap) notify(text string) error {
	if c.Notify == nil {
		return OSNotify(text)
	}
	return c.Notify(text)
}

func (c *FilingCap) Authorize(ctx context.Context, prompt func(context.Context, string, string) error, notify func(string) error) error {
	if c == nil {
		return errors.New("remote filing counter is not configured")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.readyLocked(); err != nil {
		return err
	}
	c.rollLocked()
	if c.st.Paused {
		return errors.New("remote mail_move and mail_label are paused until local midnight")
	}
	if c.st.Count >= c.st.Allowance {
		if err := c.promptForMoreLocked(ctx, prompt, notify); err != nil {
			return err
		}
	}
	c.st.Count++
	if err := c.saveLocked(); err != nil {
		c.st.Count--
		c.broken = fmt.Errorf("remote filing counter could not be saved: %w", err)
		return c.broken
	}
	return nil
}

func (c *FilingCap) promptForMoreLocked(ctx context.Context, prompt func(context.Context, string, string) error, notify func(string) error) error {
	text := fmt.Sprintf("Grok Bot has filed %d messages today. Allow 300 more?", c.st.Count)
	if notify != nil {
		_ = notify(text)
	}
	paused := errors.New("remote mail_move and mail_label are paused until local midnight")
	if prompt == nil {
		return c.pauseLocked(paused)
	}
	if err := prompt(ctx, "Approve remote filing?", text); err != nil {
		return c.pauseLocked(paused)
	}
	c.st.Allowance += filingStep
	if err := c.saveLocked(); err != nil {
		c.st.Allowance -= filingStep
		c.broken = fmt.Errorf("remote filing counter could not be saved: %w", err)
		return c.broken
	}
	return nil
}

func (c *FilingCap) pauseLocked(paused error) error {
	c.st.Paused = true
	if err := c.saveLocked(); err != nil {
		c.broken = fmt.Errorf("remote filing pause could not be saved: %w", err)
		return paused
	}
	return paused
}

func (c *FilingCap) RecordSuccess(_ string) error {
	if c == nil {
		return errors.New("remote filing counter is not configured")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.readyLocked(); err != nil {
		return err
	}
	if err := c.saveLocked(); err != nil {
		c.broken = fmt.Errorf("remote filing counter could not be saved: %w", err)
		return c.broken
	}
	return nil
}

// Release returns a reserved slot after a remote move or label fails.
func (c *FilingCap) Release(_ string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loadErr != nil {
		return
	}
	if c.st.Count > 0 {
		c.st.Count--
	}
	if err := c.saveLocked(); err != nil {
		c.broken = fmt.Errorf("remote filing counter could not be saved: %w", err)
	}
}

func (c *FilingCap) readyLocked() error {
	if c.loadErr != nil {
		return c.loadErr
	}
	if c.broken != nil {
		return c.broken
	}
	return nil
}

func (c *FilingCap) rollLocked() {
	day := c.now().In(time.Local).Format("2006-01-02")
	if c.st.Day != day {
		c.st = filingState{Day: day, Allowance: filingStep}
	}
	if c.st.Allowance <= 0 {
		c.st.Allowance = filingStep
	}
}

func (c *FilingCap) loadLocked() {
	c.rollLocked()
	if c.path == "" {
		return
	}
	created := filingCreatedPath(c.path)
	_, markerErr := os.Stat(created)
	data, err := os.ReadFile(c.path)
	switch {
	case err == nil:
		var st filingState
		if err := json.Unmarshal(data, &st); err != nil {
			c.loadErr = errors.New("remote filing counter is corrupt; remote mail_move and mail_label are refused")
			return
		}
		if os.IsNotExist(markerErr) {
			if err := os.WriteFile(created, []byte("created\n"), 0o600); err != nil {
				c.loadErr = fmt.Errorf("remote filing counter marker could not be written: %w", err)
				return
			}
		}
		day := c.now().In(time.Local).Format("2006-01-02")
		if st.Day != day {
			c.st = filingState{Day: day, Allowance: filingStep}
			if err := c.saveLocked(); err != nil {
				c.loadErr = fmt.Errorf("remote filing counter could not be saved: %w", err)
			}
			return
		}
		if st.Allowance <= 0 {
			st.Allowance = filingStep
		}
		c.st = st
	case os.IsNotExist(err) && os.IsNotExist(markerErr):
		c.rollLocked()
		if err := c.saveLocked(); err != nil {
			c.loadErr = fmt.Errorf("remote filing counter could not be created: %w", err)
			return
		}
		if err := os.WriteFile(created, []byte("created\n"), 0o600); err != nil {
			c.loadErr = fmt.Errorf("remote filing counter marker could not be written: %w", err)
		}
	case os.IsNotExist(err):
		c.loadErr = errors.New("remote filing counter file is missing; remote mail_move and mail_label are refused")
	default:
		c.loadErr = fmt.Errorf("remote filing counter is unreadable: %w", err)
	}
}

func (c *FilingCap) saveLocked() error {
	if c.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(c.st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.path), ".http-filing-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, c.path); err != nil {
		return err
	}
	return os.Chmod(c.path, 0o600)
}

// CRUDWindow is the HTTP-only 5-minute approval covering labels_create,
// labels_update, folders_create, and folders_update together.
type CRUDWindow struct {
	now   func() time.Time
	mu    sync.Mutex
	until time.Time
}

func NewCRUDWindow(now func() time.Time) *CRUDWindow {
	if now == nil {
		now = time.Now
	}
	return &CRUDWindow{now: now}
}

func (w *CRUDWindow) Hit() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now().Before(w.until)
}

func (w *CRUDWindow) Grant() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.until = w.now().Add(crudWindowTTL)
}

// FilingAudit is one remote filing row. It carries ids and folders
// only: no bodies and no addresses.
type FilingAudit struct {
	Time      time.Time `json:"ts"`
	Tool      string    `json:"tool"`
	MessageID string    `json:"message_id,omitempty"`
	LabelID   string    `json:"label_id,omitempty"`
	From      string    `json:"from,omitempty"`
	To        string    `json:"to,omitempty"`
}

func AppendFilingAudit(path string, e FilingAudit) error {
	if path == "" {
		return nil
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	return enc.Encode(e)
}

func RecordFilingAudit(path string, st *store.Store, tool string, args json.RawMessage, result *mcp.ToolResult) error {
	if result != nil && result.IsError {
		return nil
	}
	e := FilingAudit{Time: time.Now().UTC(), Tool: tool}
	switch tool {
	case "mail_move":
		var in struct {
			MessageID   string `json:"message_id"`
			Destination string `json:"destination"`
		}
		_ = json.Unmarshal(args, &in)
		e.MessageID = in.MessageID
		e.To = canonicalMoveDest(in.Destination)
		if st != nil {
			if m, err := st.GetMessage(context.Background(), in.MessageID); err == nil {
				e.From = m.Folder
			}
		}
		if e.From == e.To {
			// The handler may already have rewritten the mirror
			// folder to the destination. Prefer the pre-call folder
			// when the caller stored it on the args copy.
			var snap struct {
				From string `json:"_from"`
			}
			_ = json.Unmarshal(args, &snap)
			if snap.From != "" {
				e.From = snap.From
			}
		}
	case "mail_label":
		var in struct {
			MessageID string `json:"message_id"`
			LabelID   string `json:"label_id"`
			Action    string `json:"action"`
		}
		_ = json.Unmarshal(args, &in)
		e.MessageID = in.MessageID
		id := canonicalLabelID(in.LabelID)
		if in.Action == "remove" {
			e.From = id
		} else {
			e.To = id
		}
		if st != nil {
			if m, err := st.GetMessage(context.Background(), in.MessageID); err == nil && e.From == "" {
				e.From = m.Folder
			}
		}
	case "labels_create", "folders_create":
		var in struct {
			Name     string `json:"name"`
			ParentID string `json:"parent_id"`
		}
		_ = json.Unmarshal(args, &in)
		e.From = in.ParentID
		e.To = in.Name
		e.LabelID = createdID(result)
	case "labels_update", "folders_update":
		var in struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			ParentID string `json:"parent_id"`
		}
		_ = json.Unmarshal(args, &in)
		e.LabelID = in.ID
		e.From = in.ID
		if in.Name != "" {
			e.To = in.Name
		} else if in.ParentID != "" {
			e.To = in.ParentID
		} else {
			e.To = in.ID
		}
	default:
		return nil
	}
	return AppendFilingAudit(path, e)
}

func createdID(result *mcp.ToolResult) string {
	if result == nil || result.StructuredContent == nil {
		return ""
	}
	raw, err := json.Marshal(result.StructuredContent)
	if err != nil {
		return ""
	}
	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.ID
}
