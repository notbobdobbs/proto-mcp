package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/just-an-oldsalt/proto-mcp/internal/approval"
	"github.com/just-an-oldsalt/proto-mcp/internal/audit"
	"github.com/just-an-oldsalt/proto-mcp/internal/caller"
	"github.com/just-an-oldsalt/proto-mcp/internal/mcperrors"
	"github.com/just-an-oldsalt/proto-mcp/internal/policy"
	"github.com/just-an-oldsalt/proto-mcp/internal/redact"
)

// firstDisallowedRecipient returns "" if every recipient in extracted
// matches at least one entry in allowed; otherwise returns the first
// non-matching address. Allowed entries can be either a full address
// ("alice@example.com") or a domain suffix ("@example.com" matches
// any address ending in @example.com).
func firstDisallowedRecipient(extracted, allowed []string) string {
	if len(allowed) == 0 {
		return ""
	}
	full := map[string]struct{}{}
	var domains []string
	for _, a := range allowed {
		if strings.HasPrefix(a, "@") {
			domains = append(domains, strings.ToLower(a))
		} else {
			full[strings.ToLower(a)] = struct{}{}
		}
	}
	for _, addr := range extracted {
		lower := strings.ToLower(addr)
		if _, ok := full[lower]; ok {
			continue
		}
		matched := false
		for _, d := range domains {
			if strings.HasSuffix(lower, d) {
				matched = true
				break
			}
		}
		if !matched {
			return addr
		}
	}
	return ""
}

// Middleware wires together the audit log, policy engine, and
// approval broker around every tool call. It's an implementation
// detail of Server — exposed as a type so the wrapped call can be
// unit-tested in isolation without spinning up an NDJSON loop.
//
// Construction via WithPolicy / WithAudit / WithApproval options on
// mcp.New. All three are optional; when any of them is nil the
// corresponding pipeline stage is skipped:
//
//	policy   nil → every tool implicitly DecisionAllow
//	audit    nil → no audit row written
//	approval nil → DecisionPrompt becomes DecisionDeny (the safe
//	               fallback — if there's no broker we can't ask the
//	               user, so we refuse)
//
// This shape preserves Phase-3 test behavior (mcp.New(logger) with
// no options is unchanged) while letting serve-stdio inject the
// full pipeline.
type Middleware struct {
	policy           *policy.Engine
	audit            *audit.Writer
	broker           *approval.Broker
	resolver         *caller.Resolver
	rate             *rateLimiter
	lockState        func() (bool, string) // Phase 6/E — nil = unlockable
	onToolCallObserv func()                // Phase 7/A — idle activity bump

	// PROTO-152 — agent-requested unlock. nil keeps the original
	// behavior (a locked call is refused outright); when set, a
	// locked call raises the Touch ID prompt through this callback
	// and retries on approval. See internal/mcp/unlock.go.
	requestUnlock func(context.Context) error
	unlockGate    *unlockGate

	// lookupTool re-resolves a tool from the server registry. Needed
	// because an unlock mid-call rebinds every session-backed handler
	// (PROTO-132) and the copy captured at dispatch is stale. Set by
	// Server.New.
	lookupTool func(string) (Tool, bool)

	// HTTP-only hooks. The Unix and stdio paths never call them. A nil
	// hook denies the HTTP call it guards, so a forgotten wire-up
	// cannot skip the allowlist, the read cap, the trash check, or
	// the unlock clock. remoteAllow narrows; it cannot turn a deny
	// into an allow. readCap and trashGuard run before the approval
	// broker.
	httpUnlock  func(context.Context) error
	remoteAllow func(tool string) bool
	readCap     func(tool string) error
	trashGuard  func(context.Context, json.RawMessage) error

	// filingGuard refuses a remote mail_move, mail_label, or
	// label/folder CRUD call before approval. Nil denies those
	// HTTP tools. Unix and stdio never call it.
	filingGuard func(context.Context, string, json.RawMessage) error
	// filingCanon rewrites HTTP filing args after the guard, so
	// mixed-case inbox/archive/starred reach the handler in the
	// form it already understands. Nil leaves args unchanged.
	filingCanon func(string, json.RawMessage) json.RawMessage
	// filingBefore runs after the guard for remote mail_move and
	// mail_label. It may raise the daily-cap Touch ID prompt.
	// A nil hook denies those HTTP tools.
	filingBefore  func(context.Context, string) (uint64, error)
	filingAfter   func(string)
	filingRelease func(uint64)
	// crudHit / crudGrant implement the HTTP 5-minute window that
	// covers any of the four label/folder create and update calls.
	crudHit   func() bool
	crudGrant func()
	// filingAudit appends the remote filing row after a successful
	// guarded call. Nil skips the extra row; the normal audit row
	// is still written.
	filingAudit func(tool string, args json.RawMessage, result *ToolResult)
	filingFrom  func(tool string, args json.RawMessage) string
}

// httpReadTools consume the daily remote read cap. Keep this in step
// with httpmcp.readTools. mail_sync, drafts, sends, and mail_trash
// are not in it.
var httpReadTools = map[string]struct{}{
	"account_whoami":           {},
	"mail_list":                {},
	"mail_search":              {},
	"mail_read":                {},
	"mail_read_thread":         {},
	"mail_list_attachments":    {},
	"mail_draft_list":          {},
	"labels_list":              {},
	"folders_list":             {},
	"calendar_list":            {},
	"calendar_events":          {},
	"calendar_read_event":      {},
	"mail_download_attachment": {},
}

// UseApproval installs the Touch ID broker after New. Tests use it
// to prove a remote denial does not start the helper.
func (s *Server) UseApproval(b *approval.Broker) {
	if s.middleware == nil {
		s.middleware = &Middleware{}
	}
	s.middleware.broker = b
}

func (m *Middleware) ensureRate() {
	if m.rate == nil {
		m.rate = newRateLimiter()
	}
}

// runTool is the per-call pipeline that replaces the inline
// t.Handler(...) call at the bottom of handleToolsCall.
//
//  1. Resolve caller identity (cached for the life of the
//     process).
//  2. Begin an audit row with redacted args + the upcoming
//     policy decision.
//  3. Ask the policy engine. deny → fill row, return ErrorResult.
//  4. If prompt → ask the broker. ErrUserCanceled / ErrAuthFailed
//     → fill row, return ErrorResult.
//  5. Run the tool handler. recover() in the defer converts panics
//     to outcome=error so a buggy handler can't crash the daemon.
//  6. Complete the audit row.
//
// The function NEVER returns a *Error for tool-execution failures —
// those land in ToolResult.isError so the LLM sees the message,
// per the spec.
func (m *Middleware) runTool(ctx context.Context, t Tool, args json.RawMessage, logger Logger) (result *ToolResult, jrErr *Error) {
	var (
		callerInfo     caller.Caller
		auditID        int64
		outcome        = audit.OutcomeError // pessimistic default — flip on success
		errMsg         string
		approvalSource string
		snapshot       any // Tool.PromptSnapshot state, passed to the handler
		started        = time.Now()
		filingFrom     string
		filingReserved bool
		filingToken    uint64
	)

	// SECURITY D20 — a caller stashed on the context is
	// authoritative, including when PID is 0. The daemon's accept
	// loop stashes the socket peer (transport unix). The HTTP door
	// stashes a caller with PID 0, transport http, and a label.
	// Treating PID 0 as absent used to fall through to the
	// process-wide Resolver and audit that call as the daemon's
	// parent (launchd).
	//
	// Resolver remains the fallback only when no caller was
	// stashed: serve-stdio, where the parent is the client.
	if c, ok := caller.FromContext(ctx); ok {
		callerInfo = c
	} else if m.resolver != nil {
		callerInfo = m.resolver.Resolve()
	}

	// Absolute HTTP unlock. Idle bumps do not move this clock, and
	// a Unix caller never reads it. A decline returns before the
	// idle bump and before the audit row, same as a lock refusal.
	if callerInfo.Transport == caller.TransportHTTP {
		if m.httpUnlock == nil {
			return ErrorResult("%s refused: the remote door is not configured", t.Name), nil
		}
		if err := m.httpUnlock(ctx); err != nil {
			return ErrorResult("%s", err.Error()), nil
		}
	}

	// Phase 6/E — locked daemon gates every tool call until it's
	// unlocked. The check happens BEFORE the audit row so a
	// locked-daemon flood doesn't write a row per attempt — only the
	// first attempt per second is logged (logger.Warn-rate-limited at
	// the caller level if needed). For now we log every locked call
	// at Warn — the daemon is presumed to lock infrequently.
	//
	// PROTO-152 — when an unlock callback is wired, the call raises a
	// Touch ID prompt and proceeds on approval instead of dead-ending
	// on an instruction only a human at a terminal could follow.
	if m.lockState != nil {
		if locked, reason := m.lockState(); locked {
			if refusal := m.resolveLock(ctx, t.Name, reason, logger); refusal != "" {
				logger.Warn("tool call refused: daemon locked",
					"tool", t.Name, "reason", reason,
					"caller_pid", callerInfo.PID)
				return ErrorResult("%s", refusal), nil
			}
			// Unlocked. PROTO-132: Unlock rebinds every session-backed
			// handler to the freshly acquired session, so re-resolve
			// this tool — the copy captured at dispatch still points at
			// the pre-lock session, which is now Closed.
			if m.lookupTool != nil {
				if fresh, ok := m.lookupTool(t.Name); ok {
					t = fresh
				}
			}
			logger.Warn("daemon unlocked on request; resuming tool call",
				"tool", t.Name, "was_locked_for", reason,
				"caller_pid", callerInfo.PID)
		}
	}

	// Phase 7/A — idle-lock activity bump. Fired AFTER the lock-
	// state check so a locked daemon's refused calls don't keep
	// the idle timer alive. The absolute HTTP unlock check above
	// also returns before this bump. The observer is non-blocking
	// by contract; runtime's implementation is a single atomic store.
	if m.onToolCallObserv != nil {
		m.onToolCallObserv()
	}

	if m.audit != nil {
		auditID = m.audit.Begin(ctx, &audit.Entry{
			Caller:         callerInfo,
			Tool:           t.Name,
			ArgsJSON:       redact.JSON(args),
			PolicyDecision: "",
			ClaimedClient:  caller.ClaimedClient(ctx),
		})
		// A remote call that was not recorded must not run. Begin
		// returns 0 when the write fails.
		if auditID == 0 && callerInfo.Transport == caller.TransportHTTP {
			return ErrorResult("%s refused: the audit log did not record this call", t.Name), nil
		}
	}

	defer func() {
		if r := recover(); r != nil {
			if filingReserved && m.filingRelease != nil {
				m.filingRelease(filingToken)
				filingReserved = false
			}
			outcome = audit.OutcomeError
			errMsg = fmt.Sprintf("handler panic: %v", r)
			logger.Warn("tool handler panicked",
				"tool", t.Name, "panic", fmt.Sprintf("%v", r),
				"stack", string(debug.Stack()))
			result = ErrorResult("%s crashed: %v", t.Name, r)
			jrErr = nil
		}
		if m.audit != nil {
			// PROTO-136: errMsg can be a raw SDK error / helper stderr
			// string carrying embedded tokens; scrub before it reaches
			// the durable audit DB + JSONL (parity with the redacted
			// args). All errMsg assignments funnel through here.
			m.audit.Complete(ctx, auditID, outcome, approvalSource, redact.Error(errMsg), time.Since(started))
		}
	}()

	// Policy stage.
	decision := policy.DecisionAllow
	var pol *policy.ToolPolicy
	if m.policy != nil {
		decision, pol = m.policy.Decide(t.Name, args, callerInfo)
	}
	if m.audit != nil && auditID != 0 {
		// Backfill the decision now that we have it. We do this in
		// the same UPDATE Complete uses; minor inefficiency vs
		// holding decision aside and writing once, but the audit
		// row reflects the decision even if a panic happens before
		// Complete runs.
		_ = updateDecision(ctx, m.audit, auditID, string(decision))
	}

	// Remote allowlist, HTTP only, after Decide. A policy deny is
	// left for the switch below and cannot be undone by the list.
	if callerInfo.Transport == caller.TransportHTTP && decision != policy.DecisionDeny {
		if m.remoteAllow == nil || !m.remoteAllow(t.Name) {
			outcome = audit.OutcomeDenied
			errMsg = "not on the remote tool list"
			return ErrorResult("tool %s is not available on the remote door", t.Name), nil
		}
	}
	if callerInfo.Transport == caller.TransportHTTP {
		if _, read := httpReadTools[t.Name]; read {
			if m.readCap == nil {
				outcome = audit.OutcomeDenied
				errMsg = "remote read cap is not configured"
				return ErrorResult("%s denied: remote read cap is not configured", t.Name), nil
			}
			if err := m.readCap(t.Name); err != nil {
				outcome = audit.OutcomeDenied
				errMsg = err.Error()
				return ErrorResult("%s denied: %s", t.Name, err.Error()), nil
			}
		}
	}

	// Phase 5/D — rate limit check happens BEFORE recipient
	// allowlist and BEFORE approval. A flood of denied calls
	// doesn't burn through approval prompts; a flood of
	// approval-prompted calls doesn't bypass rate limits. Order:
	// rate → recipients → broker → handler.
	if pol != nil && pol.RateLimit != "" {
		m.ensureRate()
		// One bucket per tool. A per-PID key gave every new process
		// — and an HTTP caller, whose PID is 0 — its own copy of a
		// cap that was meant to be global. Old tool|pid rows in
		// rate_limit_state are left behind and are not read.
		key := t.Name
		if ok, reason := m.rate.Allow(key, pol.RateLimit); !ok {
			outcome = audit.OutcomeDenied
			errMsg = reason
			return ErrorResult("%s denied: %s", t.Name, reason), nil
		}
	}

	// Phase 5/D — recipient allowlist. Tool registers a Recipients
	// extractor; middleware compares against pol.AllowedRecipients.
	// Empty allowlist (zero or nil) = no restriction. Domain entries
	// start with "@" (e.g. "@example.com" matches alice@example.com).
	if pol != nil && len(pol.AllowedRecipients) > 0 && t.Recipients != nil {
		extracted := t.Recipients(args)
		if bad := firstDisallowedRecipient(extracted, pol.AllowedRecipients); bad != "" {
			outcome = audit.OutcomeDenied
			errMsg = "recipient " + bad + " not on allowlist"
			return ErrorResult("%s denied: recipient %s not on allowlist", t.Name, bad), nil
		}
	}

	// HTTP mail_trash refuses before the approval cache and before
	// the handler when the mirror says the message is already in
	// Trash, or when the mirror has no row. The Unix path does not
	// call this.
	if callerInfo.Transport == caller.TransportHTTP && t.Name == "mail_trash" {
		if m.trashGuard == nil {
			outcome = audit.OutcomeDenied
			errMsg = "mail_trash refused: the trash check is not configured"
			return ErrorResult("%s", errMsg), nil
		}
		if err := m.trashGuard(ctx, args); err != nil {
			outcome = audit.OutcomeDenied
			errMsg = err.Error()
			return ErrorResult("%s", err.Error()), nil
		}
	}

	httpFiling := callerInfo.Transport == caller.TransportHTTP && isRemoteFilingTool(t.Name)
	httpCRUD := callerInfo.Transport == caller.TransportHTTP && isRemoteCRUDTool(t.Name)
	if httpFiling || httpCRUD {
		if m.filingGuard == nil {
			outcome = audit.OutcomeDenied
			errMsg = t.Name + " refused: the remote filing check is not configured"
			return ErrorResult("%s", errMsg), nil
		}
		if err := m.filingGuard(ctx, t.Name, args); err != nil {
			outcome = audit.OutcomeDenied
			errMsg = err.Error()
			return ErrorResult("%s", err.Error()), nil
		}
		if m.filingCanon != nil {
			args = m.filingCanon(t.Name, args)
		}
		if m.filingFrom != nil {
			filingFrom = m.filingFrom(t.Name, args)
		}
	}
	if httpFiling {
		if m.filingBefore == nil {
			outcome = audit.OutcomeDenied
			errMsg = t.Name + " refused: the remote filing counter is not configured"
			return ErrorResult("%s", errMsg), nil
		}
		token, err := m.filingBefore(ctx, t.Name)
		if err != nil {
			outcome = audit.OutcomeDenied
			errMsg = err.Error()
			return ErrorResult("%s", err.Error()), nil
		}
		filingReserved = true
		filingToken = token
		// Guards and the daily counter have passed. Remote
		// mail_move and mail_label skip the per-call Touch ID
		// prompt; the daily cap is the remaining approval.
		if decision == policy.DecisionPrompt {
			decision = policy.DecisionAllow
		}
	}
	if httpCRUD && m.crudHit != nil && m.crudHit() && decision == policy.DecisionPrompt {
		decision = policy.DecisionAllow
		approvalSource = approval.SourceCached
	}

	switch decision {
	case policy.DecisionDeny:
		if filingReserved && m.filingRelease != nil {
			m.filingRelease(filingToken)
			filingReserved = false
		}
		outcome = audit.OutcomeDenied
		errMsg = "policy denied"
		return ErrorResult("tool %s denied by policy", t.Name), nil
	case policy.DecisionPrompt:
		if m.broker == nil {
			// No broker configured but policy says prompt → safe
			// fallback is deny. Better than letting an unsafe op
			// through silently.
			outcome = audit.OutcomeDenied
			errMsg = "approval broker unavailable"
			logger.Warn("tool requires approval but no broker is configured",
				"tool", t.Name)
			return ErrorResult("tool %s requires approval but the approval broker is not available", t.Name), nil
		}
		// Phase 5/D — per-tool prompt body. Send-family tools build
		// a literal "To: ... Subject: ..." string so the user reads
		// exactly what they're approving in the NSAlert.
		title, body := defaultPromptTitle(t.Name), defaultPromptBody(t.Name, args, pol)
		switch {
		case t.PromptSnapshot != nil:
			// Issue #116 — render the dialog from one fetch and hand
			// that same snapshot to the handler below.
			var serr error
			title, body, snapshot, serr = t.PromptSnapshot(ctx, args)
			if serr != nil {
				outcome = audit.OutcomeDenied
				errMsg = "prompt snapshot: " + serr.Error()
				return ErrorResult("%s: could not show this call for approval, so it was not run: %v", t.Name, serr), nil
			}
		case t.PromptBody != nil:
			title, body = t.PromptBody(args)
		}
		src, perr := m.broker.Request(ctx, approval.Request{
			Tool:   t.Name,
			Caller: callerInfo,
			Args:   args,
			Policy: *pol,
			Title:  title,
			Body:   body,
		})
		if perr != nil {
			outcome = audit.OutcomeDenied
			errMsg = perr.Error()
			if errors.Is(perr, mcperrors.ErrUserCanceled) {
				return ErrorResult("user canceled %s", t.Name), nil
			}
			return ErrorResult("approval failed: %v", perr), nil
		}
		approvalSource = src
		if httpCRUD && m.crudGrant != nil {
			m.crudGrant()
		}
	case policy.DecisionAllow:
		if approvalSource == "" {
			approvalSource = "policy"
		}
	}

	// Handler.
	res, herr := t.Handler(Context{
		Std: ctx,
		Caller: CallerInfo{
			PID:       callerInfo.PID,
			UID:       callerInfo.UID,
			Binary:    callerInfo.Binary,
			Transport: callerInfo.Transport,
		},
		Snapshot: snapshot,
	}, args)
	if herr != nil {
		if filingReserved && m.filingRelease != nil {
			m.filingRelease(filingToken)
		}
		var jr *Error
		if errors.As(herr, &jr) {
			outcome = audit.OutcomeError
			errMsg = herr.Error()
			return nil, jr
		}
		outcome = audit.OutcomeError
		errMsg = herr.Error()
		logger.Warn("tool execution failed", "tool", t.Name, "err", herr.Error())
		return ErrorResult("%s failed: %v", t.Name, herr), nil
	}
	if res == nil {
		if filingReserved && m.filingRelease != nil {
			m.filingRelease(filingToken)
		}
		outcome = audit.OutcomeError
		errMsg = "tool returned nil result with no error"
		return nil, NewError(CodeInternalError,
			fmt.Sprintf("tool %s returned nil result with no error", t.Name))
	}
	if res.IsError {
		// #128: handlers report failures (a refused send, a failed
		// SendDraft) as ErrorResult(...), nil. That is not a success.
		if filingReserved && m.filingRelease != nil {
			m.filingRelease(filingToken)
		}
		outcome = audit.OutcomeError
		errMsg = firstText(res)
		if errMsg == "" {
			errMsg = "tool returned an error result"
		}
		return res, nil
	}
	outcome = audit.OutcomeOK
	if httpFiling && m.filingAfter != nil {
		m.filingAfter(t.Name)
	}
	if (httpFiling || httpCRUD) && m.filingAudit != nil {
		auditArgs := args
		if filingFrom != "" {
			auditArgs = withFilingFrom(args, filingFrom)
		}
		m.filingAudit(t.Name, auditArgs, res)
	}
	return res, nil
}

func withFilingFrom(args json.RawMessage, from string) json.RawMessage {
	var in map[string]any
	if err := json.Unmarshal(args, &in); err != nil {
		return args
	}
	in["_from"] = from
	out, err := json.Marshal(in)
	if err != nil {
		return args
	}
	return out
}

func isRemoteFilingTool(name string) bool {
	return name == "mail_move" || name == "mail_label"
}

func isRemoteCRUDTool(name string) bool {
	switch name {
	case "labels_create", "labels_update", "folders_create", "folders_update":
		return true
	}
	return false
}

// firstText returns the first non-empty text content of res, for the
// audit error_msg of an IsError result. Redaction happens in runTool's
// deferred Complete, like every other errMsg.
func firstText(res *ToolResult) string {
	for _, c := range res.Content {
		if c.Type == "text" && c.Text != "" {
			return c.Text
		}
	}
	return ""
}

// resolveLock handles a tool call that arrived while the daemon was
// locked. Returns "" when the daemon is now unlocked and the call may
// proceed; otherwise the message to hand back to the model.
//
// The returned strings are written for the model as much as the user:
// each one says whether waiting will help, so Claude can decide
// between retrying and telling the user to go tap the sensor, rather
// than looping on a refusal it can't act on.
func (m *Middleware) resolveLock(ctx context.Context, tool, reason string, logger Logger) string {
	if m.requestUnlock == nil {
		return fmt.Sprintf("daemon is locked (%s); run `protonmcp unlock` to resume", reason)
	}
	if m.unlockGate == nil {
		m.unlockGate = newUnlockGate()
	}

	ok, why := m.unlockGate.begin()
	if !ok {
		return fmt.Sprintf("daemon is locked (%s); %s", reason, why)
	}

	logger.Warn("locked daemon: raising Touch ID unlock prompt for a tool call",
		"tool", tool, "reason", reason)
	err := m.requestUnlock(ctx)
	m.unlockGate.end(err)

	if err != nil {
		return fmt.Sprintf(
			"daemon is locked (%s) and the unlock prompt was not approved: %v — "+
				"approve the Touch ID prompt, or run `protonmcp unlock`", reason, err)
	}
	// Defensive: a nil error should mean unlocked, but re-read the
	// authoritative flag rather than assume. A concurrent lock (the
	// screen re-locking mid-prompt) lands here.
	if locked, nowReason := m.lockState(); locked {
		return fmt.Sprintf("daemon re-locked (%s) before the call could run; retry", nowReason)
	}
	return ""
}

// Logger is the minimal subset of *slog.Logger the middleware uses.
// Defined here so the middleware doesn't depend on the concrete
// logger type (makes tests trivial — pass any slog.Logger).
type Logger interface {
	Warn(msg string, args ...any)
}

// defaultPromptTitle / defaultPromptBody build the strings shown to
// the user when a tool is gated by prompt. Both run through
// SanitizePromptText (below) — SECURITY D21 / D23.
//
// Per-tool PromptBody implementations (in internal/mcptools) MUST
// also route their output through SanitizePromptText. The send-family
// builds the recipient list from raw LLM input, so the choke point
// for the NSAlert content is essential.
func defaultPromptTitle(tool string) string {
	return SanitizePromptText("Approve "+tool+"?", 120)
}

func defaultPromptBody(tool string, args json.RawMessage, _ *policy.ToolPolicy) string {
	if len(args) == 0 {
		return SanitizePromptText(tool+" was requested by an MCP client.", 4000)
	}
	return SanitizePromptText(
		tool+" was requested by an MCP client with args:\n"+string(redact.JSON(args)),
		4000,
	)
}

// SanitizePromptText is the single chokepoint for any text the
// approval broker is about to feed into NSAlert. SECURITY D21 +
// D23: LLM-supplied content (recipients, subject) routes verbatim
// into a macOS dialog, exposing the user to:
//
//  1. Terminal-escape / control-character corruption — same C0/C1
//     range internal/sanitize.Text already strips on the read path.
//  2. RTL-override / bidi spoofing — characters like U+202E flip
//     visual rendering so "alice@example.com" can read as
//     "moc.live@ecila". Strip them.
//  3. Zero-width joiners hiding additional content.
//  4. AppKit OOM from multi-MB strings. Cap.
//  5. Look-alike Unicode glyphs (Cyrillic 'а' vs Latin 'a').
//     NFKC normalization folds many compatibility forms; not a
//     full homograph defense (those need explicit allowlisting)
//     but cheap and helps.
//
// Exported so internal/mcptools' per-tool PromptBody builders can
// call it without re-implementing the same logic.
func SanitizePromptText(in string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 4000
	}
	out := sanitizePromptRunes(in)
	r := []rune(out)
	if len(r) > maxRunes {
		out = string(r[:maxRunes]) + "…[truncated]"
	}
	return out
}

// ErrPromptTooLong is returned by SanitizePromptTextStrict when the
// sanitized text is over the cap.
var ErrPromptTooLong = errors.New("approval dialog text is too long to show in full")

// SanitizePromptTextStrict is SanitizePromptText for dialogs that
// must never be truncated (issue #125). Truncation can cut off the
// fields that decide the call, such as a trailing BCC line on a send,
// so a dialog over maxRunes is refused with ErrPromptTooLong instead.
// The length is measured after normalization and stripping, on the
// exact text the user would see.
func SanitizePromptTextStrict(in string, maxRunes int) (string, error) {
	if maxRunes <= 0 {
		maxRunes = 4000
	}
	out := sanitizePromptRunes(in)
	if n := utf8.RuneCountInString(out); n > maxRunes {
		return "", fmt.Errorf("%w (%d characters, limit %d)", ErrPromptTooLong, n, maxRunes)
	}
	return out, nil
}

// sanitizePromptRunes is the normalize-and-strip half of
// SanitizePromptText, without the length cap.
func sanitizePromptRunes(in string) string {
	in = norm.NFKC.String(in)
	var b strings.Builder
	b.Grow(len(in))
	for _, r := range in {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20:
			// C0 controls — drop.
		case r == 0x85:
			// NEL (next line). Inside the C1 range below, but named
			// on its own: it renders as a line break (issue #125).
		case r >= 0x7f && r <= 0x9f:
			// DEL + C1 controls — drop.
		case r == 0x2028 || r == 0x2029:
			// LINE / PARAGRAPH SEPARATOR. They render as line
			// breaks, so a value could fake an extra dialog line
			// such as "To: …" (issue #125). Only '\n' separates
			// dialog lines.
		case r == 0x200e || r == 0x200f, // LRM / RLM
			r == 0x061c,                                                     // ARABIC LETTER MARK
			r == 0x202a, r == 0x202b, r == 0x202c, r == 0x202d, r == 0x202e, // bidi embed / override
			r == 0x2066, r == 0x2067, r == 0x2068, r == 0x2069: // bidi isolate
			// Drop bidi-control codepoints entirely.
		case r == 0x200b || r == 0x200c || r == 0x200d || r == 0xfeff,
			r >= 0x2060 && r <= 0x2064: // word joiner, invisible operators
			// Zero-width / invisible characters — drop.
		case disallowedPromptRune(r):
			// Soft hyphen, CGJ, Hangul fillers, variation selectors,
			// tag characters, and dot lookalikes. They are invisible
			// or confusable and must not reach a dialog. Recipients
			// are additionally held to an ASCII allowlist.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ContainsDisallowedPromptRune reports whether s contains a character
// that must not appear in text we both display and send: bidi controls,
// soft hyphen, CGJ, Hangul fillers, variation selectors, tag characters,
// and dot lookalikes. The dialog sanitizer drops these; sending the
// original would hide them from the person approving.
func ContainsDisallowedPromptRune(s string) bool {
	for _, r := range s {
		if disallowedPromptRune(r) {
			return true
		}
	}
	return false
}

func disallowedPromptRune(r rune) bool {
	switch r {
	case 0x00ad, // soft hyphen
		0x034f,                 // combining grapheme joiner
		0x115f, 0x1160, 0x3164, // Hangul fillers
		0xffa0,                 // halfwidth Hangul filler
		0x3002, 0xff0e, 0xff61: // ideographic / fullwidth / halfwidth full stop
		return true
	}
	if r >= 0xfe00 && r <= 0xfe0f { // variation selectors
		return true
	}
	if r >= 0xe0100 && r <= 0xe01ef { // variation selectors supplement
		return true
	}
	if r >= 0xe0000 && r <= 0xe007f { // tags
		return true
	}
	// Bidi controls. The sanitizer also drops these; naming them here
	// lets the send path reject the original text instead of only
	// hiding the controls on screen.
	switch r {
	case 0x200e, 0x200f, 0x061c,
		0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
		0x2066, 0x2067, 0x2068, 0x2069:
		return true
	}
	return false
}

// updateDecision backfills policy_decision into the audit row that
// Begin created with an empty decision. Defined here rather than on
// audit.Writer because it's specific to the middleware's pipeline
// (audit doesn't know about policy.Decision strings).
func updateDecision(ctx context.Context, w *audit.Writer, id int64, decision string) error {
	return w.SetDecision(ctx, id, decision)
}
