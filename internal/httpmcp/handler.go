package httpmcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/just-an-oldsalt/proto-mcp/internal/audit"
	"github.com/just-an-oldsalt/proto-mcp/internal/httpconfig"
	"github.com/just-an-oldsalt/proto-mcp/internal/keystore"
	"github.com/just-an-oldsalt/proto-mcp/internal/mcp"
	"github.com/just-an-oldsalt/proto-mcp/internal/secret"
)

const (
	bodyCap       = 8 << 20
	maxSessions   = 8
	sessionIdle   = 15 * time.Minute
	authFailLimit = 10
	inFlightLimit = 2
	requestLimit  = 45 * time.Second
)

// TokenFunc loads the current bearer token. It is called on every
// request and is not cached.
type TokenFunc func() (secret.Secret, error)

// Service is the loopback Streamable HTTP door. A disabled config or
// a missing token leaves it with no listener.
type Service struct {
	MCP   *mcp.Server
	Path  string
	Token TokenFunc
	Now   func() time.Time
	Clock *UnlockClock
	Reads *ReadCap
	// Audit records the auto-disable row. Nil skips that row.
	Audit *audit.Writer
	// Notify posts the auto-disable notice. Nil uses OSNotify.
	// A returned error does not undo the disable.
	Notify func(string) error

	mu     sync.Mutex
	failMu sync.Mutex
	// memDay and memFails count failed sign-ins even when the counter
	// file cannot be written. blocked stays set until http enable
	// clears it, including when both disable writes failed.
	memDay         string
	memFails       int
	blocked        bool
	blockedAt      int64
	tokenStoreWarn time.Time
	// deferred holds bad-Origin and per-minute lockout detail until
	// the next save. Request handling writes it at most about once a
	// second. A timer writes the rest about a second after the last
	// change, and Close writes whatever is left. failMu guards it.
	deferred      httpconfig.AuthTrace
	deferredDay   string
	deferredSave  time.Time
	deferredTimer *time.Timer
	deferredGen   uint64
	// warnedMem remembers a warning whose notification was posted
	// when the flag file could not be saved. failMu guards it.
	warnedMem bool
	// saveWarned persists that flag. Nil uses httpconfig.MarkWarned.
	saveWarned func(path string, now time.Time) error
	cfg        httpconfig.Config
	ln         net.Listener
	httpSrv    *http.Server
	sessions   map[string]*hsess
	tokenFP    [32]byte
	haveFP     bool
	authFails  *window
	perMinute  *window
	inFlight   chan struct{}
}

type hsess struct {
	conn    *mcp.Conn
	claimed string
	last    time.Time
}

type window struct {
	mu   sync.Mutex
	hits []time.Time
}

func (w *window) count(now time.Time) int {
	cutoff := now.Add(-time.Minute)
	kept := make([]time.Time, 0, len(w.hits))
	for _, t := range w.hits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	w.hits = kept
	return len(kept)
}

func (w *window) over(now time.Time, limit int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.count(now) >= limit
}

func (w *window) add(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.count(now)
	w.hits = append(w.hits, now)
}

func (w *window) allow(now time.Time, limit int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.count(now) >= limit {
		return false
	}
	w.hits = append(w.hits, now)
	return true
}

func New(mcpSrv *mcp.Server, path string, token TokenFunc) *Service {
	s := &Service{
		MCP:       mcpSrv,
		Path:      path,
		Token:     token,
		Now:       time.Now,
		sessions:  map[string]*hsess{},
		authFails: &window{},
		perMinute: &window{},
		inFlight:  make(chan struct{}, inFlightLimit),
	}
	// A restarted daemon must not forget failures already stored today.
	s.failMu.Lock()
	s.adoptStoredCount(s.now())
	s.failMu.Unlock()
	return s
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Reload re-reads http.yaml. A bad file, a disabled file, or a missing
// token closes the listener and drops sessions. The previous enabled
// config is not kept. A changed token drops sessions immediately.
// The returned error never includes the token; callers should still
// pass it through SafeError before logging.
func (s *Service) Reload() error {
	cfg, loadErr := httpconfig.Load(s.Path)
	fp, have := s.currentFP()
	// An auto-disable sticks until `protonmcp http enable` clears it.
	// A hand-edit of http.yaml plus SIGHUP does not.
	blocked := s.autoDisableBlocks(s.now())
	s.mu.Lock()
	var ret error
	if loadErr != nil {
		s.cfg.Enabled = false
		s.sessions = map[string]*hsess{}
		s.haveFP = false
		s.stopLocked()
		ret = loadErr
	} else {
		s.cfg = cfg
		if blocked || !cfg.Enabled || !have {
			s.cfg.Enabled = cfg.Enabled && !blocked
			s.sessions = map[string]*hsess{}
			s.haveFP = false
			s.stopLocked()
		} else {
			if s.haveFP && s.tokenFP != fp {
				s.sessions = map[string]*hsess{}
			}
			s.tokenFP = fp
			s.haveFP = true
			if s.ln == nil {
				ln, lerr := Listen(cfg.Listen)
				if lerr != nil {
					ret = lerr
				} else {
					srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
					s.ln = ln
					s.httpSrv = srv
					go func() { _ = srv.Serve(ln) }()
				}
			}
		}
	}
	st, path := s.snapshotLocked()
	s.mu.Unlock()
	writeDoor(path, st)
	return ret
}

func (s *Service) currentFP() (fp [32]byte, ok bool) {
	if s.Token == nil {
		return fp, false
	}
	tok, err := s.Token()
	if err != nil {
		return fp, false
	}
	defer tok.Zero()
	if len(tok.Bytes()) != keystore.HTTPTokenLen {
		return fp, false
	}
	return sha256.Sum256(tok.Bytes()), true
}

func (s *Service) stopLocked() {
	srv := s.httpSrv
	ln := s.ln
	s.httpSrv = nil
	s.ln = nil
	// Close the listener before returning so the status file can say
	// the door is down without waiting out in-flight requests.
	// Shutdown's drain otherwise blocks Reload for up to 2s, and
	// `http status` keeps the previous listening flag for that long.
	if ln != nil {
		_ = ln.Close()
	}
	if srv == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := srv.Shutdown(ctx)
		cancel()
		if err != nil {
			_ = srv.Close()
		}
	}()
}

func (s *Service) snapshotLocked() (httpconfig.DoorState, string) {
	st := httpconfig.DoorState{
		PID:       os.Getpid(),
		Listening: s.ln != nil,
		Sessions:  len(s.sessions),
	}
	if s.Clock != nil {
		st.UnlockUnix = s.Clock.Unix()
	}
	if s.Path == "" {
		return st, ""
	}
	return st, httpconfig.DoorStatePath(s.Path)
}

func writeDoor(path string, st httpconfig.DoorState) {
	if path == "" {
		return
	}
	_ = httpconfig.WriteDoorState(path, st)
}

// Publish writes the live door file for status and doctor.
func (s *Service) Publish() {
	s.mu.Lock()
	st, path := s.snapshotLocked()
	s.mu.Unlock()
	writeDoor(path, st)
}

// tokenHex matches the clipboard encoding of the bearer token.
var tokenHex = regexp.MustCompile(`[0-9a-fA-F]{64}`)

// SafeError is err's text with any 64-hex token replaced. Log this,
// not the raw error, when a reload or listen failure is reported.
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	return tokenHex.ReplaceAllString(err.Error(), "[redacted]")
}

// Close saves any pending auth-failure detail, then stops the listener.
func (s *Service) Close() {
	s.failMu.Lock()
	s.flushDeferredLocked(s.now())
	s.failMu.Unlock()
	s.mu.Lock()
	s.stopLocked()
	s.mu.Unlock()
}

// Listening reports whether a TCP listener is open.
func (s *Service) Listening() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ln != nil
}

// Addr is the bound address, or "" when nothing is listening.
func (s *Service) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Label is the configured caller label, or "remote".
func (s *Service) Label() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.CallerLabel == "" {
		return "remote"
	}
	return s.cfg.CallerLabel
}

// UnlockHours is the absolute unlock window. 0 means 8.
func (s *Service) UnlockHours() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.MaxUnlockHours <= 0 {
		return 8
	}
	return s.cfg.MaxUnlockHours
}

// MaxReads is the daily remote read cap. 0 means 500.
func (s *Service) MaxReads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.MaxRemoteReadsPerDay <= 0 {
		return 500
	}
	return s.cfg.MaxRemoteReadsPerDay
}

// Allows reports whether name is on the current remote tool list.
func (s *Service) Allows(name string) bool {
	s.mu.Lock()
	tools := append([]string(nil), s.cfg.RemoteTools...)
	s.mu.Unlock()
	for _, t := range tools {
		if t == name {
			return true
		}
	}
	return false
}

// Handler is the /mcp handler. Tests call it without Listen.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if !LoopbackRemote(r.RemoteAddr) {
		http.Error(w, "", http.StatusForbidden)
		return
	}
	now := s.now()
	if s.authFails.over(now, authFailLimit) {
		s.noteAuthEvent(now, authEvent(r, httpconfig.ReasonRateLimited, now))
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	// A bearer in the query is never accepted, even when the
	// Authorization header is also present. It counts as a failure
	// for every method, including GET and DELETE. The query is not logged.
	if hasBearerQuery(r) {
		s.authFails.add(now)
		s.recordAuthFailure(r.Context(), now, authEvent(r, httpconfig.ReasonQueryToken, now))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodOptions:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	case http.MethodDelete, http.MethodPost:
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if !hostOK(r.Host, cfg.AllowedHosts) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if !originOK(r.Header.Get("Origin"), cfg.AllowedOrigins) {
		s.noteAuthEvent(now, authEvent(r, httpconfig.ReasonBadOrigin, now))
		w.WriteHeader(http.StatusForbidden)
		return
	}
	tok, err := s.bearer(r)
	if err != nil {
		if errors.Is(err, errTokenStore) {
			// Same per-minute bucket as a bad bearer, so a Keychain
			// outage cannot be used to hammer the door. It is not a
			// failed sign-in, so the daily counter is left alone.
			s.authFails.add(now)
			if s.noteTokenStoreWarn(now) {
				slog.Warn("remote door could not read the bearer token", "err", SafeError(err))
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		s.authFails.add(now)
		s.recordAuthFailure(r.Context(), now, authEvent(r, rejectReason(r), now))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	defer zero(tok)
	s.noteToken(tok)
	if r.Method == http.MethodDelete {
		s.deleteSession(w, r)
		return
	}

	if proto := r.Header.Get("MCP-Protocol-Version"); proto != "" && proto != "2025-06-18" && proto != "2025-03-26" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.ContentLength > bodyCap {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, bodyCap+1))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(body) > bodyCap {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	limit := cfg.MaxRequestsPerMinute
	if limit <= 0 {
		limit = 60
	}
	if !s.perMinute.allow(now, limit) {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	select {
	case s.inFlight <- struct{}{}:
		defer func() { <-s.inFlight }()
	default:
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}

	var req mcp.Request
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusOK, &mcp.Response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: mcp.NewError(mcp.CodeParseError, "parse error")})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
	defer cancel()
	ctx = withCaller(ctx, cfg)

	if req.Method == "initialize" {
		s.serveInitialize(w, ctx, &req)
		return
	}
	sess := s.session(r.Header.Get("Mcp-Session-Id"))
	if sess == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ctx = withCaller(ctx, cfg)
	if sess.claimed != "" {
		ctx = callerClaim(ctx, sess.claimed)
	}
	resp := s.MCP.Dispatch(ctx, sess.conn, &req)
	if req.IsNotification() {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) serveInitialize(w http.ResponseWriter, ctx context.Context, req *mcp.Request) {
	conn := &mcp.Conn{}
	resp := s.MCP.Dispatch(ctx, conn, req)
	if resp.Error != nil {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	id := newSessionID()
	s.mu.Lock()
	s.sweepLocked(s.now())
	if len(s.sessions) >= maxSessions {
		s.dropOldestLocked()
	}
	s.sessions[id] = &hsess{conn: conn, claimed: clientName(req.Params), last: s.now()}
	s.mu.Unlock()
	s.Publish()
	w.Header().Set("Mcp-Session-Id", id)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) deleteSession(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("Mcp-Session-Id")
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
	s.Publish()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) session(id string) *hsess {
	if id == "" {
		return nil
	}
	s.mu.Lock()
	dropped := s.sweepLocked(s.now())
	sess := s.sessions[id]
	if sess != nil {
		sess.last = s.now()
	}
	st, path := s.snapshotLocked()
	s.mu.Unlock()
	if dropped {
		writeDoor(path, st)
	}
	return sess
}

func (s *Service) sweepLocked(now time.Time) bool {
	dropped := false
	for id, sess := range s.sessions {
		if now.Sub(sess.last) > sessionIdle {
			delete(s.sessions, id)
			dropped = true
		}
	}
	return dropped
}

func (s *Service) dropOldestLocked() {
	var oldest string
	var at time.Time
	for id, sess := range s.sessions {
		if oldest == "" || sess.last.Before(at) {
			oldest = id
			at = sess.last
		}
	}
	if oldest != "" {
		delete(s.sessions, oldest)
	}
}

// noteTokenStoreWarn is true for at most one Keychain warning per minute.
func (s *Service) noteTokenStoreWarn(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.tokenStoreWarn.IsZero() && now.Sub(s.tokenStoreWarn) < time.Minute {
		return false
	}
	s.tokenStoreWarn = now
	return true
}

// errTokenRejected is a bad or missing bearer. errTokenStore is a
// failure to read the Keychain (or whatever Token uses). A store
// error is not a failed sign-in.
var (
	errTokenRejected = errors.New("httpmcp: bearer rejected")
	errTokenStore    = errors.New("httpmcp: token store")
)

func authEvent(r *http.Request, reason string, now time.Time) httpconfig.AuthEvent {
	ip := httpconfig.FunnelClientIP(r.Header.Get("Tailscale-Funnel-Request"), r.Header.Get("X-Forwarded-For"))
	path := ""
	if r.URL != nil {
		path = r.URL.Path
	}
	return httpconfig.AuthEvent{
		Reason:  reason,
		Source:  httpconfig.ClientSource(ip, r.RemoteAddr),
		Agent:   r.Header.Get("User-Agent"),
		Request: r.Method + " " + path,
		At:      now,
	}
}

func rejectReason(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.TrimSpace(h) == "" {
		return httpconfig.ReasonMissingHeader
	}
	const p = "Bearer "
	if len(h) < len(p) || !strings.EqualFold(h[:len(p)], p) {
		return httpconfig.ReasonBadScheme
	}
	return httpconfig.ReasonWrongToken
}

func (s *Service) bearer(r *http.Request) ([]byte, error) {
	if s.Token == nil {
		return nil, errTokenRejected
	}
	stored, err := s.Token()
	if err != nil {
		if errors.Is(err, keystore.ErrHTTPTokenNotFound) {
			return nil, errTokenRejected
		}
		return nil, fmt.Errorf("%w: %s", errTokenStore, SafeError(err))
	}
	defer stored.Zero()
	if len(stored.Bytes()) != keystore.HTTPTokenLen {
		return nil, errTokenRejected
	}
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) < len(p) || !strings.EqualFold(h[:len(p)], p) {
		return nil, errTokenRejected
	}
	presented := strings.TrimSpace(h[len(p):])
	if !keystore.HTTPTokenMatches(stored.Bytes(), presented) {
		return nil, errTokenRejected
	}
	out := make([]byte, len(stored.Bytes()))
	copy(out, stored.Bytes())
	return out, nil
}

func (s *Service) noteToken(raw []byte) {
	fp := sha256.Sum256(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.haveFP && s.tokenFP != fp {
		s.sessions = map[string]*hsess{}
	}
	s.tokenFP = fp
	s.haveFP = true
}

func hasBearerQuery(r *http.Request) bool {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return false
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return true
	}
	for key, vals := range q {
		switch strings.ToLower(key) {
		case "token", "access_token", "authorization", "bearer":
			return true
		}
		for _, v := range vals {
			if looksLikeBearer(v) {
				return true
			}
		}
	}
	return false
}

func looksLikeBearer(v string) bool {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(strings.ToLower(v), "bearer ") {
		return true
	}
	if len(v) == 64 && isHex(v) {
		return true
	}
	return false
}

func isHex(s string) bool {
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

func hostOK(host string, allowed []string) bool {
	host = strings.TrimSpace(host)
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), host) {
			return true
		}
	}
	return false
}

// originOK allows a missing Origin. A present Origin, including a
// loopback one, must be an exact allowed_origins entry. allowed_hosts
// is not consulted. "null" is present and is rejected unless listed.
func originOK(origin string, allowed []string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return true
	}
	for _, a := range allowed {
		if a == origin {
			return true
		}
	}
	return false
}

func withCaller(ctx context.Context, cfg httpconfig.Config) context.Context {
	return callerWith(ctx, cfg.CallerLabel)
}

func clientName(params json.RawMessage) string {
	var p struct {
		ClientInfo struct {
			Name string `json:"name"`
		} `json:"clientInfo"`
	}
	_ = json.Unmarshal(params, &p)
	var b strings.Builder
	for _, r := range p.ClientInfo.Name {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 128 {
			break
		}
	}
	return b.String()
}

func newSessionID() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
