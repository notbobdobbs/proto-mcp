package proton

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/go-resty/resty/v2"
)

// The SDK builds its client with resty.New(), which leaves CheckRedirect
// nil. Go's default policy follows the redirect and copies every header
// except Authorization and Cookie. The human-verification headers are
// not on that list, so a cross-host 302 carries the token to the new host.
func TestDefaultRestyForwardsHVAcrossHosts(t *testing.T) {
	const token = "hv-token-should-not-leave"
	var got atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("x-pm-human-verification-token"))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(other.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/landed", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	c := resty.New()
	resp, err := c.R().
		SetHeader("x-pm-human-verification-token", token).
		SetHeader("x-pm-human-verification-token-type", "captcha").
		Post(origin.URL + "/auth/v4")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if resp.StatusCode() != http.StatusNoContent {
		t.Fatalf("status %d, want the redirect target", resp.StatusCode())
	}
	if got.Load() != token {
		t.Fatalf("cross-host request token = %v, want the HV token forwarded by the default client", got.Load())
	}
}

func TestRedirectGuardStopsAuthAndHV(t *testing.T) {
	const token = "hv-token-should-not-leave"
	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(other.Close)

	for _, path := range []string{"/auth/v4", "/core/v4/users"} {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/landed", http.StatusFound)
		}))
		c := resty.New()
		installRedirectGuard(c)
		req := c.R()
		if path != "/auth/v4" {
			req.SetHeader("x-pm-human-verification-token", token)
			req.SetHeader("x-pm-human-verification-token-type", "ownership-email")
		}
		resp, err := req.Post(origin.URL + path)
		origin.Close()
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if resp.StatusCode() != http.StatusFound {
			t.Fatalf("%s status %d, want the unfollowed 302", path, resp.StatusCode())
		}
	}
	if otherHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times", otherHits.Load())
	}
}

func TestNewManagerInstallsRedirectGuardAtBuild(t *testing.T) {
	m := NewManager(nil)
	t.Cleanup(m.Close)
	hc := managerResty(m).GetClient()
	if hc.CheckRedirect == nil {
		t.Fatal("CheckRedirect was not set when the manager was built")
	}
	req := httptest.NewRequest(http.MethodPost, "https://mail-api.proton.me/auth/v4", nil)
	if err := hc.CheckRedirect(req, []*http.Request{req}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("auth redirect: %v", err)
	}
}

func TestLeavesHostIgnoresDefaultHTTPSPort(t *testing.T) {
	orig := httptest.NewRequest(http.MethodGet, "https://mail-api.proton.me/core/v4/users", nil)
	same := httptest.NewRequest(http.MethodGet, "https://mail-api.proton.me:443/core/v4/users/me", nil)
	if leavesOrigin(same, orig) {
		t.Fatal("explicit 443 was treated as a different origin")
	}
	other := httptest.NewRequest(http.MethodGet, "https://evil.example/landed", nil)
	if !leavesOrigin(other, orig) {
		t.Fatal("a different host was allowed")
	}
	downgrade := httptest.NewRequest(http.MethodGet, "http://mail-api.proton.me:443/core/v4/users", nil)
	if !leavesOrigin(downgrade, orig) {
		t.Fatal("https to http on port 443 was treated as the same origin")
	}
	// U+0130 lowercases to ASCII "i" before IDNA, so a raw ToLower
	// makes this look like mail-api.proton.me.
	dotted := httptest.NewRequest(http.MethodGet, "https://maİl-api.proton.me/core/v4/users", nil)
	if !leavesOrigin(dotted, orig) {
		t.Fatal("dotted capital I host was treated as mail-api.proton.me")
	}
	upper := httptest.NewRequest(http.MethodGet, "https://MAIL-API.PROTON.ME/core/v4/users", nil)
	if leavesOrigin(upper, orig) {
		t.Fatal("ASCII case difference was treated as a different origin")
	}
}

func TestNewManagerRefusesDottedIHostAndAllowsASCIICase(t *testing.T) {
	m := NewManager(nil)
	t.Cleanup(m.Close)
	orig := httptest.NewRequest(http.MethodGet, "https://mail-api.proton.me/core/v4/users", nil)
	dotted := httptest.NewRequest(http.MethodGet, "https://maİl-api.proton.me/core/v4/users", nil)
	err := managerResty(m).GetClient().CheckRedirect(dotted, []*http.Request{orig})
	if !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("dotted I host: %v", err)
	}
	upper := httptest.NewRequest(http.MethodGet, "https://MAIL-API.PROTON.ME/core/v4/users", nil)
	if err := managerResty(m).GetClient().CheckRedirect(upper, []*http.Request{orig}); err != nil {
		t.Fatalf("ASCII case: %v", err)
	}
}

func TestNewManagerRefusesHTTPSToHTTPOnSamePort(t *testing.T) {
	m := NewManager(nil)
	t.Cleanup(m.Close)
	orig := httptest.NewRequest(http.MethodGet, "https://mail-api.proton.me/core/v4/users", nil)
	orig.Header.Set("X-Pm-Uid", "uid-must-stay-on-tls")
	next := httptest.NewRequest(http.MethodGet, "http://mail-api.proton.me:443/core/v4/users", nil)
	err := managerResty(m).GetClient().CheckRedirect(next, []*http.Request{orig})
	if !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("scheme downgrade: %v", err)
	}
}

func TestNewManagerRefusesCrossHostRedirectOffAuth(t *testing.T) {
	const uid = "uid-must-not-leave"
	var otherHits atomic.Int32
	var sawUID atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		sawUID.Store(r.Header.Get("X-Pm-Uid"))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(other.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/landed", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	m := NewManager(nil)
	t.Cleanup(m.Close)
	c := managerResty(m)
	c.SetBaseURL(origin.URL)
	resp, err := c.R().SetHeader("X-Pm-Uid", uid).Get("/core/v4/users")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if otherHits.Load() != 0 {
		t.Fatalf("cross-host target was hit %d times (X-Pm-Uid=%v)", otherHits.Load(), sawUID.Load())
	}
	if resp.StatusCode() != http.StatusFound {
		t.Fatalf("status %d, want the unfollowed 302", resp.StatusCode())
	}
}

func TestRedirectGuardAllowsOrdinaryRedirect(t *testing.T) {
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			http.Redirect(w, r, srv.URL+"/done", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	c := resty.New()
	installRedirectGuard(c)
	resp, err := c.R().Get(srv.URL + "/core/v4/users")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode() != http.StatusNoContent {
		t.Fatalf("status %d, want the followed redirect", resp.StatusCode())
	}
	if hits.Load() != 2 {
		t.Fatalf("hits = %d, want 2", hits.Load())
	}
}
