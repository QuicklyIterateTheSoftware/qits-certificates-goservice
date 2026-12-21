package ingress_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/ingress"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

const (
	domain      = "example.test"
	liveSession = "live-session-cookie"
	anchors     = "/certificates/api/anchors"
	status      = "/certificates/api/public-certificate/status"
	openapi     = "/certificates/q/openapi"
	swaggerUI   = "/certificates/q/swagger-ui"
)

// gateFixture is the gate in front of an echo handler that says who it let in.
type gateFixture struct {
	handler   http.Handler
	idp       *testkit.Idp
	reached   atomic.Int32
	introspec atomic.Int32
}

// sessionIdp answers the session introspection the SessionGate makes: one
// live cookie, every other one refused.
func sessionIdp(t *testing.T, calls *atomic.Int32) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/sessions/introspect" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		var body struct{ Token string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Token != liveSession {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"userId": "u-1", "username": "alice", "roles": []string{"qits:user"},
			"expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func newGate(t *testing.T, cors bool) *gateFixture {
	t.Helper()
	f := &gateFixture{idp: testkit.NewIdp(t)}
	sessions := sessionIdp(t, &f.introspec)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := &auth.ClientCredentials{TokenURL: f.idp.URL + "/token", ClientID: "dev-qits-certificates", ClientSecret: "secret"}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.reached.Add(1)
		who := "anonymous"
		if c := auth.ClaimsFrom(r.Context()); c != nil {
			who = "bearer:" + c.Subject
		} else if s := auth.SessionFrom(r.Context()); s != nil {
			who = "session:" + s.Username
		}
		_, _ = fmt.Fprint(w, who)
	})
	f.handler = ingress.Wrap(echo, ingress.Options{
		// What a caller sets here is overwritten: there is no open mode.
		Gate: &auth.Normalizer{
			Validator:      &auth.Validator{IdpURL: f.idp.URL},
			Client:         client,
			IdpURL:         f.idp.URL,
			Domain:         domain,
			Log:            log,
			AnonymousPaths: []string{"/"},
			HealthPaths:    []string{status},
		},
		Sessions: &auth.SessionGate{Client: client, IdpURL: sessions, Domain: domain, Log: log, Paths: []string{"/nothing"}},
		CORS:     cors,
		Domain:   domain,
	})
	return f
}

type call struct {
	method string
	target string
	header map[string]string
}

func (f *gateFixture) do(c call) *httptest.ResponseRecorder {
	method := c.method
	if method == "" {
		method = http.MethodGet
	}
	r := httptest.NewRequest(method, c.target, nil)
	r.Host = "certificates.qits." + domain
	for k, v := range c.header {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, r)
	return rec
}

func TestWrapRefusesToStartOpen(t *testing.T) {
	validator := &auth.Validator{IdpURL: "http://127.0.0.1:1/idp"}
	client := &auth.ClientCredentials{ClientID: "id", ClientSecret: "secret"}
	for name, o := range map[string]ingress.Options{
		"no gate":      {Sessions: &auth.SessionGate{Client: client, Domain: domain}},
		"no validator": {Gate: &auth.Normalizer{}, Sessions: &auth.SessionGate{Client: client, Domain: domain}},
		"no sessions":  {Gate: &auth.Normalizer{Validator: validator}},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("Wrap did not panic")
				}
			}()
			ingress.Wrap(http.NotFoundHandler(), o)
		})
	}
}

// DirectIngressTest#theAnchorsAndHealthStayOpenOnEveryPort and
// #everyOtherPathNeedsACredentialOnEveryPort, at the gate.
func TestAnonymousRequests(t *testing.T) {
	f := newGate(t, false)
	for _, tc := range []struct {
		target string
		want   int
	}{
		{anchors, http.StatusOK},
		{"/certificates/q/health", http.StatusOK},
		{"/certificates/q/health/live", http.StatusOK},
		{"/certificates/q/health/ready", http.StatusOK},
		// Only the exact anchors path: rotate is the admin's.
		{anchors + "/rotate", http.StatusUnauthorized},
		{anchors + "/anything", http.StatusUnauthorized},
		{status, http.StatusUnauthorized},
		{"/certificates/api/public-certificate", http.StatusUnauthorized},
		{"/certificates/q/metrics", http.StatusUnauthorized},
		{"/certificates/q/healthz", http.StatusUnauthorized},
		{openapi, http.StatusUnauthorized},
		{swaggerUI + "/index.html", http.StatusUnauthorized},
		// A non-canonical spelling of an open path is not open.
		{"/certificates/q/health/%6Cive", http.StatusUnauthorized},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rec := f.do(call{method: method, target: tc.target})
			if rec.Code != tc.want {
				t.Errorf("%s %s = %d, want %d; body=%s", method, tc.target, rec.Code, tc.want, rec.Body)
				continue
			}
			if tc.want == http.StatusOK {
				if rec.Body.String() != "anonymous" {
					t.Errorf("%s %s reached the service as %q", method, tc.target, rec.Body)
				}
				continue
			}
			challenges := rec.Header().Values("WWW-Authenticate")
			if len(challenges) != 2 || !strings.HasPrefix(challenges[0], "Bearer ") || !strings.HasPrefix(challenges[1], "Basic ") {
				t.Errorf("%s %s challenges = %q, want Bearer then Basic", method, tc.target, challenges)
			}
		}
	}
}

func TestACredentialIsAlwaysChecked(t *testing.T) {
	f := newGate(t, false)
	good := f.idp.Mint(t, []string{auth.RoleSystem}, map[string]any{"sub": "dev-qits-deployments"})
	for _, tc := range []struct {
		name   string
		target string
		auth   string
		want   int
		body   string
	}{
		{"bearer on a gated path", status, "Bearer " + good, http.StatusOK, "bearer:dev-qits-deployments"},
		{"lower-case scheme", status, "bearer " + good, http.StatusOK, "bearer:dev-qits-deployments"},
		{"bearer on the anchors", anchors, "Bearer " + good, http.StatusOK, "bearer:dev-qits-deployments"},
		{"bad bearer on the anchors", anchors, "Bearer not-a-jwt", http.StatusUnauthorized, ""},
		{"bad bearer on health", "/certificates/q/health/live", "Bearer not-a-jwt", http.StatusUnauthorized, ""},
		{"bad bearer on a gated path", status, "Bearer not-a-jwt", http.StatusUnauthorized, ""},
		{"unknown scheme", status, "Token " + good, http.StatusUnauthorized, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.do(call{target: tc.target, header: map[string]string{"Authorization": tc.auth}})
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.want, rec.Body)
			}
			if tc.body != "" && rec.Body.String() != tc.body {
				t.Fatalf("body = %q, want %q", rec.Body, tc.body)
			}
			if tc.want == http.StatusUnauthorized && strings.HasPrefix(tc.auth, "Bearer") &&
				!strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
				t.Fatalf("challenge %q does not say the token is invalid", rec.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

func TestAmbiguousPathsAre400BeforeAnyCheck(t *testing.T) {
	f := newGate(t, false)
	good := f.idp.Mint(t, []string{auth.RoleSystem}, nil)
	for _, target := range []string{
		"/certificates/api/%2e%2e/api/anchors",
		"/certificates/api/anchors%2Frotate",
		"/certificates/q/health/%2E/live",
		"/certificates/q/health%5Clive",
		"/certificates/q/health/../../api/public-certificate",
	} {
		for _, authz := range []string{"", "Bearer " + good} {
			rec := f.do(call{target: target, header: map[string]string{"Authorization": authz}})
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s (auth %t) = %d, want 400", target, authz != "", rec.Code)
				continue
			}
			if !strings.Contains(rec.Body.String(), "dot segment or an escaped slash") ||
				!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
				t.Errorf("%s: body %q ct %q", target, rec.Body, rec.Header().Get("Content-Type"))
			}
		}
	}
	if n := f.reached.Load(); n != 0 {
		t.Fatalf("an ambiguous path reached the service %d times", n)
	}
}

func TestBrowsersAreSentToLogin(t *testing.T) {
	f := newGate(t, false)
	navigate := map[string]string{"Accept": "text/html,application/xhtml+xml"}

	// A navigation with no session is redirected to the idp's login page.
	rec := f.do(call{target: status, header: navigate})
	if rec.Code != http.StatusFound {
		t.Fatalf("navigation = %d, want 302; body=%s", rec.Code, rec.Body)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://idp.qits."+domain+"/idp/login?") ||
		!strings.Contains(loc, "return_host=certificates.qits."+domain) ||
		!strings.Contains(loc, "return_path=%2Fcertificates%2Fapi%2Fpublic-certificate%2Fstatus") {
		t.Fatalf("Location = %q", loc)
	}

	// A fetch from a page is refused with the login link and no Basic challenge
	// a browser would turn into a password prompt.
	rec = f.do(call{target: status, header: map[string]string{"Sec-Fetch-Mode": "cors"}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("browser fetch = %d, want 401", rec.Code)
	}
	if got := rec.Header().Values("WWW-Authenticate"); len(got) != 0 {
		t.Fatalf("browser fetch carries WWW-Authenticate %q", got)
	}
	var refused map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &refused); err != nil || refused["login"] == "" {
		t.Fatalf("refusal body %q: %v", rec.Body, err)
	}

	// A live session cookie does not open the API itself: only the
	// documentation paths take one.
	rec = f.do(call{target: status, header: map[string]string{"Accept": "text/html", "Cookie": auth.DefaultSessionCookie + "=" + liveSession}})
	if rec.Code != http.StatusFound {
		t.Fatalf("session cookie on the API = %d, want 302", rec.Code)
	}

	// The open paths stay open for a browser too, and a bearer still wins.
	if rec := f.do(call{target: anchors, header: navigate}); rec.Code != http.StatusOK {
		t.Fatalf("browser on the anchors = %d, want 200", rec.Code)
	}
	good := f.idp.Mint(t, []string{auth.RoleSystem}, nil)
	rec = f.do(call{target: status, header: map[string]string{"Accept": "text/html", "Authorization": "Bearer " + good}})
	if rec.Code != http.StatusOK {
		t.Fatalf("browser with a bearer = %d, want 200", rec.Code)
	}
	if f.introspec.Load() != 0 {
		t.Fatalf("a cookie off the documentation paths was introspected")
	}
}

func TestSessionCookieOpensTheDocumentation(t *testing.T) {
	f := newGate(t, false)
	live := auth.DefaultSessionCookie + "=" + liveSession
	dead := auth.DefaultSessionCookie + "=expired"
	for _, tc := range []struct {
		name   string
		method string
		target string
		header map[string]string
		want   int
		check  func(t *testing.T, rec *httptest.ResponseRecorder)
	}{
		{name: "openapi", target: openapi, header: map[string]string{"Cookie": live}, want: http.StatusOK,
			check: body("session:alice")},
		{name: "swagger-ui base", target: swaggerUI, header: map[string]string{"Cookie": live}, want: http.StatusOK,
			check: body("session:alice")},
		{name: "swagger-ui asset", target: swaggerUI + "/index.html", header: map[string]string{"Cookie": live, "Accept": "text/html"},
			want: http.StatusOK, check: body("session:alice")},
		{name: "a write from a platform page", method: http.MethodPost, target: openapi,
			header: map[string]string{"Cookie": live, "Origin": "https://qits." + domain}, want: http.StatusOK, check: body("session:alice")},
		{name: "a write without a page", method: http.MethodPost, target: openapi,
			header: map[string]string{"Cookie": live}, want: http.StatusForbidden, check: func(t *testing.T, rec *httptest.ResponseRecorder) {
				if !strings.Contains(rec.Body.String(), "only for a page under the platform domain") {
					t.Fatalf("body %q", rec.Body)
				}
			}},
		{name: "a write from a foreign page", method: http.MethodDelete, target: openapi,
			header: map[string]string{"Cookie": live, "Origin": "https://evil.test"}, want: http.StatusForbidden},
		{name: "a dead cookie in a browser goes to login", target: openapi,
			header: map[string]string{"Cookie": dead, "Accept": "text/html"}, want: http.StatusFound},
		{name: "a dead cookie in a fetch has no challenge", target: openapi,
			header: map[string]string{"Cookie": dead, "Sec-Fetch-Mode": "cors"}, want: http.StatusUnauthorized,
			check: func(t *testing.T, rec *httptest.ResponseRecorder) {
				if v := rec.Header().Values("WWW-Authenticate"); len(v) != 0 {
					t.Fatalf("WWW-Authenticate %q", v)
				}
			}},
		{name: "a dead cookie outside a browser is the gate's 401", target: openapi,
			header: map[string]string{"Cookie": dead}, want: http.StatusUnauthorized,
			check: func(t *testing.T, rec *httptest.ResponseRecorder) {
				if v := rec.Header().Values("WWW-Authenticate"); len(v) != 2 {
					t.Fatalf("WWW-Authenticate %q, want Bearer and Basic", v)
				}
			}},
		{name: "a cookie on a non-canonical spelling is ignored", target: swaggerUI + "/%69ndex.html",
			header: map[string]string{"Cookie": live}, want: http.StatusUnauthorized},
		{name: "a cookie under the openapi path is ignored", target: openapi + "/more",
			header: map[string]string{"Cookie": live}, want: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.do(call{method: tc.method, target: tc.target, header: tc.header})
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.want, rec.Body)
			}
			if tc.check != nil {
				tc.check(t, rec)
			}
		})
	}
}

func body(want string) func(t *testing.T, rec *httptest.ResponseRecorder) {
	return func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if got := rec.Body.String(); got != want {
			t.Fatalf("body = %q, want %q", got, want)
		}
	}
}

func TestCORS(t *testing.T) {
	page := "https://qits." + domain
	on := newGate(t, true)
	rec := on.do(call{target: anchors, header: map[string]string{"Origin": page}})
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != page {
		t.Fatalf("platform page: status=%d allow-origin=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
	rec = on.do(call{target: anchors, header: map[string]string{"Origin": "https://evil.test"}})
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign page admitted: %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	off := newGate(t, false)
	rec = off.do(call{target: anchors, header: map[string]string{"Origin": page}})
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("CORS off: status=%d allow-origin=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
}
