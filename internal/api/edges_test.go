package api_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/api"
	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-certificates-goservice/internal/tlsserver"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

// syncBuffer is a bytes.Buffer safe for the concurrent writes of an HTTP server's handlers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// served is env's handler, changed by mutate, behind the TLS port and the plain port,
// with its operational log captured.
type served struct {
	TLSURL, PlainURL string
	Log              *syncBuffer
}

func serveWith(t *testing.T, env *testkit.Env, mutate func(*api.Handler)) served {
	t.Helper()
	h := env.Handler
	logs := &syncBuffer{}
	h.Log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if mutate != nil {
		mutate(&h)
	}
	base := api.New(h)
	tlsSrv := httptest.NewServer(tlsserver.AsTLS(base))
	t.Cleanup(tlsSrv.Close)
	plainSrv := httptest.NewServer(tlsserver.TLSOnly(base))
	t.Cleanup(plainSrv.Close)
	return served{TLSURL: tlsSrv.URL, PlainURL: plainSrv.URL, Log: logs}
}

// The idp cannot be reached to check a bearer: every authenticated door answers
// 503 with Retry-After, never 401, and never a key.
func TestEveryAuthenticatedDoorIs503WhileTheIdpIsUnreachable(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	env.ServePublicFixture(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL + "/idp"
	dead.Close()
	srv := serveWith(t, env, func(h *api.Handler) { h.Validator = &auth.Validator{IdpURL: deadURL} })
	tok := service(t, env, "qits-deployments")
	csr := csrBody(t, testkit.FixtureCSR(t, "two-names.csr.pem"))

	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, leavesPath, csr},
		{http.MethodPost, workloadPath, csr},
		{http.MethodGet, publicPath, ""},
		{http.MethodGet, statusPath, ""},
		{http.MethodPut, ownPath + "qits-public", `{"names":["public.qits.wohlben.eu"]}`},
		{http.MethodDelete, ownPath + "qits-public", ""},
	} {
		a := send(t, tc.method, srv.TLSURL+tc.path, tok, tc.body)
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusServiceUnavailable || body.Error != "identity provider unavailable" || a.Header.Get("Retry-After") != "5" {
			t.Fatalf("%s %s: %d %q Retry-After %q", tc.method, tc.path, a.Status, a.Body, a.Header.Get("Retry-After"))
		}
		noKey(t, tc.path, a)
	}
	if a := send(t, http.MethodPost, srv.TLSURL+rotatePath, tok, ""); a.Status != http.StatusServiceUnavailable {
		t.Fatalf("rotate: %d", a.Status)
	}
	if env.PublicCerts.OwnSet("qits-public") != nil {
		t.Fatal("an unchecked caller registered a set")
	}
}

// A request whose claims a gate in front already checked is not checked again:
// the door reads the claims from the context, with no Authorization header.
func TestDoorsTakeTheClaimsAGateAlreadyChecked(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	claims := &auth.Claims{Groups: []string{auth.RoleSystem}}
	claims.Subject = leafRequester
	h := env.Handler
	gated := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.New(h).ServeHTTP(w, r.WithContext(auth.WithClaims(r.Context(), claims)))
	})
	srv := httptest.NewServer(gated)
	t.Cleanup(srv.Close)

	a := send(t, http.MethodPost, srv.URL+leavesPath, "", csrBody(t, testkit.FixtureCSR(t, "two-names.csr.pem")))
	if a.Status != http.StatusCreated {
		t.Fatalf("leaf with gate claims: %d %s", a.Status, a.Body)
	}
	if line := onlyAudit(t, env); !strings.HasPrefix(line, "certificates decision=ISSUED requester=dev-qits-egress") {
		t.Fatalf("audit %q", line)
	}
}

// Without a validator (the contract verification's wiring) no bearer can be checked:
// the bearer doors answer 401, and the role-guarded rotate is left to whatever wraps it.
func TestWithoutAValidatorBearerDoorsAre401(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	srv := serveWith(t, env, func(h *api.Handler) { h.Validator = nil })
	tok := service(t, env, "qits-edge")
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, leavesPath},
		{http.MethodPost, workloadPath},
		{http.MethodGet, publicPath},
		{http.MethodGet, statusPath},
	} {
		if a := send(t, tc.method, srv.TLSURL+tc.path, tok, `{}`); a.Status != http.StatusUnauthorized {
			t.Fatalf("%s %s without a validator: %d", tc.method, tc.path, a.Status)
		}
	}
	if a := send(t, http.MethodPost, srv.TLSURL+rotatePath, "", ""); a.Status != http.StatusCreated {
		t.Fatalf("rotate without a validator: %d %s", a.Status, a.Body)
	}
}

// Defence in depth: a key door reached without the TLS mark (no TLSOnly in front)
// still answers 404 before authentication.
func TestKeyDoorsAnswer404WithoutTheTLSMark(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	env.ServePublicFixture(t)
	srv := httptest.NewServer(api.New(env.Handler))
	t.Cleanup(srv.Close)
	deployer := appBearer(t, env, "qits-deployments")
	for _, tc := range []struct{ method, path, bearer, body string }{
		{http.MethodGet, publicPath, service(t, env, "qits-edge"), ""},
		{http.MethodGet, publicPath, "", ""},
		{http.MethodPut, ownPath + "qits-public", deployer, `{"names":["public.qits.wohlben.eu"]}`},
		{http.MethodDelete, ownPath + "qits-public", deployer, ""},
	} {
		a := send(t, tc.method, srv.URL+tc.path, tc.bearer, tc.body)
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusNotFound || body.Error != "not found" {
			t.Fatalf("%s %s: %d %s", tc.method, tc.path, a.Status, a.Body)
		}
		noKey(t, tc.path, a)
	}
	if env.PublicCerts.OwnSet("qits-public") != nil {
		t.Fatal("a set was registered off the TLS port")
	}
}

// An Authorization of "Bearer" and blanks names no token.
func TestABlankBearerIs401(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	h := api.New(env.Handler)
	req := httptest.NewRequest(http.MethodPost, leavesPath, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer   ")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("blank bearer: %d", rec.Code)
	}
	// A request with no body at all is a request with no csr.
	req = httptest.NewRequest(http.MethodPost, leavesPath, nil)
	req.Body = nil
	req.Header.Set("Authorization", subject(t, env, leafRequester, auth.RoleSystem))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "the request carries no csr") {
		t.Fatalf("no body: %d %s", rec.Code, rec.Body)
	}
}

// New without loggers falls back to the default logger for both the log and the audit.
func TestNewWithoutLoggersStillAnswers(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t)
	h := env.Handler
	h.Log, h.Audit, h.Temporary = nil, nil, nil
	srv := httptest.NewServer(tlsserver.AsTLS(api.New(h)))
	t.Cleanup(srv.Close)
	a := send(t, http.MethodGet, srv.URL+publicPath, service(t, env, "qits-edge"), "")
	if a.Status != http.StatusServiceUnavailable || !strings.Contains(string(a.Body), "no certificate yet") {
		t.Fatalf("without loggers: %d %s", a.Status, a.Body)
	}
	if lines := auditLines(t, env); len(lines) != 0 {
		t.Fatalf("audited to the env's audit log although none was given: %q", lines)
	}
}

// Recording a holder fails: the answer is unchanged, and the failure is logged.
func TestPublicCertificateHolderRecordingFailureIsLoggedNotAnswered(t *testing.T) {
	env := publicEnv(t)
	now := env.Clock.Now().Truncate(time.Second)
	old := servePublic(t, env, now.Add(-80*24*time.Hour), now.Add(5*24*time.Hour))
	held := freshPublic(t, env)
	srv := serveWith(t, env, nil)
	if _, err := env.Pool.Exec(context.Background(), "drop table certificates_holder cascade"); err != nil {
		t.Fatal(err)
	}
	mirror := service(t, env, "qits-mirror")
	if a := send(t, http.MethodGet, srv.TLSURL+publicPath, mirror, "", "If-None-Match", `"`+held.Serial+`"`); a.Status != http.StatusNotModified {
		t.Fatalf("acknowledging 304: %d", a.Status)
	}
	if !strings.Contains(srv.Log.String(), "record holder acknowledgement failed") {
		t.Fatalf("acknowledgement failure not logged: %s", srv.Log.String())
	}
	if a := send(t, http.MethodGet, srv.TLSURL+publicPath, mirror, "", "If-None-Match", `"`+old.Serial+`", "`+held.Serial+`"`); a.Status != http.StatusNotModified {
		t.Fatalf("non-acknowledging 304: %d", a.Status)
	}
	if a := send(t, http.MethodGet, srv.TLSURL+publicPath, mirror, ""); a.Status != http.StatusOK {
		t.Fatalf("200: %d", a.Status)
	}
	if n := strings.Count(srv.Log.String(), "record holder served failed"); n != 2 {
		t.Fatalf("want two logged served failures, got %d: %s", n, srv.Log.String())
	}
	if strings.Contains(srv.Log.String(), privateKeyMrk) {
		t.Fatal("a log line carries a private key")
	}
}
