package acme

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
)

// eventLog is the one timeline the stub CA and the fake DNS write to, so a
// test can assert the order the issuer drives them in.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, fmt.Sprintf(format, args...))
}

func (l *eventLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.events...)
}

func (l *eventLog) with(prefix string) []string {
	var out []string
	for _, e := range l.all() {
		if strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	return out
}

// stubAuthz is one authorization the stub CA holds.
type stubAuthz struct {
	value    string
	wildcard bool
	token    string
	status   string
}

// acmeStub is a minimal RFC 8555 server: directory, nonces, account, order,
// dns-01 authorizations, challenge, finalize and certificate download. Every
// failure knob answers with an ACME problem document.
type acmeStub struct {
	t   *testing.T
	srv *httptest.Server
	ca  *testCA
	log *eventLog

	// knobs
	terms              string
	failStep           string // "account", "order", "authz", "challenge", "finalize"
	noDNS01            bool
	validFromStart     bool // authorizations are already valid (reused)
	invalidAfterAccept bool
	orderInvalid       bool
	certNotAfter       time.Time

	mu            sync.Mutex
	nonce         int
	accounts      map[string]bool // JWK thumbprint-ish (the raw jwk) already registered
	registrations []map[string]any
	authzs        []*stubAuthz
	csr           *x509.CertificateRequest
	certPEM       string
}

func newACMEStub(t *testing.T, log *eventLog) *acmeStub {
	t.Helper()
	s := &acmeStub{t: t, ca: newTestCA(t, "R11"), log: log, accounts: map[string]bool{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *acmeStub) url(path string) string { return s.srv.URL + path }

func (s *acmeStub) problem(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail, "status": status})
}

func (s *acmeStub) writeJSON(w http.ResponseWriter, status int, location string, v any) {
	if location != "" {
		w.Header().Set("Location", location)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// readJWS decodes a flattened JWS body, checks its protected url and returns
// the payload and the protected header.
func (s *acmeStub) readJWS(r *http.Request) ([]byte, map[string]any) {
	var body struct{ Protected, Payload, Signature string }
	raw, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(raw, &body); err != nil {
		s.t.Errorf("acme stub: %s %s: body is not a JWS: %v", r.Method, r.URL.Path, err)
		return nil, nil
	}
	prot, _ := base64.RawURLEncoding.DecodeString(body.Protected)
	var hdr map[string]any
	_ = json.Unmarshal(prot, &hdr)
	if hdr["url"] != s.url(r.URL.Path) {
		s.t.Errorf("acme stub: protected url %v, request %s", hdr["url"], r.URL.Path)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(body.Payload)
	return payload, hdr
}

func (s *acmeStub) authzJSON(i int) map[string]any {
	a := s.authzs[i]
	chStatus := "pending"
	if a.status == "valid" {
		chStatus = "valid"
	}
	challenges := []map[string]any{
		{"type": "http-01", "url": s.url(fmt.Sprintf("/chall/%d/http", i)), "token": a.token + "-http", "status": chStatus},
	}
	if !s.noDNS01 {
		challenges = append(challenges, map[string]any{"type": "dns-01", "url": s.url(fmt.Sprintf("/chall/%d", i)), "token": a.token, "status": chStatus})
	}
	return map[string]any{
		"status":     a.status,
		"identifier": map[string]string{"type": "dns", "value": a.value},
		"wildcard":   a.wildcard,
		"challenges": challenges,
	}
}

func (s *acmeStub) orderJSON(status string) map[string]any {
	var urls []string
	for i := range s.authzs {
		urls = append(urls, s.url(fmt.Sprintf("/authz/%d", i)))
	}
	o := map[string]any{"status": status, "authorizations": urls, "finalize": s.url("/finalize")}
	if status == "valid" {
		o["certificate"] = s.url("/cert")
	}
	if status == "invalid" {
		o["error"] = map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "order went bad"}
	}
	return o
}

func (s *acmeStub) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonce++
	w.Header().Set("Replay-Nonce", "nonce-"+strconv.Itoa(s.nonce))

	path := r.URL.Path
	switch {
	case path == "/directory":
		dir := map[string]any{
			"newNonce": s.url("/nonce"), "newAccount": s.url("/account"), "newOrder": s.url("/order"),
			"revokeCert": s.url("/revoke"), "keyChange": s.url("/keychange"),
		}
		if s.terms != "" {
			dir["meta"] = map[string]any{"termsOfService": s.terms}
		}
		s.writeJSON(w, http.StatusOK, "", dir)
	case path == "/nonce":
		w.WriteHeader(http.StatusOK)
	case path == "/account":
		payload, hdr := s.readJWS(r)
		if s.failStep == "account" {
			s.problem(w, http.StatusForbidden, "unauthorized", "account refused")
			return
		}
		var req map[string]any
		_ = json.Unmarshal(payload, &req)
		s.registrations = append(s.registrations, req)
		jwk := fmt.Sprint(hdr["jwk"])
		status := http.StatusCreated
		if s.accounts[jwk] {
			status = http.StatusOK
		}
		s.accounts[jwk] = true
		s.writeJSON(w, status, s.url("/acct/1"), map[string]any{"status": "valid", "contact": req["contact"]})
	case path == "/order":
		payload, _ := s.readJWS(r)
		if s.failStep == "order" {
			s.problem(w, http.StatusBadRequest, "rejectedIdentifier", "order refused")
			return
		}
		var req struct {
			Identifiers []struct{ Type, Value string }
		}
		_ = json.Unmarshal(payload, &req)
		s.authzs = nil
		for i, id := range req.Identifiers {
			status := "pending"
			if s.validFromStart {
				status = "valid"
			}
			s.authzs = append(s.authzs, &stubAuthz{
				value:    strings.TrimPrefix(id.Value, "*."),
				wildcard: strings.HasPrefix(id.Value, "*."),
				token:    fmt.Sprintf("token-%d", i),
				status:   status,
			})
		}
		s.log.add("order %d", len(req.Identifiers))
		s.writeJSON(w, http.StatusCreated, s.url("/order/1"), s.orderJSON("pending"))
	case strings.HasPrefix(path, "/authz/"):
		s.readJWS(r)
		if s.failStep == "authz" {
			s.problem(w, http.StatusForbidden, "unauthorized", "authz refused")
			return
		}
		i, _ := strconv.Atoi(strings.TrimPrefix(path, "/authz/"))
		s.writeJSON(w, http.StatusOK, "", s.authzJSON(i))
	case strings.HasPrefix(path, "/chall/"):
		s.readJWS(r)
		if s.failStep == "challenge" {
			s.problem(w, http.StatusForbidden, "unauthorized", "challenge refused")
			return
		}
		i, _ := strconv.Atoi(strings.TrimPrefix(path, "/chall/"))
		a := s.authzs[i]
		s.log.add("accept %s", a.token)
		a.status = "valid"
		if s.invalidAfterAccept {
			a.status = "invalid"
		}
		s.writeJSON(w, http.StatusOK, "", map[string]any{"type": "dns-01", "url": s.url(path), "token": a.token, "status": "processing"})
	case path == "/order/1":
		s.readJWS(r)
		status := "ready"
		if s.orderInvalid {
			status = "invalid"
		}
		for _, a := range s.authzs {
			if a.status != "valid" {
				status = "invalid"
			}
		}
		s.writeJSON(w, http.StatusOK, s.url("/order/1"), s.orderJSON(status))
	case path == "/finalize":
		payload, _ := s.readJWS(r)
		if s.failStep == "finalize" {
			s.problem(w, http.StatusForbidden, "badCSR", "finalize refused")
			return
		}
		var req struct{ CSR string }
		_ = json.Unmarshal(payload, &req)
		der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil {
			s.problem(w, http.StatusBadRequest, "badCSR", "unreadable CSR")
			return
		}
		s.csr = csr
		notAfter := s.certNotAfter
		if notAfter.IsZero() {
			notAfter = time.Now().Add(90 * 24 * time.Hour)
		}
		s.certPEM = s.ca.issue(s.t, csr.PublicKey, 0x5eed, csr.DNSNames, time.Now().Add(-time.Hour), notAfter)
		s.log.add("finalize")
		s.writeJSON(w, http.StatusOK, s.url("/order/1"), s.orderJSON("valid"))
	case path == "/cert":
		s.readJWS(r)
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = io.WriteString(w, s.certPEM)
	default:
		s.problem(w, http.StatusNotFound, "malformed", "no such resource "+path)
	}
}

// fakeDNS records Present/Cleanup in the shared log; failPresent fails the
// n-th Present (1-based) and failCleanup fails every Cleanup.
type fakeDNS struct {
	log         *eventLog
	presents    int
	failPresent int
	failCleanup bool
}

func (f *fakeDNS) Present(_ context.Context, fqdn, digest string) error {
	f.presents++
	if f.presents == f.failPresent {
		return errors.New("zone locked")
	}
	f.log.add("present %s %s", fqdn, digest)
	return nil
}

func (f *fakeDNS) Cleanup(_ context.Context, fqdn, digest string) error {
	f.log.add("cleanup %s %s", fqdn, digest)
	if f.failCleanup {
		return errors.New("cleanup refused")
	}
	return nil
}

type fakePropagation struct {
	log *eventLog
	err error
}

func (f *fakePropagation) Wait(_ context.Context, fqdn, value string) error {
	f.log.add("wait %s %s", fqdn, value)
	return f.err
}

type issuerFixture struct {
	stub  *acmeStub
	dns   *fakeDNS
	prop  *fakePropagation
	log   *eventLog
	store *PemCertificateStore
	iss   *Issuer
	names []string // overrides the names a table case orders
}

func newIssuerFixture(t *testing.T) *issuerFixture {
	t.Helper()
	log := &eventLog{}
	f := &issuerFixture{
		stub:  newACMEStub(t, log),
		dns:   &fakeDNS{log: log},
		prop:  &fakePropagation{log: log},
		log:   log,
		store: NewPemCertificateStore(t.TempDir()),
	}
	f.iss = &Issuer{
		DirectoryURL: f.stub.url("/directory"),
		AccountDir:   filepath.Join(t.TempDir(), "acme", "staging"),
		Email:        "hostmaster@wohlben.eu",
		Store:        f.store,
		DNS:          f.dns,
		Propagation:  f.prop,
	}
	return f
}

// digestFor recomputes the dns-01 value for token from the persisted account key.
func (f *issuerFixture) digestFor(t *testing.T, token string) string {
	t.Helper()
	raw, err := os.ReadFile(f.iss.AccountKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ca.ParsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	d, err := (&xacme.Client{Key: key}).DNS01ChallengeRecord(token)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestIssuerOrdersPresentsEveryChallengeFirstAndInstalls(t *testing.T) {
	f := newIssuerFixture(t)
	f.stub.terms = f.stub.url("/terms")
	names := []string{"wohlben.eu", "*.wohlben.eu"}

	pair, err := f.iss.Order(context.Background(), names, nil)
	if err != nil {
		t.Fatalf("Order: %v", err)
	}

	// Apex and wildcard share _acme-challenge.wohlben.eu: both values are
	// presented before anything waits or is accepted, and cleaned up in reverse.
	d0, d1 := f.digestFor(t, "token-0"), f.digestFor(t, "token-1")
	fqdn := "_acme-challenge.wohlben.eu"
	want := []string{
		"order 2",
		"present " + fqdn + " " + d0,
		"present " + fqdn + " " + d1,
		"wait " + fqdn + " " + d0,
		"wait " + fqdn + " " + d1,
		"accept token-0",
		"accept token-1",
		"finalize",
		"cleanup " + fqdn + " " + d1,
		"cleanup " + fqdn + " " + d0,
	}
	if got := f.log.all(); !reflect.DeepEqual(got, want) {
		t.Fatalf("timeline =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The CSR names the order, with the first name as CN, on a fresh P-256 key.
	if f.stub.csr.Subject.CommonName != "wohlben.eu" || !reflect.DeepEqual(f.stub.csr.DNSNames, names) {
		t.Fatalf("CSR subject=%q names=%v", f.stub.csr.Subject.CommonName, f.stub.csr.DNSNames)
	}
	// The account registered once, with its contact and the terms agreed.
	if len(f.stub.registrations) != 1 {
		t.Fatalf("registrations = %d", len(f.stub.registrations))
	}
	reg := f.stub.registrations[0]
	if !reflect.DeepEqual(reg["contact"], []any{"mailto:hostmaster@wohlben.eu"}) || reg["termsOfServiceAgreed"] != true {
		t.Fatalf("registration = %v", reg)
	}

	// The whole chain went into the default store, and the pair is the one held.
	if !reflect.DeepEqual(pair.Names, names) || pair.Serial != "5eed" || strings.Count(pair.ChainPEM, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("pair names=%v serial=%s", pair.Names, pair.Serial)
	}
	loaded, err := f.store.Load()
	if err != nil || loaded == nil || loaded.Serial != pair.Serial || loaded.KeyPEM != pair.KeyPEM {
		t.Fatalf("store holds %v (%v)", loaded, err)
	}

	// The account key is persisted owner-only as PKCS#8.
	st, err := os.Stat(f.iss.AccountKeyPath())
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("account key stat = %v, %v", st, err)
	}
	raw, _ := os.ReadFile(f.iss.AccountKeyPath())
	if !bytes.HasPrefix(raw, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Fatal("account key not PKCS#8")
	}
	if _, err := os.Stat(f.iss.AccountKeyPath() + ".new"); !os.IsNotExist(err) {
		t.Fatal("temporary account key left behind")
	}
}

func TestIssuerReusesTheAccountAndSkipsValidAuthorizations(t *testing.T) {
	f := newIssuerFixture(t)
	ctx := context.Background()
	if _, err := f.iss.Order(ctx, []string{"wohlben.eu"}, nil); err != nil {
		t.Fatalf("first Order: %v", err)
	}
	keyBefore, _ := os.ReadFile(f.iss.AccountKeyPath())

	// Second order: the account already exists (HTTP 200), its authorization is
	// still valid, and the pair goes to an explicitly named destination.
	f.stub.validFromStart = true
	f.log = &eventLog{}
	f.stub.log, f.dns.log, f.prop.log = f.log, f.log, f.log
	own := NewPemCertificateStore(t.TempDir())
	fixed := time.Now().UTC().Add(time.Minute)
	f.iss.Now = func() time.Time { return fixed }

	pair, err := f.iss.Order(ctx, []string{"public.qits.wohlben.eu"}, own)
	if err != nil {
		t.Fatalf("second Order: %v", err)
	}
	if keyAfter, _ := os.ReadFile(f.iss.AccountKeyPath()); !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("account key was replaced")
	}
	if len(f.stub.registrations) != 2 {
		t.Fatalf("registrations = %d, want the existing account looked up", len(f.stub.registrations))
	}
	if got := f.log.all(); !reflect.DeepEqual(got, []string{"order 1", "finalize"}) {
		t.Fatalf("timeline = %v, want no challenge work for a valid authorization", got)
	}
	if got, _ := own.Load(); got == nil || got.Serial != pair.Serial {
		t.Fatalf("own store holds %v", got)
	}
	if target, _ := os.Readlink(filepath.Join(own.Dir(), "current")); !strings.HasPrefix(target, filepath.Join("versions", strconv.FormatInt(fixed.UnixMilli(), 10))) {
		t.Fatalf("generation %q not stamped with the injected clock", target)
	}
	if first, _ := f.store.Load(); first == nil || first.Names[0] != "wohlben.eu" {
		t.Fatal("the default store was touched by an order for another destination")
	}
}

func TestIssuerRefusals(t *testing.T) {
	cases := []struct {
		label        string
		setup        func(f *issuerFixture)
		want         string
		wantCleanups int
	}{
		{"account refused", func(f *issuerFixture) { f.stub.failStep = "account" }, "acme: register account", 0},
		{"directory unreachable", func(f *issuerFixture) { f.iss.DirectoryURL = f.stub.url("/nowhere") }, "acme: register account", 0},
		{"order refused", func(f *issuerFixture) { f.stub.failStep = "order" }, "acme: authorize order", 0},
		{"authorization unreadable", func(f *issuerFixture) { f.stub.failStep = "authz" }, "acme: get authorization", 0},
		{"no dns-01 offered", func(f *issuerFixture) { f.stub.noDNS01 = true }, "acme: no dns-01 challenge offered for wohlben.eu", 0},
		{"second present fails", func(f *issuerFixture) { f.dns.failPresent = 2 }, "acme: present dns-01 for _acme-challenge.wohlben.eu: zone locked", 1},
		{"propagation never seen", func(f *issuerFixture) { f.prop.err = errors.New("dns propagation timed out") }, "dns propagation timed out", 2},
		{"challenge refused", func(f *issuerFixture) { f.stub.failStep = "challenge" }, "acme: accept challenge for _acme-challenge.wohlben.eu", 2},
		{"authorization invalid", func(f *issuerFixture) { f.stub.invalidAfterAccept = true }, "acme: wait authorization for _acme-challenge.wohlben.eu", 2},
		{"order invalid", func(f *issuerFixture) { f.stub.orderInvalid = true }, "acme: wait order ready", 2},
		{"finalize refused", func(f *issuerFixture) { f.stub.failStep = "finalize" }, "acme: finalize order", 2},
		{"a name the CSR cannot carry", func(f *issuerFixture) { f.names = []string{"wohlben.eu", "*.wöhlben.eu"} }, "acme: create CSR", 2},
		{"issued certificate already expired", func(f *issuerFixture) {
			f.iss.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
			f.stub.certNotAfter = time.Now().Add(24 * time.Hour)
		}, "pem store: leaf certificate is not valid", 2},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			f := newIssuerFixture(t)
			tc.setup(f)
			names := []string{"wohlben.eu", "*.wohlben.eu"}
			if f.names != nil {
				names = f.names
			}
			_, err := f.iss.Order(context.Background(), names, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatalf("error leaks key material: %v", err)
			}
			if got := len(f.log.with("cleanup ")); got != tc.wantCleanups {
				t.Fatalf("cleanups = %d, want %d (every presented value): %v", got, tc.wantCleanups, f.log.all())
			}
			if held, _ := f.store.Load(); held != nil {
				t.Fatal("a failed order installed a certificate")
			}
		})
	}
}

func TestIssuerACleanupFailureIsLoggedAndTheOrderStands(t *testing.T) {
	f := newIssuerFixture(t)
	f.dns.failCleanup = true
	var buf bytes.Buffer
	f.iss.Log = slog.New(slog.NewTextHandler(&buf, nil))

	pair, err := f.iss.Order(context.Background(), []string{"wohlben.eu"}, nil)
	if err != nil || pair == nil {
		t.Fatalf("Order: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "DNS-01 cleanup failed") || !strings.Contains(out, "fqdn=_acme-challenge.wohlben.eu") {
		t.Fatalf("log = %s", out)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Fatal("log leaks key material")
	}
}

func TestIssuerPreconditions(t *testing.T) {
	f := newIssuerFixture(t)
	if _, err := f.iss.Order(context.Background(), nil, nil); err == nil || !strings.Contains(err.Error(), "no names") {
		t.Fatalf("no names: %v", err)
	}
	f.iss.Store = nil
	if _, err := f.iss.Order(context.Background(), []string{"wohlben.eu"}, nil); err == nil || !strings.Contains(err.Error(), "no store") {
		t.Fatalf("no store: %v", err)
	}
	if len(f.log.all()) != 0 || len(f.stub.registrations) != 0 {
		t.Fatal("a refused precondition reached the CA")
	}
}

func TestIssuerAccountKeyFailures(t *testing.T) {
	cases := []struct {
		label string
		setup func(t *testing.T) string // returns the AccountDir
		want  string
	}{
		{"corrupt key", func(t *testing.T) string {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "account.key"), []byte("not a key"), 0o600)
			return dir
		}, ""},
		{"account dir is a file", func(t *testing.T) string {
			f := filepath.Join(t.TempDir(), "file")
			_ = os.WriteFile(f, nil, 0o600)
			return f
		}, "acme: read account key"},
		{"parent not writable", func(t *testing.T) string {
			ro := t.TempDir()
			_ = os.Chmod(ro, 0o500)
			t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
			return filepath.Join(ro, "acme")
		}, "acme: mkdir account dir"},
		{"account dir not writable", func(t *testing.T) string {
			ro := t.TempDir()
			_ = os.Chmod(ro, 0o500)
			t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
			return ro
		}, "acme: write account key"},
		{"key path occupied by a directory", func(t *testing.T) string {
			dir := t.TempDir()
			_ = os.MkdirAll(filepath.Join(dir, "account.key", "x"), 0o700)
			return dir
		}, "acme: read account key"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			f := newIssuerFixture(t)
			f.iss.AccountDir = tc.setup(t)
			_, err := f.iss.Order(context.Background(), []string{"wohlben.eu"}, nil)
			if err == nil || (tc.want != "" && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(f.stub.registrations) != 0 {
				t.Fatal("reached the CA without an account key")
			}
		})
	}
}

func TestParseModeAndDirectoryURL(t *testing.T) {
	cases := []struct {
		raw  string
		mode Mode
		dir  string
	}{
		{"off", ModeOff, ""},
		{" Staging ", ModeStaging, DirectoryStaging},
		{"PRODUCTION", ModeProduction, DirectoryProduction},
	}
	for _, tc := range cases {
		m, err := ParseMode(tc.raw)
		if err != nil || m != tc.mode || m.DirectoryURL() != tc.dir {
			t.Errorf("ParseMode(%q) = %q, %v; dir %q", tc.raw, m, err, m.DirectoryURL())
		}
	}
	if _, err := ParseMode("prod"); err == nil || !strings.Contains(err.Error(), `"prod"`) {
		t.Errorf("ParseMode(prod) err = %v", err)
	}
}
