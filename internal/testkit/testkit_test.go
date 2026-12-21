package testkit

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

func TestMain(m *testing.M) { Main(m) }

// fatalTB stands in for t where a helper is expected to give up: Fatal ends
// the goroutine as testing.T's would, and the message is kept.
type fatalTB struct {
	testing.TB
	mu  sync.Mutex
	msg string
}

func (f *fatalTB) Helper() {}

func (f *fatalTB) Fatal(args ...any) {
	f.mu.Lock()
	f.msg = fmt.Sprint(args...)
	f.mu.Unlock()
	runtime.Goexit()
}

func (f *fatalTB) Fatalf(format string, args ...any) { f.Fatal(fmt.Sprintf(format, args...)) }

// mustFail runs fn on a fatalTB and returns the message it gave up with.
func mustFail(t *testing.T, fn func(tb testing.TB)) string {
	t.Helper()
	f := &fatalTB{TB: t}
	done := make(chan bool)
	go func() {
		completed := false
		defer func() { done <- completed }()
		fn(f)
		completed = true
	}()
	if <-done {
		t.Fatal("the helper did not give up")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.msg
}

func TestFixturesDir(t *testing.T) {
	for _, sub := range []string{"anchors/" + ActiveFixtureID, "anchors/" + PendingFixtureID, "csr", "public-certificate"} {
		if st, err := os.Stat(filepath.Join(FixturesDir(), sub)); err != nil || !st.IsDir() {
			t.Errorf("fixture %s: %v", sub, err)
		}
	}
}

func TestIdpMintsBearersTheValidatorAccepts(t *testing.T) {
	idp := NewIdp(t)

	resp, err := http.Get(idp.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var disc map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&disc)
	resp.Body.Close()
	if disc["issuer"] != idp.URL || disc["jwks_uri"] != idp.URL+"/jwks" {
		t.Fatalf("discovery = %v", disc)
	}

	v := &auth.Validator{IdpURL: idp.URL}
	tok := idp.Mint(t, []string{auth.RoleSystem, "clients/dev-qits-edge"}, map[string]any{"sub": "dev-qits-edge", "project": "*"})
	claims, err := v.Validate(context.Background(), tok)
	if err != nil {
		t.Fatalf("a minted bearer was refused: %v", err)
	}
	if claims.Subject != "dev-qits-edge" || !claims.HasRole(auth.RoleSystem) || !claims.HasRole("clients/dev-qits-edge") {
		t.Fatalf("claims = %+v", claims)
	}

	// The defaults: subject operator, the roles given.
	claims, err = v.Validate(context.Background(), idp.Mint(t, []string{auth.RoleAdmin}, nil))
	if err != nil || claims.Subject != "operator" || !claims.HasRole(auth.RoleAdmin) || claims.HasRole(auth.RoleSystem) {
		t.Fatalf("default claims = %+v, %v", claims, err)
	}

	// Overrides are what make a bearer bad, and the validator sees it.
	expired := idp.Mint(t, nil, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})
	if _, err := v.Validate(context.Background(), expired); err == nil {
		t.Fatal("an expired bearer was accepted")
	}
	other := NewIdp(t)
	if _, err := v.Validate(context.Background(), other.Mint(t, nil, nil)); err == nil {
		t.Fatal("another idp's bearer was accepted")
	}

	// A key the signer refuses makes Mint give up rather than hand out a bearer.
	weak := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: big.NewInt(15), E: 3}, D: big.NewInt(3), Primes: []*big.Int{big.NewInt(3), big.NewInt(5)}}
	msg := mustFail(t, func(tb testing.TB) { (&Idp{URL: idp.URL, key: weak}).Mint(tb, nil, nil) })
	if !strings.Contains(msg, "insecure") {
		t.Fatalf("Mint with a refused key: %q", msg)
	}
}

func TestDatabaseIsAMigratedIsolatedSchema(t *testing.T) {
	ctx := context.Background()
	var schema string
	t.Run("in use", func(t *testing.T) {
		a, b := Database(t), Database(t)
		if err := a.QueryRow(ctx, "select current_schema()").Scan(&schema); err != nil {
			t.Fatal(err)
		}
		var other string
		_ = b.QueryRow(ctx, "select current_schema()").Scan(&other)
		if !strings.HasPrefix(schema, "t_") || schema == other {
			t.Fatalf("schemas %q and %q", schema, other)
		}
		var migrated int
		if err := a.QueryRow(ctx, "select count(*) from schema_migrations").Scan(&migrated); err != nil || migrated != 2 {
			t.Fatalf("schema_migrations = %d, %v", migrated, err)
		}
		if _, err := a.Exec(ctx, `insert into certificates_own_set values ('qits-ci', 'ci', now(), now())`); err != nil {
			t.Fatal(err)
		}
		var n int
		_ = b.QueryRow(ctx, "select count(*) from certificates_own_set").Scan(&n)
		if n != 0 {
			t.Fatal("two databases share rows")
		}
	})
	// The schema is dropped with the test that made it.
	admin := Database(t)
	var left bool
	if err := admin.QueryRow(ctx, "select exists (select 1 from pg_namespace where nspname = $1)", schema).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left {
		t.Fatalf("schema %s outlived its test", schema)
	}
}

func TestClock(t *testing.T) {
	var c Clock
	if d := time.Since(c.Now()); d < 0 || d > time.Minute || c.Now().Location() != time.UTC {
		t.Fatalf("an unset clock is not the wall clock in UTC: %v", c.Now())
	}
	pinned := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("CET", 3600))
	c.Set(pinned)
	if got := c.Now(); !got.Equal(pinned) || got.Location() != time.UTC {
		t.Fatalf("Now = %v, want %v in UTC", got, pinned)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Set(pinned)
			_ = c.Now()
		}()
	}
	wg.Wait()
	c.Reset()
	if time.Since(c.Now()) > time.Minute {
		t.Fatal("Reset did not return to the wall clock")
	}
}

func TestFixtureCSR(t *testing.T) {
	if pem := FixtureCSR(t, "two-names.csr.pem"); !strings.Contains(pem, "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("not a CSR: %q", pem)
	}
	if msg := mustFail(t, func(tb testing.TB) { FixtureCSR(tb, "missing.pem") }); !strings.Contains(msg, "missing.pem") {
		t.Fatalf("message %q does not name the fixture", msg)
	}
}

func get(t *testing.T, url, bearer string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestStartDefaults(t *testing.T) {
	env := Start(t, Options{})
	h := env.Handler
	if h.Domain != "wohlben.eu" || h.Environment != "dev" || len(h.OwnRegistrars) != 1 || h.OwnRegistrars[0] != "qits-deployments" {
		t.Fatalf("defaults: domain=%q env=%q registrars=%v", h.Domain, h.Environment, h.OwnRegistrars)
	}
	for name, v := range map[string]any{
		"Pool": env.Pool, "Idp": env.Idp, "Clock": env.Clock, "Anchors": env.Anchors, "Leaves": env.Leaves,
		"Workloads": env.Workloads, "PublicCerts": env.PublicCerts, "Temporary": env.Temporary,
		"Manager": env.Manager, "Projects": env.Projects, "AuditBuf": env.AuditBuf,
	} {
		if v == nil {
			t.Errorf("%s not wired", name)
		}
	}
	if env.PublicDir != filepath.Join(env.CADir, "public") {
		t.Fatalf("PublicDir = %q", env.PublicDir)
	}
	if env.Anchors.Directory() != filepath.Join(env.CADir, "anchors") {
		t.Fatalf("anchors under %q, not the CA dir", env.Anchors.Directory())
	}

	// No anchors yet: not ready, and the readiness probe says so.
	if code, _ := get(t, env.PlainURL+"/certificates/q/health/ready", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("ready without anchors = %d, want 503", code)
	}
	env.StageAnchors(t, ActiveFixtureID)
	if code, body := get(t, env.PlainURL+"/certificates/q/health/ready", ""); code != http.StatusOK {
		t.Fatalf("ready with anchors = %d: %s", code, body)
	}

	// Without the gate an unknown path is the mux's 404; the key is never on plain.
	if code, _ := get(t, env.PlainURL+"/certificates/q/metrics", ""); code != http.StatusNotFound {
		t.Fatalf("ungated unknown path = %d, want 404", code)
	}
	if code, _ := get(t, env.PlainURL+"/certificates/api/public-certificate", ""); code != http.StatusNotFound {
		t.Fatalf("key on plain = %d, want 404", code)
	}
	// The leaf requester defaults to <env>-qits-egress: a leaf the default
	// requester asks for is issued.
	tok := env.Idp.Mint(t, []string{auth.RoleSystem, "clients/dev-qits-egress"}, map[string]any{"sub": "dev-qits-egress", "project": "*"})
	csr := FixtureCSR(t, "two-names.csr.pem")
	body, _ := json.Marshal(map[string]string{"csr": csr})
	req, _ := http.NewRequest(http.MethodPost, env.TLSURL+"/certificates/api/leaves", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || !strings.Contains(string(out), "BEGIN CERTIFICATE") {
		t.Fatalf("leaf for the default requester = %d: %s", resp.StatusCode, out)
	}
	if env.AuditBuf.Len() == 0 {
		t.Fatal("the issued leaf was not audited into AuditBuf")
	}
}

func TestStartOptions(t *testing.T) {
	env := Start(t, Options{
		Domain: "example.test", Environment: "prod",
		LeafRequesters: []string{"prod-qits-mirror"}, OwnRegistrars: []string{"qits-ops"},
		UseIngressGate: true,
	})
	h := env.Handler
	if h.Domain != "example.test" || h.Environment != "prod" || h.OwnRegistrars[0] != "qits-ops" {
		t.Fatalf("options not taken: %+v", h)
	}
	// The gate is in front: an unknown path needs a credential first, the
	// anchors stay open.
	if code, _ := get(t, env.PlainURL+"/certificates/q/metrics", ""); code != http.StatusUnauthorized {
		t.Fatalf("gated unknown path = %d, want 401", code)
	}
	env.StageAnchors(t, ActiveFixtureID, PendingFixtureID)
	if code, body := get(t, env.PlainURL+"/certificates/api/anchors", ""); code != http.StatusOK || !strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Fatalf("anchors through the gate = %d: %s", code, body)
	}
}

func TestStageAnchors(t *testing.T) {
	env := Start(t, Options{})
	// Leftovers in the anchors directory are wiped.
	stray := filepath.Join(env.Anchors.Directory(), "stray")
	if err := os.MkdirAll(stray, 0o700); err != nil {
		t.Fatal(err)
	}
	env.StageAnchors(t, ActiveFixtureID, PendingFixtureID)
	if !env.Clock.Now().Equal(StagedAt) {
		t.Fatalf("clock = %v, want StagedAt", env.Clock.Now())
	}
	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Fatalf("stray anchor directory kept: %v", err)
	}
	for _, id := range []string{ActiveFixtureID, PendingFixtureID} {
		st, err := os.Stat(filepath.Join(env.Anchors.Directory(), id, "key.pem"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s key.pem: %v %v", id, st, err)
		}
		st, err = os.Stat(filepath.Join(env.Anchors.Directory(), id, "cert.pem"))
		if err != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("%s cert.pem: %v %v", id, st, err)
		}
	}
	if r := env.Anchors.Readiness(); !r.Up {
		t.Fatalf("staged anchors not ready: %+v", r)
	}
	var states []string
	for _, a := range env.Anchors.All() {
		states = append(states, string(a.State.Status))
	}
	if strings.Join(states, ",") != string(ca.StatusActive)+","+string(ca.StatusPending) {
		t.Fatalf("anchor states = %v", states)
	}

	// Staging only the active one leaves no pending anchor behind.
	env.StageAnchors(t, ActiveFixtureID)
	if n := len(env.Anchors.All()); n != 1 {
		t.Fatalf("restaged: %d anchors, want 1", n)
	}

	if msg := mustFail(t, func(tb testing.TB) { env.StageAnchors(tb, "no-such-fixture") }); !strings.Contains(msg, "no-such-fixture") {
		t.Fatalf("an unknown fixture: %q", msg)
	}
	// A name that is not one anchor's directory: its entries are directories, not files.
	if msg := mustFail(t, func(tb testing.TB) { env.StageAnchors(tb, ".") }); !strings.Contains(msg, "is a directory") {
		t.Fatalf("a fixture name that is not an anchor: %q", msg)
	}
}

// readOnly makes dir unwritable for the rest of the test, and writable again
// for the temp-dir cleanup.
func readOnly(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

func TestStageAnchorsGivesUpOnAnUnwritableCADir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes through file modes")
	}
	t.Run("the old anchors cannot be wiped", func(t *testing.T) {
		env := Start(t, Options{})
		env.StageAnchors(t, ActiveFixtureID)
		readOnly(t, filepath.Join(env.Anchors.Directory(), ActiveFixtureID))
		if msg := mustFail(t, func(tb testing.TB) { env.StageAnchors(tb, ActiveFixtureID) }); !strings.Contains(msg, "permission denied") {
			t.Fatalf("message %q", msg)
		}
	})
	t.Run("the anchors directory cannot be made", func(t *testing.T) {
		env := Start(t, Options{})
		if err := os.RemoveAll(env.Anchors.Directory()); err != nil {
			t.Fatal(err)
		}
		readOnly(t, env.CADir)
		if msg := mustFail(t, func(tb testing.TB) { env.StageAnchors(tb, ActiveFixtureID) }); !strings.Contains(msg, "permission denied") {
			t.Fatalf("message %q", msg)
		}
	})
}

func TestServePublicFixtureAndEmptyPublic(t *testing.T) {
	env := Start(t, Options{Domain: "example.test"})
	env.StageAnchors(t, ActiveFixtureID)
	pair := env.ServePublicFixture(t)
	if pair == nil || env.PublicCerts.Current() != pair {
		t.Fatalf("served %v, current %v", pair, env.PublicCerts.Current())
	}
	if strings.Join(pair.Names, ",") != "example.test,*.example.test,*.qits.example.test" || pair.Temporary ||
		!strings.HasPrefix(pair.KeyPEM, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("pair names=%v temporary=%v", pair.Names, pair.Temporary)
	}
	ctx := context.Background()
	var recorded int
	if err := env.Pool.QueryRow(ctx, "select count(*) from certificates_public_serial where source = 'IMPORTED'").Scan(&recorded); err != nil || recorded != 1 {
		t.Fatalf("recorded serials = %d, %v", recorded, err)
	}
	if _, err := env.Pool.Exec(ctx, `insert into certificates_own_set values ('qits-ci', 'ci', now(), now())`); err != nil {
		t.Fatal(err)
	}

	env.EmptyPublic(t)
	if env.PublicCerts.Current() != nil {
		t.Fatal("a certificate is still served")
	}
	if _, err := os.Stat(env.PublicDir); !os.IsNotExist(err) {
		t.Fatalf("public dir kept: %v", err)
	}
	for _, tbl := range []string{"certificates_public_serial", "certificates_own_set"} {
		var n int
		if err := env.Pool.QueryRow(ctx, "select count(*) from "+tbl).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s has %d rows, %v", tbl, n, err)
		}
	}

	env.Pool.Close()
	if msg := mustFail(t, func(tb testing.TB) { env.EmptyPublic(tb) }); msg == "" {
		t.Fatal("EmptyPublic on a closed pool gave up silently")
	}
}

func TestServePublicFixtureGivesUpWhenItCannotInstall(t *testing.T) {
	env := Start(t, Options{Domain: "example.test"})
	env.EmptyPublic(t)
	// The public directory is taken by a file: nothing can be installed under it.
	if err := os.WriteFile(env.PublicDir, []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg := mustFail(t, func(tb testing.TB) { env.ServePublicFixture(tb) }); msg == "" {
		t.Fatal("ServePublicFixture gave up silently")
	}
	if env.PublicCerts.Current() != nil {
		t.Fatal("a certificate is served although none was installed")
	}
}

func TestPgtestIsRunning(t *testing.T) {
	// Main wires pgtest.Run: DSN would fail the test otherwise.
	if dsn := pgtest.DSN(t); !strings.Contains(dsn, "127.0.0.1") && !strings.Contains(dsn, "localhost") {
		t.Fatalf("DSN %q is not the embedded Postgres", dsn)
	}
}
