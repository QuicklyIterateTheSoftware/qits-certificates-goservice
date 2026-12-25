// Package testkit runs qits-certificates-goservice in tests: a fake idp
// minting real RS256 bearers, an isolated schema on pgtest's embedded Postgres,
// temp CA/public directories, and both plain (8080) and TLS-port (443)
// HTTP test servers.
package testkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/api"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ingress"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/tlsserver"
	"qits.wohlben.eu/qits-certificates-goservice/migrations"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

const (
	ActiveFixtureID  = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"
	PendingFixtureID = "7a2d3b8f-4c5e-4f60-9bac-1d2e3f4a5b6c"
)

// StagedAt matches Java Ca.STAGED_AT: after both fixtures were created, before PENDING activates.
var StagedAt = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

// Main runs the test package with pgtest's embedded Postgres.
func Main(m *testing.M) {
	os.Exit(pgtest.Run(m))
}

// FixturesDir returns the absolute path to internal/testdata.
func FixturesDir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "testdata")
}

// Idp is a fake qits-idp serving discovery + JWKS and minting RS256 bearers.
type Idp struct {
	URL string
	key *rsa.PrivateKey
}

// NewIdp starts a fake idp for t.
func NewIdp(t testing.TB) *Idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &Idp{key: key}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	idp.URL = srv.URL + "/idp"
	mux.HandleFunc("GET /idp/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": idp.URL, "jwks_uri": idp.URL + "/jwks"})
	})
	mux.HandleFunc("GET /idp/jwks", func(w http.ResponseWriter, _ *http.Request) {
		e := big.NewInt(int64(key.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(e),
		}}})
	})
	return idp
}

// Mint signs a real RS256 bearer with roles and optional claim overrides.
func (i *Idp) Mint(t testing.TB, roles []string, claims map[string]any) string {
	t.Helper()
	c := jwt.MapClaims{
		"iss":    i.URL,
		"aud":    auth.Audience,
		"sub":    "operator",
		"exp":    time.Now().Add(time.Hour).Unix(),
		"iat":    time.Now().Unix(),
		"groups": roles,
	}
	for k, v := range claims {
		c[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Database creates an isolated schema in pgtest's embedded Postgres and runs migrations.Apply.
func Database(t testing.TB) *db.Pool {
	t.Helper()
	dsn := pgtest.DSN(t)
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop schema "+schema+" cascade")
		admin.Close()
	})

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := db.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := migrations.Apply(ctx, pool, nil); err != nil {
		t.Fatal(err)
	}
	return pool
}

// Clock is a thread-safe controllable clock for tests.
type Clock struct {
	mu  sync.Mutex
	cur *time.Time
}

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil {
		return *c.cur
	}
	return time.Now().UTC()
}

func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	u := t.UTC()
	c.cur = &u
}

func (c *Clock) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cur = nil
}

// Options customises Start.
type Options struct {
	Domain         string
	Environment    string
	LeafRequesters []string
	OwnRegistrars  []string
	UseIngressGate bool
	Bus            publiccert.EventPublisher // nil: nothing is published
}

// Env is a running in-process test instance of qits-certificates-goservice.
type Env struct {
	TLSURL      string // serves GET /certificates/api/public-certificate (simulates the TLS port, 443)
	PlainURL    string // blocks GET /certificates/api/public-certificate with 404 (simulates plain 8080)
	CADir       string
	PublicDir   string
	Pool        *db.Pool
	Idp         *Idp
	Clock       *Clock
	Anchors     *ca.Anchors
	Leaves      *ca.Leaves
	Workloads   *ca.WorkloadCertificates
	PublicCerts *publiccert.PublicCertificates
	Temporary   *publiccert.TemporaryCertificate
	Manager     *publiccert.Manager
	Projects    *publiccert.ProjectStore
	Handler     api.Handler
	AuditBuf    *bytes.Buffer
}

// Start boots the service in-process against embedded Postgres and a temp CA directory.
func Start(t testing.TB, opts Options) *Env {
	t.Helper()
	if opts.Domain == "" {
		opts.Domain = "wohlben.eu"
	}
	if opts.Environment == "" {
		opts.Environment = "dev"
	}
	if len(opts.LeafRequesters) == 0 {
		opts.LeafRequesters = []string{opts.Environment + "-qits-egress"}
	}
	if len(opts.OwnRegistrars) == 0 {
		opts.OwnRegistrars = []string{"qits-deployments"}
	}

	pool := Database(t)
	idp := NewIdp(t)
	caDir := t.TempDir()
	publicDir := filepath.Join(caDir, "public")
	clk := &Clock{}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	auditBuf := &bytes.Buffer{}
	auditLog := slog.New(slog.NewTextHandler(auditBuf, nil))

	anchorPolicy := ca.DefaultAnchorPolicy(opts.Environment)
	anchorStore := ca.NewAnchorStore(caDir, log)
	anchors := ca.NewAnchors(anchorStore, anchorPolicy, clk.Now, log)

	leafPolicy := ca.NewLeafPolicy(opts.LeafRequesters, opts.Domain, log)
	leaves := ca.NewLeaves(anchors, leafPolicy, anchorPolicy.LeafValidity, clk.Now, auditLog)

	workloads, err := ca.NewWorkloadCertificates(anchors, opts.Environment, 24*time.Hour, anchorPolicy.LeafValidity, clk.Now, auditLog)
	if err != nil {
		t.Fatal(err)
	}
	workloads.SetDomain(opts.Domain)

	projects := publiccert.NewProjectStore(pool)
	announcer := publiccert.NewIssuedAnnouncer(pool, opts.Bus, clk.Now, log)
	expiring := publiccert.NewExpiringHolders(pool, opts.Bus, clk.Now, log)
	publicCerts := publiccert.NewPublicCertificates(publicDir, acme.ModeOff, pool, announcer, expiring, nil, nil, clk.Now, log)

	mgr := publiccert.NewManager(publiccert.ManagerConfig{
		Mode:         acme.ModeOff,
		Domain:       opts.Domain,
		Environments: []string{opts.Environment},
	}, pool, projects, publicCerts, nil, clk.Now, log)

	tempCert := publiccert.NewTemporaryCertificate(true, 14*24*time.Hour, publicCerts, leaves, mgr.DesiredNames, clk.Now, log)
	mgr.SetTemporary(tempCert)

	var probes health.Registry
	probes.AddReadiness("certificates-anchors", func(context.Context) error {
		r := anchors.Readiness()
		if !r.Up {
			return os.ErrInvalid
		}
		return nil
	})
	probes.AddReadiness("database", pool.Ping)

	validator := &auth.Validator{IdpURL: idp.URL}
	h := api.Handler{
		Anchors:       anchors,
		Leaves:        leaves,
		Workloads:     workloads,
		PublicCerts:   publicCerts,
		Temporary:     tempCert,
		Environment:   opts.Environment,
		Domain:        opts.Domain,
		OwnRegistrars: opts.OwnRegistrars,
		ProjectExists: projects.Exists,
		Validator:     validator,
		Probes:        &probes,
		Log:           log,
		Audit:         auditLog,
	}
	base := api.New(h)
	if opts.UseIngressGate {
		client := &auth.ClientCredentials{
			TokenURL:     idp.URL + "/token",
			ClientID:     opts.Environment + "-qits-certificates-goservice",
			ClientSecret: "test-secret",
		}
		base = ingress.Wrap(base, ingress.Options{
			Gate:     &auth.Normalizer{Validator: validator, Client: client, IdpURL: idp.URL, Domain: opts.Domain, Log: log},
			Sessions: &auth.SessionGate{Client: client, IdpURL: idp.URL, Domain: opts.Domain, Log: log},
			CORS:     true,
			Domain:   opts.Domain,
		})
	}

	tlsSrv := httptest.NewServer(tlsserver.AsTLS(base))
	t.Cleanup(tlsSrv.Close)

	plainSrv := httptest.NewServer(tlsserver.TLSOnly(base))
	t.Cleanup(plainSrv.Close)

	return &Env{
		TLSURL:      tlsSrv.URL,
		PlainURL:    plainSrv.URL,
		CADir:       caDir,
		PublicDir:   publicDir,
		Pool:        pool,
		Idp:         idp,
		Clock:       clk,
		Anchors:     anchors,
		Leaves:      leaves,
		Workloads:   workloads,
		PublicCerts: publicCerts,
		Temporary:   tempCert,
		Manager:     mgr,
		Projects:    projects,
		Handler:     h,
		AuditBuf:    auditBuf,
	}
}

// StageAnchors wipes <caDir>/anchors, copies the named fixture anchors, pins the clock to StagedAt, and loads them.
func (e *Env) StageAnchors(t testing.TB, ids ...string) {
	t.Helper()
	e.Clock.Set(StagedAt)
	dir := e.Anchors.Directory()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	fixtures := filepath.Join(FixturesDir(), "anchors")
	for _, id := range ids {
		target := filepath.Join(dir, id)
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(filepath.Join(fixtures, id))
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range entries {
			data, err := os.ReadFile(filepath.Join(fixtures, id, ent.Name()))
			if err != nil {
				t.Fatal(err)
			}
			mode := os.FileMode(0o644)
			if ent.Name() == "key.pem" {
				mode = 0o600
			}
			if err := os.WriteFile(filepath.Join(target, ent.Name()), data, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := e.Anchors.Load(); err != nil {
		t.Fatal(err)
	}
}

// EmptyPublic wipes <publicDir> and truncates public-cert DB tables.
func (e *Env) EmptyPublic(t testing.TB) {
	t.Helper()
	_ = os.RemoveAll(e.PublicDir)
	e.PublicCerts.Clear()
	ctx := context.Background()
	for _, tbl := range []string{"certificates_holder", "certificates_public_serial", "certificates_project", "certificates_acme_lease", "certificates_own_set"} {
		if _, err := e.Pool.Exec(ctx, "truncate table "+tbl); err != nil {
			t.Fatal(err)
		}
	}
}

// ServePublicFixture installs the committed fixture public certificate into the
// trusted store and reloads PublicCerts.
func (e *Env) ServePublicFixture(t testing.TB) *acme.LoadedPair {
	t.Helper()
	fixDir := filepath.Join(FixturesDir(), "public-certificate")
	rawChain, err := os.ReadFile(filepath.Join(fixDir, "chain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := os.ReadFile(filepath.Join(fixDir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := acme.ParseLoadedPair(rawChain, rawKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ca.ParsePrivateKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	// Install at a timestamp inside the fixture cert's validity window.
	mid := pair.NotBefore.Add(pair.NotAfter.Sub(pair.NotBefore) / 2)
	if _, err := e.PublicCerts.TrustedStore().Install(key, pair.ChainPEM, mid); err != nil {
		t.Fatal(err)
	}
	if err := e.PublicCerts.Reload(context.Background(), publiccert.SourceImported); err != nil {
		t.Fatal(err)
	}
	return e.PublicCerts.Current()
}

// FixtureCSR reads internal/testdata/csr/<name>.
func FixtureCSR(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(FixturesDir(), "csr", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
