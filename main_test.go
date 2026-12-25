package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

func TestMain(m *testing.M) { testkit.Main(m) }

const hostName = "certificates.qits.wohlben.eu"

// syncBuffer collects the service's log output, written from many goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// schema creates an empty schema on pgtest's Postgres and returns a database
// URL that selects it, as the deployer's QITS_RESOURCE_*_URL would.
func schema(t *testing.T) string {
	t.Helper()
	u, _ := namedSchema(t)
	return u
}

// namedSchema is schema, also returning the schema's name.
func namedSchema(t *testing.T) (string, string) {
	t.Helper()
	dsn := pgtest.DSN(t)
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "m_" + hex.EncodeToString(b)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "create schema "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop schema "+name+" cascade")
		admin.Close()
	})
	return withSchema(t, dsn, name), name
}

func withSchema(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("currentSchema", name)
	u.RawQuery = q.Encode()
	return u.String()
}

// deployerEnv sets the variables the deployer gives the service: an empty CA
// volume, the fake idp, a database of its own, telemetry to a local sink,
// listeners on free loopback ports and the bus dark. It returns the CA dir.
func deployerEnv(t *testing.T, idp *testkit.Idp) string {
	t.Helper()
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(sink.Close)
	caDir := t.TempDir()
	for k, v := range map[string]string{
		"QITS_CERTIFICATES_ACME_MODE":               "off",
		"QITS_CERTIFICATES_ACME_WRITER":             "",
		"QITS_CERTIFICATES_ACME_RECONCILE_AT_START": "false",
		"QITS_CERTIFICATES_ACME_PUBLIC_DIR":         "",
		"QITS_CERTIFICATES_CA_DIR":                  caDir,
		"QITS_CERTIFICATES_LEAF_REQUESTERS":         "dev-qits-egress",
		"QITS_CERTIFICATES_WORKLOAD_VALIDITY":       "",
		"QITS_CERTIFICATES_TEMPORARY_AT_START":      "",
		"QITS_DOMAIN":                               "wohlben.eu",
		"QITS_ENVIRONMENT":                          "dev",
		"QITS_HTTP_ADDR":                            "127.0.0.1:0",
		"QITS_TLS_ADDR":                             "127.0.0.1:0",
		"QITS_TLS_CERT_FILE":                        "",
		"QITS_TLS_KEY_FILE":                         "",
		"QITS_SERVED_HOSTS":                         "",
		"QITS_RESOURCE_IDP_URL":                     idp.URL,
		"QITS_RESOURCE_IDP_CLIENT_ID":               "dev-qits-certificates-goservice",
		"QITS_RESOURCE_IDP_CLIENT_SECRET":           "test-secret",
		"QITS_RESOURCE_DB_URL":                      schema(t),
		"QITS_RESOURCE_DB_USERNAME":                 "",
		"QITS_RESOURCE_DB_PASSWORD":                 "",
		"QITS_EVENTSTREAM_ENABLED":                  "false",
		"QITS_TELEMETRY_ENDPOINT":                   sink.URL,
	} {
		t.Setenv(k, v)
	}
	return caDir
}

// seams swaps main.go's seams for the test and restores them afterwards.
func seams(t *testing.T, logs io.Writer) {
	t.Helper()
	oldOut, oldListen, oldNow := logOutput, listen, now
	oldTick, oldHost, oldTemp, oldACME, oldDelay := anchorTickEvery, hostCertEvery, temporaryEvery, acmeReconcileEvery, shutdownDelay
	t.Cleanup(func() {
		logOutput, listen, now = oldOut, oldListen, oldNow
		anchorTickEvery, hostCertEvery, temporaryEvery, acmeReconcileEvery, shutdownDelay = oldTick, oldHost, oldTemp, oldACME, oldDelay
	})
	logOutput = logs
	shutdownDelay = -1
}

// service is one run(ctx) in-process.
type service struct {
	plain string // http://127.0.0.1:<port>
	tls   string // the TLS listener's host:port
	logs  *syncBuffer
	stop  func() error
}

// boot runs run(ctx) with the environment set by the caller, after tune has
// adjusted the seams, and waits until both listeners are bound. The test's
// cleanup stops it and requires a clean stop.
func boot(t *testing.T, tune ...func()) *service {
	t.Helper()
	logs := &syncBuffer{}
	seams(t, logs)
	for _, f := range tune {
		f()
	}
	addrs := make(chan string, 2)
	listen = func(network, addr string) (net.Listener, error) {
		ln, err := net.Listen(network, addr)
		if err == nil {
			addrs <- ln.Addr().String()
		}
		return ln, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()

	s := &service{logs: logs}
	for i := 0; i < 2; i++ {
		select {
		case a := <-addrs:
			if i == 0 {
				s.plain = "http://" + a
			} else {
				s.tls = a
			}
		case err := <-done:
			cancel()
			t.Fatalf("run stopped during startup: %v\nlogs:\n%s", err, logs)
		case <-time.After(30 * time.Second):
			cancel()
			t.Fatalf("run did not bind its listeners\nlogs:\n%s", logs)
		}
	}
	var once sync.Once
	var stopErr error
	s.stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case stopErr = <-done:
			case <-time.After(30 * time.Second):
				t.Errorf("run did not stop after its context was cancelled")
			}
		})
		return stopErr
	}
	t.Cleanup(func() {
		if err := s.stop(); err != nil {
			t.Errorf("run returned %v after a clean shutdown", err)
		}
	})
	return s
}

// tlsClient dials the TLS listener for any host name, trusting roots.
func (s *service) tlsClient(roots *x509.CertPool) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, s.tls)
		},
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
}

type response struct {
	status int
	header http.Header
	body   string
}

func do(t *testing.T, client *http.Client, method, target, bearer string, body any, header map[string]string) response {
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, target, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return response{status: resp.StatusCode, header: resp.Header, body: string(raw)}
}

func decode(t *testing.T, r response, into any) {
	t.Helper()
	if err := json.Unmarshal([]byte(r.body), into); err != nil {
		t.Fatalf("decode %q: %v", r.body, err)
	}
}

func certificates(t *testing.T, raw string) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	rest := []byte(raw)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			t.Fatalf("unexpected PEM block %q", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

func anchorPool(t *testing.T, s *service) (*x509.CertPool, []*x509.Certificate) {
	t.Helper()
	r := do(t, nil, http.MethodGet, s.plain+"/certificates/api/anchors", "", nil, nil)
	if r.status != http.StatusOK {
		t.Fatalf("anchors = %d %s", r.status, r.body)
	}
	certs := certificates(t, r.body)
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, certs
}

// csr makes a PKCS#10 request with a fresh P-256 key, naming DNS names and URIs.
func csr(t *testing.T, cn string, dns []string, uris ...string) map[string]string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = append(tmpl.URIs, u)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))}
}

// selfSigned makes an EC certificate for names, as an issuer outside the platform would.
func selfSigned(t *testing.T, serial int64, names []string, notBefore, notAfter time.Time) (crypto.Signer, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: names[0]},
		Issuer:       pkix.Name{CommonName: "test issuer"},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func pkcs8(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

type readiness struct {
	Status string `json:"status"`
	Checks []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	} `json:"checks"`
}

func (h readiness) check(name string) string {
	for _, c := range h.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

// CertificatesBootstrapIT#theCertificateAuthorityStarts: on an empty CA volume the
// service makes its first ACTIVE anchor, reports ready, and serves the bundle.
func TestTheCertificateAuthorityStartsWithItsFirstTrustAnchor(t *testing.T) {
	idp := testkit.NewIdp(t)
	caDir := deployerEnv(t, idp)
	s := boot(t)

	ready := do(t, nil, http.MethodGet, s.plain+"/certificates/q/health/ready", "", nil, nil)
	if ready.status != http.StatusOK || strings.Contains(ready.body, "PRIVATE KEY") {
		t.Fatalf("ready = %d %s", ready.status, ready.body)
	}
	var h readiness
	decode(t, ready, &h)
	if h.Status != "UP" || h.check("certificates-anchors") != "UP" || h.check("database") != "UP" {
		t.Fatalf("readiness = %+v", h)
	}

	bundle := do(t, nil, http.MethodGet, s.plain+"/certificates/api/anchors", "", nil, nil)
	if bundle.status != http.StatusOK || !strings.HasPrefix(bundle.header.Get("Content-Type"), "text/plain") ||
		strings.Contains(bundle.body, "PRIVATE KEY") {
		t.Fatalf("anchors = %d %q %s", bundle.status, bundle.header.Get("Content-Type"), bundle.body)
	}
	certs := certificates(t, bundle.body)
	if len(certs) != 1 {
		t.Fatalf("bundle holds %d certificates, want 1", len(certs))
	}
	anchor := certs[0]
	if !anchor.IsCA || anchor.MaxPathLen != 0 || !anchor.MaxPathLenZero {
		t.Fatalf("anchor is not CA:TRUE pathLen 0: isCA=%v maxPathLen=%d", anchor.IsCA, anchor.MaxPathLen)
	}
	if err := anchor.CheckSignatureFrom(anchor); err != nil {
		t.Fatalf("anchor is not self-signed: %v", err)
	}
	if pub, ok := anchor.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P384() {
		t.Fatalf("anchor key is %T, want EC P-384", anchor.PublicKey)
	}
	if !strings.HasPrefix(anchor.Subject.CommonName, "qits platform CA dev ") {
		t.Fatalf("anchor subject = %q", anchor.Subject)
	}

	var anchors struct {
		Anchors []struct {
			ID      string `json:"id"`
			Status  string `json:"status"`
			Subject string `json:"subject"`
		} `json:"anchors"`
	}
	decode(t, do(t, nil, http.MethodGet, s.plain+"/certificates/api/anchors", "", nil, map[string]string{"Accept": "application/json"}), &anchors)
	if len(anchors.Anchors) != 1 || anchors.Anchors[0].Status != "ACTIVE" || strings.ReplaceAll(anchors.Anchors[0].Subject, ", ", ",") != anchor.Subject.String() {
		t.Fatalf("anchors JSON = %+v, want the one ACTIVE %q", anchors, anchor.Subject)
	}
	// The anchor lives on the volume, its key 0600.
	info, err := os.Stat(filepath.Join(caDir, "anchors", anchors.Anchors[0].ID, "key.pem"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("anchor key on the volume: %v %v", info, err)
	}

	if live := do(t, nil, http.MethodGet, s.plain+"/certificates/q/health/live", "", nil, nil); live.status != http.StatusOK {
		t.Fatalf("live = %d", live.status)
	}

	// The one TLS port serves a certificate the anchor vouches for, under the
	// service's host name, while no public certificate is held (qits-3607).
	pool, _ := anchorPool(t, s)
	tlsc := s.tlsClient(pool)
	if r := do(t, tlsc, http.MethodGet, "https://"+hostName+"/certificates/q/health/live", "", nil, nil); r.status != http.StatusOK {
		t.Fatalf("live over TLS = %d %s", r.status, r.body)
	}
	if r := do(t, tlsc, http.MethodGet, "https://"+hostName+"/certificates/api/anchors", "", nil, nil); r.status != http.StatusOK {
		t.Fatalf("anchors over TLS = %d", r.status)
	}
	// A coalesced request for another host is misdirected.
	foreign := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, s.tls)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: hostName},
	}}
	if r := do(t, foreign, http.MethodGet, "https://other.qits.wohlben.eu/certificates/q/health/live", "", nil, nil); r.status != http.StatusMisdirectedRequest {
		t.Fatalf("foreign host over TLS = %d, want 421", r.status)
	}
	// The key API is on the TLS port only.
	if r := do(t, nil, http.MethodGet, s.plain+"/certificates/api/public-certificate", "", nil, nil); r.status != http.StatusNotFound {
		t.Fatalf("public-certificate on the plain port = %d, want 404", r.status)
	}

	// With no public certificate held, the temporary one is made at start.
	system := idp.Mint(t, []string{auth.RoleSystem}, map[string]any{"sub": "dev-qits-mirror"})
	var status struct {
		Mode      string `json:"mode"`
		Temporary *bool  `json:"temporary"`
	}
	r := do(t, nil, http.MethodGet, s.plain+"/certificates/api/public-certificate/status", system, nil, nil)
	if r.status != http.StatusOK {
		t.Fatalf("status = %d %s", r.status, r.body)
	}
	decode(t, r, &status)
	if status.Temporary == nil || !*status.Temporary {
		t.Fatalf("status = %s, want the temporary certificate", r.body)
	}
	if !strings.Contains(s.logs.String(), "qits-certificates-goservice listening") {
		t.Fatalf("no listening line in the logs:\n%s", s.logs)
	}
}

// LeafIssuanceIT#aPlatformServiceGetsALeaf, against the service run() wires.
func TestAPlatformServiceGetsALeafCertificateForItsNames(t *testing.T) {
	idp := testkit.NewIdp(t)
	deployerEnv(t, idp)
	s := boot(t)
	leaves := s.plain + "/certificates/api/leaves"
	egress := idp.Mint(t, []string{auth.RoleSystem}, map[string]any{"sub": "dev-qits-egress"})

	r := do(t, nil, http.MethodPost, leaves, egress, csr(t, "ignored", []string{"api.example.org", "www.example.org"}), nil)
	if r.status != http.StatusCreated || strings.Contains(r.body, "PRIVATE KEY") {
		t.Fatalf("leaf = %d %s", r.status, r.body)
	}
	var leaf struct {
		Chain  string `json:"chain"`
		Serial string `json:"serial"`
	}
	decode(t, r, &leaf)
	chain := certificates(t, leaf.Chain)
	if len(chain) != 2 {
		t.Fatalf("chain holds %d certificates, want the leaf, then the anchor", len(chain))
	}
	if err := chain[0].CheckSignatureFrom(chain[1]); err != nil {
		t.Fatalf("leaf not signed by the anchor: %v", err)
	}
	if !slices.Equal(chain[0].DNSNames, []string{"api.example.org", "www.example.org"}) {
		t.Fatalf("leaf names = %v", chain[0].DNSNames)
	}
	if !slices.Equal(chain[0].ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || chain[0].IsCA {
		t.Fatalf("leaf EKU=%v isCA=%v", chain[0].ExtKeyUsage, chain[0].IsCA)
	}
	if leaf.Serial != chain[0].SerialNumber.Text(16) {
		t.Fatalf("serial = %q, certificate's = %s", leaf.Serial, chain[0].SerialNumber.Text(16))
	}

	r = do(t, nil, http.MethodPost, leaves, egress, csr(t, "ignored", []string{"db.internal"}), nil)
	var refused struct{ Error, Name string }
	decode(t, r, &refused)
	if r.status != http.StatusBadRequest || refused.Error != "name refused" || refused.Name != "db.internal" {
		t.Fatalf(".internal = %d %s", r.status, r.body)
	}

	ci := idp.Mint(t, []string{auth.RoleSystem}, map[string]any{"sub": "dev-qits-ci"})
	r = do(t, nil, http.MethodPost, leaves, ci, csr(t, "ignored", []string{"ci.example.org"}), nil)
	if r.status != http.StatusForbidden || !strings.Contains(r.body, "not a leaf requester") {
		t.Fatalf("not a requester = %d %s", r.status, r.body)
	}

	agent := idp.Mint(t, []string{auth.RoleAgent}, map[string]any{"sub": "tok-project-agent-qits-a"})
	if r = do(t, nil, http.MethodPost, leaves, agent, csr(t, "ignored", []string{"agent.example.org"}), nil); r.status != http.StatusForbidden {
		t.Fatalf("agent = %d %s", r.status, r.body)
	}
	// Every decision is one audit line, from the audit logger.
	waitFor(t, "audit lines", func() bool { return strings.Count(s.logs.String(), "not a leaf requester") >= 1 })
}

// WorkloadCertificateIT#aWorkloadGetsItsCertificate, against the service run() wires.
func TestAWorkloadGetsAClientCertificateForItsOwnPrincipal(t *testing.T) {
	const (
		agentID = "6fe232fc-0000-4000-8000-000000000001"
		project = "8273c743-e0bb-4d93-90d4-391aa10d9151"
	)
	idp := testkit.NewIdp(t)
	deployerEnv(t, idp)
	s := boot(t)
	door := s.plain + "/certificates/api/workload-certificates"
	someoneElse := csr(t, "application:qits-idp", nil, "urn:qits:principal:application:qits-idp")

	edge := idp.Mint(t, []string{auth.RoleSystem, "clients/dev-qits-edge"}, map[string]any{"sub": "dev-qits-edge", "project": "*"})
	r := do(t, nil, http.MethodPost, door, edge, someoneElse, nil)
	if r.status != http.StatusCreated || strings.Contains(r.body, "PRIVATE KEY") {
		t.Fatalf("application = %d %s", r.status, r.body)
	}
	var issued struct {
		Certificate string `json:"certificate"`
		Chain       string `json:"chain"`
		Principal   string `json:"principal"`
	}
	decode(t, r, &issued)
	if issued.Principal != "application:qits-edge" {
		t.Fatalf("principal = %q", issued.Principal)
	}
	chain := certificates(t, issued.Chain)
	if len(chain) != 2 {
		t.Fatalf("chain holds %d certificates", len(chain))
	}
	cert := chain[0]
	if err := cert.CheckSignatureFrom(chain[1]); err != nil {
		t.Fatal(err)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:qits:principal:application:qits-edge" ||
		!slices.Equal(cert.DNSNames, []string{"dev-qits-edge"}) {
		t.Fatalf("names = %v %v: the CSR's qits-idp must never reach it", cert.URIs, cert.DNSNames)
	}
	if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}) {
		t.Fatalf("EKU = %v", cert.ExtKeyUsage)
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got != 24*time.Hour+5*time.Minute {
		t.Fatalf("lifetime = %s, want one day from five minutes back", got)
	}

	// run() hands QITS_DOMAIN over: what the token lets the service publish is stated.
	edge = idp.Mint(t, []string{auth.RoleSystem, "clients/dev-qits-edge"}, map[string]any{"sub": "dev-qits-edge", "project": "*",
		"public_endpoints": json.RawMessage(`{"host":"nodes.public.wohlben.eu","issuer":false,"paths":[{"path":"/join","access":"open","cookies":[]}]}`)})
	r = do(t, nil, http.MethodPost, door, edge, csr(t, "x", nil), nil)
	decode(t, r, &issued)
	if cert = certificates(t, issued.Certificate)[0]; len(cert.URIs) != 2 || cert.URIs[1].String() != "urn:qits:public:nodes.public.wohlben.eu/join?access=open" {
		t.Fatalf("public names = %v", cert.URIs)
	}

	agent := idp.Mint(t, []string{auth.RoleAgent}, map[string]any{"sub": "tok-workspace-agent-x", "agent": agentID, "project": project})
	r = do(t, nil, http.MethodPost, door, agent, csr(t, "application:qits-idp", nil), nil)
	if r.status != http.StatusCreated {
		t.Fatalf("agent = %d %s", r.status, r.body)
	}
	decode(t, r, &issued)
	if issued.Principal != "agent:"+agentID {
		t.Fatalf("agent principal = %q", issued.Principal)
	}
	ac := certificates(t, issued.Certificate)[0]
	var uris []string
	for _, u := range ac.URIs {
		uris = append(uris, u.String())
	}
	if !slices.Equal(uris, []string{"urn:qits:principal:agent:" + agentID, "urn:qits:project:" + project}) ||
		!slices.Equal(ac.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Fatalf("agent certificate URIs=%v EKU=%v", uris, ac.ExtKeyUsage)
	}

	person := idp.Mint(t, []string{auth.RoleAdmin}, map[string]any{"sub": "6b0c1f4e-0000-4000-8000-00000000000a", "credential_type": "cli"})
	r = do(t, nil, http.MethodPost, door, person, csr(t, "x", nil), nil)
	if r.status != http.StatusForbidden || !strings.Contains(r.body, "a person's token") {
		t.Fatalf("person = %d %s", r.status, r.body)
	}

	exchanged := idp.Mint(t, []string{auth.RoleSystem, "clients/dev-qits-edge"}, map[string]any{"sub": "dev-qits-edge", "act": map[string]any{"sub": "dev-qits-egress"}})
	r = do(t, nil, http.MethodPost, door, exchanged, csr(t, "x", nil), nil)
	if r.status != http.StatusForbidden || !strings.Contains(r.body, "an exchanged token") {
		t.Fatalf("exchanged = %d %s", r.status, r.body)
	}
}

// OwnStoreStartIT#theOwnStoreAloneServesThePublicCertificate: the own store holds the
// Let's Encrypt certificate and the production account key; it alone is served.
func TestTheOwnStoreAloneServesThePublicCertificate(t *testing.T) {
	idp := testkit.NewIdp(t)
	caDir := deployerEnv(t, idp)
	pair := seedOwnStore(t, caDir)
	// A reconcile is requested at start; the debounce holds it past the test.
	t.Setenv("QITS_CERTIFICATES_ACME_RECONCILE_AT_START", "true")
	s := boot(t)

	mirror := idp.Mint(t, []string{auth.RoleSystem}, map[string]any{"sub": "dev-qits-mirror"})
	r := do(t, nil, http.MethodGet, s.plain+"/certificates/api/public-certificate/status", mirror, nil, nil)
	if r.status != http.StatusOK {
		t.Fatalf("status = %d %s", r.status, r.body)
	}
	var status struct {
		Serial    string `json:"serial"`
		Mode      string `json:"mode"`
		Temporary bool   `json:"temporary"`
	}
	decode(t, r, &status)
	if status.Serial != pair.Serial || status.Mode != "writer" || status.Temporary {
		t.Fatalf("status = %s, want serial %s, writer, not temporary", r.body, pair.Serial)
	}

	// The TLS port serves the own store's certificate.
	roots := x509.NewCertPool()
	roots.AddCert(pair.Leaf)
	tlsc := s.tlsClient(roots)
	if r := do(t, tlsc, http.MethodGet, "https://"+hostName+"/certificates/q/health/live", "", nil, nil); r.status != http.StatusOK {
		t.Fatalf("live over TLS = %d", r.status)
	}
}

// seedOwnStore leaves the production own store as a writer does: a Let's
// Encrypt certificate for the domain and the ACME account key. It selects
// production mode, with no order placed while the test runs.
func seedOwnStore(t *testing.T, caDir string) *acme.LoadedPair {
	t.Helper()
	t.Setenv("QITS_CERTIFICATES_ACME_MODE", "production")
	t.Setenv("QITS_CERTIFICATES_ACME_RECONCILE_DEBOUNCE", "1h")
	publicDir := filepath.Join(caDir, "public")
	key, chain := selfSigned(t, 7001, []string{"wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu"},
		time.Now().Add(-10*24*time.Hour), time.Now().Add(70*24*time.Hour))
	pair, err := acme.NewPemCertificateStore(filepath.Join(publicDir, "production")).Install(key, chain, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	account, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := os.MkdirAll(filepath.Join(publicDir, "acme", "production"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(publicDir, "acme", "production", "account.key"), pkcs8(t, account), 0o600); err != nil {
		t.Fatal(err)
	}
	return pair
}

// DeployerFilesStartIT#itStartsOnTheDeployersFilesAndServesThemOn443: with tls: wildcard
// the deployer's PEM files are what the TLS port presents.
func TestItStartsOnTheDeployersFilesAndServesThemOn443(t *testing.T) {
	const host = "certificates.qits.example.test"
	idp := testkit.NewIdp(t)
	deployerEnv(t, idp)
	dir := t.TempDir()
	key, chain := selfSigned(t, 42, []string{"*.qits.example.test", "example.test"},
		time.Now().Add(-time.Hour), time.Now().Add(80*24*time.Hour))
	certFile, keyFile := filepath.Join(dir, "qits-tls.crt"), filepath.Join(dir, "qits-tls.key")
	if err := os.WriteFile(certFile, []byte(chain), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pkcs8(t, key), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QITS_TLS_CERT_FILE", certFile)
	t.Setenv("QITS_TLS_KEY_FILE", keyFile)
	t.Setenv("QITS_SERVED_HOSTS", host)
	t.Setenv("QITS_DOMAIN", "example.test")
	s := boot(t)

	if r := do(t, nil, http.MethodGet, s.plain+"/certificates/q/health/live", "", nil, nil); r.status != http.StatusOK {
		t.Fatalf("live = %d", r.status)
	}
	conn, err := tls.Dial("tcp", s.tls, &tls.Config{ServerName: host, InsecureSkipVerify: true}) //nolint:gosec // reads, does not judge
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().PeerCertificates[0].SerialNumber; got.Int64() != 42 {
		t.Fatalf("TLS port presents serial %s, want the deployer's 42", got)
	}
}

// The service keeps running with an anchor store it cannot write: it reports
// not ready, never crashes, and the background loops log every failed attempt.
func TestABrokenAnchorStoreKeepsTheServiceUpButNotReady(t *testing.T) {
	idp := testkit.NewIdp(t)
	deployerEnv(t, idp)
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QITS_CERTIFICATES_CA_DIR", blocked)
	t.Setenv("QITS_CERTIFICATES_ACME_PUBLIC_DIR", filepath.Join(t.TempDir(), "public"))
	s := boot(t, func() { anchorTickEvery, hostCertEvery = 10*time.Millisecond, 10*time.Millisecond })

	r := do(t, nil, http.MethodGet, s.plain+"/certificates/q/health/ready", "", nil, nil)
	var h readiness
	decode(t, r, &h)
	if r.status != http.StatusServiceUnavailable || h.check("certificates-anchors") != "DOWN" || h.check("database") != "UP" {
		t.Fatalf("ready = %d %s", r.status, r.body)
	}
	for _, line := range []string{
		"startup anchor tick failed; readiness will report DOWN",
		"initial own host certificate issuance failed",
		"scheduled anchor tick failed",
		"scheduled own host certificate ensure failed",
	} {
		waitFor(t, line, func() bool { return strings.Contains(s.logs.String(), line) })
	}
	if strings.Contains(s.logs.String(), "PRIVATE KEY") {
		t.Fatal("a private key reached the logs")
	}
}

// closedPort returns a loopback address nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// bound ends a broken run only: a start, a refusal or a scheduled call that
// works needs a small part of it, also on a busy node.
const bound = time.Minute

// Every way the start is refused, each named in the error run returns, and
// logged once the logger is up.
func TestRunRefusesToStart(t *testing.T) {
	cases := []struct {
		name   string
		env    func(t *testing.T) map[string]string
		want   string
		logged bool // the failure comes after the logger is set up
	}{
		// The two unreachable cases dial a closed port and end when db.Open's
		// patience (db.Patience, 14 s) runs out, well inside the bound.
		{name: "no ACME mode", want: "QITS_CERTIFICATES_ACME_MODE is required",
			env: func(*testing.T) map[string]string { return map[string]string{"QITS_CERTIFICATES_ACME_MODE": ""} }},
		{name: "follower mode", want: "follower mode, which is gone",
			env: func(*testing.T) map[string]string { return map[string]string{"QITS_CERTIFICATES_ACME_WRITER": "false"} }},
		{name: "no idp client", want: auth.ErrNotConfigured.Error(),
			env: func(*testing.T) map[string]string { return map[string]string{"QITS_RESOURCE_IDP_CLIENT_ID": ""} }},
		{name: "no database", want: "QITS_RESOURCE_DB_URL is not set", logged: true,
			env: func(*testing.T) map[string]string { return map[string]string{"QITS_RESOURCE_DB_URL": ""} }},
		{name: "unreachable database", want: "127.0.0.1", logged: true,
			env: func(t *testing.T) map[string]string {
				return map[string]string{"QITS_RESOURCE_DB_URL": "postgres://u:p@" + closedPort(t) + "/certificates?sslmode=disable"}
			}},
		{name: "migrations fail", want: "apply certificates migrations", logged: true,
			env: func(t *testing.T) map[string]string {
				return map[string]string{"QITS_RESOURCE_DB_URL": withSchema(t, pgtest.DSN(t), "no_such_schema")}
			}},
		{name: "workload validity above leaf validity", want: "must not exceed leaf validity", logged: true,
			env: func(*testing.T) map[string]string {
				return map[string]string{"QITS_CERTIFICATES_WORKLOAD_VALIDITY": "P30D"}
			}},
		{name: "deployer's certificate file missing", want: "load 443 TLS certificate", logged: true,
			env: func(t *testing.T) map[string]string {
				return map[string]string{"QITS_TLS_CERT_FILE": filepath.Join(t.TempDir(), "absent.crt"), "QITS_TLS_KEY_FILE": filepath.Join(t.TempDir(), "absent.key")}
			}},
		{name: "no eventstream database", want: "eventstream db config", logged: true,
			env: func(*testing.T) map[string]string {
				return map[string]string{"QITS_EVENTSTREAM_ENABLED": "true", "QITS_RESOURCE_EVENTSTREAM_URL": ""}
			}},
		{name: "unreachable eventstream database", want: "open eventstream db", logged: true,
			env: func(t *testing.T) map[string]string {
				return map[string]string{"QITS_EVENTSTREAM_ENABLED": "true",
					"QITS_RESOURCE_EVENTSTREAM_URL": "postgres://u:p@" + closedPort(t) + "/eventstream?sslmode=disable"}
			}},
		{name: "eventstream migrations fail", want: "apply eventstream migrations", logged: true,
			env: func(t *testing.T) map[string]string {
				return map[string]string{"QITS_EVENTSTREAM_ENABLED": "true",
					"QITS_RESOURCE_EVENTSTREAM_URL": withSchema(t, pgtest.DSN(t), "no_such_schema")}
			}},
		{name: "eventstream bus refused", want: "init eventstream bus", logged: true,
			env: func(t *testing.T) map[string]string {
				return map[string]string{"QITS_EVENTSTREAM_ENABLED": "true", "QITS_RESOURCE_EVENTSTREAM_URL": schema(t),
					"QITS_EVENTS_URL": "http://127.0.0.1:1", "QITS_EVENTSTREAM_NAME_PREFIX": "9 not a name"}
			}},
		{name: "plain address unusable", want: "listen plain", logged: true,
			env: func(*testing.T) map[string]string { return map[string]string{"QITS_HTTP_ADDR": "127.0.0.1:99999"} }},
		{name: "TLS address unusable", want: "listen TLS", logged: true,
			env: func(*testing.T) map[string]string { return map[string]string{"QITS_TLS_ADDR": "127.0.0.1:99999"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deployerEnv(t, testkit.NewIdp(t))
			for k, v := range tc.env(t) {
				t.Setenv(k, v)
			}
			logs := &syncBuffer{}
			seams(t, logs)
			ctx, cancel := context.WithTimeout(context.Background(), bound)
			defer cancel()
			// A run that binds both listeners got past every refusal: end it
			// at once instead of serving until the bound.
			binds := 0
			listen = func(network, addr string) (net.Listener, error) {
				ln, err := net.Listen(network, addr)
				if err == nil {
					if binds++; binds == 2 {
						t.Errorf("run listened, want an error naming %q", tc.want)
						cancel()
					}
				}
				return ln, err
			}
			err := run(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("run() = %v, want an error naming %q", err, tc.want)
			}
			if got := strings.Contains(logs.String(), "qits-certificates-goservice stopped"); got != tc.logged {
				t.Fatalf("stop logged = %v, want %v; logs:\n%s", got, tc.logged, logs)
			}
			if strings.Contains(logs.String(), "PRIVATE KEY") || strings.Contains(err.Error(), ":p@") {
				t.Fatal("a secret reached the error or the logs")
			}
		})
	}
}

// With the bus on, the eventstream database is migrated beside the service's
// own, the bus runs, and both stop with the service.
func TestTheEventstreamStartsAndStopsWithTheService(t *testing.T) {
	idp := testkit.NewIdp(t)
	deployerEnv(t, idp)
	events := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(events.Close)
	esURL, esSchema := namedSchema(t)
	t.Setenv("QITS_EVENTSTREAM_ENABLED", "true")
	t.Setenv("QITS_RESOURCE_EVENTSTREAM_URL", esURL)
	t.Setenv("QITS_EVENTS_URL", events.URL)
	s := boot(t)

	if r := do(t, nil, http.MethodGet, s.plain+"/certificates/q/health/ready", "", nil, nil); r.status != http.StatusOK {
		t.Fatalf("ready = %d %s", r.status, r.body)
	}
	pool, err := pgxpool.New(context.Background(), pgtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var tables int
	if err := pool.QueryRow(context.Background(),
		"select count(*) from information_schema.tables where table_schema = $1", esSchema).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables == 0 {
		t.Fatalf("the eventstream schema %s holds no tables after start", esSchema)
	}
	if err := s.stop(); err != nil {
		t.Fatalf("stop = %v", err)
	}
}

// The background loops run inside run(): the temporary-holder pass, the ACME
// reconcile and the daily 06:00 UTC expiring scan, each logging its failure
// and the service staying up.
func TestTheBackgroundLoopsRunAndLogTheirFailures(t *testing.T) {
	idp := testkit.NewIdp(t)
	caDir := deployerEnv(t, idp)
	// A trusted certificate is served, so the temporary-holder pass reads its holders.
	seedOwnStore(t, caDir)
	dbURL, name := namedSchema(t)
	t.Setenv("QITS_RESOURCE_DB_URL", dbURL)
	s := boot(t, func() {
		temporaryEvery, acmeReconcileEvery = 20*time.Millisecond, 20*time.Millisecond
		// The clock reads 05:59:58.5 UTC when the daily scan is first scheduled.
		var offset time.Duration
		var once sync.Once
		now = func() time.Time {
			once.Do(func() {
				real := time.Now().UTC()
				target := time.Date(real.Year(), real.Month(), real.Day(), 5, 59, 58, 500_000_000, time.UTC)
				offset = target.Sub(real)
			})
			return time.Now().Add(offset)
		}
	})
	// Take the service's tables away under it.
	admin, err := pgxpool.New(context.Background(), pgtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(context.Background(), "drop schema "+name+" cascade"); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"temporary holder pass failed", "daily expiring holders pass failed"} {
		waitFor(t, line, func() bool { return strings.Contains(s.logs.String(), line) })
	}
	if r := do(t, nil, http.MethodGet, s.plain+"/certificates/q/health/live", "", nil, nil); r.status != http.StatusOK {
		t.Fatalf("live = %d after the loops failed", r.status)
	}
}

func TestStartTickerCallsEveryPeriodUntilCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	calls := make(chan struct{}, 100)
	startTicker(ctx, &wg, 5*time.Millisecond, func() { calls <- struct{}{} })
	for i := 0; i < 3; i++ {
		select {
		case <-calls:
		case <-time.After(5 * time.Second):
			t.Fatalf("tick %d never came", i)
		}
	}
	cancel()
	wg.Wait() // the loop has returned
	n := len(calls)
	time.Sleep(20 * time.Millisecond)
	if len(calls) != n {
		t.Fatal("the ticker kept calling after its context ended")
	}
}

func TestRunDailyAtSchedulesByUTCClock(t *testing.T) {
	cases := []struct {
		name  string
		clock time.Time // what the clock reads when the scan is scheduled
		fires bool      // today, rather than tomorrow
	}{
		{"just before 06:00 runs at 06:00", time.Date(2026, 12, 21, 5, 59, 59, 950_000_000, time.UTC), true},
		{"exactly 06:00 waits for tomorrow", time.Date(2026, 12, 21, 6, 0, 0, 0, time.UTC), false},
		{"after 06:00 waits for tomorrow", time.Date(2026, 12, 21, 6, 0, 0, 1, time.UTC), false},
		{"local zone is read as UTC", time.Date(2026, 12, 21, 6, 59, 59, 950_000_000, time.FixedZone("CET", 3600)), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			clock := func() time.Time { return tc.clock.Add(time.Since(start)) }
			ctx, cancel := context.WithCancel(context.Background())
			fired := make(chan time.Time, 4)
			done := make(chan struct{})
			go func() {
				defer close(done)
				runDailyAt(ctx, 6, 0, clock, func() { fired <- clock() })
			}()
			// A scan due at 06:00 is waited for however slow the node is; one
			// due tomorrow must stay silent for a short window.
			patience := 300 * time.Millisecond
			if tc.fires {
				patience = bound
			}
			select {
			case at := <-fired:
				if !tc.fires {
					t.Fatalf("fired at %s, want tomorrow", at)
				}
				if at.UTC().Hour() != 6 || at.UTC().Minute() != 0 {
					t.Fatalf("fired at %s, want 06:00 UTC", at.UTC())
				}
			case <-time.After(patience):
				if tc.fires {
					t.Fatal("never fired")
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("runDailyAt did not return after its context ended")
			}
			if len(fired) != 0 {
				t.Fatalf("fired %d more times on the same day", len(fired))
			}
		})
	}
}

// A restart on the same volume and database keeps the anchor and the own
// certificate sets the deployer registered, and loads them at start.
func TestARestartKeepsTheAnchorAndTheOwnSets(t *testing.T) {
	idp := testkit.NewIdp(t)
	deployerEnv(t, idp)
	first := boot(t)
	pool, firstAnchors := anchorPool(t, first)
	deployer := idp.Mint(t, []string{auth.RoleSystem, "clients/dev-qits-deployments-goservice"},
		map[string]any{"sub": "dev-qits-deployments-goservice", "project": "*"})
	r := do(t, first.tlsClient(pool), http.MethodPut, "https://"+hostName+"/certificates/api/own-certificates/qits-grafana",
		deployer, map[string][]string{"names": {"grafana.wohlben.eu"}}, nil)
	if r.status != http.StatusOK {
		t.Fatalf("register own set = %d %s", r.status, r.body)
	}
	if strings.Contains(first.logs.String(), "own certificate sets loaded") {
		t.Fatal("the first start had no own sets to load")
	}
	if err := first.stop(); err != nil {
		t.Fatal(err)
	}

	second := boot(t)
	// The sets are loaded before the listeners open.
	if !strings.Contains(second.logs.String(), `msg="own certificate sets loaded" sets=1`) {
		t.Fatalf("the restart did not load the own set:\n%s", second.logs)
	}
	if _, again := anchorPool(t, second); len(again) != 1 || !again[0].Equal(firstAnchors[0]) {
		t.Fatal("the restart did not keep the ACTIVE anchor")
	}
	mirror := idp.Mint(t, []string{auth.RoleSystem}, map[string]any{"sub": "dev-qits-mirror"})
	var status struct {
		OwnSets []struct {
			Application string   `json:"application"`
			Names       []string `json:"names"`
		} `json:"ownSets"`
	}
	decode(t, do(t, nil, http.MethodGet, second.plain+"/certificates/api/public-certificate/status", mirror, nil, nil), &status)
	if len(status.OwnSets) != 1 || status.OwnSets[0].Application != "qits-grafana" ||
		!slices.Equal(status.OwnSets[0].Names, []string{"grafana.wohlben.eu"}) {
		t.Fatalf("own sets after the restart = %+v", status.OwnSets)
	}
}
