package publiccert_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

// issuerCA signs public certificates the way PublicPems did for the Java tests:
// a CA of its own whose subject decides whether the pair reads as Let's Encrypt,
// Let's Encrypt staging, or anything else.
type issuerCA struct {
	key    *ecdsa.PrivateKey
	cert   *x509.Certificate
	pem    string
	serial atomic.Int64
}

func newIssuerCA(t testing.TB, cn, org string) *issuerCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{org}},
		NotBefore:             base,
		NotAfter:              base.AddDate(20, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	c := &issuerCA{key: key, cert: cert, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	c.serial.Store(0x1000)
	return c
}

func letsEncryptCA(t testing.TB) *issuerCA { return newIssuerCA(t, "R10", "Let's Encrypt") }

func stagingCA(t testing.TB) *issuerCA {
	return newIssuerCA(t, "(STAGING) Ersatz Edamame E1", "(STAGING) Let's Encrypt")
}

// issue signs names valid from notBefore to notAfter for a fresh key.
func (c *issuerCA) issue(t testing.TB, names []string, notBefore, notAfter time.Time) (crypto.Signer, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, c.sign(t, names, notBefore, notAfter, &key.PublicKey)
}

func (c *issuerCA) sign(t testing.TB, names []string, notBefore, notAfter time.Time, pub crypto.PublicKey) string {
	t.Helper()
	chain, err := c.signE(names, notBefore, notAfter, pub)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

// signE is sign for callers off the test goroutine.
func (c *issuerCA) signE(names []string, notBefore, notAfter time.Time, pub crypto.PublicKey) (string, error) {
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(c.serial.Add(1)),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, c.cert, pub, c.key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + c.pem, nil
}

// loaded returns the pair as the store would load it.
func (c *issuerCA) loaded(t testing.TB, names []string, notBefore, notAfter time.Time) *acme.LoadedPair {
	t.Helper()
	key, chain := c.issue(t, names, notBefore, notAfter)
	pair, err := acme.ParseLoadedPair([]byte(chain), pkcs8(t, key))
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// serve installs a pair into store, valid from 30 days before now until
// daysLeft days after now (the Java PublicPems.make shape).
func (c *issuerCA) serve(t testing.TB, store *acme.PemCertificateStore, names []string, now time.Time, daysLeft int) *acme.LoadedPair {
	t.Helper()
	key, chain := c.issue(t, names, now.Add(-30*24*time.Hour), now.Add(time.Duration(daysLeft)*24*time.Hour))
	pair, err := store.Install(key, chain, now)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func pkcs8(t testing.TB, key crypto.Signer) []byte {
	t.Helper()
	raw, err := ca.EncodePKCS8Key(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// keyOf parses a pair's PKCS#8 key back into a signer (to install it elsewhere).
func keyOf(t testing.TB, pair *acme.LoadedPair) crypto.Signer {
	t.Helper()
	key, err := ca.ParsePrivateKey([]byte(pair.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// spoilStore makes store's `current` point at a version whose files do not parse.
func spoilStore(t testing.TB, store *acme.PemCertificateStore) {
	t.Helper()
	gen := filepath.Join(store.Dir(), "versions", "0-spoiled")
	if err := os.MkdirAll(gen, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"lets-encrypt.crt", "lets-encrypt.key"} {
		if err := os.WriteFile(filepath.Join(gen, f), []byte("not a pem"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Remove(filepath.Join(store.Dir(), "current"))
	if err := os.Symlink(filepath.Join("versions", "0-spoiled"), filepath.Join(store.Dir(), "current")); err != nil {
		t.Fatal(err)
	}
}

// dropTable removes a table from the test's own schema, so the next statement on
// it fails as a database outage would.
func dropTable(t testing.TB, pool *db.Pool, table string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), "drop table "+table+" cascade"); err != nil {
		t.Fatal(err)
	}
}

// logBuffer is a goroutine-safe log sink.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func newLogBuffer() (*logBuffer, *slog.Logger) {
	b := &logBuffer{}
	return b, slog.New(slog.NewTextHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// hookPublisher records events and lets a test fail or intercept a publish.
type hookPublisher struct {
	mu     sync.Mutex
	events []eventstream.Event
	fail   error
	hook   func(eventstream.Event)
}

func (h *hookPublisher) Publish(_ context.Context, ev eventstream.Event) (string, error) {
	h.mu.Lock()
	fail, hook := h.fail, h.hook
	h.mu.Unlock()
	if hook != nil {
		hook(ev)
	}
	if fail != nil {
		return "", fail
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, ev)
	return "ev", nil
}

func (h *hookPublisher) setFail(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fail = err
}

func (h *hookPublisher) issued() []publiccertIssued {
	h.mu.Lock()
	defer h.mu.Unlock()
	return collectIssued(h.events)
}

func (h *hookPublisher) expiring() []publiccertExpiring {
	h.mu.Lock()
	defer h.mu.Unlock()
	return collectExpiring(h.events)
}

func (h *hookPublisher) reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = nil
}

var errBus = errors.New("bus down")

// funcOrders adapts a function to acme.Orders.
type funcOrders func(ctx context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error)

func (f funcOrders) Order(ctx context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
	return f(ctx, names, dest)
}

type (
	publiccertIssued   = publiccert.CertificateIssuedPayload
	publiccertExpiring = publiccert.CertificateExpiringPayload
)

func collectIssued(evs []eventstream.Event) []publiccertIssued {
	var out []publiccertIssued
	for _, ev := range evs {
		if p, ok := ev.Payload.(publiccertIssued); ok {
			out = append(out, p)
		}
	}
	return out
}

func collectExpiring(evs []eventstream.Event) []publiccertExpiring {
	var out []publiccertExpiring
	for _, ev := range evs {
		if p, ok := ev.Payload.(publiccertExpiring); ok {
			out = append(out, p)
		}
	}
	return out
}
