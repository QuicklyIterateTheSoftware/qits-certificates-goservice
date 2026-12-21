package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// t0 is the instant the Java tests start their clock at.
var t0 = time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)

// mutableClock is a clock a test sets and moves (Java's MutableClock).
type mutableClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock(at time.Time) *mutableClock { return &mutableClock{t: at} }

func (c *mutableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *mutableClock) Set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = at
}

func (c *mutableClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// logCapture collects everything logged through its logger, as text lines.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logCapture) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logCapture) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// lines returns the logged lines at the given level (e.g. "ERROR").
func (l *logCapture) lines(level string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(line, "level="+level) {
			out = append(out, line)
		}
	}
	return out
}

func (l *logCapture) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func anchorsOn(caDir string, clock *mutableClock) *Anchors {
	return NewAnchors(NewAnchorStore(caDir, discard()), DefaultAnchorPolicy("dev"), clock.Now, discard())
}

func only(t *testing.T, a *Anchors, st Status) Anchor {
	t.Helper()
	var found []Anchor
	for _, h := range a.All() {
		if h.State.Status == st {
			found = append(found, h)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s anchors: %d, want 1 (%v)", st, len(found), anchorIDs(found))
	}
	return found[0]
}

func byID(t *testing.T, a *Anchors, id string) Anchor {
	t.Helper()
	for _, h := range a.All() {
		if h.State.ID == id {
			return h
		}
	}
	t.Fatalf("anchor %s not held", id)
	return Anchor{}
}

func anchorIDs(list []Anchor) []string {
	out := make([]string, 0, len(list))
	for _, a := range list {
		out = append(out, a.State.ID)
	}
	return out
}

func statuses(a *Anchors) []Status {
	var out []Status
	for _, h := range a.All() {
		out = append(out, h.State.Status)
	}
	return out
}

// entries lists <caDir>/anchors, dot entries included, sorted.
func entries(t *testing.T, caDir string) []string {
	t.Helper()
	des, err := os.ReadDir(filepath.Join(caDir, "anchors"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range des {
		out = append(out, d.Name())
	}
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func anchorDir(caDir, id string) string { return filepath.Join(caDir, "anchors", id) }

// copyDir copies the regular files of src into dst (created).
func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	des, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range des {
		b, err := os.ReadFile(filepath.Join(src, d.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, d.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// mintedAnchor makes one ACTIVE anchor at createdAt on a volume of its own and
// returns that volume and the anchor.
func mintedAnchor(t *testing.T, createdAt time.Time) (string, Anchor) {
	t.Helper()
	other := t.TempDir()
	a := anchorsOn(other, newClock(createdAt))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	return other, only(t, a, StatusActive)
}

// strayActive copies an ACTIVE anchor made elsewhere at createdAt into caDir,
// as a past startup race left one.
func strayActive(t *testing.T, caDir string, createdAt time.Time) Anchor {
	t.Helper()
	other, stray := mintedAnchor(t, createdAt)
	copyDir(t, anchorDir(other, stray.State.ID), anchorDir(caDir, stray.State.ID))
	return stray
}

// oneActive boots a volume once and returns its single anchor directory name.
func oneActive(t *testing.T, caDir string) string {
	t.Helper()
	if err := anchorsOn(caDir, newClock(t0)).Start(); err != nil {
		t.Fatal(err)
	}
	held := entries(t, caDir)
	if len(held) != 1 {
		t.Fatalf("entries = %v, want one", held)
	}
	return held[0]
}

// blockWrites makes every atomic write of name inside dir fail, by occupying
// its temp-file path with a non-empty directory (load ignores dot entries).
func blockWrites(t *testing.T, dir, name string) {
	t.Helper()
	tmp := filepath.Join(dir, "."+name+".tmp")
	if err := os.MkdirAll(filepath.Join(tmp, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// failingReader is an entropy source that always fails.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var (
	rsaOnce sync.Once
	rsa2048 *rsa.PrivateKey
)

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	if bits == 2048 {
		rsaOnce.Do(func() { rsa2048, _ = rsa.GenerateKey(rand.Reader, 2048) })
		return rsa2048
	}
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// csrFor makes a PEM CSR over key asking for these dNSNames (none when empty).
func csrFor(t *testing.T, key crypto.Signer, names ...string) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "whatever the caller says"},
		DNSNames: names,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// forNames is a P-256 CSR asking for these dNSNames (Java's Csrs.forNames).
func forNames(t *testing.T, names ...string) string {
	t.Helper()
	return csrFor(t, ecKey(t, elliptic.P256()), names...)
}

// tampered flips one bit of the CSR's signature.
func tampered(t *testing.T, csrPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	b := append([]byte(nil), block.Bytes...)
	b[len(b)-1] ^= 1
	return string(pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: b}))
}

// tlv encodes one DER element.
func tlv(class, tag int, compound bool, content []byte) []byte {
	b, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: content})
	if err != nil {
		panic(err)
	}
	return b
}

func derSeq(parts ...[]byte) []byte {
	return tlv(asn1.ClassUniversal, asn1.TagSequence, true, bytes.Join(parts, nil))
}

func derSet(parts ...[]byte) []byte {
	return tlv(asn1.ClassUniversal, asn1.TagSet, true, bytes.Join(parts, nil))
}

func derOID(oid asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(oid)
	if err != nil {
		panic(err)
	}
	return b
}

func derOctets(b []byte) []byte { return tlv(asn1.ClassUniversal, asn1.TagOctetString, false, b) }

// sanExtensionRequest is an extensionRequest attribute holding one
// subjectAltName extension whose value is sanValue.
func sanExtensionRequest(sanValue []byte) []byte {
	ext := derSeq(derOID(oidSubjectAltName), derOctets(sanValue))
	return derSeq(derOID(oidExtensionRequest), derSet(derSeq(ext)))
}

// rawCSR signs a PKCS#10 CertificationRequest whose attributes are given as raw
// DER, so tests can build shapes no CSR builder would.
func rawCSR(t *testing.T, attrs ...[]byte) *x509.CertificateRequest {
	t.Helper()
	key := ecKey(t, elliptic.P256())
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := asn1.Marshal(pkix.Name{CommonName: "raw"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	version, _ := asn1.Marshal(0)
	tbs := derSeq(version, subject, spki, tlv(asn1.ClassContextSpecific, 0, true, bytes.Join(attrs, nil)))
	sum := sha256.Sum256(tbs)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	alg := derSeq(derOID(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}))
	bits, _ := asn1.Marshal(asn1.BitString{Bytes: sig, BitLength: len(sig) * 8})
	return &x509.CertificateRequest{Raw: derSeq(tbs, alg, bits)}
}

func hasCriticalExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, e := range cert.Extensions {
		if e.Id.Equal(oid) {
			return e.Critical
		}
	}
	return false
}

var (
	oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
)

// parseChain parses a PEM chain, failing the test on error.
func parseChain(t *testing.T, chain string) []*x509.Certificate {
	t.Helper()
	certs, _, err := ParseCertChain([]byte(chain))
	if err != nil {
		t.Fatal(err)
	}
	return certs
}
