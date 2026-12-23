package api_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

const (
	anchorsPath   = "/certificates/api/anchors"
	rotatePath    = anchorsPath + "/rotate"
	leavesPath    = "/certificates/api/leaves"
	workloadPath  = "/certificates/api/workload-certificates"
	publicPath    = "/certificates/api/public-certificate"
	statusPath    = "/certificates/api/public-certificate/status"
	privateKeyMrk = "PRIVATE KEY"
)

// answer is one HTTP response, read whole.
type answer struct {
	Status int
	Header http.Header
	Body   []byte
}

func (a answer) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(a.Body, &m); err != nil {
		t.Fatalf("body is not a JSON object: %v; body=%s", err, a.Body)
	}
	return m
}

func (a answer) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(a.Body, v); err != nil {
		t.Fatalf("decode %T: %v; body=%s", v, err, a.Body)
	}
}

// send makes one request; headers is name/value pairs.
func send(t *testing.T, method, url, bearer, body string, headers ...string) answer {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", bearer)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return answer{Status: resp.StatusCode, Header: resp.Header, Body: b}
}

// bearer mints "Bearer <jwt>" with groups and extra claims.
func bearer(t *testing.T, env *testkit.Env, groups []string, claims map[string]any) string {
	t.Helper()
	return "Bearer " + env.Idp.Mint(t, groups, claims)
}

// subject is a bearer for sub holding groups and nothing else.
func subject(t *testing.T, env *testkit.Env, sub string, groups ...string) string {
	t.Helper()
	return bearer(t, env, groups, map[string]any{"sub": sub})
}

// service is an application's service-client bearer in env dev (sub dev-<app>, qits:system, clients/dev-<app>, project *).
func service(t *testing.T, env *testkit.Env, app string) string {
	t.Helper()
	sub := "dev-" + app
	return bearer(t, env, []string{auth.RoleSystem, "clients/" + sub}, map[string]any{"sub": sub, "project": "*"})
}

var auditMsg = regexp.MustCompile(`msg=("(?:[^"\\]|\\.)*"|\S+)`)

// auditLines returns the msg of every audit record env wrote, in order.
func auditLines(t *testing.T, env *testkit.Env) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(env.AuditBuf.String()), "\n") {
		m := auditMsg.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		msg := m[1]
		if strings.HasPrefix(msg, `"`) {
			u, err := strconv.Unquote(msg)
			if err != nil {
				t.Fatalf("unquote %s: %v", msg, err)
			}
			msg = u
		}
		out = append(out, msg)
	}
	return out
}

// onlyAudit asserts exactly one audit line was written and returns it.
func onlyAudit(t *testing.T, env *testkit.Env) string {
	t.Helper()
	lines := auditLines(t, env)
	if len(lines) != 1 {
		t.Fatalf("want exactly one audit line, got %d: %q", len(lines), lines)
	}
	return lines[0]
}

// keyPair makes a key: "EC" with elliptic curve name, or "RSA" with bit size.
func ecKey(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t *testing.T, bits int) crypto.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// csrFor is a PKCS#10 PEM over key asking for dNSNames.
func csrFor(t *testing.T, key crypto.Signer, names ...string) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "ignored"},
		DNSNames: names,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func csrBody(t *testing.T, csr string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"csr": csr})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// certs parses every CERTIFICATE block in a PEM text.
func certs(t *testing.T, text string) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func fixtureAnchorPEM(t *testing.T, id string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(testkit.FixturesDir(), "anchors", id, "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var publicNames = []string{"wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu"}

// servePublic installs a fresh public pair (signed by a throwaway non-platform
// CA, so neither temporary nor staging) valid notBefore..notAfter into the
// wildcard's trusted store, reloads, and returns what is now held.
func servePublic(t *testing.T, env *testkit.Env, notBefore, notAfter time.Time) *acme.LoadedPair {
	t.Helper()
	caKey := ecKey(t, elliptic.P256()).(*ecdsa.PrivateKey)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Public CA", Organization: []string{"test"}},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey := ecKey(t, elliptic.P256()).(*ecdsa.PrivateKey)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: publicNames[0]},
		DNSNames:     publicNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	mid := notBefore.Add(notAfter.Sub(notBefore) / 2)
	if _, err := env.PublicCerts.TrustedStore().Install(leafKey, chain, mid); err != nil {
		t.Fatal(err)
	}
	if err := env.PublicCerts.Reload(context.Background(), publiccert.SourceImported); err != nil {
		t.Fatal(err)
	}
	return env.PublicCerts.Current()
}

// freshPublic is servePublic for a pair valid from a day before to 60 days after the env clock.
func freshPublic(t *testing.T, env *testkit.Env) *acme.LoadedPair {
	t.Helper()
	now := env.Clock.Now().Truncate(time.Second)
	return servePublic(t, env, now.Add(-24*time.Hour), now.Add(60*24*time.Hour))
}

// noKey asserts neither the body nor any header of a carries a private key.
func noKey(t *testing.T, what string, a answer) {
	t.Helper()
	if strings.Contains(string(a.Body), privateKeyMrk) {
		t.Fatalf("%s: the body carries a private key", what)
	}
	for name, vs := range a.Header {
		for _, v := range vs {
			if strings.Contains(v, privateKeyMrk) {
				t.Fatalf("%s: header %s carries a private key", what, name)
			}
		}
	}
}

// instant is a time of an answer.
func instant(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}
