package api_test

import (
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

const leafRequester = "dev-qits-egress"

func asRequester(t *testing.T, env *testkit.Env, csr string) answer {
	t.Helper()
	return send(t, http.MethodPost, env.PlainURL+leavesPath, subject(t, env, leafRequester, auth.RoleSystem), csrBody(t, csr))
}

func activeAnchor(t *testing.T) *x509.Certificate {
	t.Helper()
	return certs(t, fixtureAnchorPEM(t, testkit.ActiveFixtureID))[0]
}

func TestLeafIsSignedByTheActiveAnchor(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	now := testkit.StagedAt

	a := asRequester(t, env, testkit.FixtureCSR(t, "two-names.csr.pem"))
	if a.Status != http.StatusCreated || a.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("issue: %d %q %s", a.Status, a.Header.Get("Content-Type"), a.Body)
	}
	noKey(t, "issued leaf", a)
	var dto apigen.LeafDto
	a.decode(t, &dto)
	leaves := certs(t, dto.Certificate)
	if len(leaves) != 1 {
		t.Fatalf("certificate holds %d certificates", len(leaves))
	}
	leaf := leaves[0]
	anchor := activeAnchor(t)
	if err := leaf.CheckSignatureFrom(anchor); err != nil {
		t.Fatalf("not signed by the ACTIVE anchor: %v", err)
	}
	if !slices.Equal(leaf.DNSNames, []string{"api.example.org", "www.example.org"}) {
		t.Fatalf("SANs %v", leaf.DNSNames)
	}
	if leaf.Subject.String() != "CN=api.example.org" {
		t.Fatalf("subject %q", leaf.Subject.String())
	}
	if !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
		t.Fatalf("EKU %v, want serverAuth", leaf.ExtKeyUsage)
	}
	if leaf.IsCA || !basicConstraintsCritical(leaf) {
		t.Fatal("want CA:false in a critical basicConstraints")
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Fatal("want digitalSignature")
	}
	if !leaf.NotBefore.Equal(now.Add(-5*time.Minute)) || !leaf.NotAfter.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("validity %s..%s", leaf.NotBefore, leaf.NotAfter)
	}
	if dto.Chain != dto.Certificate+fixtureAnchorPEM(t, testkit.ActiveFixtureID) {
		t.Fatal("chain is not the leaf followed by the ACTIVE anchor")
	}
	serial := serials.Format(leaf.SerialNumber)
	if dto.Serial != serial || dto.NotAfter.Format(time.RFC3339) != "2026-12-02T12:00:00Z" || dto.AnchorID != testkit.ActiveFixtureID {
		t.Fatalf("dto %+v", dto)
	}
	want := "certificates decision=ISSUED requester=dev-qits-egress names=api.example.org,www.example.org serial=" +
		serial + " anchor=" + testkit.ActiveFixtureID + " notAfter=2026-12-02T12:00:00Z reason=-"
	if got := onlyAudit(t, env); got != want {
		t.Fatalf("audit\n got %q\nwant %q", got, want)
	}
}

var oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}

func basicConstraintsCritical(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(oidBasicConstraints) {
			return e.Critical
		}
	}
	return false
}

func TestLeafForAnRSA2048KeyCarriesKeyEncipherment(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	a := asRequester(t, env, csrFor(t, rsaKey(t, 2048), "rsa.example.org"))
	if a.Status != http.StatusCreated {
		t.Fatalf("RSA 2048: %d %s", a.Status, a.Body)
	}
	var dto apigen.LeafDto
	a.decode(t, &dto)
	leaf := certs(t, dto.Certificate)[0]
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		t.Fatalf("key usage %b, want digitalSignature and keyEncipherment", leaf.KeyUsage)
	}
}

func TestLeafNeverOutlivesTheAnchor(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	anchorNotAfter := activeAnchor(t).NotAfter.UTC()
	env.Clock.Set(anchorNotAfter.Add(-48 * time.Hour))

	a := asRequester(t, env, testkit.FixtureCSR(t, "two-names.csr.pem"))
	var dto apigen.LeafDto
	a.decode(t, &dto)
	if a.Status != http.StatusCreated || dto.NotAfter.Format(time.RFC3339) != anchorNotAfter.Format(time.RFC3339) {
		t.Fatalf("near the anchor's end: %d notAfter %q, want %s", a.Status, dto.NotAfter, anchorNotAfter.Format(time.RFC3339))
	}
	if !certs(t, dto.Certificate)[0].NotAfter.Equal(anchorNotAfter) {
		t.Fatal("the certificate outlives the anchor")
	}
}

func TestLeafDoorRefusesTheWrongCaller(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	csr := csrBody(t, testkit.FixtureCSR(t, "two-names.csr.pem"))

	for _, tc := range []struct {
		label, bearer string
		status        int
		error, audit  string
	}{
		{"a system caller that is not a requester", subject(t, env, "dev-qits-ci", auth.RoleSystem), http.StatusForbidden, "not a leaf requester",
			"certificates decision=REFUSED requester=dev-qits-ci names=- serial=- anchor=- notAfter=- reason=not a leaf requester"},
		{"a requester without qits:system", subject(t, env, leafRequester, "qits:agent"), http.StatusForbidden, "not a leaf requester",
			"certificates decision=REFUSED requester=dev-qits-egress names=- serial=- anchor=- notAfter=- reason=not qits:system"},
		{"an admin", subject(t, env, "operator", auth.RoleAdmin), http.StatusForbidden, "not a leaf requester",
			"certificates decision=REFUSED requester=operator names=- serial=- anchor=- notAfter=- reason=not qits:system"},
		{"anonymous", "", http.StatusUnauthorized, "a bearer token is required", ""},
		{"an empty bearer", "Bearer ", http.StatusUnauthorized, "a bearer token is required", ""},
		{"another scheme", "Basic dXNlcjpwdw==", http.StatusUnauthorized, "a bearer token is required", ""},
		{"a forged bearer", "Bearer " + testkit.NewIdp(t).Mint(t, []string{auth.RoleSystem}, map[string]any{"sub": leafRequester}), http.StatusUnauthorized, "a bearer token is required", ""},
	} {
		env.AuditBuf.Reset()
		a := send(t, http.MethodPost, env.PlainURL+leavesPath, tc.bearer, csr)
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != tc.status || body.Error != tc.error {
			t.Fatalf("%s: %d %s, want %d %q", tc.label, a.Status, a.Body, tc.status, tc.error)
		}
		if tc.status == http.StatusUnauthorized {
			if a.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("%s: WWW-Authenticate %q", tc.label, a.Header.Get("WWW-Authenticate"))
			}
			if lines := auditLines(t, env); len(lines) != 0 {
				t.Fatalf("%s: audited %q", tc.label, lines)
			}
			continue
		}
		if got := onlyAudit(t, env); got != tc.audit {
			t.Fatalf("%s: audit\n got %q\nwant %q", tc.label, got, tc.audit)
		}
	}
}

func TestLeafRefusedNameIs400NamingItAndAudited(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	a := asRequester(t, env, testkit.FixtureCSR(t, "internal-name.csr.pem"))
	var body apigen.NameRefused
	a.decode(t, &body)
	if a.Status != http.StatusBadRequest || body.Error != "name refused" || body.Name != "db.internal" {
		t.Fatalf("refused name: %d %s", a.Status, a.Body)
	}
	want := "certificates decision=REFUSED requester=dev-qits-egress names=- serial=- anchor=- notAfter=- reason=name refused: db.internal is under .internal"
	if got := onlyAudit(t, env); got != want {
		t.Fatalf("audit\n got %q\nwant %q", got, want)
	}
}

func TestLeafEveryNameRuleRefusesAtTheDoor(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	key := ecKey(t, elliptic.P256())
	names := []string{
		"*.example.org", "10.1.2.3", "localhost", "intranet", "db.internal",
		"printer.local", "qits.wohlben.eu", "idp.qits.wohlben.eu", "bad_name.example.org",
	}
	for _, name := range names {
		a := asRequester(t, env, csrFor(t, key, "fine.example.org", name))
		var body apigen.NameRefused
		a.decode(t, &body)
		if a.Status != http.StatusBadRequest || body.Error != "name refused" || body.Name != name {
			t.Fatalf("%s: %d %s", name, a.Status, a.Body)
		}
	}
	lines := auditLines(t, env)
	if len(lines) != len(names) {
		t.Fatalf("%d audit lines for %d refusals", len(lines), len(names))
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "certificates decision=REFUSED") {
			t.Fatalf("audit %q", l)
		}
	}
}

func TestLeafCSRTheRulesRefuseIs400WithItsReason(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	keyPEM, err := os.ReadFile(filepath.Join(env.Anchors.Directory(), testkit.ActiveFixtureID, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ label, body, error string }{
		{"P-384", csrBody(t, csrFor(t, ecKey(t, elliptic.P384()), "a.example.org")), "the key is EC on a curve other than P-256"},
		{"RSA 1024", csrBody(t, csrFor(t, rsaKey(t, 1024), "a.example.org")), "the RSA key has 1024 bits, fewer than 2048"},
		{"not a csr", csrBody(t, "not a csr"), "the csr is not a PKCS#10 PEM"},
		{"a private key for a csr", csrBody(t, string(keyPEM)), "the csr is not a PKCS#10 PEM"},
		{"no csr", "{}", "the request carries no csr"},
		{"not JSON", "csr=x", "the request carries no csr"},
	} {
		a := send(t, http.MethodPost, env.PlainURL+leavesPath, subject(t, env, leafRequester, auth.RoleSystem), tc.body)
		m := a.json(t)
		if a.Status != http.StatusBadRequest || m["error"] != tc.error {
			t.Fatalf("%s: %d %s, want 400 %q", tc.label, a.Status, a.Body, tc.error)
		}
		if _, named := m["name"]; named {
			t.Fatalf("%s: a CSR refusal names no name: %s", tc.label, a.Body)
		}
		noKey(t, tc.label, a)
	}
	if lines := auditLines(t, env); len(lines) != 6 {
		t.Fatalf("want one audit line per refusal, got %q", lines)
	}
}

func TestLeafWithoutAnActiveAnchorIs503(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t)
	a := asRequester(t, env, testkit.FixtureCSR(t, "two-names.csr.pem"))
	var body apigen.ErrorBody
	a.decode(t, &body)
	if a.Status != http.StatusServiceUnavailable || body.Error != "no anchor is ACTIVE" {
		t.Fatalf("no anchor: %d %s", a.Status, a.Body)
	}
	line := onlyAudit(t, env)
	if !strings.HasPrefix(line, "certificates decision=REFUSED requester=dev-qits-egress") ||
		!strings.HasSuffix(line, "reason=no anchor is ACTIVE") || strings.Contains(line, privateKeyMrk) {
		t.Fatalf("audit %q", line)
	}
}

// The ACTIVE anchor's key is gone from the volume: a generic 500, never the store's detail.
func TestLeafWithAnUnreadableAnchorKeyIs500(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	if err := os.Remove(filepath.Join(env.Anchors.Directory(), testkit.ActiveFixtureID, "key.pem")); err != nil {
		t.Fatal(err)
	}
	a := asRequester(t, env, testkit.FixtureCSR(t, "two-names.csr.pem"))
	var body apigen.ErrorBody
	a.decode(t, &body)
	if a.Status != http.StatusInternalServerError || body.Error != "the anchor store failed" {
		t.Fatalf("unreadable key: %d %s", a.Status, a.Body)
	}
	noKey(t, "unreadable key", a)
}

func TestNodesControlCanRequestNodeLeafCertificate(t *testing.T) {
	env := testkit.Start(t, testkit.Options{
		LeafRequesters: []string{"dev-qits-egress-goservice", "dev-nodes-control"},
	})
	env.StageAnchors(t, testkit.ActiveFixtureID)

	a := send(t, http.MethodPost, env.PlainURL+leavesPath,
		subject(t, env, "dev-nodes-control", auth.RoleSystem),
		csrBody(t, csrFor(t, ecKey(t, elliptic.P256()), "ws-proof.nodes.wohlben.eu")))
	if a.Status != http.StatusCreated {
		t.Fatalf("issue node leaf: %d %s", a.Status, a.Body)
	}
	var dto apigen.LeafDto
	a.decode(t, &dto)
	leaf := certs(t, dto.Certificate)[0]
	if !slices.Equal(leaf.DNSNames, []string{"ws-proof.nodes.wohlben.eu"}) {
		t.Fatalf("SANs = %v", leaf.DNSNames)
	}
}
