package ca

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"
)

const egress = "dev-qits-egress"

var leafPolicy = NewLeafPolicy([]string{egress, " ", "dev-other"}, "wohlben.eu", nil)

// check is Java's LeafPolicy.check: the CSR read and verified, then its names.
func check(csrPEM string) ([]string, error) {
	csr, err := ParseAndVerifyCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	return leafPolicy.ExtractAndValidateNames(csr)
}

func refused(t *testing.T, err error) *LeafRefusedError {
	t.Helper()
	var r *LeafRefusedError
	if !errors.As(err, &r) {
		t.Fatalf("err = %v, want a LeafRefusedError", err)
	}
	return r
}

type leafEnv struct {
	caDir   string
	clock   *mutableClock
	anchors *Anchors
	leaves  *Leaves
	audit   *logCapture
}

func newLeafEnv(t *testing.T) *leafEnv {
	t.Helper()
	e := &leafEnv{caDir: t.TempDir(), clock: newClock(t0), audit: &logCapture{}}
	e.anchors = anchorsOn(e.caDir, e.clock)
	e.leaves = NewLeaves(e.anchors, leafPolicy, 7*24*time.Hour, e.clock.Now, e.audit.logger())
	return e
}

func (e *leafEnv) start(t *testing.T) Anchor {
	t.Helper()
	if err := e.anchors.Start(); err != nil {
		t.Fatal(err)
	}
	return only(t, e.anchors, StatusActive)
}

// --- LeavesTest ---

func TestTheLeafIsSignedByTheActiveAnchorForTheNamesAsked(t *testing.T) {
	e := newLeafEnv(t)
	active := e.start(t)

	leaf, err := e.leaves.Issue(egress, forNames(t, "api.example.org", "www.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	c := leaf.Cert
	if err := c.CheckSignatureFrom(active.Cert); err != nil {
		t.Errorf("not signed by the ACTIVE anchor: %v", err)
	}
	if c.Issuer.String() != active.Cert.Subject.String() || c.Subject.String() != "CN=api.example.org" {
		t.Errorf("issuer %s subject %s", c.Issuer, c.Subject)
	}
	if !reflect.DeepEqual(c.DNSNames, []string{"api.example.org", "www.example.org"}) || len(c.IPAddresses)+len(c.URIs)+len(c.EmailAddresses) != 0 {
		t.Errorf("SANs = %v", c.DNSNames)
	}
	if !reflect.DeepEqual(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
		t.Errorf("EKU = %v", c.ExtKeyUsage)
	}
	if c.IsCA || !c.BasicConstraintsValid || !hasCriticalExtension(c, oidBasicConstraints) || !hasCriticalExtension(c, oidKeyUsage) {
		t.Error("basicConstraints CA:false and keyUsage must be present and critical")
	}
	if c.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("key usage = %v: no keyEncipherment for an EC key", c.KeyUsage)
	}
	if c.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Errorf("signature algorithm = %v", c.SignatureAlgorithm)
	}
	if !c.NotBefore.Equal(t0.Add(-5*time.Minute)) || !c.NotAfter.Equal(t0.Add(7*24*time.Hour)) || !leaf.NotAfter.Equal(c.NotAfter) {
		t.Errorf("validity %s .. %s (%s)", c.NotBefore, c.NotAfter, leaf.NotAfter)
	}
	if leaf.AnchorID != active.State.ID || leaf.Serial != c.SerialNumber.Text(16) || len(leaf.Serial) != 32 {
		t.Errorf("anchor %s serial %s", leaf.AnchorID, leaf.Serial)
	}
	if !bytes.Equal(c.AuthorityKeyId, active.Cert.SubjectKeyId) {
		t.Error("the AuthorityKeyIdentifier is not the anchor's own key id")
	}
	chain := parseChain(t, leaf.Chain)
	if len(chain) != 2 || !chain[0].Equal(c) || !chain[1].Equal(active.Cert) || leaf.Certificate != string(EncodeCert(c.Raw)) {
		t.Error("the chain is not the leaf then the ACTIVE anchor")
	}
	if !anyLine(e.audit.lines("INFO"), "decision=ISSUED", "requester="+egress, "names=api.example.org,www.example.org",
		"serial="+leaf.Serial, "anchor="+active.State.ID, "notAfter=2026-12-02T10:00:00Z", "reason=-") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestAnRsaLeafAlsoAllowsKeyEncipherment(t *testing.T) {
	e := newLeafEnv(t)
	e.start(t)
	leaf, err := e.leaves.Issue(egress, csrFor(t, rsaKey(t, 2048), "a.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Errorf("key usage = %v", leaf.Cert.KeyUsage)
	}
}

func TestALeafNeverOutlivesTheAnchor(t *testing.T) {
	day := 24 * time.Hour
	caDir := t.TempDir()
	clock := newClock(t0)
	shortLived := NewAnchors(NewAnchorStore(caDir, discard()),
		AnchorPolicy{Environment: "dev", Validity: 3 * day, Overlap: 30 * day, RenewBefore: day, LeafValidity: 7 * day},
		clock.Now, discard())
	if err := shortLived.Start(); err != nil {
		t.Fatal(err)
	}
	active := only(t, shortLived, StatusActive)
	leaves := NewLeaves(shortLived, leafPolicy, 7*day, clock.Now, discard())

	leaf, err := leaves.Issue(egress, forNames(t, "a.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotAfter.Equal(active.State.NotAfter) || !leaf.Cert.NotAfter.Equal(active.Cert.NotAfter) {
		t.Errorf("leaf notAfter %s, anchor %s", leaf.NotAfter, active.State.NotAfter)
	}
}

func TestANonRequesterIsRefusedBeforeTheCsrIsRead(t *testing.T) {
	e := newLeafEnv(t)
	e.start(t)
	for _, requester := range []string{"dev-qits-ci", "", " "} {
		_, err := e.leaves.Issue(requester, "not even a csr")
		if r := refused(t, err); r.Kind != RefusalForbidden || r.Reason != "not a leaf requester" {
			t.Errorf("%q: %+v", requester, r)
		}
	}
	if !anyLine(e.audit.lines("INFO"), "decision=REFUSED", "requester=dev-qits-ci", "reason=not a leaf requester") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
	if !anyLine(e.audit.lines("INFO"), "decision=REFUSED", "requester=- ") {
		t.Errorf("a blank requester is not audited as '-':\n%s", e.audit.String())
	}
}

func TestNoActiveAnchorIsNoActiveAnchor(t *testing.T) {
	e := newLeafEnv(t)
	if err := e.anchors.Load(); err != nil {
		t.Fatal(err)
	}
	_, err := e.leaves.Issue(egress, forNames(t, "a.example.org"))
	if r := refused(t, err); r.Kind != RefusalNoAnchor || r.Error() != "no anchor is ACTIVE" {
		t.Errorf("refusal = %+v", r)
	}
	if !anyLine(e.audit.lines("INFO"), "decision=REFUSED", "names=a.example.org", "reason=no anchor is ACTIVE") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestAnExpiredActiveAnchorSignsNothing(t *testing.T) {
	e := newLeafEnv(t)
	active := e.start(t)
	e.clock.Advance(1827 * 24 * time.Hour)
	_, err := e.leaves.Issue(egress, forNames(t, "a.example.org"))
	if r := refused(t, err); r.Kind != RefusalNoAnchor || r.Reason != "the ACTIVE anchor has expired" {
		t.Errorf("refusal = %+v", r)
	}
	if !anyLine(e.audit.lines("INFO"), "decision=REFUSED", "anchor="+active.State.ID, "reason=the ACTIVE anchor has expired") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestAnUnreadableAnchorKeySignsNothing(t *testing.T) {
	e := newLeafEnv(t)
	active := e.start(t)
	if err := os.Remove(filepath.Join(anchorDir(e.caDir, active.State.ID), "key.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.leaves.Issue(egress, forNames(t, "a.example.org")); !IsStoreError(err) {
		t.Errorf("Issue = %v", err)
	}
	if !anyLine(e.audit.lines("INFO"), "decision=REFUSED", "reason=the ACTIVE anchor's key cannot be read") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestTheSameEntropyMakesTheSameLeaf(t *testing.T) {
	e := newLeafEnv(t)
	e.start(t)
	csr := forNames(t, "a.example.org")
	issue := func() string {
		cryptotest.SetGlobalRandom(t, 42)
		e.leaves.SetEntropy(rand.NewChaCha8([32]byte{42}))
		leaf, err := e.leaves.Issue(egress, csr)
		if err != nil {
			t.Fatal(err)
		}
		return leaf.Certificate
	}
	if issue() != issue() {
		t.Error("the same entropy made two different leaves")
	}
	e.leaves.SetEntropy(nil)
	if a, err := e.leaves.Issue(egress, csr); err != nil || a.Certificate == issue() {
		t.Errorf("crypto/rand restored: %v", err)
	}
}

func TestNoEntropySignsNoLeaf(t *testing.T) {
	e := newLeafEnv(t)
	e.start(t)
	e.leaves.SetEntropy(failingReader{})
	_, err := e.leaves.Issue(egress, forNames(t, "a.example.org"))
	if !IsStoreError(err) || !strings.Contains(err.Error(), "cannot generate leaf serial") {
		t.Errorf("Issue = %v", err)
	}
	if !anyLine(e.audit.lines("INFO"), "decision=REFUSED", "cannot generate leaf serial") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestOwnAndTemporaryCertificates(t *testing.T) {
	e := newLeafEnv(t)
	active := e.start(t)
	key := ecKey(t, elliptic.P256())

	own, err := e.leaves.IssueOwn([]string{"certificates.qits.wohlben.eu"}, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(own.Cert.DNSNames, []string{"certificates.qits.wohlben.eu"}) || !own.NotAfter.Equal(t0.Add(7*24*time.Hour)) {
		t.Errorf("own = %v until %s", own.Cert.DNSNames, own.NotAfter)
	}
	if !anyLine(e.audit.lines("INFO"), "decision=ISSUED", "requester=self", "names=certificates.qits.wohlben.eu") {
		t.Errorf("audit:\n%s", e.audit.String())
	}

	// Temporary public certificates carry wildcards, which leaf policy would refuse.
	names := []string{"qits.wohlben.eu", "*.qits.wohlben.eu"}
	tmp, err := e.leaves.IssueTemporaryPublic(names, &key.PublicKey, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tmp.Cert.DNSNames, names) || !tmp.NotAfter.Equal(t0.Add(2*time.Hour)) || tmp.AnchorID != active.State.ID {
		t.Errorf("temporary = %v until %s", tmp.Cert.DNSNames, tmp.NotAfter)
	}

	for name, fn := range map[string]func() (*IssuedLeaf, error){
		"own":       func() (*IssuedLeaf, error) { return e.leaves.IssueOwn(nil, &key.PublicKey) },
		"temporary": func() (*IssuedLeaf, error) { return e.leaves.IssueTemporaryPublic(nil, &key.PublicKey, time.Hour) },
	} {
		_, err := fn()
		if r := refused(t, err); r.Kind != RefusalCSR || !strings.HasPrefix(r.Reason, "no names for") {
			t.Errorf("%s without names: %+v", name, r)
		}
	}

	if _, err := e.leaves.IssueOwn([]string{"x.example.org"}, struct{}{}); !IsStoreError(err) || !strings.Contains(err.Error(), "cannot compute leaf SKI") {
		t.Errorf("IssueOwn with an unknown key = %v", err)
	}
}

func TestAuditRefusedAndDefaults(t *testing.T) {
	var audit logCapture
	l := NewLeaves(nil, leafPolicy, time.Hour, nil, audit.logger())
	l.AuditRefused("dev-\x01evil\nline", "missing role")
	if !anyLine(audit.lines("INFO"),
		"certificates decision=REFUSED requester=dev-?evil?line names=- serial=- anchor=- notAfter=- reason=missing role") {
		t.Errorf("audit:\n%s", audit.String())
	}
	if now, rng := l.clockAndEntropy(); time.Since(now) > time.Minute || rng == nil {
		t.Error("default clock or entropy missing")
	}
	l.SetClock(func() time.Time { return t0 })
	if now, _ := l.clockAndEntropy(); !now.Equal(t0) {
		t.Errorf("SetClock: %s", now)
	}
	if NewLeaves(nil, leafPolicy, time.Hour, nil, nil).audit == nil {
		t.Error("no default audit logger")
	}
}

// --- LeafPolicyTest ---

func TestOnlyTheListedRequestersAreAdmitted(t *testing.T) {
	for subject, want := range map[string]bool{egress: true, "dev-other": true, "dev-qits-ci": false, "": false, " ": false} {
		if got := leafPolicy.AllowsRequester(subject); got != want {
			t.Errorf("AllowsRequester(%q) = %v", subject, got)
		}
	}
	if len(leafPolicy.requesters) != 2 {
		t.Errorf("requesters = %v: the blank entry is dropped", leafPolicy.requesters)
	}
}

func TestAGoodCsrYieldsItsNamesLowerCasedAndFolded(t *testing.T) {
	names, err := check(forNames(t, "API.example.org", "www.example.org", "api.EXAMPLE.org"))
	if err != nil || !reflect.DeepEqual(names, []string{"api.example.org", "www.example.org"}) {
		t.Errorf("names = %v, %v", names, err)
	}
}

func TestEachNameRuleRefusesWithTheName(t *testing.T) {
	cases := []struct{ name, why string }{
		{"*.example.org", "a wildcard"},
		{"a.*.example.org", "a wildcard"},
		{"localhost", "localhost"},
		{"api.localhost", "localhost"},
		{"intranet", "a single-label name"},
		{"db.internal", "under .internal"},
		{"printer.local", "under .local"},
		{"qits.wohlben.eu", "a platform host under qits.wohlben.eu"},
		{"idp.qits.wohlben.eu", "a platform host under qits.wohlben.eu"},
		{"a.b.qits.wohlben.eu", "a platform host under qits.wohlben.eu"},
		{"10.0.0.1", "an IP address"},
		{"2001:db8::1", "an IP address"},
		{"-bad.example.org", "not a valid hostname"},
		{"bad-.example.org", "not a valid hostname"},
		{"under_score.example.org", "not a valid hostname"},
		{"double..dot.org", "not a valid hostname"},
		{"trailing.dot.org.", "not a valid hostname"},
		{"example.123", "not a valid hostname"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := check(forNames(t, "fine.example.org", tc.name))
			r := refused(t, err)
			if r.Kind != RefusalName || r.Name != tc.name || r.Why != tc.why {
				t.Errorf("refusal = %+v", r)
			}
			if want := "name refused: " + tc.name + " is " + tc.why; r.Error() != want {
				t.Errorf("Error() = %q, want %q", r.Error(), want)
			}
		})
	}
}

func TestANameTooLongIsNotAValidHostname(t *testing.T) {
	label := strings.Repeat("a", 64)
	_, err := check(forNames(t, label+".example.org"))
	if r := refused(t, err); r.Kind != RefusalName || r.Why != "not a valid hostname" {
		t.Errorf("64-character label: %+v", r)
	}
	long253 := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 61)}, ".")
	if len(long253) != 253 {
		t.Fatalf("len = %d", len(long253))
	}
	if got := leafPolicy.Refusal(long253); got != "" {
		t.Errorf("253 characters is the most a name may be: %q", got)
	}
	if got := leafPolicy.Refusal(long253 + "e"); got != "not a valid hostname" {
		t.Errorf("254 characters: %q", got)
	}
}

func TestNamesThatOnlyResembleThePlatformDomainPass(t *testing.T) {
	for _, n := range []string{"qits.wohlben.eu.example.org", "notqits.wohlben.eu", "wohlben.eu", "ws-proof.nodes.wohlben.eu", "internal.example.org"} {
		if got := leafPolicy.Refusal(n); got != "" {
			t.Errorf("Refusal(%q) = %q", n, got)
		}
	}
}

func TestNodesControlCanIssueNodeLeaf(t *testing.T) {
	e := newLeafEnv(t)
	e.leaves = NewLeaves(
		e.anchors,
		NewLeafPolicy([]string{"dev-qits-egress-goservice", "dev-nodes-control"}, "wohlben.eu", nil),
		7*24*time.Hour,
		e.clock.Now,
		e.audit.logger(),
	)
	active := e.start(t)

	leaf, err := e.leaves.Issue("dev-nodes-control", forNames(t, "ws-proof.nodes.wohlben.eu"))
	if err != nil {
		t.Fatalf("issue node leaf: %v", err)
	}
	if err := leaf.Cert.CheckSignatureFrom(active.Cert); err != nil {
		t.Errorf("not signed by ACTIVE anchor: %v", err)
	}
	if !reflect.DeepEqual(leaf.Cert.DNSNames, []string{"ws-proof.nodes.wohlben.eu"}) {
		t.Errorf("SANs = %v", leaf.Cert.DNSNames)
	}
	if _, err := e.leaves.Issue("dev-nodes-control", forNames(t, "ws-proof.qits.wohlben.eu")); err == nil {
		t.Error("expected platform host under qits.wohlben.eu to be refused")
	}
}

func TestABlankDomainRefusesNoPlatformHost(t *testing.T) {
	var logs logCapture
	blank := NewLeafPolicy([]string{"x"}, " ", logs.logger())
	if blank.domain != "" {
		t.Errorf("domain = %q", blank.domain)
	}
	if got := blank.Refusal("idp.qits.wohlben.eu"); got != "" {
		t.Errorf("platform host refused: %q", got)
	}
	if got := blank.Refusal("printer.local"); got != "under .local" {
		t.Errorf("Refusal(printer.local) = %q", got)
	}
	if !anyLine(logs.lines("WARN"), "domain is blank") {
		t.Errorf("no warning:\n%s", logs.String())
	}
	if NewLeafPolicy(nil, "", nil) == nil {
		t.Error("a nil logger must be accepted")
	}
}

func TestAnIpAddressSanIsRefusedAsAName(t *testing.T) {
	for _, tc := range []struct {
		ip   []byte
		name string
	}{
		{[]byte{192, 0, 2, 7}, "192.0.2.7"},
		{[]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}, "2001:db8::1"},
		{[]byte{1, 2, 3, 4, 5}, "an IP address of 5 bytes"},
	} {
		san := derSeq(tlv(asn1.ClassContextSpecific, 2, false, []byte("a.example.org")), tlv(asn1.ClassContextSpecific, 7, false, tc.ip))
		_, err := leafPolicy.ExtractAndValidateNames(rawCSR(t, sanExtensionRequest(san)))
		if r := refused(t, err); r.Kind != RefusalName || r.Name != tc.name || r.Why != "an IP address" {
			t.Errorf("%v: %+v", tc.ip, r)
		}
	}
}

func TestANameOfAnotherKindIsACsrRefusal(t *testing.T) {
	csr := csrForTemplate(t, &x509.CertificateRequest{EmailAddresses: []string{"a@example.org"}})
	_, err := check(csr)
	if r := refused(t, err); r.Kind != RefusalCSR || r.Reason != "the csr requests a name that is not a dNSName" {
		t.Errorf("refusal = %+v", r)
	}
}

func csrForTemplate(t *testing.T, tmpl *x509.CertificateRequest) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(nil, tmpl, ecKey(t, elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestNoNamesAndTooManyNamesAreRefused(t *testing.T) {
	_, err := check(forNames(t))
	if r := refused(t, err); r.Kind != RefusalCSR || r.Reason != "the csr requests no names" {
		t.Errorf("no names: %+v", r)
	}
	nNames := func(n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("n%d.example.org", i))
		}
		return out
	}
	if names, err := check(forNames(t, nNames(10)...)); err != nil || len(names) != 10 {
		t.Errorf("ten names: %d, %v", len(names), err)
	}
	_, err = check(forNames(t, nNames(11)...))
	if r := refused(t, err); r.Kind != RefusalCSR || r.Reason != "the csr requests 11 names, more than 10" {
		t.Errorf("eleven names: %+v", r)
	}
}

func TestTheKeyMustBeP256OrRsaOfAtLeast2048Bits(t *testing.T) {
	_, err := check(csrFor(t, ecKey(t, elliptic.P384()), "a.example.org"))
	if r := refused(t, err); r.Kind != RefusalCSR || r.Reason != "the key is EC on a curve other than P-256" {
		t.Errorf("P-384: %+v", r)
	}
	_, err = check(csrFor(t, rsaKey(t, 1024), "a.example.org"))
	if r := refused(t, err); r.Reason != "the RSA key has 1024 bits, fewer than 2048" {
		t.Errorf("RSA 1024: %+v", r)
	}
	if _, err := check(csrFor(t, rsaKey(t, 2048), "a.example.org")); err != nil {
		t.Errorf("RSA 2048: %v", err)
	}
}

func TestASignatureThatDoesNotVerifyIsRefused(t *testing.T) {
	_, err := check(tampered(t, forNames(t, "a.example.org")))
	if r := refused(t, err); r.Kind != RefusalCSR || r.Reason != "the csr's signature does not verify" {
		t.Errorf("refusal = %+v", r)
	}
}

func TestAnythingButAPkcs10PemIsRefused(t *testing.T) {
	good := forNames(t, "a.example.org")
	block, _ := pem.Decode([]byte(good))
	cases := []struct {
		name, in, want string
	}{
		{"empty", "", "the request carries no csr"},
		{"blank", "  ", "the request carries no csr"},
		{"not PEM", "not a pem", "the csr is not a PKCS#10 PEM"},
		{"broken DER", "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n", "the csr is not a PKCS#10 PEM"},
		{"a certificate", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})), "the csr is not a PKCS#10 PEM"},
		{"two requests", good + good, "the csr is not a PKCS#10 PEM"},
		{"too long", strings.Repeat("x", MaxCSRLength+1), "the csr is longer than 16384 characters"},
	}
	for _, tc := range cases {
		_, err := check(tc.in)
		if r := refused(t, err); r.Kind != RefusalCSR || r.Reason != tc.want || r.Error() != tc.want {
			t.Errorf("%s: %+v, want %q", tc.name, r, tc.want)
		}
	}
	// The legacy NEW CERTIFICATE REQUEST label is read too.
	legacy := string(pem.EncodeToMemory(&pem.Block{Type: "NEW CERTIFICATE REQUEST", Bytes: block.Bytes}))
	if names, err := check(legacy); err != nil || !reflect.DeepEqual(names, []string{"a.example.org"}) {
		t.Errorf("NEW CERTIFICATE REQUEST: %v, %v", names, err)
	}
}

// Shapes of extensionRequest no CSR builder makes, read straight off the DER.
func TestAMalformedExtensionRequestIsRefused(t *testing.T) {
	dns := tlv(asn1.ClassContextSpecific, 2, false, []byte("a.example.org"))
	extReq := func(set []byte) []byte { return derSeq(derOID(oidExtensionRequest), set) }
	sanExt := derSeq(derSeq(derOID(oidSubjectAltName), derOctets(derSeq(dns))))
	challenge := derSeq(derOID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}), derSet(tlv(asn1.ClassUniversal, asn1.TagPrintableString, false, []byte("pw"))))
	integer, _ := asn1.Marshal(5)

	cases := []struct {
		name  string
		attrs [][]byte
		want  string
	}{
		{"an empty value set", [][]byte{extReq(derSet())}, "the csr's extensionRequest is malformed"},
		{"garbage in the value set", [][]byte{extReq(tlv(asn1.ClassUniversal, asn1.TagSet, true, []byte{0x30, 0x05}))}, "the csr's extensionRequest is malformed"},
		{"two extensionRequest attributes", [][]byte{sanExtensionRequest(derSeq(dns)), sanExtensionRequest(derSeq(dns))}, "the csr carries more than one extensionRequest"},
		{"two values in one attribute", [][]byte{extReq(derSet(sanExt, sanExt))}, "the csr carries more than one extensionRequest"},
		{"extensions that are not a sequence", [][]byte{extReq(derSet(integer))}, "the csr's extensionRequest is malformed"},
		{"no subjectAltName", [][]byte{extReq(derSet(derSeq(derSeq(derOID(oidBasicConstraints), derOctets(derSeq())))))}, "the csr requests no names"},
		{"subjectAltName not a sequence", [][]byte{sanExtensionRequest(integer)}, "the csr's extensionRequest is malformed"},
		{"subjectAltName with trailing bytes", [][]byte{sanExtensionRequest(append(derSeq(dns), 0))}, "the csr's extensionRequest is malformed"},
		{"a truncated GeneralName", [][]byte{sanExtensionRequest(tlv(asn1.ClassUniversal, asn1.TagSequence, true, []byte{0x82, 0x05, 'a'}))}, "the csr's extensionRequest is malformed"},
		{"a universal-class name", [][]byte{sanExtensionRequest(derSeq(integer))}, "the csr requests a name that is not a dNSName"},
		{"an empty subjectAltName", [][]byte{sanExtensionRequest(derSeq())}, "the csr requests no names"},
		{"only a challengePassword", [][]byte{challenge}, "the csr requests no names"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := leafPolicy.ExtractAndValidateNames(rawCSR(t, tc.attrs...))
			if r := refused(t, err); r.Kind != RefusalCSR || r.Reason != tc.want {
				t.Errorf("refusal = %+v, want %q", r, tc.want)
			}
		})
	}

	// Other attributes beside the extensionRequest are ignored.
	names, err := leafPolicy.ExtractAndValidateNames(rawCSR(t, challenge, sanExtensionRequest(derSeq(dns))))
	if err != nil || !reflect.DeepEqual(names, []string{"a.example.org"}) {
		t.Errorf("names = %v, %v", names, err)
	}
	// Not a CertificationRequest at all.
	_, err = leafPolicy.ExtractAndValidateNames(&x509.CertificateRequest{Raw: []byte{1, 2, 3}})
	if r := refused(t, err); r.Reason != "the csr's extensionRequest is malformed" {
		t.Errorf("garbage: %+v", r)
	}
}

func TestPrintableReplacesControlCharactersAndCuts(t *testing.T) {
	if got := Printable("a\nb c\x7fd"); got != "a?b?c?d" {
		t.Errorf("Printable = %q", got)
	}
	if got := Printable(strings.Repeat("x", 300)); len(got) != 255 {
		t.Errorf("len = %d", len(got))
	}
	if dash("") != "-" || dash("x") != "x" {
		t.Error("dash")
	}
}
