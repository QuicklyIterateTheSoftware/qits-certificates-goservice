package ca

import (
	"crypto/elliptic"
	"crypto/x509"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var t0Workloads = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

const (
	agentID   = "6fe232fc-0000-4000-8000-000000000001"
	projectID = "8273c743-e0bb-4d93-90d4-391aa10d9151"
)

var (
	agentClaims = &TokenClaims{Subject: "tok-workspace-agent-x", Agent: agentID, Project: projectID}
	edgeClaims  = &TokenClaims{Subject: "dev-qits-edge", Groups: []string{"qits:system", "clients/dev-qits-edge"}, Project: "*"}
)

type workloadEnv struct {
	caDir     string
	clock     *mutableClock
	anchors   *Anchors
	workloads *WorkloadCertificates
	audit     *logCapture
}

func newWorkloadEnv(t *testing.T, start bool) *workloadEnv {
	t.Helper()
	e := &workloadEnv{caDir: t.TempDir(), clock: newClock(t0Workloads), audit: &logCapture{}}
	e.anchors = anchorsOn(e.caDir, e.clock)
	if start {
		if err := e.anchors.Start(); err != nil {
			t.Fatal(err)
		}
	}
	w, err := NewWorkloadCertificates(e.anchors, "dev", 24*time.Hour, 7*24*time.Hour, e.clock.Now, e.audit.logger())
	if err != nil {
		t.Fatal(err)
	}
	e.workloads = w
	return e
}

func uriStrings(c *x509.Certificate) []string {
	var out []string
	for _, u := range c.URIs {
		out = append(out, u.String())
	}
	return out
}

func TestAnAgentGetsAClientCertificateNamingItAndItsProject(t *testing.T) {
	e := newWorkloadEnv(t, true)
	active := only(t, e.anchors, StatusActive)

	issued, err := e.workloads.Issue(agentClaims, forNames(t, "ignored.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	c := issued.Cert
	if err := c.CheckSignatureFrom(active.Cert); err != nil {
		t.Errorf("not signed by the ACTIVE anchor: %v", err)
	}
	wantURIs := []string{"urn:qits:principal:agent:" + agentID, "urn:qits:project:" + projectID}
	if !reflect.DeepEqual(uriStrings(c), wantURIs) || len(c.DNSNames) != 0 {
		t.Errorf("SANs = %v %v: the names asked for in the CSR never reach the certificate", uriStrings(c), c.DNSNames)
	}
	if c.Subject.String() != "CN=agent:"+agentID {
		t.Errorf("subject = %s", c.Subject)
	}
	if !reflect.DeepEqual(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("EKU = %v", c.ExtKeyUsage)
	}
	if c.IsCA || !hasCriticalExtension(c, oidKeyUsage) || c.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("CA=%v key usage=%v", c.IsCA, c.KeyUsage)
	}
	if !c.NotBefore.Equal(t0Workloads.Add(-5*time.Minute)) || !issued.NotAfter.Equal(t0Workloads.Add(24*time.Hour)) {
		t.Errorf("validity %s .. %s", c.NotBefore, issued.NotAfter)
	}
	if issued.Principal != "agent:"+agentID || issued.AnchorID != active.State.ID || issued.Serial != c.SerialNumber.Text(16) {
		t.Errorf("issued = %+v", issued)
	}
	chain := parseChain(t, issued.Chain)
	if len(chain) != 2 || !chain[0].Equal(c) || !chain[1].Equal(active.Cert) || issued.Certificate != string(EncodeCert(c.Raw)) {
		t.Error("the chain is not the certificate then the ACTIVE anchor")
	}
	if !anyLine(e.audit.lines("INFO"), "decision=ISSUED kind=workload requester=tok-workspace-agent-x principal=agent:"+agentID,
		"names="+strings.Join(wantURIs, ","), "anchor="+active.State.ID, "reason=-") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestAnApplicationAlsoGetsItsWireAliasAndServerAuth(t *testing.T) {
	e := newWorkloadEnv(t, true)
	issued, err := e.workloads.Issue(edgeClaims, forNames(t, "api.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	c := issued.Cert
	if !reflect.DeepEqual(uriStrings(c), []string{"urn:qits:principal:application:qits-edge"}) || !reflect.DeepEqual(c.DNSNames, []string{"dev-qits-edge"}) {
		t.Errorf("SANs = %v %v", uriStrings(c), c.DNSNames)
	}
	if !reflect.DeepEqual(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}) {
		t.Errorf("EKU = %v", c.ExtKeyUsage)
	}
}

func TestAnApplicationWhoseAliasIsNoDnsLabelGetsNoDnsName(t *testing.T) {
	e := newWorkloadEnv(t, true)
	long := "dev-" + strings.Repeat("a", 60) // the alias would be 64 characters
	issued, err := e.workloads.Issue(&TokenClaims{Subject: long, Groups: []string{"qits:system", "clients/" + long}}, forNames(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(issued.Cert.DNSNames) != 0 || !reflect.DeepEqual(issued.Cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("DNS %v EKU %v", issued.Cert.DNSNames, issued.Cert.ExtKeyUsage)
	}
	under := "dev-qits_edge"
	issued, err = e.workloads.Issue(&TokenClaims{Subject: under, Groups: []string{"qits:system", "clients/" + under}}, forNames(t))
	if err != nil || len(issued.Cert.DNSNames) != 0 || issued.Principal != "application:qits_edge" {
		t.Errorf("underscore alias: %v %v", issued, err)
	}
}

func TestAnRsaKeyGetsKeyEncipherment(t *testing.T) {
	e := newWorkloadEnv(t, true)
	issued, err := e.workloads.Issue(edgeClaims, csrFor(t, rsaKey(t, 2048), "x.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	if issued.Cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Errorf("key usage = %v", issued.Cert.KeyUsage)
	}
}

func TestALongPrincipalIsCutInTheCnButNotInTheUri(t *testing.T) {
	e := newWorkloadEnv(t, true)
	name := strings.Repeat("a", 100)
	issued, err := e.workloads.Issue(&TokenClaims{Subject: "tok-y", Project: name}, forNames(t, "x.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	if want := ("project:" + name)[:64]; issued.Cert.Subject.CommonName != want {
		t.Errorf("CN = %q", issued.Cert.Subject.CommonName)
	}
	if got := uriStrings(issued.Cert); !reflect.DeepEqual(got, []string{"urn:qits:principal:project:" + name}) {
		t.Errorf("URIs = %v", got)
	}
}

func TestTheWorkloadValidityIsCappedByTheAnchor(t *testing.T) {
	e := newWorkloadEnv(t, true)
	active := only(t, e.anchors, StatusActive)
	e.clock.Set(active.State.NotAfter.Add(-2 * time.Hour))
	issued, err := e.workloads.Issue(agentClaims, forNames(t, "x.example.org"))
	if err != nil {
		t.Fatal(err)
	}
	if !issued.NotAfter.Equal(active.State.NotAfter) {
		t.Errorf("notAfter = %s, anchor %s", issued.NotAfter, active.State.NotAfter)
	}
}

func TestAValidityLongerThanTheLeavesIsRefusedAtStartup(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct {
		validity time.Duration
		want     string
	}{
		{8 * day, "must not exceed leaf validity"},
		{0, "must be positive"},
		{-time.Hour, "must be positive"},
	} {
		w, err := NewWorkloadCertificates(nil, "dev", tc.validity, 7*day, nil, nil)
		if w != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("validity %s: %v", tc.validity, err)
		}
	}
	w, err := NewWorkloadCertificates(nil, "dev", 7*day, 7*day, nil, nil)
	if err != nil || w.audit == nil {
		t.Fatalf("validity equal to the leaves': %v", err)
	}
	if now, rng := w.clockAndEntropy(); time.Since(now) > time.Minute || rng == nil {
		t.Error("default clock or entropy missing")
	}
	w.SetClock(func() time.Time { return t0 })
	if now, _ := w.clockAndEntropy(); !now.Equal(t0) {
		t.Errorf("SetClock: %s", now)
	}
}

func TestABadCsrIsRefusedAsACsr(t *testing.T) {
	e := newWorkloadEnv(t, true)
	cases := []struct {
		name, csr, want string
	}{
		{"not a csr", "not a csr", "the csr is not a PKCS#10 PEM"},
		{"tampered", tampered(t, forNames(t, "x.example.org")), "the csr's signature does not verify"},
		{"P-384", csrFor(t, ecKey(t, elliptic.P384()), "x.example.org"), "the key is EC on a curve other than P-256"},
	}
	for _, tc := range cases {
		_, err := e.workloads.Issue(agentClaims, tc.csr)
		if r := refused(t, err); r.Kind != RefusalCSR || r.Reason != tc.want {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
	if !anyLine(e.audit.lines("INFO"), "decision=REFUSED kind=workload", "names=-", "reason=the csr is not a PKCS#10 PEM") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestACsrWithoutNamesIsTaken(t *testing.T) {
	e := newWorkloadEnv(t, true)
	if _, err := e.workloads.Issue(agentClaims, forNames(t)); err != nil {
		t.Errorf("Issue = %v", err)
	}
}

func TestWithoutAnActiveAnchorNothingIsSigned(t *testing.T) {
	e := newWorkloadEnv(t, false)
	_, err := e.workloads.Issue(agentClaims, forNames(t, "x.example.org"))
	if r := refused(t, err); r.Kind != RefusalNoAnchor || r.Reason != "no anchor is ACTIVE" {
		t.Errorf("refusal = %+v", r)
	}
	if !anyLine(e.audit.lines("INFO"), "decision=REFUSED", "names=urn:qits:principal:agent:"+agentID, "reason=no anchor is ACTIVE") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}

func TestAnExpiredOrUnreadableAnchorSignsNoWorkload(t *testing.T) {
	e := newWorkloadEnv(t, true)
	active := only(t, e.anchors, StatusActive)
	csr := forNames(t)

	e.clock.Set(active.State.NotAfter)
	_, err := e.workloads.Issue(agentClaims, csr)
	if r := refused(t, err); r.Kind != RefusalNoAnchor || r.Reason != "the ACTIVE anchor has expired" {
		t.Errorf("expired: %+v", r)
	}

	e.clock.Set(t0Workloads)
	e.workloads.SetEntropy(failingReader{})
	if _, err := e.workloads.Issue(agentClaims, csr); !IsStoreError(err) || !strings.Contains(err.Error(), "cannot generate workload serial") {
		t.Errorf("no entropy: %v", err)
	}
	e.workloads.SetEntropy(nil)
	if _, err := e.workloads.Issue(agentClaims, csr); err != nil {
		t.Errorf("entropy restored: %v", err)
	}

	if err := os.Remove(filepath.Join(anchorDir(e.caDir, active.State.ID), "key.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.workloads.Issue(agentClaims, csr); !IsStoreError(err) {
		t.Errorf("key gone: %v", err)
	}
	lines := e.audit.lines("INFO")
	for _, want := range []string{"reason=the ACTIVE anchor has expired", "cannot generate workload serial", "reason=the ACTIVE anchor's key cannot be read"} {
		if !anyLine(lines, "decision=REFUSED", want) {
			t.Errorf("audit lacks %q:\n%s", want, e.audit.String())
		}
	}
}

func TestWhoMayHaveAWorkloadCertificate(t *testing.T) {
	e := newWorkloadEnv(t, true)
	csr := forNames(t)
	cases := []struct {
		name      string
		claims    *TokenClaims
		principal string
		refusal   string
	}{
		{"no claims", nil, "-", "no workload principal"},
		{"an exchanged token", &TokenClaims{Subject: "dev-qits-edge", Groups: edgeClaims.Groups, HasAct: true}, "application:qits-edge", "an exchanged token"},
		{"a person's token", &TokenClaims{Subject: "user1", CredentialType: "cli"}, "subject:user1", "a person's token"},
		{"a bare subject", &TokenClaims{Subject: "plain-user"}, "subject:plain-user", "no workload principal"},
		{"an empty subject", &TokenClaims{}, "subject:-", "no workload principal"},
		{"a project of '*'", &TokenClaims{Subject: "foreign-svc", Project: "*"}, "project:*", "a name unfit for a certificate"},
		{"an agent of a bad project", &TokenClaims{Subject: "s", Agent: "planner", Project: "bad project"}, "agent:planner", "a name unfit for a certificate"},
		{"an agent named too long", &TokenClaims{Subject: "s", Agent: strings.Repeat("a", 129)}, "agent:" + strings.Repeat("a", 129), "a name unfit for a certificate"},
		{"a client without qits:system", &TokenClaims{Subject: "dev-qits-edge", Groups: []string{"clients/dev-qits-edge"}}, "subject:dev-qits-edge", "no workload principal"},
		{"a client of another environment", &TokenClaims{Subject: "prod-qits-edge", Groups: []string{"qits:system", "clients/prod-qits-edge"}}, "subject:prod-qits-edge", "no workload principal"},
		{"the bare environment prefix", &TokenClaims{Subject: "dev-", Groups: []string{"qits:system", "clients/dev-"}}, "subject:dev-", "no workload principal"},
		{"an agent", &TokenClaims{Subject: "s", Agent: " planner ", Project: " p1 "}, "agent:planner", ""},
		{"an agent without project", &TokenClaims{Subject: "s", Agent: "planner"}, "agent:planner", ""},
		{"a project", &TokenClaims{Subject: "s", Project: "p1"}, "project:p1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issued, err := e.workloads.Issue(tc.claims, csr)
			if tc.refusal == "" {
				if err != nil || issued.Principal != tc.principal {
					t.Fatalf("Issue = %+v, %v", issued, err)
				}
				return
			}
			if r := refused(t, err); r.Kind != RefusalForbidden || r.Reason != tc.refusal {
				t.Errorf("refusal = %+v, want %q", r, tc.refusal)
			}
			if !anyLine(e.audit.lines("INFO"), "decision=REFUSED kind=workload", "principal="+Printable(tc.principal)+" ", "reason="+tc.refusal) {
				t.Errorf("audit:\n%s", e.audit.String())
			}
		})
	}
	if p := PrincipalFromClaims(nil, "dev"); p.String() != "subject:-" {
		t.Errorf("PrincipalFromClaims(nil) = %s", p)
	}
	if p := PrincipalFromClaims(&TokenClaims{Subject: "-x", Groups: []string{"qits:system", "clients/-x"}}, ""); p.Kind != "subject" {
		t.Errorf("no environment makes no application: %+v", p)
	}
}

func TestAuditNoBearer(t *testing.T) {
	e := newWorkloadEnv(t, false)
	e.workloads.AuditNoBearer()
	if !anyLine(e.audit.lines("INFO"),
		"certificates decision=REFUSED kind=workload requester=- principal=- names=- serial=- anchor=- notAfter=- reason=no bearer") {
		t.Errorf("audit:\n%s", e.audit.String())
	}
}
