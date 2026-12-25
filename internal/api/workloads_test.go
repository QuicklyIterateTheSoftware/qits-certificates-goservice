package api_test

import (
	"crypto/elliptic"
	"crypto/x509"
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
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

const (
	workloadAgent   = "6fe232fc-0000-4000-8000-000000000001"
	workloadProject = "8273c743-e0bb-4d93-90d4-391aa10d9151"
)

func workloadEnv(t *testing.T) *testkit.Env {
	t.Helper()
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	return env
}

func postWorkload(t *testing.T, env *testkit.Env, bearer, csr string) answer {
	t.Helper()
	return send(t, http.MethodPost, env.PlainURL+workloadPath, bearer, csrBody(t, csr))
}

func uris(c *x509.Certificate) []string {
	var out []string
	for _, u := range c.URIs {
		out = append(out, u.String())
	}
	return out
}

func TestWorkloadServiceBearerGetsACertificateNamingItsApplication(t *testing.T) {
	env := workloadEnv(t)
	a := postWorkload(t, env, service(t, env, "qits-edge"), testkit.FixtureCSR(t, "two-names.csr.pem"))
	if a.Status != http.StatusCreated || a.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("issue: %d %s", a.Status, a.Body)
	}
	noKey(t, "workload certificate", a)
	var dto apigen.WorkloadCertificateDto
	a.decode(t, &dto)
	c := certs(t, dto.Certificate)[0]
	if err := c.CheckSignatureFrom(activeAnchor(t)); err != nil {
		t.Fatalf("not signed by the ACTIVE anchor: %v", err)
	}
	// The CSR's api.example.org and www.example.org never reach it.
	if !slices.Equal(uris(c), []string{"urn:qits:principal:application:qits-edge"}) || !slices.Equal(c.DNSNames, []string{"dev-qits-edge"}) {
		t.Fatalf("SANs uri=%v dns=%v", uris(c), c.DNSNames)
	}
	if c.Subject.String() != "CN=application:qits-edge" {
		t.Fatalf("subject %q", c.Subject.String())
	}
	if !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}) {
		t.Fatalf("EKU %v", c.ExtKeyUsage)
	}
	notAfter := testkit.StagedAt.Add(24 * time.Hour).Format(time.RFC3339)
	serial := serials.Format(c.SerialNumber)
	if dto.Principal != "application:qits-edge" || dto.AnchorID != testkit.ActiveFixtureID || dto.NotAfter.Format(time.RFC3339) != notAfter ||
		dto.Serial != serial || dto.Chain != dto.Certificate+fixtureAnchorPEM(t, testkit.ActiveFixtureID) {
		t.Fatalf("dto %+v", dto)
	}
	want := "certificates decision=ISSUED kind=workload requester=dev-qits-edge principal=application:qits-edge" +
		" names=urn:qits:principal:application:qits-edge,dev-qits-edge serial=" + serial +
		" anchor=" + testkit.ActiveFixtureID + " notAfter=" + notAfter + " reason=-"
	if got := onlyAudit(t, env); got != want {
		t.Fatalf("audit\n got %q\nwant %q", got, want)
	}
}

func TestWorkloadAgentBearerGetsACertificateNamingTheAgentAndProject(t *testing.T) {
	env := workloadEnv(t)
	agent := bearer(t, env, []string{"qits:agent"}, map[string]any{"sub": "tok-workspace-agent-x", "agent": workloadAgent, "project": workloadProject})
	a := postWorkload(t, env, agent, csrFor(t, ecKey(t, elliptic.P256()), "evil.example.org"))
	var dto apigen.WorkloadCertificateDto
	a.decode(t, &dto)
	if a.Status != http.StatusCreated || dto.Principal != "agent:"+workloadAgent {
		t.Fatalf("agent: %d %s", a.Status, a.Body)
	}
	c := certs(t, dto.Certificate)[0]
	if !slices.Equal(uris(c), []string{"urn:qits:principal:agent:" + workloadAgent, "urn:qits:project:" + workloadProject}) || len(c.DNSNames) != 0 {
		t.Fatalf("SANs uri=%v dns=%v", uris(c), c.DNSNames)
	}
	if !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Fatalf("EKU %v, want clientAuth only", c.ExtKeyUsage)
	}
}

func TestWorkloadProjectBearerGetsItsProject(t *testing.T) {
	env := workloadEnv(t)
	project := bearer(t, env, []string{"qits:agent"}, map[string]any{"sub": "tok-project-agent-qits-developer", "project": workloadProject})
	a := postWorkload(t, env, project, testkit.FixtureCSR(t, "two-names.csr.pem"))
	var dto apigen.WorkloadCertificateDto
	a.decode(t, &dto)
	if a.Status != http.StatusCreated || dto.Principal != "project:"+workloadProject {
		t.Fatalf("project: %d %s", a.Status, a.Body)
	}
}

func TestWorkloadDoorRefusesWhatIsNoWorkload(t *testing.T) {
	env := workloadEnv(t)
	csr := testkit.FixtureCSR(t, "two-names.csr.pem")
	for _, tc := range []struct{ label, bearer, error string }{
		{"a foreign environment's service client",
			bearer(t, env, []string{auth.RoleSystem, "clients/prod-qits-edge"}, map[string]any{"sub": "prod-qits-edge", "project": "*"}),
			"a name unfit for a certificate"},
		{"a person's token",
			bearer(t, env, []string{auth.RoleAdmin}, map[string]any{"sub": "6b0c1f4e-0000-4000-8000-00000000000a", "credential_type": "cli"}),
			"a person's token"},
		{"an exchanged token",
			bearer(t, env, []string{auth.RoleSystem, "clients/dev-qits-edge"}, map[string]any{"sub": "dev-qits-edge", "project": "*", "act": map[string]any{"sub": "dev-qits-egress"}}),
			"an exchanged token"},
		{"a token of no workload", subject(t, env, "someone", auth.RoleSystem), "no workload principal"},
		{"a service subject without its client group", subject(t, env, "dev-qits-edge", auth.RoleSystem), "no workload principal"},
	} {
		env.AuditBuf.Reset()
		a := postWorkload(t, env, tc.bearer, csr)
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusForbidden || body.Error != tc.error {
			t.Fatalf("%s: %d %s, want 403 %q", tc.label, a.Status, a.Body, tc.error)
		}
		if line := onlyAudit(t, env); !strings.HasPrefix(line, "certificates decision=REFUSED kind=workload") || !strings.HasSuffix(line, "reason="+tc.error) {
			t.Fatalf("%s: audit %q", tc.label, line)
		}
	}
	env.AuditBuf.Reset()
	postWorkload(t, env, bearer(t, env, []string{auth.RoleAdmin}, map[string]any{"sub": "6b0c1f4e-0000-4000-8000-00000000000a", "credential_type": "cli"}), csr)
	want := "certificates decision=REFUSED kind=workload requester=6b0c1f4e-0000-4000-8000-00000000000a" +
		" principal=subject:6b0c1f4e-0000-4000-8000-00000000000a names=- serial=- anchor=- notAfter=- reason=a person's token"
	if got := onlyAudit(t, env); got != want {
		t.Fatalf("person audit\n got %q\nwant %q", got, want)
	}
}

func TestWorkloadNoBearerIs401AndAudited(t *testing.T) {
	env := workloadEnv(t)
	for _, b := range []string{"", "Bearer garbage"} {
		env.AuditBuf.Reset()
		a := postWorkload(t, env, b, testkit.FixtureCSR(t, "two-names.csr.pem"))
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusUnauthorized || body.Error != "a bearer token is required" || a.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("bearer %q: %d %s", b, a.Status, a.Body)
		}
		want := "certificates decision=REFUSED kind=workload requester=- principal=- names=- serial=- anchor=- notAfter=- reason=no bearer"
		if got := onlyAudit(t, env); got != want {
			t.Fatalf("audit\n got %q\nwant %q", got, want)
		}
	}
}

func TestWorkloadBadCSRIs400AndAudited(t *testing.T) {
	env := workloadEnv(t)
	edge := service(t, env, "qits-edge")
	keyPEM, err := os.ReadFile(filepath.Join(env.Anchors.Directory(), testkit.ActiveFixtureID, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ label, body, error string }{
		{"not a csr", csrBody(t, "not a csr"), "the csr is not a PKCS#10 PEM"},
		{"P-384", csrBody(t, csrFor(t, ecKey(t, elliptic.P384()), "a.example.org")), "the key is EC on a curve other than P-256"},
		{"a private key for a csr", csrBody(t, string(keyPEM)), "the csr is not a PKCS#10 PEM"},
		{"no csr", "{}", "the request carries no csr"},
		{"not JSON", "{", "the request carries no csr"},
	} {
		env.AuditBuf.Reset()
		a := send(t, http.MethodPost, env.PlainURL+workloadPath, edge, tc.body)
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusBadRequest || body.Error != tc.error {
			t.Fatalf("%s: %d %s, want 400 %q", tc.label, a.Status, a.Body, tc.error)
		}
		noKey(t, tc.label, a)
		if line := onlyAudit(t, env); !strings.HasSuffix(line, "reason="+tc.error) {
			t.Fatalf("%s: audit %q", tc.label, line)
		}
	}
}

// The token's public_endpoints goes from the signed bearer into the certificate,
// and one the CA cannot take costs the caller nothing else (qits-5263).
func TestWorkloadCertificateStatesWhatTheTokenSaysItsServiceMayPublish(t *testing.T) {
	env := workloadEnv(t)
	issue := func(host string) (*x509.Certificate, answer) {
		token := bearer(t, env, []string{auth.RoleSystem, "clients/dev-qits-edge"}, map[string]any{
			"sub": "dev-qits-edge", "project": "*",
			publicgrant.Claim: map[string]any{"host": host, "issuer": true, "paths": []any{
				map[string]any{"path": "/join", "access": "open", "cookies": []string{"state"}},
			}},
		})
		a := postWorkload(t, env, token, testkit.FixtureCSR(t, "two-names.csr.pem"))
		if a.Status != http.StatusCreated {
			t.Fatalf("%s: %d %s", host, a.Status, a.Body)
		}
		var dto apigen.WorkloadCertificateDto
		a.decode(t, &dto)
		return certs(t, dto.Certificate)[0], a
	}

	c, a := issue("nodes.public.wohlben.eu")
	want := []string{
		"urn:qits:principal:application:qits-edge",
		"urn:qits:public:nodes.public.wohlben.eu/join?access=open&cookie=state",
		"urn:qits:public-issuer:nodes.public.wohlben.eu",
	}
	if !slices.Equal(uris(c), want) || len(a.json(t)) != 6 {
		t.Fatalf("URIs = %v, answer %s", uris(c), a.Body)
	}
	if line := onlyAudit(t, env); !strings.Contains(line, " names="+want[0]+",dev-qits-edge,"+want[1]+","+want[2]+" ") {
		t.Fatalf("audit %q", line)
	}

	env.AuditBuf.Reset()
	if c, _ = issue("nodes.public.example.org"); !slices.Equal(uris(c), want[:1]) {
		t.Fatalf("a foreign host: URIs = %v", uris(c))
	}
	if log := env.AuditBuf.String(); strings.Count(log, "level=ERROR") != 1 || !strings.Contains(log, "principal=application:qits-edge") {
		t.Fatalf("a foreign host: log %s", log)
	}
}

func TestWorkloadCertificateNeverOutlivesTheAnchor(t *testing.T) {
	env := workloadEnv(t)
	anchorNotAfter := activeAnchor(t).NotAfter.UTC()
	env.Clock.Set(anchorNotAfter.Add(-3 * time.Hour))
	a := postWorkload(t, env, service(t, env, "qits-edge"), testkit.FixtureCSR(t, "two-names.csr.pem"))
	var dto apigen.WorkloadCertificateDto
	a.decode(t, &dto)
	if a.Status != http.StatusCreated || dto.NotAfter.Format(time.RFC3339) != anchorNotAfter.Format(time.RFC3339) {
		t.Fatalf("near the anchor's end: %d %s", a.Status, a.Body)
	}
}

func TestWorkloadWithoutAnActiveAnchorIs503(t *testing.T) {
	env := workloadEnv(t)
	env.StageAnchors(t)
	a := postWorkload(t, env, service(t, env, "qits-edge"), testkit.FixtureCSR(t, "two-names.csr.pem"))
	var body apigen.ErrorBody
	a.decode(t, &body)
	if a.Status != http.StatusServiceUnavailable || body.Error != "no anchor is ACTIVE" {
		t.Fatalf("no anchor: %d %s", a.Status, a.Body)
	}
}

func TestWorkloadWithAnUnreadableAnchorKeyIs500(t *testing.T) {
	env := workloadEnv(t)
	if err := os.Remove(filepath.Join(env.Anchors.Directory(), testkit.ActiveFixtureID, "key.pem")); err != nil {
		t.Fatal(err)
	}
	a := postWorkload(t, env, service(t, env, "qits-edge"), testkit.FixtureCSR(t, "two-names.csr.pem"))
	var body apigen.ErrorBody
	a.decode(t, &body)
	if a.Status != http.StatusInternalServerError || body.Error != "the anchor store failed" {
		t.Fatalf("unreadable key: %d %s", a.Status, a.Body)
	}
	noKey(t, "unreadable key", a)
}
