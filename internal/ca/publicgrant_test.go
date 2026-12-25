package ca

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

const (
	edgeURI    = "urn:qits:principal:application:qits-edge"
	joinClaim  = `{"host":"nodes.public.wohlben.eu","issuer":false,"paths":[{"path":"/join","access":"open","cookies":["state"]},{"path":"/files","access":"key","cookies":[]}]}`
	issueClaim = `{"host":"nodes.public.wohlben.eu","issuer":true,"paths":[{"path":"/files","access":"key","cookies":[]}]}`
)

// newGrantEnv is newWorkloadEnv for the domain wohlben.eu.
func newGrantEnv(t *testing.T) *workloadEnv {
	t.Helper()
	e := newWorkloadEnv(t, true)
	e.workloads.SetDomain("wohlben.eu")
	return e
}

// stating is a copy of claims whose token also has public_endpoints.
func stating(claims *TokenClaims, publicEndpoints string) *TokenClaims {
	c := *claims
	c.PublicEndpoints = json.RawMessage(publicEndpoints)
	return &c
}

// maximalClaim is a grant of MaxPaths paths and close to MaxBytes.
func maximalClaim(t *testing.T) string {
	t.Helper()
	var best []byte
	for n := 1; ; n++ {
		g := publicgrant.Grant{Host: "nodes.public.wohlben.eu", Issuer: true}
		for i := range publicgrant.MaxPaths {
			g.Paths = append(g.Paths, publicgrant.Path{Path: fmt.Sprintf("/p%02d%s", i, strings.Repeat("a", n)), Access: publicgrant.AccessOpen})
		}
		raw, err := g.Encode()
		if err != nil {
			break
		}
		best = raw
	}
	if len(best) < publicgrant.MaxBytes-publicgrant.MaxPaths {
		t.Fatalf("the maximal grant has only %d bytes", len(best))
	}
	return string(best)
}

func TestAnApplicationsCertificateStatesWhatItMayPublish(t *testing.T) {
	for name, claim := range map[string]string{"paths": joinClaim, "an issuer": issueClaim, "a maximal grant": maximalClaim(t)} {
		t.Run(name, func(t *testing.T) {
			e := newGrantEnv(t)
			issued, err := e.workloads.Issue(stating(edgeClaims, claim), forNames(t))
			if err != nil {
				t.Fatal(err)
			}
			want, err := publicgrant.Parse([]byte(claim))
			if err != nil {
				t.Fatal(err)
			}
			got, stated, err := publicgrant.FromURIs(issued.Cert.URIs)
			if err != nil || !stated || !got.Equal(want) {
				t.Errorf("the certificate states %+v (%v, %v), want %+v", got, stated, err, want)
			}
			uris := uriStrings(issued.Cert)
			if uris[0] != edgeURI || strings.Count(strings.Join(uris, "\n"), "urn:qits:principal:") != 1 {
				t.Errorf("URIs = %v: exactly one principal, first", uris)
			}
			if !reflect.DeepEqual(issued.Cert.DNSNames, []string{"dev-qits-edge"}) {
				t.Errorf("DNS names = %v", issued.Cert.DNSNames)
			}
			roots := x509.NewCertPool()
			roots.AddCert(only(t, e.anchors, StatusActive).Cert)
			if _, err := parseChain(t, issued.Chain)[0].Verify(x509.VerifyOptions{
				Roots: roots, CurrentTime: t0Workloads, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}); err != nil {
				t.Errorf("Verify: %v", err)
			}
			if !anyLine(e.audit.lines("INFO"), "decision=ISSUED", "names="+strings.Join(append([]string{edgeURI, "dev-qits-edge"}, uris[1:]...), ",")+" ") {
				t.Errorf("audit:\n%s", e.audit.String())
			}
			if errs := e.audit.lines("ERROR"); len(errs) != 0 {
				t.Errorf("errors: %v", errs)
			}
		})
	}
}

// asWithoutTheClaim fails unless issued is what edgeClaims get without a grant.
func asWithoutTheClaim(t *testing.T, issued *IssuedWorkloadCertificate) {
	t.Helper()
	c := issued.Cert
	if !reflect.DeepEqual(uriStrings(c), []string{edgeURI}) || !reflect.DeepEqual(c.DNSNames, []string{"dev-qits-edge"}) ||
		!reflect.DeepEqual(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}) ||
		c.KeyUsage != x509.KeyUsageDigitalSignature ||
		!c.NotBefore.Equal(t0Workloads.Add(-5*time.Minute)) || !c.NotAfter.Equal(t0Workloads.Add(24*time.Hour)) {
		t.Errorf("URIs %v DNS %v EKU %v usage %v validity %s .. %s", uriStrings(c), c.DNSNames, c.ExtKeyUsage, c.KeyUsage, c.NotBefore, c.NotAfter)
	}
}

func TestATokenThatStatesNothingGetsTheCertificateAsBefore(t *testing.T) {
	for name, claims := range map[string]*TokenClaims{
		"no claim":         edgeClaims,
		"a grant of none":  stating(edgeClaims, `{"host":"","issuer":false,"paths":[]}`),
		"a host, no paths": stating(edgeClaims, `{"host":"nodes.public.wohlben.eu","issuer":false,"paths":[]}`),
	} {
		t.Run(name, func(t *testing.T) {
			e := newGrantEnv(t)
			issued, err := e.workloads.Issue(claims, forNames(t))
			if err != nil {
				t.Fatal(err)
			}
			asWithoutTheClaim(t, issued)
			if errs := e.audit.lines("ERROR"); len(errs) != 0 {
				t.Errorf("errors: %v", errs)
			}
		})
	}
}

func TestAStatementThatBreaksARuleIsLeftOutAndTheCertificateIssued(t *testing.T) {
	path := func(p string) string {
		return `{"host":"nodes.public.wohlben.eu","issuer":false,"paths":[{"path":"/join","access":"open","cookies":[]},{"path":"` + p + `","access":"open","cookies":[]}]}`
	}
	for _, tc := range []struct{ name, domain, claim, reason string }{
		{"a foreign host", "wohlben.eu", strings.Replace(joinClaim, "wohlben.eu", "example.org", 1), "is not below public.wohlben.eu"},
		{"a host that is not public", "wohlben.eu", strings.Replace(joinClaim, "nodes.public", "nodes.qits", 1), "is no host"},
		{"a reserved path beside a good one", "wohlben.eu", path("/idp/x"), "is reserved"},
		{"a broken path", "wohlben.eu", path("/a/../b"), "is no path"},
		{"an unknown member", "wohlben.eu", strings.Replace(joinClaim, `"issuer"`, `"extra":1,"issuer"`, 1), "does not parse"},
		{"a string", "wohlben.eu", `"/join"`, "does not parse"},
		{"a list", "wohlben.eu", `[]`, "does not parse"},
		{"null", "wohlben.eu", `null`, "null is no grant"},
		{"too long", "wohlben.eu", joinClaim + strings.Repeat(" ", publicgrant.MaxBytes), "at most 4096"},
		{"a reason with other characters", "wohlben.eu", path("/\u00e9" + strings.Repeat("x", 1000)), "a path of"},
		{"a long unprintable host", "wohlben.eu", `{"host":"` + strings.Repeat("\u00e9", 500) + `","issuer":false,"paths":[]}`, "publicgrant:"},
		{"no known domain", "", joinClaim, "domain is not known"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newWorkloadEnv(t, true)
			e.workloads.SetDomain(tc.domain)
			issued, err := e.workloads.Issue(stating(edgeClaims, tc.claim), forNames(t))
			if err != nil {
				t.Fatalf("no certificate: %v", err)
			}
			asWithoutTheClaim(t, issued)
			errs := e.audit.lines("ERROR")
			if len(errs) != 1 || !anyLine(errs, "principal=application:qits-edge", tc.reason) {
				t.Errorf("errors: %v", errs)
			}
			if len(errs) == 1 && len(errs[0]) > 700 {
				t.Errorf("the line has %d bytes", len(errs[0]))
			}
			if !anyLine(e.audit.lines("INFO"), "decision=ISSUED", "names="+edgeURI+",dev-qits-edge ") {
				t.Errorf("audit:\n%s", e.audit.String())
			}
		})
	}
	if got := printableText("a b\n\u00e9" + strings.Repeat("x", 300)); len(got) != 255 || !strings.HasPrefix(got, "a b???x") {
		t.Errorf("printableText = %q", got)
	}
}

func TestOnlyAnApplicationGetsAnythingFromTheClaim(t *testing.T) {
	exchanged, person := *edgeClaims, *edgeClaims
	exchanged.HasAct = true
	person.CredentialType = "cli"
	for _, tc := range []struct {
		name    string
		claims  *TokenClaims
		uris    []string
		refusal string
	}{
		{"an agent", agentClaims, []string{"urn:qits:principal:agent:" + agentID, "urn:qits:project:" + projectID}, ""},
		{"a project", &TokenClaims{Subject: "s", Project: "p1"}, []string{"urn:qits:principal:project:p1"}, ""},
		{"a person", &person, nil, "a person's token"},
		{"an exchanged token", &exchanged, nil, "an exchanged token"},
		{"a bare subject", &TokenClaims{Subject: "user1"}, nil, "no workload principal"},
	} {
		// A broken claim is ignored as well: nobody reads it.
		for _, claim := range []string{joinClaim, `[]`} {
			t.Run(tc.name+" "+claim[:1], func(t *testing.T) {
				e := newGrantEnv(t)
				issued, err := e.workloads.Issue(stating(tc.claims, claim), forNames(t))
				if tc.refusal != "" {
					if r := refused(t, err); r.Kind != RefusalForbidden || r.Reason != tc.refusal {
						t.Errorf("refusal = %+v", r)
					}
				} else if err != nil || !reflect.DeepEqual(uriStrings(issued.Cert), tc.uris) {
					t.Errorf("Issue = %+v, %v", issued, err)
				}
				if errs := e.audit.lines("ERROR"); len(errs) != 0 || strings.Contains(e.audit.String(), "urn:qits:public") {
					t.Errorf("log:\n%s", e.audit.String())
				}
			})
		}
	}
}
