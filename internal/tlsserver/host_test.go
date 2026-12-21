package tlsserver_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-certificates-goservice/internal/tlsserver"
)

// The host certificate is issued once, kept until 2/3 of its life, then renewed.
func TestHostCertificateIsRenewedAtTwoThirdsOfItsLife(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "example.test"})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	host := tlsserver.NewHostCertificate([]string{"certificates.qits.example.test"}, env.Leaves, env.Clock.Now, nil)

	if _, err := host.GetCertificate(nil); err == nil {
		t.Fatal("a certificate before Ensure")
	}
	if err := host.Ensure(); err != nil {
		t.Fatal(err)
	}
	first, err := host.GetCertificate(nil)
	if err != nil || first.Leaf == nil {
		t.Fatalf("GetCertificate after Ensure: %v", err)
	}
	life := first.Leaf.NotAfter.Sub(first.Leaf.NotBefore)

	// Before 2/3 of its life: the same certificate.
	env.Clock.Set(first.Leaf.NotBefore.Add(life / 2))
	if err := host.Ensure(); err != nil {
		t.Fatal(err)
	}
	if same, _ := host.GetCertificate(nil); same != first {
		t.Fatal("renewed before 2/3 of its life")
	}

	// Past 2/3: a new one, for the same names.
	env.Clock.Set(first.Leaf.NotBefore.Add(life*2/3 + time.Minute))
	if err := host.Ensure(); err != nil {
		t.Fatal(err)
	}
	renewed, _ := host.GetCertificate(nil)
	if renewed == first || renewed.Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) == 0 {
		t.Fatal("not renewed past 2/3 of its life")
	}
	if !slices.Equal(renewed.Leaf.DNSNames, []string{"certificates.qits.example.test"}) {
		t.Fatalf("renewed names %v", renewed.Leaf.DNSNames)
	}
}

func TestHostCertificateWithoutAnActiveAnchorIsAnError(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t)
	host := tlsserver.NewHostCertificate([]string{"certificates.qits.wohlben.eu"}, env.Leaves, nil, nil)
	if err := host.Ensure(); err == nil {
		t.Fatal("Ensure without an ACTIVE anchor succeeded")
	}
	if _, err := host.GetCertificate(nil); err == nil || !strings.Contains(err.Error(), "not yet issued") {
		t.Fatalf("GetCertificate without a certificate: %v", err)
	}
	// No names at all: nothing to issue for.
	env.StageAnchors(t, testkit.ActiveFixtureID)
	if err := tlsserver.NewHostCertificate(nil, env.Leaves, env.Clock.Now, nil).Ensure(); err == nil {
		t.Fatal("Ensure without names succeeded")
	}
}

func TestHostCertificateNamesAreACopy(t *testing.T) {
	names := []string{"a.example.test", "b.example.test"}
	host := tlsserver.NewHostCertificate(names, nil, nil, nil)
	names[0] = "changed"
	got := host.Names()
	if !slices.Equal(got, []string{"a.example.test", "b.example.test"}) {
		t.Fatalf("Names %v follows the caller's slice", got)
	}
	got[1] = "changed"
	if host.Names()[1] != "b.example.test" {
		t.Fatal("Names hands out its own slice")
	}
}

// The own-certificates routes are key routes too: 404 on plain HTTP, before the handler.
func TestTLSOnlyAnswers404ForTheOwnCertificateRoutesOnPlainHTTP(t *testing.T) {
	reached := false
	handler := tlsserver.TLSOnly(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/certificates/api/own-certificates/qits-public"},
		{http.MethodDelete, "/certificates/api/own-certificates/qits-public"},
		{http.MethodGet, "/certificates/api/own-certificates"},
		{http.MethodGet, "/certificates/api/own-certificates/"},
	} {
		reached = false
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusNotFound || reached || rec.Body.String() != `{"error":"not found"}` ||
			rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s %s = %d %q (handler reached %v)", tc.method, tc.path, rec.Code, rec.Body, reached)
		}
	}
	// The status is not a key path.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/certificates/api/public-certificate/status", nil))
	if !reached {
		t.Fatal("the status must reach the handler on plain HTTP")
	}
}

func TestAsTLSMarksEveryRequest(t *testing.T) {
	var marked bool
	h := tlsserver.AsTLS(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { marked = tlsserver.IsTLS(r.Context()) }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/anything", nil))
	if !marked {
		t.Fatal("AsTLS did not mark the request")
	}
	if tlsserver.IsTLS(httptest.NewRequest(http.MethodGet, "/", nil).Context()) {
		t.Fatal("an unmarked context reads as TLS")
	}
}
