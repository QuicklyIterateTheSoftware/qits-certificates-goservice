package tlsserver_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-certificates-goservice/internal/tlsserver"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestHostNamesDefaultToTheServiceHostName(t *testing.T) {
	if got := tlsserver.HostNames("Example.Test.", nil); !slices.Equal(got, []string{"certificates.qits.example.test"}) {
		t.Fatalf("HostNames without served hosts = %v", got)
	}
	got := tlsserver.HostNames("example.test", []string{" Certificates.qits.example.test. ", ""})
	if !slices.Equal(got, []string{"certificates.qits.example.test"}) {
		t.Fatalf("HostNames with served hosts = %v", got)
	}
}

// A cold boot (qits-3607): no certificate files were handed over and no public or
// temporary certificate is held yet, so the one TLS port serves the platform-CA
// certificate for the service host name, and a client that trusts the platform
// anchors reaches the key path over it, by that name, on 443's TLS only.
func TestColdBootServesPlatformCAHostCertificateOnTheOneTLSPort(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "example.test"})
	env.StageAnchors(t, testkit.ActiveFixtureID)

	host := tlsserver.NewHostCertificate(tlsserver.HostNames("example.test", nil), env.Leaves, env.Clock.Now, nil)
	if err := host.Ensure(); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	own := publiccert.NewOwnPublicCertificate(nil, host, env.Clock.Now, nil)

	var sawTLS bool
	handler := tlsserver.TLSOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawTLS = tlsserver.IsTLS(r.Context())
		_, _ = io.WriteString(w, "ok")
	}))

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{GetCertificate: own.GetCertificate, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(env.Anchors.Bundle().PEM)) {
		t.Fatal("no anchors in the bundle")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:    roots,
		ServerName: "certificates.qits.example.test",
		Time:       env.Clock.Now,
	}}}
	resp, err := client.Get(srv.URL + "/certificates/api/public-certificate")
	if err != nil {
		t.Fatalf("GET over TLS by the service host name: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" || !sawTLS {
		t.Fatalf("over TLS = %d %q (tls marked %v), want the handler with the TLS mark", resp.StatusCode, body, sawTLS)
	}
	leaf := resp.TLS.PeerCertificates[0]
	if !slices.Equal(leaf.DNSNames, []string{"certificates.qits.example.test"}) {
		t.Fatalf("served certificate names = %v", leaf.DNSNames)
	}
	if !strings.HasPrefix(leaf.Issuer.CommonName, "qits platform CA") {
		t.Fatalf("served certificate issuer = %q, want the platform CA", leaf.Issuer.CommonName)
	}

	// The old internal name is not served.
	other := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:    roots,
		ServerName: "dev-qits-certificates",
		Time:       env.Clock.Now,
	}}}
	if resp, err := other.Get(srv.URL + "/certificates/api/public-certificate"); err == nil {
		resp.Body.Close()
		t.Fatal("the certificate must not be valid for dev-qits-certificates")
	}
}

func TestTLSOnlyAnswers404ForTheKeyPathOnPlainHTTP(t *testing.T) {
	reached := false
	handler := tlsserver.TLSOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		if tlsserver.IsTLS(r.Context()) {
			t.Errorf("%s on plain HTTP marked as TLS", r.URL.Path)
		}
	}))
	for _, path := range []string{"/certificates/api/public-certificate", "/certificates/api/public-certificate/"} {
		reached = false
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound || reached {
			t.Fatalf("plain %s = %d (handler reached %v), want 404 before the handler", path, rec.Code, reached)
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/certificates/api/anchors", nil))
	if !reached {
		t.Fatal("other paths on plain HTTP must reach the handler")
	}
}

// The qits-3607 transition: the old 8443 listener still answers callers that
// dial <env>-qits-certificates, with the key path reachable as on 443.
func TestLegacyKeyListenerServesTheOldNameDuringTheTransition(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "example.test"})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	legacy := tlsserver.NewHostCertificate([]string{"dev-qits-certificates"}, env.Leaves, env.Clock.Now, nil)
	if err := legacy.Ensure(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- tlsserver.ServeLegacyKeyListener(ctx, ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !tlsserver.IsTLS(r.Context()) {
				w.WriteHeader(http.StatusNotFound)
			}
		}), legacy, nil)
	}()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(env.Anchors.Bundle().PEM))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: "dev-qits-certificates", Time: env.Clock.Now,
	}}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/certificates/api/public-certificate")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy listener = %d, want 200", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
