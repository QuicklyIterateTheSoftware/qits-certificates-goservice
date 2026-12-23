package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestPublicCertificateOnlyOnTLSPort(t *testing.T) {
	env := testkit.Start(t, testkit.Options{UseIngressGate: true})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	env.ServePublicFixture(t)

	// Without ANY Authorization header on the plain listener, must return 404 (never 401/200, never private key).
	for _, path := range []string{"/certificates/api/public-certificate", "/certificates/api/public-certificate/"} {
		resp, err := http.Get(env.PlainURL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s on plain listener = %d, want 404; body=%s", path, resp.StatusCode, string(body))
		}
		if strings.Contains(string(body), "PRIVATE KEY") {
			t.Fatalf("PRIVATE KEY leaked on plain listener")
		}
	}

	// Same path on the TLS port (443) with valid application bearer succeeds with 200 and serves key.
	tok := env.Idp.Mint(t, []string{auth.RoleSystem, "clients/dev-qits-edge"}, map[string]any{
		"sub":     "dev-qits-edge",
		"project": "*",
	})
	req, _ := http.NewRequest(http.MethodGet, env.TLSURL+"/certificates/api/public-certificate", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET public-certificate on the TLS port = %d, want 200; body=%s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "BEGIN PRIVATE KEY") {
		t.Fatalf("expected PKCS#8 PRIVATE KEY on the TLS port")
	}

	// Subsequent request with matching If-None-Match (with colons/uppercase/leading zeros) returns 304 and records holder.
	var dto apigen.PublicCertificateDto
	_ = json.Unmarshal(body, &dto)
	req2, _ := http.NewRequest(http.MethodGet, env.TLSURL+"/certificates/api/public-certificate", nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("If-None-Match", `"00`+strings.ToUpper(dto.Serial)+`"`)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional GET = %d, want 304", resp2.StatusCode)
	}

	// Status endpoint works on plain listener too and never leaks PRIVATE KEY.
	req3, _ := http.NewRequest(http.MethodGet, env.PlainURL+"/certificates/api/public-certificate/status", nil)
	req3.Header.Set("Authorization", "Bearer "+tok)
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d, want 200; body=%s", resp3.StatusCode, string(body3))
	}
	if strings.Contains(string(body3), "PRIVATE KEY") {
		t.Fatalf("PRIVATE KEY leaked on status endpoint")
	}
	var statusDto apigen.PublicCertificateStatusDto
	_ = json.Unmarshal(body3, &statusDto)
	if len(statusDto.Holders) != 1 || statusDto.Holders[0].Holder != "application:qits-edge" {
		t.Fatalf("expected holder application:qits-edge, got %+v", statusDto.Holders)
	}
}

func TestAnchorsContentNegotiationAndETag(t *testing.T) {
	env := testkit.Start(t, testkit.Options{UseIngressGate: true})
	env.StageAnchors(t, testkit.ActiveFixtureID)

	// Default (no Accept) -> text/plain PEM bundle, anonymous allowed.
	resp, err := http.Get(env.PlainURL + "/certificates/api/anchors")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("default anchors: status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if strings.Contains(string(body), "PRIVATE KEY") {
		t.Fatal("PRIVATE KEY leaked in anchors bundle")
	}
	etag := resp.Header.Get("ETag")
	if etag == "" || resp.Header.Get("Vary") != "Accept" {
		t.Fatalf("missing ETag=%q or Vary=%q", etag, resp.Header.Get("Vary"))
	}

	// If-None-Match -> 304.
	req304, _ := http.NewRequest(http.MethodGet, env.PlainURL+"/certificates/api/anchors", nil)
	req304.Header.Set("If-None-Match", etag)
	r304, err := http.DefaultClient.Do(req304)
	if err != nil {
		t.Fatal(err)
	}
	r304.Body.Close()
	if r304.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match anchors = %d, want 304", r304.StatusCode)
	}

	// Accept: image/png -> 406 Not Acceptable.
	req406, _ := http.NewRequest(http.MethodGet, env.PlainURL+"/certificates/api/anchors", nil)
	req406.Header.Set("Accept", "image/png")
	r406, err := http.DefaultClient.Do(req406)
	if err != nil {
		t.Fatal(err)
	}
	r406.Body.Close()
	if r406.StatusCode != http.StatusNotAcceptable {
		t.Fatalf("Accept image/png = %d, want 406", r406.StatusCode)
	}

	// Health readiness is anonymous and UP when ACTIVE anchor is loaded.
	hResp, err := http.Get(env.PlainURL + "/certificates/q/health/ready")
	if err != nil {
		t.Fatal(err)
	}
	hBody, _ := io.ReadAll(hResp.Body)
	hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK || strings.Contains(string(hBody), "PRIVATE KEY") {
		t.Fatalf("health/ready = %d body=%s", hResp.StatusCode, string(hBody))
	}
}

func TestLeavesAndWorkloadsAuditAndNoPrivateKeyLeak(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)

	// Non-system caller on /leaves gets 403 and writes audit line.
	adminTok := env.Idp.Mint(t, []string{auth.RoleAdmin}, map[string]any{"sub": "operator"})
	csrBody, _ := json.Marshal(apigen.LeafRequest{Csr: testkit.FixtureCSR(t, "two-names.csr.pem")})
	req, _ := http.NewRequest(http.MethodPost, env.PlainURL+"/certificates/api/leaves", bytes.NewReader(csrBody))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-system leaf request = %d, want 403; body=%s", resp.StatusCode, string(body))
	}
	if !strings.Contains(env.AuditBuf.String(), "reason=not qits:system") {
		t.Fatalf("expected audit line with reason=not qits:system, got %q", env.AuditBuf.String())
	}

	// Unauthenticated request on /workload-certificates returns 401 with WWW-Authenticate: Bearer.
	reqW, _ := http.NewRequest(http.MethodPost, env.PlainURL+"/certificates/api/workload-certificates", bytes.NewReader(csrBody))
	reqW.Header.Set("Content-Type", "application/json")
	respW, err := http.DefaultClient.Do(reqW)
	if err != nil {
		t.Fatal(err)
	}
	respW.Body.Close()
	if respW.StatusCode != http.StatusUnauthorized || respW.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("unauthenticated workload = %d WWW-Authenticate=%q", respW.StatusCode, respW.Header.Get("WWW-Authenticate"))
	}
}
