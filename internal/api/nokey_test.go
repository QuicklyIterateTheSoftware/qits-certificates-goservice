package api_test

import (
	"crypto/elliptic"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

// No door, log line, health check or error body carries a PRIVATE KEY. Every
// door is called on every path it has, error paths included; every body and
// header is scanned, and so is everything the API and the audit log write
// meanwhile. THE exemption: GET public-certificate and PUT own-certificates on
// the TLS port, to an application, carry a key in their BODY — only there, and
// their headers are still scanned.
func TestNoDoorNoLogLineAndNoErrorBodyCarriesAPrivateKey(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	srv := serveWith(t, env, nil)
	plain, tls := srv.PlainURL, srv.TLSURL
	keyPath := filepath.Join(env.Anchors.Directory(), testkit.ActiveFixtureID, "key.pem")
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil || !strings.Contains(string(keyPEM), privateKeyMrk) {
		t.Fatalf("the volume does not hold the key: %v", err)
	}

	// Corrupt directories whose files hold a private key where they should not: ignored.
	wrong := filepath.Join(env.Anchors.Directory(), "key-as-cert")
	keyAsState := filepath.Join(env.Anchors.Directory(), "key-as-state")
	for _, d := range []string{wrong, keyAsState} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(wrong, "cert.pem"), filepath.Join(wrong, "key.pem"), filepath.Join(keyAsState, "state.json")} {
		if err := os.WriteFile(f, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(wrong, "state.json"), []byte(`{"id":"key-as-cert","status":"ACTIVE","createdAt":"2026-11-01T00:00:00Z","activatesAt":"2026-11-01T00:00:00Z","notAfter":"2031-11-01T00:00:00Z","sha256":"00"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := env.Anchors.Load(); err != nil {
		t.Fatal(err)
	}
	if n := len(env.Anchors.All()); n != 1 {
		t.Fatalf("%d anchors loaded, want only the ACTIVE fixture", n)
	}

	admin := subject(t, env, "operator", auth.RoleAdmin)
	agent := subject(t, env, "a", "qits:agent")
	requester := subject(t, env, leafRequester, auth.RoleSystem)
	edge := service(t, env, "qits-edge")
	deployer := appBearer(t, env, "qits-deployments")
	person := bearer(t, env, []string{auth.RoleAdmin}, map[string]any{"sub": "p", "credential_type": "cli"})
	csr := csrBody(t, testkit.FixtureCSR(t, "two-names.csr.pem"))
	p384 := csrBody(t, csrFor(t, ecKey(t, elliptic.P384()), "a.example.org"))
	keyAsCSR := csrBody(t, string(keyPEM))

	calls := 0
	scan := func(what string, want int, a answer) {
		t.Helper()
		calls++
		if a.Status != want {
			t.Fatalf("%s: %d, want %d; body=%s", what, a.Status, want, a.Body)
		}
		noKey(t, what, a)
	}
	exempt := func(what string, a answer) {
		t.Helper()
		calls++
		if a.Status != http.StatusOK || a.json(t)["kind"] != "public" || !strings.Contains(a.json(t)["key"].(string), privateKeyMrk) {
			t.Fatalf("%s: %d %s, want the certificate with its key", what, a.Status, a.Body)
		}
		noKey(t, what+" (headers)", answer{Header: a.Header})
	}

	scan("GET anchors", 200, send(t, http.MethodGet, plain+anchorsPath, "", ""))
	scan("GET anchors PEM", 200, send(t, http.MethodGet, plain+anchorsPath, "", "", "Accept", "application/x-pem-file"))
	scan("GET anchors JSON", 200, send(t, http.MethodGet, plain+anchorsPath, "", "", "Accept", "application/json"))
	etag := send(t, http.MethodGet, plain+anchorsPath, "", "").Header.Get("ETag")
	scan("GET anchors 304", 304, send(t, http.MethodGet, plain+anchorsPath, "", "", "If-None-Match", etag))
	scan("GET anchors 406", 406, send(t, http.MethodGet, plain+anchorsPath, "", "", "Accept", "image/png"))
	scan("POST rotate anonymous", 401, send(t, http.MethodPost, plain+rotatePath, "", ""))
	scan("POST rotate as agent", 403, send(t, http.MethodPost, plain+rotatePath, agent, ""))
	scan("POST rotate", 201, send(t, http.MethodPost, plain+rotatePath, admin, ""))
	scan("POST rotate again", 409, send(t, http.MethodPost, plain+rotatePath, admin, ""))
	scan("GET anchors JSON with PENDING", 200, send(t, http.MethodGet, plain+anchorsPath, "", "", "Accept", "application/json"))
	scan("GET rotate", 405, send(t, http.MethodGet, plain+rotatePath, "", ""))

	scan("POST leaves anonymous", 401, send(t, http.MethodPost, plain+leavesPath, "", csr))
	scan("POST leaves as agent", 403, send(t, http.MethodPost, plain+leavesPath, agent, csr))
	scan("POST leaves as a non-requester", 403, send(t, http.MethodPost, plain+leavesPath, subject(t, env, "dev-qits-ci", auth.RoleSystem), csr))
	scan("POST leaves", 201, send(t, http.MethodPost, plain+leavesPath, requester, csr))
	scan("POST leaves name refused", 400, send(t, http.MethodPost, plain+leavesPath, requester, csrBody(t, testkit.FixtureCSR(t, "internal-name.csr.pem"))))
	scan("POST leaves with a P-384 key", 400, send(t, http.MethodPost, plain+leavesPath, requester, p384))
	scan("POST leaves with a key for a CSR", 400, send(t, http.MethodPost, plain+leavesPath, requester, keyAsCSR))
	scan("POST leaves with no csr", 400, send(t, http.MethodPost, plain+leavesPath, requester, "{}"))
	scan("GET leaves", 405, send(t, http.MethodGet, plain+leavesPath, "", ""))

	scan("POST workload anonymous", 401, send(t, http.MethodPost, plain+workloadPath, "", csr))
	scan("POST workload as a person", 403, send(t, http.MethodPost, plain+workloadPath, person, csr))
	scan("POST workload", 201, send(t, http.MethodPost, plain+workloadPath, edge, csr))
	scan("POST workload with a P-384 key", 400, send(t, http.MethodPost, plain+workloadPath, edge, p384))
	scan("POST workload with a key for a CSR", 400, send(t, http.MethodPost, plain+workloadPath, edge, keyAsCSR))
	scan("POST workload with no csr", 400, send(t, http.MethodPost, plain+workloadPath, edge, "{}"))
	scan("GET unknown", 404, send(t, http.MethodGet, plain+"/certificates/api/nothing", "", ""))
	scan("GET ready", 200, send(t, http.MethodGet, plain+"/certificates/q/health/ready", "", ""))
	scan("GET live", 200, send(t, http.MethodGet, plain+"/certificates/q/health/live", "", ""))
	scan("GET health", 200, send(t, http.MethodGet, plain+"/certificates/q/health", "", ""))
	scan("GET openapi", 200, send(t, http.MethodGet, plain+"/certificates/q/openapi", "", ""))

	// None held: the temporary certificate (platform CA), with its key, on the TLS port only.
	env.EmptyPublic(t)
	exempt("GET public certificate with none (the temporary one)", send(t, http.MethodGet, tls+publicPath, edge, ""))
	env.EmptyPublic(t)
	freshPublic(t, env)
	scan("GET public certificate on the plain port", 404, send(t, http.MethodGet, plain+publicPath, edge, ""))
	scan("GET public certificate anonymous", 401, send(t, http.MethodGet, tls+publicPath, "", ""))
	scan("GET public certificate as agent", 403, send(t, http.MethodGet, tls+publicPath, agent, ""))
	scan("GET public certificate as a person", 403, send(t, http.MethodGet, tls+publicPath, person, ""))
	exempt("GET public certificate", send(t, http.MethodGet, tls+publicPath, edge, ""))
	serial := send(t, http.MethodGet, tls+publicPath, edge, "").Header.Get("ETag")
	scan("GET public certificate 304", 304, send(t, http.MethodGet, tls+publicPath, edge, "", "If-None-Match", serial))
	scan("GET public certificate status", 200, send(t, http.MethodGet, plain+statusPath, edge, ""))
	scan("GET public certificate status on the TLS port", 200, send(t, http.MethodGet, tls+statusPath, edge, ""))
	scan("GET public certificate status anonymous", 401, send(t, http.MethodGet, plain+statusPath, "", ""))

	// Own certificate sets: the PUT's answer to the registrar is the other exempt body.
	names := `{"names":["public.qits.wohlben.eu"]}`
	scan("PUT own set on the plain port", 404, send(t, http.MethodPut, plain+ownPath+"qits-public", deployer, names))
	scan("PUT own set anonymous", 401, send(t, http.MethodPut, tls+ownPath+"qits-public", "", names))
	scan("PUT own set by another application", 403, send(t, http.MethodPut, tls+ownPath+"qits-public", edge, names))
	scan("PUT own set with a wildcard name", 400, send(t, http.MethodPut, tls+ownPath+"qits-public", deployer, `{"names":["*.qits.wohlben.eu"]}`))
	exempt("PUT own set", send(t, http.MethodPut, tls+ownPath+"qits-public", deployer, names))
	scan("GET public certificate status with an own set", 200, send(t, http.MethodGet, plain+statusPath, edge, ""))
	scan("DELETE own set", 204, send(t, http.MethodDelete, tls+ownPath+"qits-public", deployer, ""))
	scan("DELETE own set on the plain port", 404, send(t, http.MethodDelete, plain+ownPath+"qits-public", deployer, ""))
	env.EmptyPublic(t)

	// The ACTIVE anchor's key is gone from the volume: the leaf door's 500.
	env.StageAnchors(t, testkit.ActiveFixtureID)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	scan("POST leaves with an unreadable key", 500, send(t, http.MethodPost, plain+leavesPath, requester, csr))
	scan("POST workload with an unreadable key", 500, send(t, http.MethodPost, plain+workloadPath, edge, csr))

	// No anchor at all: 503, and readiness DOWN.
	env.StageAnchors(t)
	scan("POST leaves with none", 503, send(t, http.MethodPost, plain+leavesPath, requester, csr))
	scan("POST workload with none", 503, send(t, http.MethodPost, plain+workloadPath, edge, csr))
	scan("GET anchors with none", 503, send(t, http.MethodGet, plain+anchorsPath, "", ""))
	scan("GET anchors JSON with none", 503, send(t, http.MethodGet, plain+anchorsPath, "", "", "Accept", "application/json"))
	scan("GET ready with none", 503, send(t, http.MethodGet, plain+"/certificates/q/health/ready", "", ""))
	scan("GET public certificate with none and no anchor", 503, send(t, http.MethodGet, tls+publicPath, edge, ""))

	if strings.Contains(srv.Log.String(), privateKeyMrk) {
		t.Fatalf("a log line carries a private key: %s", srv.Log.String())
	}
	if !strings.Contains(srv.Log.String(), "issue leaf failed") {
		t.Fatalf("the unreadable key was not logged: %s", srv.Log.String())
	}
	audit := auditLines(t, env)
	for _, l := range audit {
		if strings.Contains(l, privateKeyMrk) {
			t.Fatalf("an audit line carries a private key: %s", l)
		}
	}
	if !strings.Contains(strings.Join(audit, "\n"), "certificates decision=ISSUED") {
		t.Fatal("the issuance was not audited")
	}
	if calls != 57 {
		t.Fatalf("%d calls scanned; every door and every path is %d", calls, 57)
	}
}
