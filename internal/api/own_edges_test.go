package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-certificates-goservice/internal/api"
	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
)

func TestOwnCertificateRequestWithoutNamesIs400AndAudited(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	deployer := appBearer(t, env, "qits-deployments")
	for _, body := range []string{"", "names=x", `{"names":"public.qits.wohlben.eu"}`} {
		env.AuditBuf.Reset()
		a := send(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", deployer, body)
		var refused apigen.ErrorBody
		a.decode(t, &refused)
		if a.Status != http.StatusBadRequest || refused.Error != "the request carries no names" {
			t.Fatalf("body %q: %d %s", body, a.Status, a.Body)
		}
		want := "certificates decision=REFUSED kind=own principal=application:qits-deployments set=qits-public serial=- reason=the request carries no names"
		if got := onlyAudit(t, env); got != want {
			t.Fatalf("audit\n got %q\nwant %q", got, want)
		}
	}
	if env.PublicCerts.OwnSet("qits-public") != nil {
		t.Fatal("a request without names registered a set")
	}
}

func TestOwnCertificateDeleteRefusesWhatIsNoApplication(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	deployer := appBearer(t, env, "qits-deployments")
	for app, why := range map[string]string{
		"qits-certificates": "qits-certificates stays on the wildcard certificate",
		"wildcard":          "not an application name",
		"Not_An_App":        "not an application name",
	} {
		a := send(t, http.MethodDelete, env.TLSURL+ownPath+app, deployer, "")
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusBadRequest || body.Error != why {
			t.Fatalf("DELETE %s: %d %s, want 400 %q", app, a.Status, a.Body, why)
		}
	}
}

// A PUT that creates a set or changes its names asks for a reconcile; one that
// repeats the names does not.
func TestOwnCertificateChangeRequestsAReconcile(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	var reconciles int
	srv := serveWith(t, env, func(h *api.Handler) { h.OnOwnSetChanged = func() { reconciles++ } })
	deployer := appBearer(t, env, "qits-deployments")
	for i, tc := range []struct {
		names string
		want  int
	}{
		{`{"names":["public.qits.wohlben.eu"]}`, 1},
		{`{"names":["Public.qits.wohlben.eu"]}`, 1},
		{`{"names":["public.qits.wohlben.eu","www.qits.wohlben.eu"]}`, 2},
	} {
		a := send(t, http.MethodPut, srv.TLSURL+ownPath+"qits-public", deployer, tc.names)
		if a.Status != http.StatusOK || a.Header.Get("Cache-Control") != "no-store" || a.Header.Get("ETag") == "" {
			t.Fatalf("PUT %d: %d %s", i, a.Status, a.Body)
		}
		if reconciles != tc.want {
			t.Fatalf("after PUT %d: %d reconciles, want %d", i, reconciles, tc.want)
		}
	}
}

// Registered without an ACTIVE anchor: the set is kept, and the deployer is
// told there is no pair yet (never the wildcard's).
func TestOwnCertificateRegisteredWithoutAPairIs503(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t)
	env.ServePublicFixture(t)
	a := send(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", appBearer(t, env, "qits-deployments"), `{"names":["public.qits.wohlben.eu"]}`)
	var body apigen.ErrorBody
	a.decode(t, &body)
	if a.Status != http.StatusServiceUnavailable || body.Error != "no certificate yet" {
		t.Fatalf("PUT without a pair: %d %s", a.Status, a.Body)
	}
	noKey(t, "PUT without a pair", a)
	if env.PublicCerts.OwnSet("qits-public") == nil {
		t.Fatal("the set was not kept")
	}
	lines := auditLines(t, env)
	if want := "certificates decision=REGISTERED kind=own principal=application:qits-deployments set=qits-public serial=- reason=no certificate yet"; len(lines) == 0 || lines[len(lines)-1] != want {
		t.Fatalf("audit %q", lines)
	}
}

// The own-set table is gone: PUT and DELETE answer a generic 500 and log it.
func TestOwnCertificateStoreFailureIs500(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	srv := serveWith(t, env, nil)
	if _, err := env.Pool.Exec(context.Background(), "drop table certificates_own_set cascade"); err != nil {
		t.Fatal(err)
	}
	deployer := appBearer(t, env, "qits-deployments")
	for _, tc := range []struct{ method, body, error, log string }{
		{http.MethodPut, `{"names":["public.qits.wohlben.eu"]}`, "the own certificate set could not be stored", "register own certificate set failed"},
		{http.MethodDelete, "", "the own certificate set could not be dropped", "delete own certificate set failed"},
	} {
		a := send(t, tc.method, srv.TLSURL+ownPath+"qits-public", deployer, tc.body)
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusInternalServerError || body.Error != tc.error {
			t.Fatalf("%s: %d %s", tc.method, a.Status, a.Body)
		}
		if !strings.Contains(srv.Log.String(), tc.log) {
			t.Fatalf("%s: not logged: %s", tc.method, srv.Log.String())
		}
	}
}

// Recording the deployer's acknowledgement fails: the pair is still returned.
func TestOwnCertificateHolderRecordingFailureIsLoggedNotAnswered(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	srv := serveWith(t, env, nil)
	if _, err := env.Pool.Exec(context.Background(), "drop table certificates_holder cascade"); err != nil {
		t.Fatal(err)
	}
	a := send(t, http.MethodPut, srv.TLSURL+ownPath+"qits-public", appBearer(t, env, "qits-deployments"), `{"names":["public.qits.wohlben.eu"]}`)
	var dto apigen.PublicCertificateDto
	a.decode(t, &dto)
	if a.Status != http.StatusOK || dto.Set != "qits-public" || !strings.Contains(dto.Key, privateKeyMrk) {
		t.Fatalf("PUT: %d %+v", a.Status, dto)
	}
	if !strings.Contains(srv.Log.String(), "record own certificate holder failed") || strings.Contains(srv.Log.String(), privateKeyMrk) {
		t.Fatalf("log: %s", srv.Log.String())
	}
}
