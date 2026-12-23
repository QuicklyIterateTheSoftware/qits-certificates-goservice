package api_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/api"
	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
)

const publicWildcard = "*.public.wohlben.eu"

// project records slug in the projection, as the event listener does.
func project(t *testing.T, env *testkit.Env, slug string, present bool, eventID string, at time.Time) {
	t.Helper()
	if _, err := env.Projects.Apply(context.Background(), slug, slug, present, true, eventID, at); err != nil {
		t.Fatal(err)
	}
}

// The deployer gets *.public.<domain> for one application; that application is
// served it and a second one is refused, until the first set is dropped.
func TestTheDeployerRegistersAProjectWildcardForOneApplication(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	project(t, env, "public", true, "e1", env.Clock.Now())
	var reconciles int
	srv := serveWith(t, env, func(h *api.Handler) { h.OnOwnSetChanged = func() { reconciles++ } })
	deployer := appBearer(t, env, "qits-deployments")
	body := `{"names":["*.public.wohlben.eu"]}`

	a := send(t, http.MethodPut, srv.TLSURL+ownPath+"qits-ingress", deployer, body)
	var dto apigen.PublicCertificateDto
	a.decode(t, &dto)
	if a.Status != http.StatusOK || dto.Set != "qits-ingress" || !slices.Equal(dto.Names, []string{publicWildcard}) || !strings.Contains(dto.Key, privateKeyMrk) {
		t.Fatalf("PUT: %d %+v", a.Status, dto.Names)
	}
	// Repeating it (every deployment does) keeps the pair and asks for no order.
	a = send(t, http.MethodPut, srv.TLSURL+ownPath+"qits-ingress", deployer, body)
	var again apigen.PublicCertificateDto
	a.decode(t, &again)
	if a.Status != http.StatusOK || again.Serial != dto.Serial || reconciles != 1 {
		t.Fatalf("PUT again: %d serial %s, want %s; %d reconciles, want 1", a.Status, again.Serial, dto.Serial, reconciles)
	}
	a = send(t, http.MethodGet, srv.TLSURL+publicPath, appBearer(t, env, "qits-ingress"), "")
	a.decode(t, &again)
	if a.Status != http.StatusOK || again.Serial != dto.Serial {
		t.Fatalf("GET by the application: %d %s", a.Status, again.Serial)
	}

	// A second application: refused, also beside names of its own and by a set it already has.
	if a = send(t, http.MethodPut, srv.TLSURL+ownPath+"qits-other", deployer, `{"names":["other.qits.wohlben.eu"]}`); a.Status != http.StatusOK {
		t.Fatalf("PUT of the second application: %d %s", a.Status, a.Body)
	}
	reconciles = 0
	for _, app := range []string{"qits-other", "qits-new"} {
		env.AuditBuf.Reset()
		a = send(t, http.MethodPut, srv.TLSURL+ownPath+app, deployer, `{"names":["other.qits.wohlben.eu","*.PUBLIC.wohlben.eu"]}`)
		var refused apigen.NameRefused
		a.decode(t, &refused)
		if a.Status != http.StatusConflict || refused.Name != publicWildcard || !strings.Contains(refused.Error, "qits-ingress") {
			t.Fatalf("%s: %d %s, want 409", app, a.Status, a.Body)
		}
		noKey(t, app, a)
		if got := onlyAudit(t, env); !strings.Contains(got, "decision=REFUSED kind=own principal=application:qits-deployments set="+app) {
			t.Fatalf("audit %q", got)
		}
	}
	if reconciles != 0 || env.PublicCerts.OwnSet("qits-new") != nil ||
		!slices.Equal(env.PublicCerts.OwnSet("qits-other").Names(), []string{"other.qits.wohlben.eu"}) {
		t.Fatalf("a refused PUT changed a set or asked for an order (%d reconciles)", reconciles)
	}

	if a = send(t, http.MethodDelete, srv.TLSURL+ownPath+"qits-ingress", deployer, ""); a.Status != http.StatusNoContent {
		t.Fatalf("DELETE: %d", a.Status)
	}
	if a = send(t, http.MethodPut, srv.TLSURL+ownPath+"qits-new", deployer, body); a.Status != http.StatusOK {
		t.Fatalf("PUT after the drop: %d %s", a.Status, a.Body)
	}
}

func TestOnlyTheDeployerMayAskForAProjectWildcard(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	project(t, env, "public", true, "e1", env.Clock.Now())
	for label, caller := range map[string]string{
		"the application itself": appBearer(t, env, "qits-ingress"),
		"a person":               subject(t, env, "operator", "qits:admin", "qits:system"),
	} {
		a := send(t, http.MethodPut, env.TLSURL+ownPath+"qits-ingress", caller, `{"names":["*.public.wohlben.eu"]}`)
		if a.Status != http.StatusForbidden || env.PublicCerts.OwnSet("qits-ingress") != nil {
			t.Fatalf("%s: %d %s, want 403", label, a.Status, a.Body)
		}
	}
}

func TestOwnCertificateRefusesEveryOtherWildcard(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	now := env.Clock.Now()
	project(t, env, "public", true, "e1", now)
	project(t, env, "gone", true, "e2", now)
	project(t, env, "gone", false, "e3", now.Add(time.Second))
	deployer := appBearer(t, env, "qits-deployments")
	for _, name := range []string{
		"*.wohlben.eu", "*.dev.public.wohlben.eu", "a*.public.wohlben.eu", "*.public.example.org",
		"*.unknown.wohlben.eu", "*.gone.wohlben.eu",
	} {
		a := send(t, http.MethodPut, env.TLSURL+ownPath+"qits-ingress", deployer, `{"names":["*.public.wohlben.eu","`+name+`"]}`)
		var refused apigen.NameRefused
		a.decode(t, &refused)
		if a.Status != http.StatusBadRequest || refused.Name != name {
			t.Errorf("%s: %d %s, want 400", name, a.Status, a.Body)
		}
	}
	if len(env.PublicCerts.OwnSets()) != 0 {
		t.Fatal("a refused request registered a set")
	}
}

// Projects that cannot be read refuse the wildcard; exact names do not need them.
func TestAProjectWildcardIsRefusedWhileTheProjectsCannotBeRead(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	project(t, env, "public", true, "e1", env.Clock.Now())
	deployer := appBearer(t, env, "qits-deployments")
	unwired := serveWith(t, env, func(h *api.Handler) { h.ProjectExists = nil })
	if _, err := env.Pool.Exec(context.Background(), "drop table certificates_project cascade"); err != nil {
		t.Fatal(err)
	}
	broken := serveWith(t, env, nil)
	for label, srv := range map[string]served{"no lookup": unwired, "no table": broken} {
		a := send(t, http.MethodPut, srv.TLSURL+ownPath+"qits-ingress", deployer, `{"names":["*.public.wohlben.eu"]}`)
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusServiceUnavailable || body.Error != "the platform's projects cannot be read" || a.Header.Get("Retry-After") == "" {
			t.Fatalf("%s: %d %s, want 503", label, a.Status, a.Body)
		}
		if env.PublicCerts.OwnSet("qits-ingress") != nil || !strings.Contains(srv.Log.String(), "own certificate set refused") {
			t.Fatalf("%s: registered, or not logged: %s", label, srv.Log.String())
		}
	}
	if a := send(t, http.MethodPut, broken.TLSURL+ownPath+"qits-public", deployer, `{"names":["public.qits.wohlben.eu"]}`); a.Status != http.StatusOK {
		t.Fatalf("an exact name: %d %s", a.Status, a.Body)
	}
}
