package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

const ownPath = "/certificates/api/own-certificates/"

func appBearer(t *testing.T, env *testkit.Env, app string) string {
	t.Helper()
	return "Bearer " + env.Idp.Mint(t, []string{auth.RoleSystem, "clients/dev-" + app}, map[string]any{"sub": "dev-" + app})
}

func call(t *testing.T, method, url, bearer, body string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, url, rd)
	if bearer != "" {
		req.Header.Set("Authorization", bearer)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestOwnCertificateRegistrarIsRefusedUnlessListed(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	body := `{"names":["public.qits.wohlben.eu"]}`

	for _, caller := range []struct{ label, bearer string }{
		{"another application", appBearer(t, env, "qits-public")},
		{"a person", "Bearer " + env.Idp.Mint(t, []string{auth.RoleAdmin, auth.RoleSystem}, map[string]any{"sub": "p1", "credential_type": "cli"})},
		{"no qits:system", "Bearer " + env.Idp.Mint(t, []string{auth.RoleAdmin, "clients/dev-qits-deployments"}, map[string]any{"sub": "dev-qits-deployments"})},
	} {
		for _, method := range []string{http.MethodPut, http.MethodDelete} {
			status, b := call(t, method, env.TLSURL+ownPath+"qits-public", caller.bearer, body)
			if status != http.StatusForbidden {
				t.Fatalf("%s %s: status %d, want 403; body=%s", caller.label, method, status, b)
			}
		}
	}
	if !strings.Contains(env.AuditBuf.String(), "decision=REFUSED kind=own principal=application:qits-public set=qits-public") ||
		!strings.Contains(env.AuditBuf.String(), "reason=not an own certificate registrar") {
		t.Fatalf("missing audit line for the refused registrar: %q", env.AuditBuf.String())
	}
	if env.PublicCerts.OwnSet("qits-public") != nil {
		t.Fatal("a refused registrar registered a set")
	}
	if status, _ := call(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", "", body); status != http.StatusUnauthorized {
		t.Fatalf("no bearer: status %d, want 401", status)
	}
}

func TestOwnCertificateRoutesAreTLSOnly(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		status, b := call(t, method, env.PlainURL+ownPath+"qits-public", appBearer(t, env, "qits-deployments"), `{"names":["public.qits.wohlben.eu"]}`)
		if status != http.StatusNotFound || strings.Contains(string(b), "PRIVATE KEY") {
			t.Fatalf("%s on the plain port: %d %s, want 404", method, status, b)
		}
	}
}

func TestOwnCertificateNamesAreValidated(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	deployer := appBearer(t, env, "qits-deployments")

	status, b := call(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", deployer, `{"names":["public.qits.wohlben.eu","*.qits.wohlben.eu"]}`)
	var refused apigen.NameRefused
	_ = json.Unmarshal(b, &refused)
	if status != http.StatusBadRequest || refused.Name != "*.qits.wohlben.eu" || !strings.HasPrefix(refused.Error, "name refused") {
		t.Fatalf("wildcard name: %d %s", status, b)
	}
	status, b = call(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", deployer, `{"names":["public.example.org"]}`)
	_ = json.Unmarshal(b, &refused)
	if status != http.StatusBadRequest || refused.Name != "public.example.org" {
		t.Fatalf("foreign name: %d %s", status, b)
	}
	if status, b = call(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", deployer, `{"names":[]}`); status != http.StatusBadRequest {
		t.Fatalf("no names: %d %s", status, b)
	}
	for _, app := range []string{"qits-certificates", "wildcard", "Not_An_App"} {
		if status, b = call(t, http.MethodPut, env.TLSURL+ownPath+app, deployer, `{"names":["x.qits.wohlben.eu"]}`); status != http.StatusBadRequest {
			t.Fatalf("application %q: %d %s, want 400", app, status, b)
		}
	}
	if len(env.PublicCerts.OwnSets()) != 0 {
		t.Fatalf("refused requests registered sets: %d", len(env.PublicCerts.OwnSets()))
	}
}

// The deployer registers qits-public's own set and gets its temporary pair;
// qits-public then fetches that pair, never the wildcard, while every other
// application keeps the wildcard. Dropping the set removes its stores and rows.
func TestOwnSetServedToItsApplicationAndDropped(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	wildcard := env.ServePublicFixture(t)
	deployer := appBearer(t, env, "qits-deployments")
	public := appBearer(t, env, "qits-public")
	ctx := context.Background()

	status, b := call(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", deployer, `{"names":["Public.qits.wohlben.eu","public.dev.qits.wohlben.eu"]}`)
	if status != http.StatusOK {
		t.Fatalf("PUT: %d %s", status, b)
	}
	var registered apigen.PublicCertificateDto
	_ = json.Unmarshal(b, &registered)
	if registered.Set != "qits-public" || registered.Kind != "public" || !registered.Temporary ||
		!slices.Equal(registered.Names, []string{"public.qits.wohlben.eu", "public.dev.qits.wohlben.eu"}) ||
		!strings.Contains(registered.Key, "BEGIN PRIVATE KEY") {
		t.Fatalf("PUT body: %+v", registered)
	}
	// The application the PUT answers is recorded as holder of the returned serial,
	// so it is told when its temporary pair is replaced.
	if hs, _ := env.PublicCerts.ListHoldersOfSet(ctx, "qits-public"); len(hs) != 1 ||
		hs[0].Holder != "application:qits-public" || hs[0].Serial != registered.Serial {
		t.Fatalf("holders after PUT: %+v", hs)
	}
	ownDir := filepath.Join(env.PublicDir, "own", "qits-public")
	if _, err := os.Stat(filepath.Join(ownDir, "temporary", "current")); err != nil {
		t.Fatalf("own set's temporary store: %v", err)
	}

	// The same names again change nothing: the same pair.
	status, b = call(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", deployer, `{"names":["public.dev.qits.wohlben.eu","public.qits.wohlben.eu"]}`)
	var again apigen.PublicCertificateDto
	_ = json.Unmarshal(b, &again)
	if status != http.StatusOK || again.Serial != registered.Serial {
		t.Fatalf("PUT again: %d serial %s, want %s", status, again.Serial, registered.Serial)
	}

	// qits-public is served its own pair.
	status, b = call(t, http.MethodGet, env.TLSURL+"/certificates/api/public-certificate", public, "")
	var served apigen.PublicCertificateDto
	_ = json.Unmarshal(b, &served)
	if status != http.StatusOK || served.Set != "qits-public" || served.Serial != registered.Serial || served.Serial == wildcard.Serial {
		t.Fatalf("own set holder served %d %+v", status, served)
	}
	for _, n := range served.Names {
		if strings.HasPrefix(n, "*") {
			t.Fatalf("own set served a wildcard name %q", n)
		}
	}
	// Another application keeps the wildcard.
	status, b = call(t, http.MethodGet, env.TLSURL+"/certificates/api/public-certificate", appBearer(t, env, "qits-mirror"), "")
	var other apigen.PublicCertificateDto
	_ = json.Unmarshal(b, &other)
	if status != http.StatusOK || other.Set != "wildcard" || other.Serial != wildcard.Serial {
		t.Fatalf("other application served %d %+v", status, other)
	}

	// Names changed: a new temporary pair for exactly the new names.
	status, b = call(t, http.MethodPut, env.TLSURL+ownPath+"qits-public", deployer, `{"names":["public.qits.wohlben.eu"]}`)
	var changed apigen.PublicCertificateDto
	_ = json.Unmarshal(b, &changed)
	if status != http.StatusOK || changed.Serial == registered.Serial || !slices.Equal(changed.Names, []string{"public.qits.wohlben.eu"}) {
		t.Fatalf("PUT changed names: %d %+v", status, changed)
	}
	if status, _ = call(t, http.MethodGet, env.TLSURL+"/certificates/api/public-certificate", public, ""); status != http.StatusOK {
		t.Fatalf("GET after change: %d", status)
	}

	// The status lists the set and its holder, never a key; the top level stays the wildcard.
	status, b = call(t, http.MethodGet, env.TLSURL+"/certificates/api/public-certificate/status", public, "")
	if status != http.StatusOK || strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatalf("status: %d", status)
	}
	var st apigen.PublicCertificateStatusDto
	_ = json.Unmarshal(b, &st)
	if st.Serial == nil || *st.Serial != wildcard.Serial || len(st.Holders) != 1 || st.Holders[0].Holder != "application:qits-mirror" {
		t.Fatalf("status top level: %+v", st)
	}
	if len(st.OwnSets) != 1 || st.OwnSets[0].Application != "qits-public" || st.OwnSets[0].Serial == nil ||
		*st.OwnSets[0].Serial != changed.Serial || !*st.OwnSets[0].Temporary ||
		!slices.Equal(st.OwnSets[0].Names, []string{"public.qits.wohlben.eu"}) {
		t.Fatalf("status own sets: %+v", st.OwnSets)
	}
	// Each PUT acknowledged the serial it returned, replacing the earlier one: qits-public holds the latest.
	if hs := st.OwnSets[0].Holders; len(hs) != 1 || hs[0].Holder != "application:qits-public" || hs[0].Serial != changed.Serial {
		t.Fatalf("status own set holders: %+v", hs)
	}

	// DELETE drops the set, its stores and its holder rows; qits-public is back on the wildcard.
	if status, b = call(t, http.MethodDelete, env.TLSURL+ownPath+"qits-public", deployer, ""); status != http.StatusNoContent || len(b) != 0 {
		t.Fatalf("DELETE: %d %s", status, b)
	}
	if _, err := os.Stat(ownDir); !os.IsNotExist(err) {
		t.Fatalf("own set directory survived DELETE: %v", err)
	}
	if hs, _ := env.PublicCerts.ListHoldersOfSet(ctx, "qits-public"); len(hs) != 0 {
		t.Fatalf("holders of the dropped set: %+v", hs)
	}
	var rows int
	if err := env.Pool.QueryRow(ctx, `select count(*) from certificates_own_set`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("own set rows after DELETE: %d (%v)", rows, err)
	}
	status, b = call(t, http.MethodGet, env.TLSURL+"/certificates/api/public-certificate", public, "")
	_ = json.Unmarshal(b, &served)
	if status != http.StatusOK || served.Set != "wildcard" || served.Serial != wildcard.Serial {
		t.Fatalf("after DELETE: %d %+v", status, served)
	}
	// Deleting again (no such set) still answers 204.
	if status, _ = call(t, http.MethodDelete, env.TLSURL+ownPath+"qits-public", deployer, ""); status != http.StatusNoContent {
		t.Fatalf("DELETE of a missing set: %d", status)
	}
}

// An own set's holder is never handed the wildcard key: without a pair of its
// own (no ACTIVE anchor to mint a temporary one), it gets 503.
func TestOwnSetHolderIsNeverServedTheWildcard(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	env.ServePublicFixture(t)
	if _, _, err := env.PublicCerts.RegisterOwnSet(context.Background(), "qits-public", []string{"public.qits.wohlben.eu"}); err != nil {
		t.Fatal(err)
	}
	env.StageAnchors(t) // no anchor: no temporary pair can be minted
	status, b := call(t, http.MethodGet, env.TLSURL+"/certificates/api/public-certificate", appBearer(t, env, "qits-public"), "")
	if status != http.StatusServiceUnavailable || strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatalf("own set without a pair: %d %s, want 503", status, b)
	}
}
