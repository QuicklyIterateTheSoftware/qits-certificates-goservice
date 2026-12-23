package api_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

func publicEnv(t *testing.T) *testkit.Env {
	t.Helper()
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	env.EmptyPublic(t)
	return env
}

// fetch is GET public-certificate on the TLS port with an optional If-None-Match.
func fetch(t *testing.T, env *testkit.Env, bearer, ifNoneMatch string) answer {
	t.Helper()
	if ifNoneMatch == "" {
		return send(t, http.MethodGet, env.TLSURL+publicPath, bearer, "")
	}
	return send(t, http.MethodGet, env.TLSURL+publicPath, bearer, "", "If-None-Match", ifNoneMatch)
}

func status(t *testing.T, env *testkit.Env) apigen.PublicCertificateStatusDto {
	t.Helper()
	a := send(t, http.MethodGet, env.PlainURL+statusPath, service(t, env, "qits-ci"), "")
	if a.Status != http.StatusOK {
		t.Fatalf("status: %d %s", a.Status, a.Body)
	}
	noKey(t, "status", a)
	var dto apigen.PublicCertificateStatusDto
	a.decode(t, &dto)
	return dto
}

func holderSerials(st apigen.PublicCertificateStatusDto) []string {
	var out []string
	for _, h := range st.Holders {
		out = append(out, h.Serial)
	}
	slices.Sort(out)
	return out
}

func TestPublicCertificateApplicationGetsTheKeyOnTheTLSPortAndIsRecordedAsAHolder(t *testing.T) {
	env := publicEnv(t)
	held := freshPublic(t, env)

	a := fetch(t, env, service(t, env, "qits-edge"), "")
	if a.Status != http.StatusOK {
		t.Fatalf("GET: %d %s", a.Status, a.Body)
	}
	if a.Header.Get("ETag") != `"`+held.Serial+`"` || a.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("ETag %q Cache-Control %q", a.Header.Get("ETag"), a.Header.Get("Cache-Control"))
	}
	var dto apigen.PublicCertificateDto
	a.decode(t, &dto)
	if dto.Serial != held.Serial || dto.Kind != "public" || dto.Set != "wildcard" || !slices.Equal(dto.Names, publicNames) ||
		!strings.HasPrefix(dto.Key, "-----BEGIN PRIVATE KEY-----") || !strings.HasPrefix(dto.Chain, dto.Certificate) ||
		dto.Temporary || dto.Staging || dto.Issuer == "" {
		t.Fatalf("dto %+v", dto)
	}
	for name, vs := range a.Header {
		if strings.Contains(strings.Join(vs, ","), privateKeyMrk) {
			t.Fatalf("header %s carries a private key", name)
		}
	}
	want := "certificates decision=SERVED kind=public principal=application:qits-edge set=wildcard serial=" + held.Serial
	if got := onlyAudit(t, env); got != want {
		t.Fatalf("audit\n got %q\nwant %q", got, want)
	}

	// The same serial again: 304 with the ETag, and the holder is still recorded.
	same := fetch(t, env, service(t, env, "qits-mirror"), `"`+held.Serial+`"`)
	if same.Status != http.StatusNotModified || same.Header.Get("ETag") != `"`+held.Serial+`"` || len(same.Body) != 0 {
		t.Fatalf("conditional GET: %d %q", same.Status, same.Body)
	}

	st := status(t, env)
	if st.Mode != "writer" || st.Serial == nil || *st.Serial != held.Serial || !slices.Equal(st.Names, publicNames) ||
		st.Staging == nil || *st.Staging || st.Temporary == nil || *st.Temporary || st.NotAfter == nil || st.NotBefore == nil {
		t.Fatalf("status %+v", st)
	}
	var holders []string
	for _, h := range st.Holders {
		holders = append(holders, h.Holder)
		if h.Serial != held.Serial || h.SeenAt.IsZero() {
			t.Fatalf("holder %+v", h)
		}
	}
	if !slices.Equal(holders, []string{"application:qits-edge", "application:qits-mirror"}) {
		t.Fatalf("holders %v", holders)
	}
}

func TestPublicCertificateHolderKeepsItsOldSerialUntilItAcknowledgesTheNewOne(t *testing.T) {
	env := publicEnv(t)
	now := env.Clock.Now().Truncate(time.Second)
	mirror := service(t, env, "qits-mirror")

	old := servePublic(t, env, now.Add(-80*24*time.Hour), now.Add(5*24*time.Hour))
	if a := fetch(t, env, mirror, `"`+old.Serial+`"`); a.Status != http.StatusNotModified {
		t.Fatalf("old serial while held: %d", a.Status)
	}
	current := freshPublic(t, env)
	if current.Serial == old.Serial {
		t.Fatal("the new pair has the old serial")
	}
	both := []string{old.Serial, current.Serial}
	slices.Sort(both)

	// Served the new one while it holds the old one: it may ignore it, so both are recorded.
	if a := fetch(t, env, mirror, `"`+old.Serial+`"`); a.Status != http.StatusOK {
		t.Fatalf("old serial after the swap: %d", a.Status)
	}
	if got := holderSerials(status(t, env)); !slices.Equal(got, both) {
		t.Fatalf("holders after serving the new one %v, want %v", got, both)
	}

	// A 304 to a list that still names the old serial acknowledges nothing.
	if a := fetch(t, env, mirror, `"`+old.Serial+`", "`+current.Serial+`"`); a.Status != http.StatusNotModified {
		t.Fatalf("both serials: %d", a.Status)
	}
	if got := holderSerials(status(t, env)); !slices.Equal(got, both) {
		t.Fatalf("holders after a 304 naming both %v, want %v", got, both)
	}

	// A 304 for the new serial alone acknowledges it: the old row goes.
	if a := fetch(t, env, mirror, `"`+current.Serial+`"`); a.Status != http.StatusNotModified {
		t.Fatalf("new serial: %d", a.Status)
	}
	if got := holderSerials(status(t, env)); !slices.Equal(got, []string{current.Serial}) {
		t.Fatalf("holders after the acknowledgement %v", got)
	}
}

func TestPublicCertificateUnknownSerialInIfNoneMatchRecordsNothing(t *testing.T) {
	env := publicEnv(t)
	held := freshPublic(t, env)
	if a := fetch(t, env, service(t, env, "qits-mirror"), `"abc123"`); a.Status != http.StatusOK {
		t.Fatalf("unknown serial: %d", a.Status)
	}
	if got := holderSerials(status(t, env)); !slices.Equal(got, []string{held.Serial}) {
		t.Fatalf("holders %v, want only %s", got, held.Serial)
	}
}

func TestPublicCertificateIfNoneMatchIgnoresCaseAndLeadingZeros(t *testing.T) {
	env := publicEnv(t)
	held := freshPublic(t, env)
	canonical := held.Serial
	if canonical != strings.ToLower(canonical) || strings.HasPrefix(canonical, "0") {
		t.Fatalf("the serial %q is not canonical lower-case hex", canonical)
	}
	if a := fetch(t, env, service(t, env, "qits-edge"), ""); a.Header.Get("ETag") != `"`+canonical+`"` {
		t.Fatalf("ETag %q", a.Header.Get("ETag"))
	}

	// As tools print it: a leading zero, upper case.
	printed := "00" + strings.ToUpper(canonical)
	for _, tag := range []string{`"` + printed + `"`, `W/"` + printed + `"`, `"x", "` + printed + `"`, `, "` + printed + `"`} {
		if a := fetch(t, env, service(t, env, "qits-mirror"), tag); a.Status != http.StatusNotModified {
			t.Fatalf("If-None-Match %s: %d, want 304", tag, a.Status)
		}
	}
	if a := fetch(t, env, service(t, env, "qits-mirror"), `"`+canonical+`0"`); a.Status != http.StatusOK {
		t.Fatalf("a different serial: %d, want 200", a.Status)
	}
	if got := holderSerials(status(t, env)); !slices.Equal(got, []string{canonical, canonical}) {
		t.Fatalf("holders %v", got)
	}
}

func TestPublicCertificatePlainHTTPAnswers404EvenToAnApplication(t *testing.T) {
	env := publicEnv(t)
	freshPublic(t, env)
	for _, b := range []string{service(t, env, "qits-edge"), ""} {
		a := send(t, http.MethodGet, env.PlainURL+publicPath, b, "")
		if a.Status != http.StatusNotFound {
			t.Fatalf("plain port (bearer %v): %d", b != "", a.Status)
		}
		noKey(t, "plain port", a)
	}
}

func TestPublicCertificateRefusesEveryoneButAnApplication(t *testing.T) {
	env := publicEnv(t)
	freshPublic(t, env)
	for _, tc := range []struct{ label, bearer, error string }{
		{"an agent", bearer(t, env, []string{auth.RoleSystem, "agents/" + workloadAgent, "qits:agent"},
			map[string]any{"sub": workloadAgent, "agent": workloadAgent, "project": workloadProject}),
			"only an application may hold the public certificate's key"},
		{"a person", bearer(t, env, []string{auth.RoleSystem, auth.RoleAdmin}, map[string]any{"sub": "p", "credential_type": "cli"}), "a person's token"},
		{"an exchanged token", bearer(t, env, []string{auth.RoleSystem, "clients/dev-qits-ci"}, map[string]any{"sub": "dev-qits-ci", "act": map[string]any{"sub": "someone"}}), "an exchanged token"},
		{"no qits:system", subject(t, env, "dev-qits-ci", "clients/dev-qits-ci", "qits:read"), "the certificate with its key needs qits:system"},
		{"a foreign environment", bearer(t, env, []string{auth.RoleSystem, "clients/prod-qits-edge"}, map[string]any{"sub": "prod-qits-edge", "project": "*"}), "a name unfit for a certificate"},
	} {
		a := fetch(t, env, tc.bearer, "")
		var body apigen.ErrorBody
		a.decode(t, &body)
		if a.Status != http.StatusForbidden || body.Error != tc.error {
			t.Fatalf("%s: %d %s, want 403 %q", tc.label, a.Status, a.Body, tc.error)
		}
		noKey(t, tc.label, a)
	}
	for _, b := range []string{"", "Bearer nope"} {
		a := fetch(t, env, b, "")
		if a.Status != http.StatusUnauthorized || a.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("bearer %q: %d", b, a.Status)
		}
		noKey(t, "unauthenticated", a)
	}
	lines := auditLines(t, env)
	if len(lines) != 5 {
		t.Fatalf("want five audited refusals, got %q", lines)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "certificates decision=REFUSED kind=public") {
			t.Fatalf("audit %q", l)
		}
	}
}

// Nothing held and no ACTIVE anchor, so no temporary certificate can be made either.
func TestPublicCertificateNoCertificateYetIs503(t *testing.T) {
	env := publicEnv(t)
	env.StageAnchors(t)
	a := fetch(t, env, service(t, env, "qits-edge"), "")
	var body apigen.ErrorBody
	a.decode(t, &body)
	if a.Status != http.StatusServiceUnavailable || body.Error != "no certificate yet" {
		t.Fatalf("none held: %d %s", a.Status, a.Body)
	}
	// The temporary attempt is audited by the leaf door first; the door's own refusal comes last.
	if lines := auditLines(t, env); len(lines) == 0 || lines[len(lines)-1] != "certificates decision=REFUSED kind=public principal=application:qits-edge set=wildcard serial=- reason=no certificate yet" {
		t.Fatalf("audit %q", lines)
	}

	st := status(t, env)
	if st.Serial != nil || st.Names != nil || st.Temporary != nil || len(st.Holders) != 0 || len(st.OwnSets) != 0 || st.Mode != "writer" {
		t.Fatalf("status with none held: %+v", st)
	}
	raw := send(t, http.MethodGet, env.PlainURL+statusPath, service(t, env, "qits-ci"), "").json(t)
	if v, ok := raw["serial"]; !ok || v != nil {
		t.Fatalf("serial must be present and null: %v", raw)
	}
	if a := send(t, http.MethodGet, env.PlainURL+statusPath, "", ""); a.Status != http.StatusUnauthorized || a.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("anonymous status: %d", a.Status)
	}
}

// None held but an ACTIVE anchor: the temporary platform-CA certificate, with its key, on the TLS port.
func TestPublicCertificateNoneHeldServesTheTemporaryOne(t *testing.T) {
	env := publicEnv(t)
	a := fetch(t, env, service(t, env, "qits-edge"), "")
	var dto apigen.PublicCertificateDto
	a.decode(t, &dto)
	if a.Status != http.StatusOK || !dto.Temporary || dto.Set != "wildcard" || !strings.Contains(dto.Key, privateKeyMrk) ||
		!strings.Contains(dto.Issuer, "qits platform CA") {
		t.Fatalf("temporary: %d %+v", a.Status, dto)
	}
	st := status(t, env)
	if st.Temporary == nil || !*st.Temporary || st.Serial == nil || *st.Serial != dto.Serial {
		t.Fatalf("status of the temporary pair: %+v", st)
	}
}

// The holders cannot be read: a generic 500 on the status, never a key.
func TestPublicCertificateStatusWhenTheHoldersCannotBeReadIs500(t *testing.T) {
	env := publicEnv(t)
	freshPublic(t, env)
	if _, err := env.Pool.Exec(context.Background(), "drop table certificates_holder cascade"); err != nil {
		t.Fatal(err)
	}
	a := send(t, http.MethodGet, env.PlainURL+statusPath, service(t, env, "qits-ci"), "")
	var body apigen.ErrorBody
	a.decode(t, &body)
	if a.Status != http.StatusInternalServerError || body.Error != "failed to read holders" {
		t.Fatalf("status without holders table: %d %s", a.Status, a.Body)
	}
	noKey(t, "status 500", a)

	// Serving still works; failing to record the holder is logged, not answered.
	if a := fetch(t, env, service(t, env, "qits-edge"), ""); a.Status != http.StatusOK {
		t.Fatalf("GET without holders table: %d", a.Status)
	}
}
