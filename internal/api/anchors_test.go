package api_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

func bundleVersion(bundle string) string {
	sum := sha256.Sum256([]byte(bundle))
	return hex.EncodeToString(sum[:])
}

func TestAnchorsDefaultIsThePEMBundleWithItsVersionAsETag(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	bundle := fixtureAnchorPEM(t, testkit.ActiveFixtureID)
	etag := `"` + bundleVersion(bundle) + `"`

	for _, tc := range []struct{ accept, contentType string }{
		{"", "text/plain"},
		{"application/x-pem-file", "application/x-pem-file"},
		{"text/plain", "text/plain"},
		{"*/*", "text/plain"},
		{"application/*", "application/x-pem-file"},
		{"text/*", "text/plain"},
		{"image/png, application/x-pem-file;q=0.5", "application/x-pem-file"},
	} {
		a := send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "", "Accept", tc.accept)
		if a.Status != http.StatusOK || !strings.HasPrefix(a.Header.Get("Content-Type"), tc.contentType) {
			t.Fatalf("Accept %q: %d %q, want 200 %s", tc.accept, a.Status, a.Header.Get("Content-Type"), tc.contentType)
		}
		if string(a.Body) != bundle || a.Header.Get("ETag") != etag || a.Header.Get("Vary") != "Accept" {
			t.Fatalf("Accept %q: body/ETag/Vary differ: etag=%q vary=%q", tc.accept, a.Header.Get("ETag"), a.Header.Get("Vary"))
		}
		noKey(t, "anchors "+tc.accept, a)
	}
	got := certs(t, bundle)
	if len(got) != 1 || !got[0].IsCA || got[0].MaxPathLen != 0 {
		t.Fatalf("the bundle is not one CA:TRUE pathlen 0 certificate: %+v", got)
	}
}

func TestAnchorsJSONListsEachAnchorWithTheBundleVersion(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID, testkit.PendingFixtureID)
	bundle := fixtureAnchorPEM(t, testkit.ActiveFixtureID) + fixtureAnchorPEM(t, testkit.PendingFixtureID)
	active := certs(t, fixtureAnchorPEM(t, testkit.ActiveFixtureID))[0]

	a := send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "", "Accept", "application/json")
	if a.Status != http.StatusOK || !strings.HasPrefix(a.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("JSON anchors: %d %q", a.Status, a.Header.Get("Content-Type"))
	}
	if a.Header.Get("ETag") != `"`+bundleVersion(bundle)+`"` {
		t.Fatalf("ETag %q", a.Header.Get("ETag"))
	}
	var dto apigen.AnchorsDto
	a.decode(t, &dto)
	if dto.Version != bundleVersion(bundle) || len(dto.Anchors) != 2 {
		t.Fatalf("version %q, %d anchors", dto.Version, len(dto.Anchors))
	}
	want := apigen.AnchorDto{
		ID:          testkit.ActiveFixtureID,
		Status:      "ACTIVE",
		Subject:     "CN=qits platform CA dev 2026-11, O=qits",
		Serial:      serials.Format(active.SerialNumber),
		NotBefore:   instant(t, "2026-10-31T23:55:00Z"),
		NotAfter:    instant(t, "2031-11-01T00:00:00Z"),
		Sha256:      ca.CertSHA256(active),
		ActivatesAt: instant(t, "2026-11-01T00:00:00Z"),
	}
	if dto.Anchors[0] != want {
		t.Fatalf("anchors[0] = %+v\nwant %+v", dto.Anchors[0], want)
	}
	if m := a.json(t)["anchors"].([]any)[0].(map[string]any); m["retiresAt"] != nil {
		t.Fatalf("retiresAt must be null, got %v", m["retiresAt"])
	}
	if p := dto.Anchors[1]; p.ID != testkit.PendingFixtureID || p.Status != "PENDING" || p.ActivatesAt.Format(time.RFC3339) != "2026-12-20T00:00:00Z" {
		t.Fatalf("anchors[1] = %+v", p)
	}
}

func TestAnchorsBundleFollowsEveryState(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID, testkit.PendingFixtureID)
	activePEM := fixtureAnchorPEM(t, testkit.ActiveFixtureID)
	pendingPEM := fixtureAnchorPEM(t, testkit.PendingFixtureID)
	get := func() string { return string(send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "").Body) }

	if got := get(); got != activePEM+pendingPEM {
		t.Fatal("ACTIVE + PENDING: the bundle is not ACTIVE then PENDING")
	}

	// The PENDING anchor activates: it comes first, the old one is RETIRING and still published.
	env.Clock.Set(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	if err := env.Anchors.Tick(); err != nil {
		t.Fatal(err)
	}
	if got := get(); got != pendingPEM+activePEM {
		t.Fatal("ACTIVE + RETIRING: the bundle is not the new ACTIVE then the RETIRING one")
	}
	var dto apigen.AnchorsDto
	send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "", "Accept", "application/json").decode(t, &dto)
	if dto.Anchors[0].ID != testkit.PendingFixtureID || dto.Anchors[0].Status != "ACTIVE" ||
		dto.Anchors[1].Status != "RETIRING" || dto.Anchors[1].RetiresAt == nil || dto.Anchors[1].RetiresAt.Format(time.RFC3339) != "2026-12-28T00:00:00Z" {
		t.Fatalf("after activation: %+v", dto.Anchors)
	}

	// Retired: out of the bundle, its key gone, its certificate kept.
	env.Clock.Set(time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC))
	if err := env.Anchors.Tick(); err != nil {
		t.Fatal(err)
	}
	if got := get(); got != pendingPEM {
		t.Fatal("ACTIVE alone: the retired anchor is still in the bundle")
	}
	dir := filepath.Join(env.Anchors.Directory(), testkit.ActiveFixtureID)
	if _, err := os.Stat(filepath.Join(dir, "key.pem")); !os.IsNotExist(err) {
		t.Fatalf("the retired anchor's key survived: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); err != nil {
		t.Fatalf("the retired anchor's certificate is gone: %v", err)
	}
}

func TestAnchorsIfNoneMatchWithTheVersionIsNotModified(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	etag := send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "").Header.Get("ETag")
	version := strings.Trim(etag, `"`)

	for _, tc := range []struct {
		ifNoneMatch, accept string
		want                int
	}{
		{etag, "", http.StatusNotModified},
		{etag, "application/json", http.StatusNotModified},
		{"W/" + etag, "", http.StatusNotModified},
		{`"stale", ` + etag, "", http.StatusNotModified},
		{version, "", http.StatusNotModified},
		{"*", "", http.StatusNotModified},
		{`"stale"`, "", http.StatusOK},
		{"  ", "", http.StatusOK},
	} {
		a := send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "", "If-None-Match", tc.ifNoneMatch, "Accept", tc.accept)
		if a.Status != tc.want {
			t.Fatalf("If-None-Match %q Accept %q: %d, want %d", tc.ifNoneMatch, tc.accept, a.Status, tc.want)
		}
		if tc.want == http.StatusNotModified && (a.Header.Get("ETag") != etag || len(a.Body) != 0) {
			t.Fatalf("304 must carry the ETag %q and no body: %q %q", etag, a.Header.Get("ETag"), a.Body)
		}
	}

	// A rotation changes the version, and the old ETag no longer matches.
	if _, err := env.Anchors.Rotate(); err != nil {
		t.Fatal(err)
	}
	if a := send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "", "If-None-Match", etag); a.Status != http.StatusOK || a.Header.Get("ETag") == etag {
		t.Fatalf("after a rotation: %d ETag %q", a.Status, a.Header.Get("ETag"))
	}
}

func TestAnchorsNotAcceptable(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	for _, accept := range []string{"image/png", "application/json;q=0, text/plain;q=0", "text/html"} {
		if a := send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "", "Accept", accept); a.Status != http.StatusNotAcceptable || len(a.Body) != 0 {
			t.Fatalf("Accept %q: %d %q, want an empty 406", accept, a.Status, a.Body)
		}
	}
}

func TestRotateMakesAPendingAnchorOnceAndOnlyForAnAdmin(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	admin := subject(t, env, "operator", auth.RoleAdmin)

	if a := send(t, http.MethodPost, env.PlainURL+rotatePath, "", ""); a.Status != http.StatusUnauthorized {
		t.Fatalf("anonymous rotate: %d", a.Status)
	}
	if a := send(t, http.MethodPost, env.PlainURL+rotatePath, "Bearer not-a-jwt", ""); a.Status != http.StatusUnauthorized {
		t.Fatalf("invalid bearer rotate: %d", a.Status)
	}
	if a := send(t, http.MethodPost, env.PlainURL+rotatePath, subject(t, env, "someone", "qits:agent"), ""); a.Status != http.StatusForbidden {
		t.Fatalf("agent rotate: %d", a.Status)
	}

	for name, roles := range map[string][]string{
		"a desk":       {"qits:agent", "qits:desk"},
		"a desk admin": {"qits:agent", "qits:desk", "qits:desk-admin"},
	} {
		if a := send(t, http.MethodPost, env.PlainURL+rotatePath, subject(t, env, "someone", roles...), ""); a.Status != http.StatusForbidden {
			t.Fatalf("%s rotates: %d", name, a.Status)
		}
	}
	if lines := env.AuditBuf.String(); strings.Contains(lines, "ROTATED") {
		t.Fatalf("a refused rotation is audited as one: %s", lines)
	}

	a := send(t, http.MethodPost, env.PlainURL+rotatePath, admin, "")
	if a.Status != http.StatusCreated || !strings.HasPrefix(a.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("admin rotate: %d %s", a.Status, a.Body)
	}
	var created apigen.AnchorDto
	a.decode(t, &created)
	if created.Status != "PENDING" || created.Subject != "CN=qits platform CA dev 2026-11, O=qits" ||
		created.ActivatesAt.Format(time.RFC3339) != "2026-12-25T12:00:00Z" || created.RetiresAt != nil || created.ID == "" {
		t.Fatalf("created anchor: %+v", created)
	}
	noKey(t, "rotate", a)
	if got, want := onlyAudit(t, env), "certificates decision=ROTATED kind=anchor principal=subject:operator anchor="+created.ID; got != want {
		t.Fatalf("audit %q, want %q", got, want)
	}

	again := send(t, http.MethodPost, env.PlainURL+rotatePath, admin, "")
	var conflict apigen.ErrorBody
	again.decode(t, &conflict)
	if again.Status != http.StatusConflict || conflict.Error != "an anchor is already PENDING" || conflict.AnchorID != created.ID {
		t.Fatalf("second rotate: %d %+v", again.Status, conflict)
	}

	published := certs(t, string(send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "").Body))
	if len(published) != 2 || !bytes.Equal(published[0].Raw, certs(t, fixtureAnchorPEM(t, testkit.ActiveFixtureID))[0].Raw) {
		t.Fatalf("published %d anchors, the ACTIVE one first expected", len(published))
	}
}

// An admin agent rotates as an admin does, and the audit names the agent (qits-5558). A service
// is let in as at every other door.
func TestAnAdminAgentAndAServiceRotate(t *testing.T) {
	for principal, claims := range map[string]map[string]any{
		"agent:7f3a":          {"sub": "tok-agent-x", "agent": "7f3a", "project": "qits", "groups": []string{"qits:agent", "qits:admin-agent"}},
		"application:qits-ci": {"sub": "dev-qits-ci", "project": "*", "groups": []string{auth.RoleSystem, "clients/dev-qits-ci"}},
	} {
		t.Run(principal, func(t *testing.T) {
			env := testkit.Start(t, testkit.Options{})
			env.StageAnchors(t, testkit.ActiveFixtureID)
			who := bearer(t, env, claims["groups"].([]string), claims)

			a := send(t, http.MethodPost, env.PlainURL+rotatePath, who, "")
			var created apigen.AnchorDto
			a.decode(t, &created)
			if a.Status != http.StatusCreated || created.Status != "PENDING" {
				t.Fatalf("rotate: %d %s", a.Status, a.Body)
			}
			if got, want := onlyAudit(t, env), "certificates decision=ROTATED kind=anchor principal="+principal+" anchor="+created.ID; got != want {
				t.Fatalf("audit %q, want %q", got, want)
			}
			if again := send(t, http.MethodPost, env.PlainURL+rotatePath, who, ""); again.Status != http.StatusConflict {
				t.Fatalf("second rotate: %d", again.Status)
			}
		})
	}
}

// The anchor store refuses the write: 500 with a generic error, never a key.
func TestRotateOnABrokenVolumeIs500(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	dir := env.Anchors.Directory()
	aside := dir + "-aside"
	if err := os.Rename(dir, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("a file where the anchors directory belongs"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir); _ = os.Rename(aside, dir) })

	a := send(t, http.MethodPost, env.PlainURL+rotatePath, subject(t, env, "operator", auth.RoleAdmin), "")
	var body apigen.ErrorBody
	a.decode(t, &body)
	if a.Status != http.StatusInternalServerError || body.Error != "the anchor store failed" {
		t.Fatalf("rotate on a broken volume: %d %s", a.Status, a.Body)
	}
	noKey(t, "rotate on a broken volume", a)
}

func TestNoAnchorIsServiceUnavailable(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t)

	a := send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "")
	if a.Status != http.StatusServiceUnavailable || string(a.Body) != "no anchor is loaded\n" ||
		!strings.HasPrefix(a.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("no anchor, PEM: %d %q %q", a.Status, a.Header.Get("Content-Type"), a.Body)
	}
	j := send(t, http.MethodGet, env.PlainURL+anchorsPath, "", "", "Accept", "application/json")
	var body apigen.ErrorBody
	j.decode(t, &body)
	if j.Status != http.StatusServiceUnavailable || body.Error != "no anchor is loaded" {
		t.Fatalf("no anchor, JSON: %d %s", j.Status, j.Body)
	}
}
