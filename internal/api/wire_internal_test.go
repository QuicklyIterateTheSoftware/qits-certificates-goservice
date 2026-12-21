package api

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/docs"
	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

// openAPIProperties reads components.schemas.<name>.properties from docs/openapi.yml.
func openAPIProperties(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	var schema string
	inSchemas, inProps := false, false
	sc := bufio.NewScanner(bytes.NewReader(docs.OpenAPI))
	for sc.Scan() {
		line := sc.Text()
		indent := len(line) - len(strings.TrimLeft(line, " "))
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			continue
		case indent == 2:
			inSchemas = trimmed == "schemas:"
			schema, inProps = "", false
		case !inSchemas:
		case indent <= 0:
			inSchemas = false
		case indent == 4 && strings.HasSuffix(trimmed, ":"):
			schema, inProps = strings.TrimSuffix(trimmed, ":"), false
		case indent == 6:
			inProps = trimmed == "properties:"
		case indent == 8 && inProps && strings.HasSuffix(trimmed, ":"):
			out[schema] = append(out[schema], strings.TrimSuffix(trimmed, ":"))
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func jsonNames(typ reflect.Type) []string {
	var names []string
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
}

// Every wire type serialises with exactly the property names its OpenAPI schema
// declares: a renamed tag or a forgotten field breaks every consumer silently.
// (The Go counterpart of the Java ApiWireReflectionTest, which guarded the
// wire types' registration for the native binary.)
func TestEveryWireTypeMatchesItsOpenAPISchema(t *testing.T) {
	props := openAPIProperties(t)
	wire := []any{
		AnchorDto{}, AnchorsDto{}, ErrorBody{}, NameRefused{}, LeafRequest{}, LeafDto{},
		WorkloadCertificateRequest{}, WorkloadCertificateDto{}, PublicCertificateDto{},
		HolderDto{}, PublicCertificateStatusDto{}, OwnSetStatusDto{}, OwnCertificateRequest{},
	}
	if len(wire) < 8 {
		t.Fatalf("the sweep found only %d wire types", len(wire))
	}
	for _, v := range wire {
		typ := reflect.TypeOf(v)
		want, ok := props[typ.Name()]
		if !ok {
			t.Fatalf("%s is on the wire and has no schema in docs/openapi.yml", typ.Name())
		}
		got := jsonNames(typ)
		slices.Sort(got)
		want = slices.Clone(want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("%s serialises %v, the schema declares %v", typ.Name(), got, want)
		}
	}
}

func TestNegotiateAnchorsMediaType(t *testing.T) {
	for _, tc := range []struct {
		accept, want string
		ok           bool
	}{
		{"", "text/plain", true},
		{"   ", "text/plain", true},
		{"application/json", "application/json", true},
		{"APPLICATION/JSON; charset=utf-8", "application/json", true},
		{"application/x-pem-file", "application/x-pem-file", true},
		{"application/*", "application/x-pem-file", true},
		{"text/*", "text/plain", true},
		{"*/*", "text/plain", true},
		{"text/plain;q=0.5, application/json", "application/json", true},
		{"application/json;q=0.4, text/plain;q=0.9", "text/plain", true},
		{"application/json;q=0.5, text/plain;q=0.5", "application/json", true},
		{"application/json;q=0, text/plain", "text/plain", true},
		{"application/json;q=nonsense", "application/json", true},
		{"application/json;level=1", "application/json", true},
		{"image/png,, ,text/plain", "text/plain", true},
		{"image/png", "", false},
		{"application/json;q=0", "", false},
	} {
		got, ok := negotiateAnchorsMediaType(tc.accept)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Accept %q = %q %v, want %q %v", tc.accept, got, ok, tc.want, tc.ok)
		}
	}
}

func TestETagMatches(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   bool
	}{
		{"", false},
		{`"v1"`, true},
		{`W/"v1"`, true},
		{`v1`, true},
		{`"x", "v1"`, true},
		{`*`, true},
		{`"v2"`, false},
		{`"v1x"`, false},
	} {
		if got := etagMatches(tc.header, "v1"); got != tc.want {
			t.Errorf("etagMatches(%q) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

func TestParseIfNoneMatchSerials(t *testing.T) {
	known := map[string]bool{"a": true}
	exists := func(s string) bool { return known[s] }
	for _, tc := range []struct {
		header  string
		matched bool
		named   []string
	}{
		{"", false, nil},
		{`"ff"`, true, []string{"ff"}},
		{`"00FF"`, true, []string{"ff"}},
		{`W/"ff"`, true, []string{"ff"}},
		{`"ff", "0a"`, true, []string{"ff", "a"}},
		{`"0a"`, false, []string{"a"}},
		{`"0b"`, false, nil},
		{`"ff", "FF", , "not-hex"`, true, []string{"ff"}},
	} {
		matched, named := parseIfNoneMatchSerials(tc.header, "ff", exists)
		if matched != tc.matched || !slices.Equal(named, tc.named) {
			t.Errorf("If-None-Match %q = %v %v, want %v %v", tc.header, matched, named, tc.matched, tc.named)
		}
	}
}

func jwtWithPayload(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func TestExtractTokenClaims(t *testing.T) {
	if extractTokenClaims(nil) != nil {
		t.Fatal("nil claims must give nil")
	}
	base := func(raw string, act json.RawMessage) *auth.Claims {
		c := &auth.Claims{Groups: []string{"g"}, CredentialType: "cli", Act: act, Raw: raw}
		c.Subject = "s"
		return c
	}
	for _, tc := range []struct {
		label string
		in    *auth.Claims
		want  ca.TokenClaims
	}{
		{"agent and project from the payload", base(jwtWithPayload(`{"agent":"a1","project":"p1"}`), nil),
			ca.TokenClaims{Subject: "s", Groups: []string{"g"}, CredentialType: "cli", Agent: "a1", Project: "p1"}},
		{"an act claim", base("", json.RawMessage(`{"sub":"x"}`)),
			ca.TokenClaims{Subject: "s", Groups: []string{"g"}, CredentialType: "cli", HasAct: true}},
		{"a null act claim", base("", json.RawMessage(`null`)),
			ca.TokenClaims{Subject: "s", Groups: []string{"g"}, CredentialType: "cli"}},
		{"not three segments", base("a.b", nil),
			ca.TokenClaims{Subject: "s", Groups: []string{"g"}, CredentialType: "cli"}},
		{"a payload that is not base64url", base("a.!!!.c", nil),
			ca.TokenClaims{Subject: "s", Groups: []string{"g"}, CredentialType: "cli"}},
		{"a payload that is not JSON", base(jwtWithPayload(`nope`), nil),
			ca.TokenClaims{Subject: "s", Groups: []string{"g"}, CredentialType: "cli"}},
	} {
		got := extractTokenClaims(tc.in)
		if !reflect.DeepEqual(*got, tc.want) {
			t.Errorf("%s: %+v, want %+v", tc.label, *got, tc.want)
		}
	}
}

// Nil name lists serialise as [] (never null), and an absent pair leaves the
// status's per-pair fields null.
func TestWireConversionsNeverSerialiseNullLists(t *testing.T) {
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	pair := &acme.LoadedPair{Serial: "ff", NotBefore: at, NotAfter: at.Add(time.Hour), Issuer: "CN=x"}

	dto := toPublicCertificateDto(pair, "wildcard")
	if dto.Names == nil || len(dto.Names) != 0 || dto.NotAfter != "2026-11-25T13:00:00Z" {
		t.Fatalf("public dto %+v", dto)
	}
	st := toPublicCertificateStatusDto(pair, nil, nil)
	if st.Names == nil || st.OwnSets == nil || st.Holders == nil || *st.Serial != "ff" || st.Mode != "writer" {
		t.Fatalf("status dto %+v", st)
	}
	// A set without registered names and without a pair.
	set := publiccert.NewPublicCertificates(t.TempDir(), acme.ModeOff, nil, nil, nil, nil, nil, nil, nil).Wildcard()
	own := toOwnSetStatusDto(set, nil)
	if own.Names == nil || own.Holders == nil || own.Serial != nil || own.Temporary != nil || own.Application != "wildcard" {
		t.Fatalf("own set dto %+v", own)
	}
	b, _ := json.Marshal(toPublicCertificateStatusDto(nil, nil, nil))
	if !strings.Contains(string(b), `"serial":null`) || !strings.Contains(string(b), `"ownSets":[]`) || !strings.Contains(string(b), `"holders":[]`) {
		t.Fatalf("empty status %s", b)
	}
}
