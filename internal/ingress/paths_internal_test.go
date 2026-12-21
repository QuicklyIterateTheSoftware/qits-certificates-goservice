package ingress

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAmbiguousPaths(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"/certificates/api/anchors", false},
		{"/certificates/q/swagger-ui/index.html", false},
		{"/certificates/api/a.b/..c", false},
		{"/certificates/api/anchors%2Frotate", true},
		{"/certificates/api/anchors%2frotate", true},
		{"/certificates/api/anchors%5Crotate", true},
		{"/certificates/api/anchors%5crotate", true},
		{`/certificates/api\anchors`, true},
		{"/certificates/./api/anchors", true},
		{"/certificates/../certificates/api/anchors", true},
		{"/certificates/%2e%2e/api", true},
		{"/certificates/%2E/api", true},
		{"/certificates/.%2E/api", true},
		{"/certificates/api/..", true},
	} {
		if got := Ambiguous(tc.raw); got != tc.want {
			t.Errorf("Ambiguous(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestCanonicalPaths(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"/certificates/q/openapi", true},
		{"/certificates/q/swagger-ui/a%20b", true},     // an escaped space is the canonical form
		{"/certificates/q/swagger-ui/a%3Fb", true},     // so is an escaped '?'
		{"certificates/q/openapi", false},              // not rooted
		{"//certificates/q/openapi", false},            // empty segment
		{"/certificates/q//openapi", false},            // empty segment
		{`/certificates\q/openapi`, false},             // backslash
		{"/certificates/q/%6Fpenapi", false},           // an escaped unreserved letter
		{"/certificates/q/open%2Dapi", false},          // an escaped '-'
		{"/certificates/q/open%7Eapi", false},          // an escaped '~'
		{"/certificates/q/a%2Fb", false},               // an escaped slash
		{"/certificates/q/a%5cb", false},               // an escaped backslash, lower-case hex
		{"/certificates/q/a%zzb", false},               // not hex
		{"/certificates/q/a%4", false},                 // truncated escape
		{"/certificates/q/a%", false},                  // truncated escape
		{"/certificates/q/./openapi", false},           // dot segment
		{"/certificates/q/../q/openapi", false},        // dot-dot segment
		{"/certificates/q/swagger-ui/%E2%9C%93", true}, // escaped non-ASCII bytes
	} {
		if got := canonical(tc.raw); got != tc.want {
			t.Errorf("canonical(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestMatchesExactAndWildcardEntries(t *testing.T) {
	entries := []string{"/certificates/q/openapi", "/certificates/q/swagger-ui/*"}
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"/certificates/q/openapi", true},
		{"/certificates/q/openapi/", false},     // exact entry: no trailing segment
		{"/certificates/q/openapi.json", false}, // exact entry: no suffix
		{"/certificates/q/swagger-ui", true},    // the wildcard's base itself
		{"/certificates/q/swagger-ui/index.html", true},
		{"/certificates/q/swagger-uix", false},             // prefix on a segment boundary only
		{"/certificates/q/swagger-ui/%69ndex.html", false}, // not canonical
	} {
		r := httptest.NewRequest(http.MethodGet, tc.target, nil)
		if got := matches(r, entries); got != tc.want {
			t.Errorf("matches(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

func TestUnhex(t *testing.T) {
	for c, want := range map[byte]int{'0': 0, '9': 9, 'a': 10, 'f': 15, 'A': 10, 'F': 15, 'g': -1, 'G': -1, '/': -1} {
		if got := unhex(c); got != want {
			t.Errorf("unhex(%q) = %d, want %d", c, got, want)
		}
	}
}

func TestIsBrowser(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		header map[string]string
		want   bool
	}{
		{"fetch metadata", http.MethodPost, map[string]string{"Sec-Fetch-Mode": "cors"}, true},
		{"html navigation", http.MethodGet, map[string]string{"Accept": "Text/HTML,application/xhtml+xml"}, true},
		{"html POST is not a navigation", http.MethodPost, map[string]string{"Accept": "text/html"}, false},
		{"api client", http.MethodGet, map[string]string{"Accept": "application/json"}, false},
		{"bare", http.MethodGet, nil, false},
	} {
		r := httptest.NewRequest(tc.method, "/certificates/api/anchors", nil)
		for k, v := range tc.header {
			r.Header.Set(k, v)
		}
		if got := isBrowser(r); got != tc.want {
			t.Errorf("%s: isBrowser = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCarriesCredential(t *testing.T) {
	for v, want := range map[string]bool{
		"Bearer x":   true,
		"bearer x":   true,
		"BASIC eA==": true,
		"Bearer":     false, // no value
		"Token x":    false,
		"":           false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", v)
		if got := carriesCredential(r); got != want {
			t.Errorf("carriesCredential(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestProbeReplaysWithoutTheChallenge(t *testing.T) {
	p := &probe{header: http.Header{}}
	p.Header().Set("Location", "https://idp.qits.example.test/idp/login")
	p.Header().Add("WWW-Authenticate", `Bearer realm="qits"`)
	p.WriteHeader(http.StatusUnauthorized)
	p.WriteHeader(http.StatusOK) // the first status wins, as on a real writer
	if _, err := p.Write([]byte("refused")); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	p.replay(rec)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Values("WWW-Authenticate"); len(got) != 0 {
		t.Fatalf("WWW-Authenticate replayed: %q", got)
	}
	if rec.Header().Get("Location") == "" || rec.Body.String() != "refused" {
		t.Fatalf("headers or body lost: %v %q", rec.Header(), rec.Body.String())
	}
}

func TestProbeWriteWithoutHeaderIs200(t *testing.T) {
	p := &probe{header: http.Header{}}
	if _, err := p.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	p.WriteHeader(http.StatusTeapot) // too late
	if p.status != http.StatusOK || p.body.String() != "a" {
		t.Fatalf("status=%d body=%q", p.status, p.body.String())
	}
}

func TestWithoutCookieLeavesTheOriginalAlone(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Cookie", "qits-session=abc")
	c := withoutCookie(r)
	if c.Header.Get("Cookie") != "" {
		t.Fatal("cookie kept on the clone")
	}
	if r.Header.Get("Cookie") != "qits-session=abc" {
		t.Fatal("cookie dropped from the original")
	}
}
