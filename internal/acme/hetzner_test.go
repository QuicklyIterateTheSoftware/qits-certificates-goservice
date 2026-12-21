package acme

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type hetznerRequest struct {
	Method, Path, Body, Auth string
}

// hetznerStub records every request and answers GETs with getBody and every
// other method with status/otherBody.
type hetznerStub struct {
	mu       sync.Mutex
	requests []hetznerRequest
	srv      *httptest.Server
}

func newHetznerStub(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) *hetznerStub {
	t.Helper()
	s := &hetznerStub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, hetznerRequest{r.Method, r.URL.RequestURI(), string(body), r.Header.Get("Authorization")})
		s.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *hetznerStub) seen() []hetznerRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]hetznerRequest(nil), s.requests...)
}

// answering returns a handler that serves listBody on GET and status on writes.
func answering(listBody string, writeStatus int, writeBody string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, listBody)
			return
		}
		w.WriteHeader(writeStatus)
		_, _ = io.WriteString(w, writeBody)
	}
}

const emptyRRSets = `{"rrsets":[]}`

func TestHetznerPresentCreatesAMissingTxtRRSetWithAQuotedValue(t *testing.T) {
	stub := newHetznerStub(t, answering(emptyRRSets, http.StatusCreated, `{"action":{}}`))
	h := NewHetznerDNS(stub.srv.URL+"/v1", "wohlben.eu", "", funcToken("not-a-real-token"), nil)

	if err := h.Present(context.Background(), "_acme-challenge.dev.wohlben.eu.", "digest"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	reqs := stub.seen()
	if len(reqs) != 2 {
		t.Fatalf("requests = %d, want 2: %+v", len(reqs), reqs)
	}
	if reqs[0].Method != http.MethodGet || !strings.Contains(reqs[0].Path, "name=_acme-challenge.dev") || !strings.Contains(reqs[0].Path, "type=TXT") {
		t.Fatalf("lookup = %+v", reqs[0])
	}
	if reqs[1].Method != http.MethodPost || reqs[1].Path != "/v1/zones/wohlben.eu/rrsets" {
		t.Fatalf("create = %+v", reqs[1])
	}
	for _, want := range []string{`"name":"_acme-challenge.dev"`, `\"digest\"`, `"labels":{"qits-owner":"qits-certificates"}`, `"ttl":300`, `"type":"TXT"`} {
		if !strings.Contains(reqs[1].Body, want) {
			t.Errorf("create body %s lacks %s", reqs[1].Body, want)
		}
	}
}

func TestHetznerThroughTheGatewayCarriesTheBearerUnderTheRoute(t *testing.T) {
	stub := newHetznerStub(t, answering(emptyRRSets, http.StatusOK, `{"action":{}}`))
	h := NewHetznerDNS(stub.srv.URL+"/hetzner/v1/", "wohlben.eu", "", funcToken(" qits-jwt "), stub.srv.Client())

	if err := h.Present(context.Background(), "_acme-challenge.dev.wohlben.eu.", "digest"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	reqs := stub.seen()
	if !strings.HasPrefix(reqs[0].Path, "/hetzner/v1/zones/wohlben.eu/rrsets?") || reqs[1].Path != "/hetzner/v1/zones/wohlben.eu/rrsets" {
		t.Fatalf("paths = %q, %q", reqs[0].Path, reqs[1].Path)
	}
	for _, r := range reqs {
		if r.Auth != "Bearer qits-jwt" {
			t.Errorf("Authorization = %q", r.Auth)
		}
	}
}

func TestHetznerAGatewayRefusalCarriesItsStatusAndBody(t *testing.T) {
	stub := newHetznerStub(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"no grant"}`)
	})
	h := NewHetznerDNS(stub.srv.URL+"/hetzner/v1/", "wohlben.eu", "", funcToken("qits-jwt"), nil)

	err := h.Present(context.Background(), "_acme-challenge.dev.wohlben.eu.", "digest")
	if err == nil || !strings.Contains(err.Error(), `HTTP 403: {"error":"no grant"}`) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "qits-jwt") {
		t.Fatalf("error leaks the bearer: %v", err)
	}
}

func TestHetznerPresentAppendsToAnExistingRRSetAndIsIdempotent(t *testing.T) {
	existing := `{"rrsets":[{"name":"_acme-challenge","type":"TXT","records":[{"value":"\"other\""}]}]}`
	stub := newHetznerStub(t, answering(existing, http.StatusOK, `{}`))
	h := NewHetznerDNS(stub.srv.URL, "Wohlben.EU.", "", funcToken("t"), nil)
	ctx := context.Background()

	if err := h.Present(ctx, "_acme-challenge.wohlben.eu", "digest"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	reqs := stub.seen()
	if len(reqs) != 2 || reqs[1].Path != "/zones/wohlben.eu/rrsets/_acme-challenge/TXT/actions/add_records" {
		t.Fatalf("requests = %+v", reqs)
	}
	if !strings.Contains(reqs[1].Body, `\"digest\"`) || !strings.Contains(reqs[1].Body, "QITS ACME validation") {
		t.Fatalf("add body = %s", reqs[1].Body)
	}

	// The value already there: a read and no write.
	if err := h.Present(ctx, "_acme-challenge.wohlben.eu", "other"); err != nil {
		t.Fatalf("Present existing: %v", err)
	}
	if got := len(stub.seen()); got != 3 {
		t.Fatalf("requests = %d, want 3 (one more read only)", got)
	}
}

func TestHetznerApexAndOutOfZoneNames(t *testing.T) {
	stub := newHetznerStub(t, answering(emptyRRSets, http.StatusCreated, `{}`))
	h := NewHetznerDNS(stub.srv.URL, "wohlben.eu", "", funcToken("t"), nil)

	if err := h.Present(context.Background(), "WOHLBEN.eu.", `with "quote" and \slash`); err != nil {
		t.Fatalf("Present apex: %v", err)
	}
	reqs := stub.seen()
	if !strings.Contains(reqs[0].Path, "name=%40") || !strings.Contains(reqs[1].Body, `"name":"@"`) {
		t.Fatalf("apex not addressed as @: %+v", reqs)
	}
	if !strings.Contains(reqs[1].Body, `"\"with \\\"quote\\\" and \\\\slash\""`) {
		t.Fatalf("value not TXT-escaped: %s", reqs[1].Body)
	}

	for _, fqdn := range []string{"_acme-challenge.example.org", "evilwohlben.eu"} {
		if err := h.Present(context.Background(), fqdn, "d"); err == nil || !strings.Contains(err.Error(), "outside zone") {
			t.Errorf("Present(%s) err = %v", fqdn, err)
		}
		if err := h.Cleanup(context.Background(), fqdn, "d"); err == nil || !strings.Contains(err.Error(), "outside zone") {
			t.Errorf("Cleanup(%s) err = %v", fqdn, err)
		}
	}
	if got := len(stub.seen()); got != 2 {
		t.Fatalf("out-of-zone names reached the API: %d requests", got)
	}
}

func TestHetznerCleanup(t *testing.T) {
	one := `{"rrsets":[{"name":"_acme-challenge","type":"TXT","records":[{"value":"\"digest\""}]}]}`
	two := `{"rrsets":[{"name":"_acme-challenge","type":"TXT","records":[{"value":"\"other\""},{"value":"\"digest\""}]}]}`
	cases := []struct {
		label      string
		list       string
		status     int
		wantWrites []string // "METHOD path"
		wantErr    string
	}{
		{"absent rrset reads once and writes nothing", emptyRRSets, 200, nil, ""},
		{"value not there reads once and writes nothing", `{"rrsets":[{"name":"_acme-challenge","records":[{"value":"\"other\""}]}]}`, 200, nil, ""},
		{"last value deletes the rrset", one, 204, []string{"DELETE /zones/wohlben.eu/rrsets/_acme-challenge/TXT"}, ""},
		{"a delete that finds nothing is done", one, 404, []string{"DELETE /zones/wohlben.eu/rrsets/_acme-challenge/TXT"}, ""},
		{"a refused delete is an error", one, 409, []string{"DELETE /zones/wohlben.eu/rrsets/_acme-challenge/TXT"}, "DELETE zones/wohlben.eu/rrsets/_acme-challenge/TXT answered HTTP 409"},
		{"one of several is removed", two, 200, []string{"POST /zones/wohlben.eu/rrsets/_acme-challenge/TXT/actions/remove_records"}, ""},
		{"a refused remove is an error", two, 422, []string{"POST /zones/wohlben.eu/rrsets/_acme-challenge/TXT/actions/remove_records"}, "HTTP 422"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			stub := newHetznerStub(t, answering(tc.list, tc.status, "refused"))
			h := NewHetznerDNS(stub.srv.URL, "wohlben.eu", "", funcToken("t"), nil)
			err := h.Cleanup(context.Background(), "_acme-challenge.wohlben.eu.", "digest")
			if tc.wantErr == "" && err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			reqs := stub.seen()
			if reqs[0].Method != http.MethodGet {
				t.Fatalf("first request %+v is not the lookup", reqs[0])
			}
			var writes []string
			for _, r := range reqs[1:] {
				writes = append(writes, r.Method+" "+r.Path)
			}
			if strings.Join(writes, ",") != strings.Join(tc.wantWrites, ",") {
				t.Fatalf("writes = %v, want %v", writes, tc.wantWrites)
			}
			if len(writes) > 0 && writes[0][:4] == "POST" && reqs[1].Body != `{"records":[{"value":"\"digest\""}]}` {
				t.Fatalf("remove body = %s", reqs[1].Body)
			}
		})
	}
}

func TestHetznerLookupFailures(t *testing.T) {
	long := strings.Repeat("x", 600)
	cases := []struct {
		label   string
		handler func(http.ResponseWriter, *http.Request)
		want    string
	}{
		{"malformed list", answering(`{"rrsets":`, 200, ""), "decode GET"},
		{"server error with a long body is truncated", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, long)
		}, "HTTP 502: " + strings.Repeat("x", 512) + "..."},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			stub := newHetznerStub(t, tc.handler)
			h := NewHetznerDNS(stub.srv.URL, "wohlben.eu", "", funcToken("t"), nil)
			for name, call := range map[string]func(context.Context, string, string) error{"Present": h.Present, "Cleanup": h.Cleanup} {
				err := call(context.Background(), "_acme-challenge.wohlben.eu", "d")
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s err = %v, want %q", name, err, tc.want)
				}
				if err != nil && strings.Contains(err.Error(), long) {
					t.Errorf("%s err not truncated", name)
				}
			}
		})
	}
}

func TestHetznerTransportFailures(t *testing.T) {
	stub := newHetznerStub(t, answering(emptyRRSets, 200, ""))
	url := stub.srv.URL
	stub.srv.Close()

	h := NewHetznerDNS(url, "wohlben.eu", "", funcToken("t"), nil)
	if err := h.Present(context.Background(), "_acme-challenge.wohlben.eu", "d"); err == nil || !strings.Contains(err.Error(), "hetzner dns: GET zones/wohlben.eu/rrsets") {
		t.Fatalf("closed server err = %v", err)
	}

	bad := NewHetznerDNS("http://bad\x7fhost/", "wohlben.eu", "", funcToken("t"), nil)
	if err := bad.Present(context.Background(), "_acme-challenge.wohlben.eu", "d"); err == nil {
		t.Fatal("an unparseable base URL was accepted")
	}

	// A body cut short after the headers went out surfaces as a read error.
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, `{"rrsets"`)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer cut.Close()
	h = NewHetznerDNS(cut.URL, "wohlben.eu", "", funcToken("t"), nil)
	if err := h.Present(context.Background(), "_acme-challenge.wohlben.eu", "d"); err == nil {
		t.Fatal("a truncated body was accepted")
	}
}

type errToken struct{ err error }

func (e errToken) Token(context.Context) (string, error) { return "", e.err }

func TestHetznerBearerSources(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("  file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyFile, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		label     string
		tokenFile string
		tokens    TokenProvider
		wantAuth  string
		wantErr   string
	}{
		{"the token file wins over the provider", tokenFile, funcToken("provider"), "Bearer file-token", ""},
		{"provider when no file", "", funcToken("provider"), "Bearer provider", ""},
		{"empty token file", emptyFile, funcToken("provider"), "", "is empty"},
		{"missing token file", filepath.Join(dir, "missing"), nil, "", "read token file"},
		{"no source at all", "", nil, "", "no token source"},
		{"provider failure", "", errToken{errors.New("idp down")}, "", "idp down"},
		{"a blank bearer is still a refusal", "", funcToken("  "), "", "no bearer"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			stub := newHetznerStub(t, answering(emptyRRSets, 200, ""))
			h := NewHetznerDNS(stub.srv.URL, "wohlben.eu", tc.tokenFile, tc.tokens, nil)
			err := h.Cleanup(context.Background(), "_acme-challenge.wohlben.eu.", "digest")
			reqs := stub.seen()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if len(reqs) != 0 {
					t.Fatalf("a request went out without a bearer: %+v", reqs)
				}
				return
			}
			if err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			if len(reqs) != 1 || reqs[0].Auth != tc.wantAuth {
				t.Fatalf("requests = %+v, want one with %q", reqs, tc.wantAuth)
			}
		})
	}
}

func TestHetznerCleanupDeleteTransportFailure(t *testing.T) {
	one := `{"rrsets":[{"name":"_acme-challenge","type":"TXT","records":[{"value":"\"digest\""}]}]}`
	stub := newHetznerStub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, one)
			return
		}
		panic(http.ErrAbortHandler) // the connection drops before any answer
	})
	h := NewHetznerDNS(stub.srv.URL, "wohlben.eu", "", funcToken("t"), nil)
	err := h.Cleanup(context.Background(), "_acme-challenge.wohlben.eu", "digest")
	if err == nil || !strings.Contains(err.Error(), "hetzner dns: DELETE zones/wohlben.eu/rrsets/_acme-challenge/TXT") {
		t.Fatalf("err = %v", err)
	}
}
