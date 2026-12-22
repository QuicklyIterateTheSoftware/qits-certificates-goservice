package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestComputeCappedOrderingAndPrefixDrop(t *testing.T) {
	projects := []ProjectEntry{
		{Slug: "beta", SupportsEnvironments: true},
		{Slug: "alpha", SupportsEnvironments: false},
	}
	res, err := ComputeCapped("wohlben.eu", projects, []string{"dev"}, []string{"status.wohlben.eu"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"wohlben.eu",
		"*.wohlben.eu",
		"*.alpha.wohlben.eu",
		"*.beta.wohlben.eu",
		"*.qits.wohlben.eu",
		"*.dev.beta.wohlben.eu",
		"status.wohlben.eu",
	}
	if !reflect.DeepEqual(res.Names, want) {
		t.Fatalf("Names = %v, want %v", res.Names, want)
	}
	if len(res.Dropped) != 0 {
		t.Fatalf("unexpected dropped: %v", res.Dropped)
	}

	// Prefix drop test: 49 two-tier projects (98 names) + apex + wildcard + qits = 101 -> drops from first that doesn't fit.
	var many []ProjectEntry
	for i := 0; i < 50; i++ {
		many = append(many, ProjectEntry{Slug: fmt.Sprintf("p%02d", i), SupportsEnvironments: true})
	}
	// Last project is 1-tier, MUST still be dropped because prefix drop stops at first overflow.
	many = append(many, ProjectEntry{Slug: "small-tail", SupportsEnvironments: false})
	capped, err := ComputeCapped("wohlben.eu", many, []string{"dev"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(capped.Names) > MaxSANs {
		t.Fatalf("len(Names) = %d > %d", len(capped.Names), MaxSANs)
	}
	if len(capped.Dropped) == 0 || capped.Dropped[len(capped.Dropped)-1].Slug != "small-tail" {
		t.Fatalf("expected small-tail to be dropped by prefix rule, dropped=%v", capped.Dropped)
	}
}

func TestCoversHost(t *testing.T) {
	names := []string{"wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu"}
	if !CoversHost(names, "wohlben.eu") {
		t.Error("should cover apex")
	}
	if !CoversHost(names, "certificates.qits.wohlben.eu") {
		t.Error("should cover single-label wildcard")
	}
	if CoversHost(names, "a.b.qits.wohlben.eu") {
		t.Error("wildcard must not match multi-label prefix")
	}
}

func TestPemCertificateStoreRoundTripAndSEC1Compat(t *testing.T) {
	dir := t.TempDir()
	store := NewPemCertificateStore(dir)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x123456),
		Subject:      pkix.Name{CommonName: "example.test"},
		Issuer:       pkix.Name{CommonName: "R11", Organization: []string{"Let's Encrypt"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		DNSNames:     []string{"example.test", "*.example.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	installed, err := store.Install(key, certPEM, now)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if installed.Serial != "123456" || !strings.HasPrefix(installed.KeyPEM, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("unexpected installed pair: serial=%s", installed.Serial)
	}

	loaded, err := store.Load()
	if err != nil || loaded == nil || loaded.Serial != "123456" {
		t.Fatalf("Load: loaded=%+v err=%v", loaded, err)
	}

	// Verify SEC1 EC PRIVATE KEY (Java acme4j format) parses cleanly and normalizes to PKCS#8.
	sec1DER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	parsed, err := ParseLoadedPair([]byte(certPEM), sec1PEM)
	if err != nil {
		t.Fatalf("ParseLoadedPair SEC1: %v", err)
	}
	if !strings.HasPrefix(parsed.KeyPEM, "-----BEGIN PRIVATE KEY-----") {
		t.Fatal("expected SEC1 key normalized to PKCS#8")
	}
}

func TestHetznerDNSPresentAndCleanup(t *testing.T) {
	records := map[string][]string{}
	var lastLabels map[string]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/rrsets"):
			name := r.URL.Query().Get("name")
			vals := records[name]
			var out hetznerListResponse
			if len(vals) > 0 {
				var recs []hetznerRecord
				for _, v := range vals {
					recs = append(recs, hetznerRecord{Value: v})
				}
				out.RRSets = []hetznerRRSet{{Name: name, Type: "TXT", Records: recs}}
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rrsets"):
			var body struct {
				Name    string            `json:"name"`
				Labels  map[string]string `json:"labels"`
				Records []hetznerRecord   `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastLabels = body.Labels
			for _, rec := range body.Records {
				records[body.Name] = append(records[body.Name], rec.Value)
			}
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/add_records"):
			var body struct {
				Records []hetznerRecord `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			parts := strings.Split(r.URL.Path, "/")
			name := parts[len(parts)-4]
			for _, rec := range body.Records {
				records[name] = append(records[name], rec.Value)
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/remove_records"):
			var body struct {
				Records []hetznerRecord `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			parts := strings.Split(r.URL.Path, "/")
			name := parts[len(parts)-4]
			var kept []string
			for _, v := range records[name] {
				if v != body.Records[0].Value {
					kept = append(kept, v)
				}
			}
			records[name] = kept
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete:
			parts := strings.Split(r.URL.Path, "/")
			name := parts[len(parts)-2]
			delete(records, name)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	staticTok := funcToken("test-token")
	h := NewHetznerDNS(srv.URL, "wohlben.eu", "", staticTok, srv.Client())
	ctx := context.Background()

	if err := h.Present(ctx, "_acme-challenge.wohlben.eu", "digest-1"); err != nil {
		t.Fatalf("Present 1: %v", err)
	}
	if lastLabels["qits-owner"] != "qits-certificates" {
		t.Fatalf("expected qits-owner=qits-certificates label, got %v", lastLabels)
	}
	if err := h.Present(ctx, "_acme-challenge.wohlben.eu", "digest-2"); err != nil {
		t.Fatalf("Present 2: %v", err)
	}
	if len(records["_acme-challenge"]) != 2 {
		t.Fatalf("expected 2 records, got %v", records["_acme-challenge"])
	}
	if err := h.Cleanup(ctx, "_acme-challenge.wohlben.eu", "digest-2"); err != nil {
		t.Fatalf("Cleanup 2: %v", err)
	}
	if len(records["_acme-challenge"]) != 1 {
		t.Fatalf("expected 1 record remaining, got %v", records["_acme-challenge"])
	}
	if err := h.Cleanup(ctx, "_acme-challenge.wohlben.eu", "digest-1"); err != nil {
		t.Fatalf("Cleanup 1: %v", err)
	}
	if len(records["_acme-challenge"]) != 0 {
		t.Fatalf("expected RRset deleted, got %v", records["_acme-challenge"])
	}
}

type funcToken string

func (f funcToken) Token(context.Context) (string, error) { return string(f), nil }

func TestAuthoritativeDNSPropagationUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if err := q.Unpack(buf[:n]); err != nil || len(q.Questions) == 0 {
				continue
			}
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:            q.Header.ID,
					Response:      true,
					Authoritative: true,
				},
				Questions: q.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Questions[0].Name,
						Type:  dnsmessage.TypeTXT,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.TXTResource{TXT: []string{"expected-digest"}},
				}},
			}
			wire, _ := resp.Pack()
			_, _ = pc.WriteTo(wire, addr)
		}
	}()

	checker := &AuthoritativeDNS{
		Servers:      []string{pc.LocalAddr().String()},
		PollInterval: 50 * time.Millisecond,
		// Only guards against a hang: the server answers every query.
		QueryTimeout: 10 * time.Second,
		Timeout:      time.Minute,
	}
	if err := checker.Wait(context.Background(), "_acme-challenge.wohlben.eu", "expected-digest"); err != nil {
		t.Fatalf("Wait: %v", err)
	}
}
