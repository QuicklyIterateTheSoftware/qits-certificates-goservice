package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnchorsLifecycleAndReadBeforeTick(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	policy := DefaultAnchorPolicy("dev")
	store := NewAnchorStore(dir, nil)
	anchors := NewAnchors(store, policy, clock, nil)

	// Before load, readiness is DOWN and Rotate fails.
	if r := anchors.Readiness(); r.Up || r.Reason != "the anchors are not loaded yet" {
		t.Fatalf("expected not loaded readiness, got %+v", r)
	}
	if _, err := anchors.Rotate(); err == nil {
		t.Fatal("expected Rotate to fail before load")
	}

	// First boot creates 1 ACTIVE anchor.
	if err := anchors.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	r := anchors.Readiness()
	if !r.Up || r.Active == nil || r.Published != 1 {
		t.Fatalf("unexpected readiness after start: %+v", r)
	}
	firstID := r.Active.State.ID

	// Verify read-before-tick: a fresh Anchors instance on the same volume does NOT mint a second ACTIVE anchor.
	anchors2 := NewAnchors(NewAnchorStore(dir, nil), policy, clock, nil)
	if err := anchors2.Tick(); err != nil {
		t.Fatalf("second Tick: %v", err)
	}
	if len(anchors2.All()) != 1 || anchors2.All()[0].State.ID != firstID {
		t.Fatalf("read-before-tick failed: %+v", anchors2.All())
	}

	// Manual rotate creates PENDING; second rotate returns PendingAnchorExistsError.
	pending, err := anchors.Rotate()
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if pending.State.Status != StatusPending {
		t.Fatalf("pending status = %s", pending.State.Status)
	}
	_, err = anchors.Rotate()
	var pe *PendingAnchorExistsError
	if !errors.As(err, &pe) || pe.AnchorID != pending.State.ID {
		t.Fatalf("expected PendingAnchorExistsError(%s), got %v", pending.State.ID, err)
	}
	if len(anchors.Bundle().Anchors) != 2 || anchors.Bundle().Anchors[0].State.Status != StatusActive {
		t.Fatalf("expected ACTIVE first then PENDING in bundle")
	}

	// Advance past overlap -> PENDING activates, old ACTIVE becomes RETIRING.
	now = now.Add(policy.Overlap + time.Minute)
	if err := anchors.Tick(); err != nil {
		t.Fatalf("Tick activate: %v", err)
	}
	active, ok := anchors.Active()
	if !ok || active.State.ID != pending.State.ID {
		t.Fatalf("expected %s to be ACTIVE, got %+v", pending.State.ID, active)
	}

	// Advance past retiringFor -> old anchor becomes RETIRED and its key.pem is deleted.
	now = now.Add(policy.retiringFor() + time.Minute)
	if err := anchors.Tick(); err != nil {
		t.Fatalf("Tick retire: %v", err)
	}
	if store.HasKey(firstID) {
		t.Fatalf("expected retired anchor %s key.pem to be deleted", firstID)
	}
	if len(anchors.Bundle().Anchors) != 1 {
		t.Fatalf("expected RETIRED anchor excluded from bundle, got %d", len(anchors.Bundle().Anchors))
	}
}

func TestAnchorsRefuseMintWhenCorruptDirectoryExists(t *testing.T) {
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "anchors", "bad-dir")
	if err := os.MkdirAll(corrupt, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corrupt, "state.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}

	anchors := NewAnchors(NewAnchorStore(dir, nil), DefaultAnchorPolicy("dev"), nil, nil)
	if err := anchors.Start(); err == nil {
		t.Fatal("expected Start to refuse creating a new anchor when corrupt entries exist")
	}
	// Corrupt directory must be left untouched.
	if _, err := os.Stat(corrupt); err != nil {
		t.Fatalf("corrupt directory should not have been deleted: %v", err)
	}
}

func TestLeafPolicyAndIssuance(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	anchors := NewAnchors(NewAnchorStore(dir, nil), DefaultAnchorPolicy("dev"), func() time.Time { return now }, nil)
	if err := anchors.Start(); err != nil {
		t.Fatal(err)
	}

	policy := NewLeafPolicy([]string{"dev-qits-egress"}, "wohlben.eu", nil)
	leaves := NewLeaves(anchors, policy, 7*24*time.Hour, func() time.Time { return now }, nil)

	// Valid P-256 CSR with two external DNS names.
	csrPEM := makeCSR(t, []string{"api.example.org", "www.example.org"}, nil, nil)
	issued, err := leaves.Issue("dev-qits-egress", csrPEM)
	if err != nil {
		t.Fatalf("Issue valid: %v", err)
	}
	if issued.Cert.Subject.CommonName != "api.example.org" || len(issued.Cert.DNSNames) != 2 {
		t.Fatalf("unexpected leaf cert: CN=%s SANs=%v", issued.Cert.Subject.CommonName, issued.Cert.DNSNames)
	}

	// Non-requester rejected with RefusalForbidden.
	if _, err := leaves.Issue("dev-qits-ci", csrPEM); err == nil {
		t.Fatal("expected forbidden for non-requester")
	}

	// Name refusal rules.
	badNames := []struct {
		name string
		why  string
	}{
		{"*.example.org", "a wildcard"},
		{"127.0.0.1", "an IP address"},
		{"localhost", "localhost"},
		{"foo.localhost", "localhost"},
		{"singlelabel", "a single-label name"},
		{"db.internal", "under .internal"},
		{"printer.local", "under .local"},
		{"idp.qits.wohlben.eu", "a platform host under qits.wohlben.eu"},
		{"qits.wohlben.eu", "a platform host under qits.wohlben.eu"},
	}
	for _, tc := range badNames {
		if got := policy.Refusal(tc.name); got != tc.why {
			t.Errorf("Refusal(%q) = %q, want %q", tc.name, got, tc.why)
		}
	}

	// IP SAN in CSR refused as name refused.
	ipCSR := makeCSR(t, nil, []net.IP{net.ParseIP("10.0.0.1")}, nil)
	_, err = leaves.Issue("dev-qits-egress", ipCSR)
	var ref *LeafRefusedError
	if !errors.As(err, &ref) || ref.Kind != RefusalName || ref.Name != "10.0.0.1" {
		t.Fatalf("expected IP RefusalName, got %v", err)
	}

	// Non-dNSName (URI) SAN refused as CSR error.
	u, _ := url.Parse("https://example.org")
	uriCSR := makeCSR(t, nil, nil, []*url.URL{u})
	_, err = leaves.Issue("dev-qits-egress", uriCSR)
	if !errors.As(err, &ref) || ref.Kind != RefusalCSR || !strings.Contains(ref.Reason, "not a dNSName") {
		t.Fatalf("expected non-dNSName RefusalCSR, got %v", err)
	}

	// Weak RSA key (1024 bits) refused.
	weakKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"ok.example.org"}}, weakKey)
	weakPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	_, err = leaves.Issue("dev-qits-egress", weakPEM)
	if !errors.As(err, &ref) || ref.Kind != RefusalCSR || !strings.Contains(ref.Reason, "fewer than 2048") {
		t.Fatalf("expected weak RSA refusal, got %v", err)
	}
}

func TestWorkloadCertificatesAndRefusals(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	anchors := NewAnchors(NewAnchorStore(dir, nil), DefaultAnchorPolicy("dev"), func() time.Time { return now }, nil)
	if err := anchors.Start(); err != nil {
		t.Fatal(err)
	}

	// Validity > leafValidity MUST fail fast at construction.
	if _, err := NewWorkloadCertificates(anchors, "dev", 8*24*time.Hour, 7*24*time.Hour, nil, nil); err == nil {
		t.Fatal("expected error when workload validity exceeds leaf validity")
	}

	wl, err := NewWorkloadCertificates(anchors, "dev", 24*time.Hour, 7*24*time.Hour, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}

	csrPEM := makeCSR(t, []string{"ignored.example.org"}, nil, nil)

	// Application client succeeds with clientAuth + serverAuth + DNS SAN dev-qits-edge.
	issued, err := wl.Issue(&TokenClaims{
		Subject: "dev-qits-edge",
		Groups:  []string{"qits:system", "clients/dev-qits-edge"},
		Project: "*",
	}, csrPEM)
	if err != nil {
		t.Fatalf("Issue application workload: %v", err)
	}
	if issued.Principal != "application:qits-edge" {
		t.Fatalf("principal = %q", issued.Principal)
	}
	if len(issued.Cert.DNSNames) != 1 || issued.Cert.DNSNames[0] != "dev-qits-edge" {
		t.Fatalf("DNSNames = %v", issued.Cert.DNSNames)
	}
	if len(issued.Cert.URIs) != 1 || issued.Cert.URIs[0].String() != "urn:qits:principal:application:qits-edge" {
		t.Fatalf("URIs = %v", issued.Cert.URIs)
	}

	// Agent client gets principal + project URI SANs and clientAuth only.
	agentIssued, err := wl.Issue(&TokenClaims{
		Subject: "agent-sub",
		Agent:   "planner-1",
		Project: "qits",
	}, csrPEM)
	if err != nil {
		t.Fatalf("Issue agent workload: %v", err)
	}
	if len(agentIssued.Cert.URIs) != 2 || agentIssued.Cert.URIs[1].String() != "urn:qits:project:qits" {
		t.Fatalf("agent URIs = %v", agentIssued.Cert.URIs)
	}
	if len(agentIssued.Cert.DNSNames) != 0 {
		t.Fatalf("agent should have no DNS SANs, got %v", agentIssued.Cert.DNSNames)
	}

	// Refusals: exchanged token, person token, bare subject, bad name.
	refCases := []struct {
		claims *TokenClaims
		want   string
	}{
		{&TokenClaims{Subject: "dev-qits-edge", Groups: []string{"qits:system", "clients/dev-qits-edge"}, HasAct: true}, "an exchanged token"},
		{&TokenClaims{Subject: "user1", CredentialType: "cli"}, "a person's token"},
		{&TokenClaims{Subject: "plain-user"}, "no workload principal"},
		{&TokenClaims{Subject: "foreign-svc", Project: "*"}, "a name unfit for a certificate"},
	}
	for _, tc := range refCases {
		_, err := wl.Issue(tc.claims, csrPEM)
		var ref *LeafRefusedError
		if !errors.As(err, &ref) || ref.Kind != RefusalForbidden || ref.Reason != tc.want {
			t.Errorf("claims %+v: got %v, want %q", tc.claims, err, tc.want)
		}
	}
}

func makeCSR(t *testing.T, dns []string, ips []net.IP, uris []*url.URL) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: "ignored"},
		DNSNames:    dns,
		IPAddresses: ips,
		URIs:        uris,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}
