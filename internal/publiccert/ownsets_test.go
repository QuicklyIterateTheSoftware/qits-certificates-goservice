package publiccert_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
)

// fakeLetsEncrypt stands in for Let's Encrypt: it signs each order with a CA
// of its own (not the platform CA) and installs it in the store it was handed.
type fakeLetsEncrypt struct {
	t      *testing.T
	now    func() time.Time
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	caPEM  string

	mu     sync.Mutex
	orders [][]string
	dests  []string
}

func newFakeLetsEncrypt(t *testing.T, now func() time.Time) *fakeLetsEncrypt {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "R10", Organization: []string{"Let's Encrypt"}},
		NotBefore:             now().Add(-24 * time.Hour),
		NotAfter:              now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &fakeLetsEncrypt{t: t, now: now, caKey: key, caCert: cert,
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (f *fakeLetsEncrypt) Order(_ context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
	f.mu.Lock()
	f.orders = append(f.orders, append([]string(nil), names...))
	f.dests = append(f.dests, dest.Dir())
	serial := int64(len(f.orders) + 100)
	f.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := f.now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, f.caCert, &key.PublicKey, f.caKey)
	if err != nil {
		return nil, err
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + f.caPEM
	return dest.Install(key, chain, now)
}

func (f *fakeLetsEncrypt) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.orders)
}

type ownFixture struct {
	env   *testkit.Env
	pub   *capturePublisher
	certs *publiccert.PublicCertificates
	temp  *publiccert.TemporaryCertificate
	mgr   *publiccert.Manager
	le    *fakeLetsEncrypt
	ctx   context.Context
}

func newOwnFixture(t *testing.T, budget int) *ownFixture {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	pub := &capturePublisher{}
	announcer := publiccert.NewIssuedAnnouncer(env.Pool, pub, env.Clock.Now, nil)
	expiring := publiccert.NewExpiringHolders(env.Pool, pub, env.Clock.Now, nil)
	certs := publiccert.NewPublicCertificates(env.PublicDir, acme.ModeProduction, env.Pool, announcer, expiring, nil, nil, env.Clock.Now, nil)
	le := newFakeLetsEncrypt(t, env.Clock.Now)
	mgr := publiccert.NewManager(publiccert.ManagerConfig{
		Mode:             acme.ModeProduction,
		Domain:           "wohlben.eu",
		Environments:     []string{"dev"},
		OwnOrdersPerWeek: budget,
	}, env.Pool, env.Projects, certs, le, env.Clock.Now, nil)
	temp := publiccert.NewTemporaryCertificate(true, 14*24*time.Hour, certs, env.Leaves, mgr.DesiredNames, env.Clock.Now, nil)
	mgr.SetTemporary(temp)
	return &ownFixture{env: env, pub: pub, certs: certs, temp: temp, mgr: mgr, le: le, ctx: context.Background()}
}

func (f *ownFixture) issued(set string) []publiccert.CertificateIssuedPayload {
	var out []publiccert.CertificateIssuedPayload
	for _, ev := range f.pub.events {
		if p, ok := ev.Payload.(publiccert.CertificateIssuedPayload); ok && p.Set == set {
			out = append(out, p)
		}
	}
	return out
}

// Reconcile orders the wildcard first, then the own set into its own store; the
// set's temporary pair comes first, and events name the set.
func TestReconcileOrdersOwnSetIntoItsOwnStore(t *testing.T) {
	f := newOwnFixture(t, 20)
	set, changed, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.qits.wohlben.eu"})
	if err != nil || !changed {
		t.Fatalf("RegisterOwnSet: changed=%v err=%v", changed, err)
	}
	tmp := f.temp.EnsureSet(f.ctx, set)
	if tmp == nil || !tmp.Temporary || !slices.Equal(tmp.Names, []string{"public.qits.wohlben.eu"}) {
		t.Fatalf("own set temporary: %+v", tmp)
	}

	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
		t.Fatalf("Reconcile = %s, want ORDERED", got)
	}
	if f.le.count() != 2 {
		t.Fatalf("orders = %v, want the wildcard then the own set", f.le.orders)
	}
	if !slices.Contains(f.le.orders[0], "*.wohlben.eu") || f.le.dests[0] != filepath.Join(f.env.PublicDir, "production") {
		t.Fatalf("first order = %v into %s, want the wildcard into its store", f.le.orders[0], f.le.dests[0])
	}
	ownStore := filepath.Join(f.env.PublicDir, "own", "qits-public", "production")
	if !slices.Equal(f.le.orders[1], []string{"public.qits.wohlben.eu"}) || f.le.dests[1] != ownStore {
		t.Fatalf("second order = %v into %s, want the own set into %s", f.le.orders[1], f.le.dests[1], ownStore)
	}
	trusted := set.Trusted()
	if trusted == nil || trusted.Temporary || set.Current() != trusted {
		t.Fatalf("own set serves %+v, want its Let's Encrypt pair", set.Current())
	}
	if f.certs.Current().Serial == trusted.Serial {
		t.Fatal("the own set's pair became the wildcard's")
	}

	ownIssued := f.issued("qits-public")
	if len(ownIssued) != 2 || !ownIssued[0].Temporary || ownIssued[1].Temporary || ownIssued[1].Serial != trusted.Serial {
		t.Fatalf("own set CertificateIssued: %+v", ownIssued)
	}
	// The previous serial is the set's own (none trusted yet), never the wildcard's.
	if ownIssued[1].PreviousSerial != nil || !slices.Equal(ownIssued[1].AddedNames, []string{"public.qits.wohlben.eu"}) {
		t.Fatalf("own set previousSerial/addedNames: %+v", ownIssued[1])
	}
	if w := f.issued("wildcard"); len(w) != 1 || w[0].Kind != "public" {
		t.Fatalf("wildcard CertificateIssued: %+v", w)
	}

	// Current: nothing more to order.
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeCurrent {
		t.Fatalf("second Reconcile = %s, want CURRENT", got)
	}

	// The names change: the set is re-ordered, and its previous serial is its own.
	if _, changed, _ = f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.qits.wohlben.eu", "public.dev.qits.wohlben.eu"}); !changed {
		t.Fatal("changed names not reported")
	}
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered || f.le.count() != 3 {
		t.Fatalf("Reconcile after a name change = %s with %d orders", got, f.le.count())
	}
	ownIssued = f.issued("qits-public")
	last := ownIssued[len(ownIssued)-1]
	if last.PreviousSerial == nil || *last.PreviousSerial != trusted.Serial || !slices.Equal(last.AddedNames, []string{"public.dev.qits.wohlben.eu"}) {
		t.Fatalf("re-ordered own set event: %+v", last)
	}
}

// Own sets share Let's Encrypt's weekly limit with the wildcard: over the own
// budget an own set keeps its temporary pair, one WARN names it, and the
// wildcard is ordered regardless. Temporary mints are not orders.
func TestOwnSetOrdersStayWithinTheWeeklyBudget(t *testing.T) {
	f := newOwnFixture(t, 2)
	now := f.env.Clock.Now()
	for i, row := range []struct {
		serial, issuer string
		at             time.Time
	}{
		{"a1", "CN=R10,O=Let's Encrypt,C=US", now.Add(-time.Hour)},
		{"a2", "CN=R11,O=Let's Encrypt,C=US", now.Add(-6 * 24 * time.Hour)},
		{"old", "CN=R10,O=Let's Encrypt,C=US", now.Add(-8 * 24 * time.Hour)},
		{"tmp", "CN=qits platform CA dev 2026-11,O=qits", now.Add(-time.Hour)},
	} {
		if _, err := f.env.Pool.Exec(f.ctx, `insert into certificates_public_serial
			(serial, names, not_before, not_after, issuer, staging, source, recorded_at, announced, set_name)
			values ($1, 'x.qits.wohlben.eu', $2, $3, $4, false, 'ORDERED', $2, true, $5)`,
			row.serial, row.at, row.at.Add(90*24*time.Hour), row.issuer, []string{"qits-a", "qits-b", "qits-c", "qits-d"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	set, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.qits.wohlben.eu"})
	if err != nil {
		t.Fatal(err)
	}

	logBuf := &strings.Builder{}
	f.mgr = publiccert.NewManager(publiccert.ManagerConfig{
		Mode: acme.ModeProduction, Domain: "wohlben.eu", Environments: []string{"dev"}, OwnOrdersPerWeek: 2,
	}, f.env.Pool, f.env.Projects, f.certs, f.le, f.env.Clock.Now, newTextLogger(logBuf))
	f.mgr.SetTemporary(f.temp)

	f.mgr.Reconcile(f.ctx)
	if f.le.count() != 1 || !slices.Contains(f.le.orders[0], "*.wohlben.eu") {
		t.Fatalf("orders = %v, want the wildcard only", f.le.orders)
	}
	if set.Trusted() != nil || set.Current() == nil || !set.Current().Temporary {
		t.Fatalf("own set over budget should keep its temporary pair, serves %+v", set.Current())
	}
	if n := strings.Count(logBuf.String(), "own certificate set qits-public is not ordered"); n != 1 {
		t.Fatalf("WARN lines naming the set = %d; log:\n%s", n, logBuf.String())
	}

	// One of the two orders leaves the 7-day window: the set is ordered.
	if _, err := f.env.Pool.Exec(f.ctx, `update certificates_public_serial set recorded_at = recorded_at - interval '2 days' where serial = 'a2'`); err != nil {
		t.Fatal(err)
	}
	f.mgr.Reconcile(f.ctx)
	if f.le.count() != 2 || !slices.Equal(f.le.orders[1], []string{"public.qits.wohlben.eu"}) {
		t.Fatalf("orders = %v, want the own set ordered once within budget", f.le.orders)
	}
	if set.Trusted() == nil {
		t.Fatal("own set holds no Let's Encrypt pair after its order")
	}
}

// A dropped set leaves no store behind and is not reconciled again; loading at
// startup restores registered sets from the database and disk.
func TestOwnSetsLoadAtStartupAndDropCleanly(t *testing.T) {
	f := newOwnFixture(t, 20)
	set, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.qits.wohlben.eu"})
	if err != nil {
		t.Fatal(err)
	}
	made := f.temp.EnsureSet(f.ctx, set)
	if made == nil {
		t.Fatal("no temporary pair")
	}

	// A fresh process: the set and its pair come back from the database and disk.
	again := publiccert.NewPublicCertificates(f.env.PublicDir, acme.ModeProduction, f.env.Pool, nil, nil, nil, nil, f.env.Clock.Now, nil)
	if err := again.LoadOwnSets(f.ctx); err != nil {
		t.Fatal(err)
	}
	loaded := again.OwnSet("qits-public")
	if loaded == nil || loaded.Current() == nil || loaded.Current().Serial != made.Serial ||
		!slices.Equal(loaded.Names(), []string{"public.qits.wohlben.eu"}) {
		t.Fatalf("loaded own set: %+v", loaded)
	}

	if err := f.certs.RecordHolderServed(f.ctx, "application:qits-public", made.Serial); err != nil {
		t.Fatal(err)
	}
	existed, err := f.certs.DeleteOwnSet(f.ctx, "qits-public")
	if err != nil || !existed {
		t.Fatalf("DeleteOwnSet: existed=%v err=%v", existed, err)
	}
	if _, err := os.Stat(set.Dir()); !os.IsNotExist(err) {
		t.Fatalf("own set dir survived: %v", err)
	}
	if hs, _ := f.certs.ListHoldersOfSet(f.ctx, "qits-public"); len(hs) != 0 {
		t.Fatalf("holder rows survived: %+v", hs)
	}
	if f.certs.OwnSet("qits-public") != nil || f.temp.EnsureSet(f.ctx, set) != nil {
		t.Fatal("a dropped set is still served or minted for")
	}
	f.mgr.Reconcile(f.ctx)
	for _, o := range f.le.orders {
		if slices.Contains(o, "public.qits.wohlben.eu") {
			t.Fatalf("a dropped set was ordered: %v", f.le.orders)
		}
	}
	if existed, err := f.certs.DeleteOwnSet(f.ctx, "qits-public"); err != nil || existed {
		t.Fatalf("second DeleteOwnSet: existed=%v err=%v", existed, err)
	}
	if _, err := f.certs.DeleteOwnSet(f.ctx, "../escape"); err == nil {
		t.Fatal("an unfit set name was accepted")
	}
}

// CertificateExpiring works per set: a holder of an own set's superseded
// serial is told against that set's current serial, and the event names it.
func TestExpiringHoldersPerSet(t *testing.T) {
	f := newOwnFixture(t, 20)
	set, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.qits.wohlben.eu"})
	if err != nil {
		t.Fatal(err)
	}
	tmp := f.temp.EnsureSet(f.ctx, set)
	wild := f.temp.EnsureSafely(f.ctx)
	if tmp == nil || wild == nil {
		t.Fatal("no temporary pairs")
	}
	_ = f.certs.RecordHolderServed(f.ctx, "application:qits-public", tmp.Serial)
	_ = f.certs.RecordHolderServed(f.ctx, "application:qits-mirror", wild.Serial)

	f.mgr.Reconcile(f.ctx) // orders both; the own set's swap tells its holder
	var expiring []publiccert.CertificateExpiringPayload
	for _, ev := range f.pub.events {
		if p, ok := ev.Payload.(publiccert.CertificateExpiringPayload); ok {
			expiring = append(expiring, p)
		}
	}
	var own, wildcard *publiccert.CertificateExpiringPayload
	for i := range expiring {
		switch expiring[i].Holder {
		case "application:qits-public":
			own = &expiring[i]
		case "application:qits-mirror":
			wildcard = &expiring[i]
		}
	}
	if own == nil || own.Set != "qits-public" || own.Serial != tmp.Serial || own.CurrentSerial != set.Trusted().Serial {
		t.Fatalf("own set CertificateExpiring: %+v (all: %+v)", own, expiring)
	}
	if wildcard == nil || wildcard.Set != "wildcard" || wildcard.CurrentSerial != f.certs.Current().Serial {
		t.Fatalf("wildcard CertificateExpiring: %+v (all: %+v)", wildcard, expiring)
	}
}

// PassTemporaryHolders tells holders of a temporary serial once the set's
// current pair is trusted, and nobody else: a holder on an older trusted serial
// is left to the daily expiring pass.
func TestPassTemporaryHoldersTellsOnlyTemporaryHolders(t *testing.T) {
	f := newOwnFixture(t, 20)
	set, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.qits.wohlben.eu"})
	if err != nil {
		t.Fatal(err)
	}
	tmp := f.temp.EnsureSet(f.ctx, set)
	if tmp == nil {
		t.Fatal("no temporary pair")
	}
	// Still temporary: nothing to tell.
	if err := f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-public", tmp.Serial); err != nil {
		t.Fatal(err)
	}
	if err := f.certs.PassTemporaryHolders(f.ctx); err != nil {
		t.Fatal(err)
	}
	expiringOf := func() []publiccert.CertificateExpiringPayload {
		var out []publiccert.CertificateExpiringPayload
		for _, ev := range f.pub.events {
			if p, ok := ev.Payload.(publiccert.CertificateExpiringPayload); ok && p.Set == "qits-public" {
				out = append(out, p)
			}
		}
		return out
	}
	if got := expiringOf(); len(got) != 0 {
		t.Fatalf("a temporary current pair told holders: %+v", got)
	}

	f.mgr.Reconcile(f.ctx) // the trusted pair arrives
	first := set.Trusted()
	if first == nil {
		t.Fatal("no trusted pair")
	}
	// A second trusted pair, so first is an older trusted serial.
	if _, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.qits.wohlben.eu", "public.dev.qits.wohlben.eu"}); err != nil {
		t.Fatal(err)
	}
	f.mgr.Reconcile(f.ctx)
	current := set.Trusted()
	if current == nil || current.Serial == first.Serial {
		t.Fatalf("no second trusted pair: %+v", current)
	}
	if err := f.certs.RecordHolderAcknowledgement(f.ctx, "application:old", first.Serial); err != nil {
		t.Fatal(err)
	}
	f.pub.events = nil
	// The holder is on the temporary serial of the set again (a deploy that raced the issue).
	if err := f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-public", tmp.Serial); err != nil {
		t.Fatal(err)
	}

	if err := f.certs.PassTemporaryHolders(f.ctx); err != nil {
		t.Fatal(err)
	}
	got := expiringOf()
	if len(got) != 1 || got[0].Holder != "application:qits-public" || got[0].Serial != tmp.Serial ||
		got[0].CurrentSerial != current.Serial || got[0].Set != "qits-public" {
		t.Fatalf("PassTemporaryHolders events: %+v", got)
	}
}

func newTextLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }
