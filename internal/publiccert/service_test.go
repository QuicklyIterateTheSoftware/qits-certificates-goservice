package publiccert_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
)

// wildcardFixture wires the wildcard the way the service does, in a given ACME
// mode, with a Let's Encrypt stand-in whose behaviour a test can replace.
type wildcardFixture struct {
	ctx   context.Context
	env   *testkit.Env
	bus   *hookPublisher
	logs  *logBuffer
	le    *issuerCA
	certs *publiccert.PublicCertificates
	temp  *publiccert.TemporaryCertificate
	mgr   *publiccert.Manager

	mu     sync.Mutex
	placed []placedOrder
	next   func(ctx context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error)
}

type placedOrder struct {
	names []string
	dest  string
}

type fixtureOptions struct {
	mode             acme.Mode
	ownOrdersPerWeek int
	own443           *publiccert.OwnPublicCertificate
	seedExport       *publiccert.SeedExport
	domain           string
	additional       []string
	debounce         time.Duration
}

func newWildcardFixture(t *testing.T, opts fixtureOptions) *wildcardFixture {
	t.Helper()
	if opts.mode == "" {
		opts.mode = acme.ModeProduction
	}
	if opts.domain == "" {
		opts.domain = "wohlben.eu"
	}
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	logs, log := newLogBuffer()
	f := &wildcardFixture{ctx: context.Background(), env: env, bus: &hookPublisher{}, logs: logs, le: letsEncryptCA(t)}
	ann := publiccert.NewIssuedAnnouncer(env.Pool, f.bus, env.Clock.Now, log)
	exp := publiccert.NewExpiringHolders(env.Pool, f.bus, env.Clock.Now, log)
	f.certs = publiccert.NewPublicCertificates(env.PublicDir, opts.mode, env.Pool, ann, exp, opts.own443, opts.seedExport, env.Clock.Now, log)
	f.mgr = publiccert.NewManager(publiccert.ManagerConfig{
		Mode:             opts.mode,
		Domain:           opts.domain,
		Environments:     []string{"dev"},
		AdditionalNames:  opts.additional,
		OwnOrdersPerWeek: opts.ownOrdersPerWeek,
		Debounce:         opts.debounce,
	}, env.Pool, env.Projects, f.certs, funcOrders(f.order), env.Clock.Now, log)
	f.temp = publiccert.NewTemporaryCertificate(true, 14*24*time.Hour, f.certs, env.Leaves, f.mgr.DesiredNames, env.Clock.Now, log)
	f.mgr.SetTemporary(f.temp)
	return f
}

func (f *wildcardFixture) order(ctx context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
	f.mu.Lock()
	f.placed = append(f.placed, placedOrder{names: append([]string(nil), names...), dest: dest.Dir()})
	next := f.next
	f.mu.Unlock()
	if next != nil {
		return next(ctx, names, dest)
	}
	return f.letsEncrypt(names, dest)
}

func (f *wildcardFixture) letsEncrypt(names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
	now := f.env.Clock.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	chain, err := f.le.signE(names, now.Add(-time.Hour), now.Add(90*24*time.Hour), &key.PublicKey)
	if err != nil {
		return nil, err
	}
	return dest.Install(key, chain, now)
}

func (f *wildcardFixture) orders() []placedOrder {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]placedOrder(nil), f.placed...)
}

func (f *wildcardFixture) setNext(fn func(ctx context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next = fn
}

func (f *wildcardFixture) desired(t *testing.T) []string {
	t.Helper()
	names, err := f.mgr.DesiredNames(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// imported installs a Let's Encrypt pair for the desired names into the
// wildcard's store and reloads it (WriterCutoverTest#imported).
func (f *wildcardFixture) imported(t *testing.T, daysLeft int) *acme.LoadedPair {
	t.Helper()
	pair := f.le.serve(t, f.certs.TrustedStore(), f.desired(t), f.env.Clock.Now(), daysLeft)
	must(t, f.certs.Reload(f.ctx, publiccert.SourceImported))
	return pair
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Ported from TemporaryCertificateTest#withNoneHeldA1ServesTheTemporaryCertificateForTheDesiredNames
// and #theValidityIsTheSettingCappedByTheAnchor (the publiccert half; the A1
// door itself belongs to the api package).
func TestWithNoneHeldTheTemporaryCertificateCoversTheDesiredNames(t *testing.T) {
	f := newWildcardFixture(t, fixtureOptions{})
	made := f.temp.EnsureSafely(f.ctx)
	if made == nil || !made.Temporary || made.Staging {
		t.Fatalf("EnsureSafely = %+v, want a temporary certificate", made)
	}
	if !strings.Contains(made.Issuer, "CN=qits platform CA ") {
		t.Fatalf("issuer = %q", made.Issuer)
	}
	desired := f.desired(t)
	if !slices.Contains(desired, "*.qits.wohlben.eu") || !slices.Equal(made.Names, desired) {
		t.Fatalf("names = %v, want the desired %v", made.Names, desired)
	}
	signer, err := f.env.Anchors.Signer()
	if err != nil || signer == nil {
		t.Fatalf("no ACTIVE anchor: %v", err)
	}
	if err := made.Leaf.CheckSignatureFrom(signer.Anchor.Cert); err != nil {
		t.Fatalf("not signed by the ACTIVE anchor: %v", err)
	}
	if life := made.NotAfter.Sub(made.NotBefore); life < 14*24*time.Hour || life >= 15*24*time.Hour {
		t.Fatalf("life = %v, want the 14 days setting plus the backdate", life)
	}

	// Its own store; never the Let's Encrypt one; never trusted for the renewal decision.
	if !exists(filepath.Join(f.certs.TemporaryStore().Dir(), "current")) || exists(filepath.Join(f.certs.TrustedStore().Dir(), "current")) {
		t.Fatal("the temporary certificate is not (only) in its own store")
	}
	if f.certs.Trusted() != nil || f.certs.Temporary().Serial != made.Serial || f.certs.Current().Serial != made.Serial {
		t.Fatal("the temporary certificate is not what is served, or counts as trusted")
	}
	if got := f.mgr.DueReason(f.certs.Trusted(), desired); got != "no certificate" {
		t.Fatalf("DueReason = %q", got)
	}
	issued := f.bus.issued()
	if len(issued) != 1 || !issued[0].Temporary || issued[0].Serial != made.Serial || issued[0].Source != publiccert.SourceOrdered {
		t.Fatalf("CertificateIssued = %+v", issued)
	}

	// The same one again while it is young.
	if again := f.temp.EnsureSafely(f.ctx); again == nil || again.Serial != made.Serial || len(f.bus.issued()) != 1 {
		t.Fatalf("a young temporary certificate was replaced: %+v", again)
	}
}

// Ported from TemporaryCertificateTest#itIsMadeAgainBeforeItExpiresAndWhenANameIsMissing.
func TestTheTemporaryCertificateIsMadeAgainBeforeItExpiresAndWhenANameIsMissing(t *testing.T) {
	f := newWildcardFixture(t, fixtureOptions{})
	first := f.temp.EnsureSafely(f.ctx)
	if first == nil {
		t.Fatal("no temporary certificate")
	}
	renewAt := first.NotBefore.Add(first.NotAfter.Sub(first.NotBefore) * 2 / 3)

	f.env.Clock.Set(renewAt.Add(-time.Minute))
	if got := f.temp.EnsureSafely(f.ctx); got.Serial != first.Serial {
		t.Fatal("made again before it was due")
	}
	f.env.Clock.Set(renewAt.Add(time.Second))
	second := f.temp.EnsureSafely(f.ctx)
	if second == nil || second.Serial == first.Serial || !second.NotAfter.After(first.NotAfter) {
		t.Fatalf("not made again when due: %+v", second)
	}

	// A holder of the first is told at once, not seven days before its notAfter.
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-mirror", first.Serial))
	f.bus.reset()
	must(t, f.certs.PassExpiring(f.ctx))
	told := f.bus.expiring()
	if len(told) != 1 || told[0].Serial != first.Serial || told[0].CurrentSerial != second.Serial {
		t.Fatalf("CertificateExpiring = %+v", told)
	}

	// A new project: its names are missing, so it is made again at once, by the reconcile.
	if _, err := f.env.Projects.Apply(f.ctx, "acme", "p1", true, true, "e1", f.env.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	f.mgr = publiccert.NewManager(publiccert.ManagerConfig{Mode: acme.ModeOff, Domain: "wohlben.eu", Environments: []string{"dev"}},
		f.env.Pool, f.env.Projects, f.certs, nil, f.env.Clock.Now, nil)
	f.mgr.SetTemporary(publiccert.NewTemporaryCertificate(true, 0, f.certs, f.env.Leaves, f.mgr.DesiredNames, f.env.Clock.Now, nil))
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOff {
		t.Fatalf("Reconcile = %s, want OFF", got)
	}
	third := f.certs.Temporary()
	if third == nil || third.Serial == second.Serial || !slices.Contains(third.Names, "*.dev.acme.wohlben.eu") {
		t.Fatalf("the new project's names are not covered: %+v", third)
	}
	// The validity 0 falls back to the 14-day default.
	if life := third.NotAfter.Sub(third.NotBefore); life < 14*24*time.Hour || life >= 15*24*time.Hour {
		t.Fatalf("life = %v", life)
	}
}

// Ported from TemporaryCertificateTest#anImportReplacesItAndTheSwapIsAnnouncedToItsHolders:
// a Let's Encrypt certificate that expires before the temporary one still wins.
func TestAnImportReplacesTheTemporaryCertificate(t *testing.T) {
	own443 := publiccert.NewOwnPublicCertificate([]string{"certificates.qits.wohlben.eu"}, nil, func() time.Time { return testkit.StagedAt }, nil)
	f := newWildcardFixture(t, fixtureOptions{own443: own443})
	temp := f.temp.EnsureSafely(f.ctx)
	if temp == nil || own443.Serial() != temp.Serial {
		t.Fatalf("the temporary certificate is not on 443: %+v", temp)
	}
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-mirror", temp.Serial))
	f.bus.reset()

	real := f.le.serve(t, f.certs.TrustedStore(), temp.Names, f.env.Clock.Now(), 5)
	must(t, f.certs.Reload(f.ctx, publiccert.SourceImported))

	if f.certs.Current().Serial != real.Serial || f.certs.Trusted().Serial != real.Serial || own443.Serial() != real.Serial {
		t.Fatal("the Let's Encrypt certificate does not win")
	}
	if !strings.Contains(f.logs.String(), "the temporary certificate "+temp.Serial+" (platform CA) is replaced by the Let's Encrypt certificate "+real.Serial) {
		t.Fatalf("no INFO on the swap: %s", f.logs)
	}
	issued := f.bus.issued()
	if len(issued) != 1 || issued[0].Temporary || issued[0].PreviousSerial != nil || !slices.Equal(issued[0].AddedNames, temp.Names) {
		t.Fatalf("CertificateIssued = %+v", issued)
	}
	told := f.bus.expiring()
	if len(told) != 1 || told[0].Holder != "application:qits-mirror" || told[0].Serial != temp.Serial || told[0].CurrentSerial != real.Serial {
		t.Fatalf("CertificateExpiring = %+v", told)
	}
	// Never made or served again while a trusted one is held.
	if f.temp.EnsureSafely(f.ctx) != nil || f.certs.Current().Serial != real.Serial {
		t.Fatal("a temporary certificate came back")
	}
}

// Ported from TemporaryCertificateTest#aCertificateInTheOwnStoreMeansTheStartMakesNoTemporaryOne
// and #withNoActiveAnchorNoneCanBeMade.
func TestNoTemporaryCertificate(t *testing.T) {
	t.Run("a certificate in the own store", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		real := f.imported(t, 60)
		if f.temp.EnsureSafely(f.ctx) != nil {
			t.Fatal("a temporary certificate was made")
		}
		if f.certs.Current().Serial != real.Serial || f.certs.Temporary() != nil || exists(f.certs.TemporaryStore().Dir()) {
			t.Fatal("the temporary store was touched")
		}
		for _, e := range f.bus.issued() {
			if e.Temporary {
				t.Fatalf("a temporary serial was announced: %+v", e)
			}
		}
	})
	t.Run("no ACTIVE anchor", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		f.env.StageAnchors(t)
		if f.temp.EnsureSafely(f.ctx) != nil || f.certs.Current() != nil {
			t.Fatal("a temporary certificate without an ACTIVE anchor")
		}
		if strings.Contains(f.logs.String(), "signing failed") {
			t.Fatalf("no anchor is expected, not a failure: %s", f.logs)
		}
	})
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// Each failure while minting keeps what is held and says why.
func TestTemporaryCertificateFailures(t *testing.T) {
	desiredErr := func(context.Context) ([]string, error) { return nil, errors.New("no projection") }
	noNames := func(context.Context) ([]string, error) { return nil, nil }

	t.Run("disabled, nothing desired, or no set", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		logs, log := newLogBuffer()
		for name, tc := range map[string]*publiccert.TemporaryCertificate{
			"disabled":      publiccert.NewTemporaryCertificate(false, time.Hour, f.certs, f.env.Leaves, f.mgr.DesiredNames, f.env.Clock.Now, log),
			"names fail":    publiccert.NewTemporaryCertificate(true, time.Hour, f.certs, f.env.Leaves, desiredErr, f.env.Clock.Now, log),
			"no names":      publiccert.NewTemporaryCertificate(true, time.Hour, f.certs, f.env.Leaves, noNames, f.env.Clock.Now, log),
			"default clock": publiccert.NewTemporaryCertificate(false, time.Hour, f.certs, f.env.Leaves, noNames, nil, nil),
		} {
			if got := tc.EnsureSafely(f.ctx); got != nil {
				t.Fatalf("%s: made %+v", name, got)
			}
		}
		if f.temp.EnsureSet(f.ctx, nil) != nil {
			t.Fatal("made a certificate for no set")
		}
		if !strings.Contains(logs.String(), "cannot compute desired names") {
			t.Fatalf("log = %s", logs)
		}
		if exists(f.certs.TemporaryStore().Dir()) {
			t.Fatal("a store was written")
		}
	})

	t.Run("signing fails", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		held := f.temp.EnsureSafely(f.ctx)
		f.env.Clock.Set(held.NotAfter.Add(-time.Hour)) // due
		f.env.Leaves.SetEntropy(failingReader{})
		defer f.env.Leaves.SetEntropy(nil)
		if got := f.temp.EnsureSafely(f.ctx); got == nil || got.Serial != held.Serial {
			t.Fatalf("EnsureSafely = %+v, want the held one kept", got)
		}
		if !strings.Contains(f.logs.String(), "temporary certificate: signing failed") {
			t.Fatalf("log = %s", f.logs)
		}
	})

	t.Run("key generation fails", func(t *testing.T) {
		// Go ignores a custom entropy source for key generation unless asked not to.
		t.Setenv("GODEBUG", "cryptocustomrand=1")
		f := newWildcardFixture(t, fixtureOptions{})
		f.temp.SetEntropy(failingReader{})
		if got := f.temp.EnsureSafely(f.ctx); got != nil {
			t.Fatalf("made %+v without entropy", got)
		}
		if !strings.Contains(f.logs.String(), "temporary certificate: key generation failed") {
			t.Fatalf("log = %s", f.logs)
		}
		f.temp.SetEntropy(nil)
		if f.temp.EnsureSafely(f.ctx) == nil {
			t.Fatal("the default entropy source was not restored")
		}
	})

	t.Run("the store cannot be written", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		must(t, os.MkdirAll(filepath.Dir(f.certs.TemporaryStore().Dir()), 0o755))
		must(t, os.WriteFile(f.certs.TemporaryStore().Dir(), nil, 0o600))
		if got := f.temp.EnsureSafely(f.ctx); got != nil {
			t.Fatalf("EnsureSafely = %+v", got)
		}
		if !strings.Contains(f.logs.String(), "temporary certificate: install failed") {
			t.Fatalf("log = %s", f.logs)
		}
	})

	t.Run("its own clock", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		at := testkit.StagedAt.Add(24 * time.Hour)
		f.temp.SetClock(func() time.Time { return at })
		made := f.temp.EnsureSafely(f.ctx)
		if made == nil {
			t.Fatal("nothing made")
		}
		// Installed at the temporary manager's clock: the version directory is named by it.
		ents, _ := os.ReadDir(filepath.Join(f.certs.TemporaryStore().Dir(), "versions"))
		if len(ents) != 1 || !strings.HasPrefix(ents[0].Name(), fmt.Sprint(at.UnixMilli())+"-") {
			t.Fatalf("versions = %v, want one named by %d", ents, at.UnixMilli())
		}
	})
}

// Reload keeps serving what it can and says what it cannot.
func TestWildcardReloadPaths(t *testing.T) {
	t.Run("an unreadable trusted store", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		spoilStore(t, f.certs.TrustedStore())
		if err := f.certs.Reload(f.ctx, publiccert.SourceImported); err == nil || !strings.Contains(err.Error(), "reload trusted public certificate") {
			t.Fatalf("Reload = %v", err)
		}
	})

	t.Run("a temporary certificate in the trusted store is refused", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		temp := f.temp.EnsureSafely(f.ctx)
		_, err := f.certs.TrustedStore().Install(keyOf(t, temp), temp.ChainPEM, f.env.Clock.Now())
		must(t, err)
		must(t, f.certs.Reload(f.ctx, publiccert.SourceImported))
		if f.certs.Trusted() != nil || f.certs.Current().Serial != temp.Serial {
			t.Fatal("a platform-CA certificate counts as Let's Encrypt")
		}
		if !strings.Contains(f.logs.String(), "refusing temporary platform-CA certificate found in trusted store") {
			t.Fatalf("log = %s", f.logs)
		}
	})

	t.Run("an unreadable temporary store", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		real := f.imported(t, 60)
		spoilStore(t, f.certs.TemporaryStore())
		must(t, f.certs.Reload(f.ctx, publiccert.SourceImported))
		if f.certs.Current().Serial != real.Serial || !strings.Contains(f.logs.String(), "failed to load temporary certificate from disk") {
			t.Fatalf("log = %s", f.logs)
		}
		if _, err := f.certs.ReloadTemporary(f.ctx, publiccert.SourceImported); err == nil {
			t.Fatal("ReloadTemporary succeeded on an unreadable store")
		}
	})

	t.Run("announcing and telling holders fail", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		temp := f.temp.EnsureSafely(f.ctx)
		f.le.serve(t, f.certs.TrustedStore(), temp.Names, f.env.Clock.Now(), 60)
		dropTable(t, f.env.Pool, "certificates_holder")
		dropTable(t, f.env.Pool, "certificates_public_serial")
		must(t, f.certs.Reload(f.ctx, publiccert.SourceImported))
		if f.certs.Trusted() == nil {
			t.Fatal("the Let's Encrypt certificate is not served while the database is down")
		}
		for _, line := range []string{"failed to record/announce public certificate", "failed to notify holders on temporary->trusted swap"} {
			if !strings.Contains(f.logs.String(), line) {
				t.Fatalf("no %q in %s", line, f.logs)
			}
		}
		// A temporary one minted now is still served, and the failed announcement logged.
		f.certs.Clear()
		_, err := f.certs.TemporaryStore().Install(keyOf(t, temp), temp.ChainPEM, f.env.Clock.Now())
		must(t, err)
		if got, err := f.certs.ReloadTemporary(f.ctx, publiccert.SourceOrdered); err != nil || got == nil {
			t.Fatalf("ReloadTemporary = %+v, %v", got, err)
		}
		if !strings.Contains(f.logs.String(), "failed to record/announce temporary certificate") {
			t.Fatalf("log = %s", f.logs)
		}
	})

	t.Run("a restart with only a temporary certificate seeds and serves it", func(t *testing.T) {
		own443 := publiccert.NewOwnPublicCertificate(nil, nil, func() time.Time { return testkit.StagedAt }, nil)
		seedDir := filepath.Join(t.TempDir(), "seed")
		f := newWildcardFixture(t, fixtureOptions{own443: own443, seedExport: publiccert.NewSeedExport(seedDir, nil)})
		temp := f.temp.EnsureSafely(f.ctx)
		// A fresh process on the same volume.
		own443 = publiccert.NewOwnPublicCertificate(nil, nil, func() time.Time { return testkit.StagedAt }, nil)
		seedDir = filepath.Join(t.TempDir(), "seed")
		again := publiccert.NewPublicCertificates(f.env.PublicDir, acme.ModeProduction, nil, nil, nil, own443, publiccert.NewSeedExport(seedDir, nil), nil, nil)
		must(t, again.Reload(f.ctx, publiccert.SourceImported))
		if again.Current().Serial != temp.Serial || own443.Serial() != temp.Serial || exportedFile(t, seedDir, "tls.crt") != temp.ChainPEM {
			t.Fatal("the temporary certificate is not served, offered and exported at the restart")
		}
	})

	t.Run("Clear forgets every set", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		f.temp.EnsureSafely(f.ctx)
		set, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.qits.wohlben.eu"})
		must(t, err)
		f.certs.Clear()
		if f.certs.Current() != nil || f.certs.OwnSet("qits-public") != nil || !set.Dropped() || len(f.certs.OwnSets()) != 0 {
			t.Fatal("Clear kept state")
		}
	})
}

// Ported from OwnStoreTest: the startup line says what the own store holds, and
// never prints key material.
func TestOwnStoreReport(t *testing.T) {
	writeAccountKey := func(t *testing.T, dir string, content []byte) {
		p := filepath.Join(dir, "acme", "production", "account.key")
		must(t, os.MkdirAll(filepath.Dir(p), 0o700))
		must(t, os.WriteFile(p, content, 0o600))
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	for _, tc := range []struct {
		name    string
		mode    acme.Mode
		account []byte
		serve   bool
		want    string
	}{
		{"mode off", acme.ModeOff, nil, false, "own store: ACME mode off; this service orders nothing"},
		{"no account key", acme.ModeProduction, nil, true, "own store: NO production ACME account key at "},
		{"unreadable account key", acme.ModeProduction, []byte("garbage"), false, "own store: unreadable production ACME account key at "},
		{"present", acme.ModeProduction, pkcs8(t, key), true, "own store: the production ACME account key is present (public key sha256 "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			logs, log := newLogBuffer()
			certs := publiccert.NewPublicCertificates(dir, tc.mode, nil, nil, nil, nil, nil, nil, log)
			if tc.account != nil {
				writeAccountKey(t, dir, tc.account)
			}
			var served *acme.LoadedPair
			if tc.serve {
				now := time.Now()
				served = letsEncryptCA(t).serve(t, certs.TrustedStore(), []string{"*.wohlben.eu"}, now, 76)
				must(t, certs.Reload(context.Background(), publiccert.SourceImported))
			}
			out := logs.String()
			certs.LogOwnStoreReport()
			line := strings.TrimPrefix(logs.String(), out)
			if !strings.Contains(line, tc.want) || strings.Contains(line, "PRIVATE") {
				t.Fatalf("report = %s", line)
			}
			if served != nil && !strings.Contains(line, "serves certificate "+served.Serial+" until ") {
				t.Fatalf("report does not name the served serial: %s", line)
			}
			if served == nil && tc.mode != acme.ModeOff && !strings.Contains(line, "holds no Let's Encrypt certificate") {
				t.Fatalf("report = %s", line)
			}
			// Whatever the report says, the store still serves.
			if served != nil && certs.Current().Serial != served.Serial {
				t.Fatal("the store does not serve its certificate")
			}
		})
	}
}

// Holder bookkeeping without a database is a no-op, and with a failing one returns the error.
func TestHolderBookkeeping(t *testing.T) {
	ctx := context.Background()
	t.Run("no database", func(t *testing.T) {
		certs := publiccert.NewPublicCertificates(t.TempDir(), acme.ModeOff, nil, nil, nil, nil, nil, nil, nil)
		must(t, certs.RecordHolderAcknowledgement(ctx, "h", "01"))
		must(t, certs.RecordHolderServed(ctx, "h", "01"))
		if hs, err := certs.ListHolders(ctx); err != nil || len(hs) != 0 {
			t.Fatalf("ListHolders = %v, %v", hs, err)
		}
		if hs, err := certs.ListHoldersOfSet(ctx, "x"); err != nil || len(hs) != 0 {
			t.Fatalf("ListHoldersOfSet = %v, %v", hs, err)
		}
		if certs.SerialExists(ctx, "01") {
			t.Fatal("a serial exists without a database")
		}
		must(t, certs.LoadOwnSets(ctx))
		must(t, certs.PassExpiring(ctx))
		must(t, certs.PassTemporaryHolders(ctx))
	})
	t.Run("the wall clock stamps seen_at", func(t *testing.T) {
		pool := testkit.Database(t)
		certs := publiccert.NewPublicCertificates(t.TempDir(), acme.ModeOff, pool, nil, nil, nil, nil, nil, nil)
		must(t, certs.RecordHolderServed(ctx, "h", "01"))
		hs, err := certs.ListHolders(ctx)
		if err != nil || len(hs) != 1 || time.Since(hs[0].SeenAt) > time.Minute {
			t.Fatalf("ListHolders = %+v, %v", hs, err)
		}
	})
	t.Run("a failing database", func(t *testing.T) {
		pool := testkit.Database(t)
		certs := publiccert.NewPublicCertificates(t.TempDir(), acme.ModeOff, pool, nil, nil, nil, nil, nil, nil)
		dropTable(t, pool, "certificates_holder")
		if certs.RecordHolderAcknowledgement(ctx, "h", "01") == nil || certs.RecordHolderServed(ctx, "h", "01") == nil {
			t.Fatal("recording a holder succeeded without its table")
		}
		if _, err := certs.ListHolders(ctx); err == nil {
			t.Fatal("ListHolders succeeded")
		}
		if _, err := certs.ListHoldersOfSet(ctx, "wildcard"); err == nil {
			t.Fatal("ListHoldersOfSet succeeded")
		}
		pool.Close()
		if certs.RecordHolderAcknowledgement(ctx, "h", "01") == nil {
			t.Fatal("recording a holder succeeded on a closed pool")
		}
	})
	t.Run("a refused upsert is returned", func(t *testing.T) {
		pool := testkit.Database(t)
		if _, err := pool.Exec(ctx, `alter table certificates_holder add constraint no_gone check (serial <> 'gone')`); err != nil {
			t.Fatal(err)
		}
		certs := publiccert.NewPublicCertificates(t.TempDir(), acme.ModeOff, pool, nil, nil, nil, nil, nil, nil)
		if err := certs.RecordHolderAcknowledgement(ctx, "h", "gone"); err == nil {
			t.Fatal("a refused upsert was not returned")
		}
	})
}

// Ported from WriterCutoverTest and OwnStoreTest#withoutTheOldVolumeTheOwnStoreServesAndRenewsAlone:
// a valid imported certificate orders nothing; inside the renewal window the
// writer orders the desired names into the production store.
func TestWriterRenewsOnlyInsideTheRenewalWindow(t *testing.T) {
	f := newWildcardFixture(t, fixtureOptions{})
	held := f.imported(t, 76)
	if f.certs.TrustedStore().Dir() != filepath.Join(f.env.PublicDir, "production") {
		t.Fatalf("trusted store = %s", f.certs.TrustedStore().Dir())
	}
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeCurrent || len(f.orders()) != 0 {
		t.Fatalf("Reconcile = %s with %d orders, want CURRENT and none", got, len(f.orders()))
	}
	if f.certs.Current().Serial != held.Serial {
		t.Fatal("the imported certificate is not served")
	}

	due := f.imported(t, 20)
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
		t.Fatalf("Reconcile = %s, want ORDERED", got)
	}
	o := f.orders()
	if len(o) != 1 || !slices.Equal(o[0].names, f.desired(t)) || o[0].dest != f.certs.TrustedStore().Dir() {
		t.Fatalf("orders = %+v", o)
	}
	if f.certs.Current().Serial == due.Serial {
		t.Fatal("the renewed certificate is not served")
	}
	if !strings.Contains(f.logs.String(), "reason=\"expires ") {
		t.Fatalf("the order does not say why: %s", f.logs)
	}
}

// Ported from SeedExportTest#aWriterOnAnEmptyStoreExportsTheTemporaryCertificateThenTheOrderedOne
// and #theSameSerialIsWrittenOnceAndOldVersionsArePruned.
func TestAWriterOnAnEmptyStoreExportsTheTemporaryThenTheOrderedCertificate(t *testing.T) {
	seed := filepath.Join(t.TempDir(), "seed")
	f := newWildcardFixture(t, fixtureOptions{seedExport: publiccert.NewSeedExport(seed, nil)})
	temp := f.temp.EnsureSafely(f.ctx)
	if exportedFile(t, seed, "tls.crt") != temp.ChainPEM || exportedFile(t, seed, "tls.key") != temp.KeyPEM {
		t.Fatal("the temporary certificate is not exported")
	}
	// The temporary certificate never counts: the writer orders.
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered || len(f.orders()) != 1 {
		t.Fatalf("Reconcile = %s with %d orders", got, len(f.orders()))
	}
	real := f.certs.Trusted()
	if exportedFile(t, seed, "tls.crt") != real.ChainPEM || exportedFile(t, seed, "tls.key") != real.KeyPEM {
		t.Fatal("the ordered certificate is not exported")
	}
	if target, _ := filepath.EvalSymlinks(filepath.Join(seed, "current")); target != filepath.Join(seed, "versions", real.Serial) {
		t.Fatalf("current -> %s", target)
	}

	// A third serial: the oldest version goes, the previous one stays.
	f.env.Clock.Set(real.NotAfter.Add(-time.Hour))
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
		t.Fatalf("Reconcile = %s", got)
	}
	renewed := f.certs.Trusted()
	want := []string{real.Serial, renewed.Serial}
	slices.Sort(want)
	if got := versionsIn(t, seed); !slices.Equal(got, want) {
		t.Fatalf("versions = %v, want %v", got, want)
	}
	fi, _ := os.Stat(filepath.Join(seed, "versions", renewed.Serial))
	must(t, f.certs.Reload(f.ctx, publiccert.SourceOrdered))
	if fi2, _ := os.Stat(filepath.Join(seed, "versions", renewed.Serial)); !fi2.ModTime().Equal(fi.ModTime()) {
		t.Fatal("reading the same store again rewrote the export")
	}
}

func TestDueReason(t *testing.T) {
	le, staging := letsEncryptCA(t), stagingCA(t)
	now := testkit.StagedAt
	names := []string{"wohlben.eu", "*.wohlben.eu"}
	fresh := le.loaded(t, names, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	expiring := le.loaded(t, names, now.Add(-time.Hour), now.Add(20*24*time.Hour))
	stagingPair := staging.loaded(t, names, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	manager := func(mode acme.Mode) *publiccert.Manager {
		return publiccert.NewManager(publiccert.ManagerConfig{Mode: mode, Domain: "wohlben.eu"}, nil, nil, nil, nil,
			func() time.Time { return now }, nil)
	}
	for _, tc := range []struct {
		mode    acme.Mode
		held    *acme.LoadedPair
		desired []string
		want    string
	}{
		{acme.ModeOff, nil, names, ""},
		{acme.ModeProduction, nil, names, "no certificate"},
		{acme.ModeProduction, fresh, append([]string{"*.acme.wohlben.eu"}, names...), "missing 1 name(s): *.acme.wohlben.eu"},
		{acme.ModeProduction, expiring, names, "expires " + expiring.NotAfter.Format(time.RFC3339)},
		{acme.ModeProduction, stagingPair, names, "a staging certificate while the mode is production"},
		{acme.ModeProduction, fresh, names, ""},
		{acme.ModeStaging, fresh, append([]string{"*.acme.wohlben.eu"}, names...), ""},
		{acme.ModeStaging, stagingPair, names, ""},
	} {
		held := "nil"
		if tc.held != nil {
			held = tc.held.Issuer
		}
		t.Run(fmt.Sprintf("%s/%s", tc.mode, held), func(t *testing.T) {
			if got := manager(tc.mode).DueReason(tc.held, tc.desired); got != tc.want {
				t.Fatalf("DueReason = %q, want %q", got, tc.want)
			}
		})
	}

	// The default clock is the wall clock.
	wall := publiccert.NewManager(publiccert.ManagerConfig{Mode: acme.ModeProduction}, nil, nil, nil, nil, nil, nil)
	nowPair := le.loaded(t, names, time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
	if got := wall.DueReason(nowPair, names); got != "" {
		t.Fatalf("DueReason under the wall clock = %q", got)
	}
}

func TestDesiredNames(t *testing.T) {
	t.Run("no domain", func(t *testing.T) {
		m := publiccert.NewManager(publiccert.ManagerConfig{Mode: acme.ModeProduction, Domain: " "}, nil, nil, nil, nil, nil, nil)
		if _, err := m.DesiredNames(context.Background()); err == nil {
			t.Fatal("names without a domain")
		}
	})
	t.Run("without a projection only the pinned names", func(t *testing.T) {
		m := publiccert.NewManager(publiccert.ManagerConfig{Domain: "wohlben.eu"}, nil, nil, nil, nil, nil, nil)
		names, err := m.DesiredNames(context.Background())
		if err != nil || !slices.Contains(names, "*.qits.wohlben.eu") {
			t.Fatalf("DesiredNames = %v, %v", names, err)
		}
	})
	t.Run("too many undroppable names", func(t *testing.T) {
		extra := make([]string, 101)
		for i := range extra {
			extra[i] = fmt.Sprintf("n%d.wohlben.eu", i)
		}
		m := publiccert.NewManager(publiccert.ManagerConfig{Domain: "wohlben.eu", AdditionalNames: extra}, nil, nil, nil, nil, nil, nil)
		if _, err := m.DesiredNames(context.Background()); err == nil {
			t.Fatal("more than 100 undroppable names were accepted")
		}
	})
	t.Run("the SAN cap", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		at := f.env.Clock.Now()
		add := func(from, to int) {
			for i := from; i < to; i++ {
				if _, err := f.env.Projects.Apply(f.ctx, fmt.Sprintf("p%03d", i), "", true, true, "e", at.Add(time.Duration(i)*time.Second)); err != nil {
					t.Fatal(err)
				}
			}
		}
		add(0, 45) // two names each
		names := f.desired(t)
		if len(names) <= 90 || len(names) > 100 || !strings.Contains(f.logs.String(), "approaching 100-SAN cap") {
			t.Fatalf("%d names; log = %s", len(names), f.logs)
		}
		add(45, 60)
		names = f.desired(t)
		if len(names) > 100 || !strings.Contains(f.logs.String(), "SAN cap (100) reached; dropping projects") ||
			!strings.Contains(f.logs.String(), "p059 (*.p059.wohlben.eu, *.dev.p059.wohlben.eu)") {
			t.Fatalf("%d names; log = %s", len(names), f.logs)
		}
		if slices.Contains(names, "*.p059.wohlben.eu") || !slices.Contains(names, "*.p000.wohlben.eu") {
			t.Fatal("the newest projects are not the ones dropped")
		}
	})
	t.Run("the projection fails", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		dropTable(t, f.env.Pool, "certificates_project")
		if _, err := f.mgr.DesiredNames(f.ctx); err == nil || !strings.Contains(err.Error(), "list present projects") {
			t.Fatalf("DesiredNames = %v", err)
		}
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed {
			t.Fatalf("Reconcile = %s, want FAILED", got)
		}
	})
}

// Each way the wildcard's reconcile can fail or yield is reported as such.
func TestWildcardReconcileOutcomes(t *testing.T) {
	t.Run("mode off orders nothing", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{mode: acme.ModeOff})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOff || len(f.orders()) != 0 {
			t.Fatalf("Reconcile = %s", got)
		}
	})
	t.Run("staging mode keeps a production certificate", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{mode: acme.ModeStaging})
		if f.certs.TrustedStore().Dir() != filepath.Join(f.env.PublicDir, "staging") {
			t.Fatalf("trusted store = %s", f.certs.TrustedStore().Dir())
		}
		f.imported(t, 60)
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeCurrent {
			t.Fatalf("Reconcile = %s", got)
		}
	})
	t.Run("another task holds the lease", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		if _, err := f.env.Pool.Exec(f.ctx, `insert into certificates_acme_lease (lease_name, owner_id, expires_at) values ('certificate', 'other', $1)`,
			f.env.Clock.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeBusy || len(f.orders()) != 0 {
			t.Fatalf("Reconcile = %s", got)
		}
		// The lease expires: this task takes it.
		f.env.Clock.Set(f.env.Clock.Now().Add(2 * time.Hour))
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
			t.Fatalf("Reconcile after the lease expired = %s", got)
		}
	})
	t.Run("the lease cannot be read", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		dropTable(t, f.env.Pool, "certificates_acme_lease")
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed || !strings.Contains(f.logs.String(), "acquire lease failed") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
	})
	t.Run("a reconcile already runs", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		var inner publiccert.ReconcileOutcome
		f.setNext(func(ctx context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
			inner = f.mgr.Reconcile(ctx)
			return f.letsEncrypt(names, dest)
		})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered || inner != publiccert.OutcomeBusy {
			t.Fatalf("outer = %s, inner = %s; want ORDERED and BUSY", got, inner)
		}
	})
	t.Run("no orders client", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		m := publiccert.NewManager(publiccert.ManagerConfig{Mode: acme.ModeProduction, Domain: "wohlben.eu"}, nil, nil, f.certs, nil, f.env.Clock.Now, nil)
		if got := m.Reconcile(f.ctx); got != publiccert.OutcomeFailed {
			t.Fatalf("Reconcile = %s", got)
		}
	})
	t.Run("the order fails", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		f.setNext(func(context.Context, []string, *acme.PemCertificateStore) (*acme.LoadedPair, error) {
			return nil, errors.New("rate limited")
		})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed || !strings.Contains(f.logs.String(), "rate limited") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
		// The lease was released: the next pass can order.
		f.setNext(nil)
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
			t.Fatalf("Reconcile after a failure = %s", got)
		}
	})
	t.Run("the ordered certificate cannot be read back", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		f.setNext(func(_ context.Context, _ []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
			spoilStore(t, dest)
			return nil, nil
		})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed || !strings.Contains(f.logs.String(), "reload after ACME order failed") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
	})
	t.Run("an unreadable store under the lease still orders", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		spoilStore(t, f.certs.TrustedStore())
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered || !strings.Contains(f.logs.String(), "reload under lease failed") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
	})
	t.Run("another replica already renewed", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		// On disk, not yet loaded by this process.
		f.le.serve(t, f.certs.TrustedStore(), f.desired(t), f.env.Clock.Now(), 60)
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeCurrent || len(f.orders()) != 0 {
			t.Fatalf("Reconcile = %s with %d orders", got, len(f.orders()))
		}
	})
	t.Run("the lease cannot be released", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		f.setNext(func(_ context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
			dropTable(t, f.env.Pool, "certificates_acme_lease")
			return f.letsEncrypt(names, dest)
		})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered || !strings.Contains(f.logs.String(), "release ACME lease failed") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
	})
	t.Run("without a database the lease is always this task's", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{})
		m := publiccert.NewManager(publiccert.ManagerConfig{Mode: acme.ModeProduction, Domain: "wohlben.eu"}, nil, nil, f.certs, funcOrders(f.order), f.env.Clock.Now, nil)
		if got := m.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
			t.Fatalf("Reconcile = %s", got)
		}
	})
}

// RequestReconcile coalesces requests into one pass after the debounce, and
// asks again when the pass found another one running.
func TestRequestReconcileDebounces(t *testing.T) {
	f := newWildcardFixture(t, fixtureOptions{debounce: time.Millisecond})
	started := make(chan struct{}, 8)
	release := make(chan struct{})
	var calls atomic.Int32
	f.setNext(func(context.Context, []string, *acme.PemCertificateStore) (*acme.LoadedPair, error) {
		started <- struct{}{}
		if calls.Add(1) == 1 {
			<-release
		}
		return nil, errors.New("try again")
	})
	waitStarted := func(within time.Duration) bool {
		select {
		case <-started:
			return true
		case <-time.After(within):
			return false
		}
	}

	// A pass holds the reconcile while the requests come in.
	done := make(chan publiccert.ReconcileOutcome, 1)
	go func() { done <- f.mgr.Reconcile(f.ctx) }()
	if !waitStarted(5 * time.Second) {
		t.Fatal("the first pass never ordered")
	}
	f.mgr.RequestReconcile(f.ctx)
	f.mgr.RequestReconcile(f.ctx) // coalesced
	// The debounced pass (at least one second) finds the first still running and asks again.
	time.Sleep(1500 * time.Millisecond)
	close(release)
	if got := <-done; got != publiccert.OutcomeFailed {
		t.Fatalf("first pass = %s", got)
	}
	if !waitStarted(5 * time.Second) {
		t.Fatal("the busy pass was not asked again")
	}
	// Exactly one retry: the two requests made one timer.
	if waitStarted(1500 * time.Millisecond) {
		t.Fatal("a coalesced request ran a pass of its own")
	}

	// A request whose context ends first runs nothing.
	ctx, cancel := context.WithCancel(f.ctx)
	f.mgr.RequestReconcile(ctx)
	cancel()
	if waitStarted(1500 * time.Millisecond) {
		t.Fatal("a cancelled request ran a pass")
	}
}
