package publiccert_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-eventstream-golib"
)

const ownName = "public.qits.wohlben.eu"

func newOwnSetFixture(t *testing.T) *wildcardFixture {
	t.Helper()
	return newWildcardFixture(t, fixtureOptions{ownOrdersPerWeek: 20})
}

func (f *wildcardFixture) register(t *testing.T, app string, names ...string) *publiccert.CertSet {
	t.Helper()
	set, _, err := f.certs.RegisterOwnSet(f.ctx, app, names)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestOwnSetRegistration(t *testing.T) {
	f := newOwnSetFixture(t)

	t.Run("unfit requests", func(t *testing.T) {
		for _, tc := range []struct {
			app   string
			names []string
		}{
			{"wildcard", []string{ownName}},
			{"Bad_Name", []string{ownName}},
			{"", []string{ownName}},
			{"qits-public", nil},
		} {
			if _, _, err := f.certs.RegisterOwnSet(f.ctx, tc.app, tc.names); err == nil {
				t.Fatalf("RegisterOwnSet(%q, %v) was accepted", tc.app, tc.names)
			}
		}
		if f.certs.Set(publiccert.WildcardSet) != f.certs.Wildcard() || !f.certs.Wildcard().IsWildcard() ||
			f.certs.Wildcard().Names() != nil || f.certs.Set("qits-public") != nil {
			t.Fatal("Set does not tell the wildcard from an unregistered own set")
		}
	})

	t.Run("an own set is never served the wildcard (503 while empty)", func(t *testing.T) {
		f.imported(t, 60)
		f.env.StageAnchors(t) // no temporary pair can be made either
		defer f.env.StageAnchors(t, testkit.ActiveFixtureID)
		set := f.register(t, "qits-empty", "empty.qits.wohlben.eu")
		if f.temp.EnsureSet(f.ctx, set) != nil || set.Current() != nil || f.certs.Set("qits-empty") != set {
			t.Fatalf("an empty own set serves %+v", set.Current())
		}
		if set.IsWildcard() || set.Name() != "qits-empty" || set.Dir() != filepath.Join(f.env.PublicDir, "own", "qits-empty") {
			t.Fatalf("set = %s at %s", set.Name(), set.Dir())
		}
	})

	t.Run("the same names in another order are no change", func(t *testing.T) {
		f.register(t, "qits-public", ownName, "public.dev.qits.wohlben.eu")
		_, changed, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{"public.dev.qits.wohlben.eu", ownName})
		if err != nil || changed {
			t.Fatalf("changed = %v, %v", changed, err)
		}
		_, changed, err = f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{ownName})
		if err != nil || !changed {
			t.Fatalf("changed = %v, %v; want a change", changed, err)
		}
	})

	t.Run("another replica registered the names first", func(t *testing.T) {
		replica := publiccert.NewPublicCertificates(f.env.PublicDir, acme.ModeProduction, f.env.Pool, nil, nil, nil, nil, f.env.Clock.Now, nil)
		if _, _, err := replica.RegisterOwnSet(f.ctx, "qits-public", []string{ownName, "extra.qits.wohlben.eu"}); err != nil {
			t.Fatal(err)
		}
		set, changed, err := f.certs.RegisterOwnSet(f.ctx, "qits-public", []string{ownName, "extra.qits.wohlben.eu"})
		if err != nil || !changed || !slices.Equal(set.Names(), []string{ownName, "extra.qits.wohlben.eu"}) {
			t.Fatalf("changed = %v, names = %v, %v; this replica's set did change", changed, set.Names(), err)
		}
	})

	t.Run("an unreadable store is logged and the set still registered", func(t *testing.T) {
		spoilStore(t, acme.NewPemCertificateStore(filepath.Join(f.env.PublicDir, "own", "qits-spoiled", "production")))
		set := f.register(t, "qits-spoiled", "spoiled.qits.wohlben.eu")
		if set == nil || !strings.Contains(f.logs.String(), "own certificate set: loading its stores failed") {
			t.Fatalf("log = %s", f.logs)
		}
	})

	t.Run("the database refuses", func(t *testing.T) {
		if _, err := f.env.Pool.Exec(f.ctx, `alter table certificates_own_set add constraint no_refused check (application <> 'qits-refused')`); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-refused", []string{ownName}); err == nil || !strings.Contains(err.Error(), "upsert own set") {
			t.Fatalf("RegisterOwnSet = %v", err)
		}
		dropTable(t, f.env.Pool, "certificates_own_set")
		if _, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-other", []string{ownName}); err == nil || !strings.Contains(err.Error(), "read own set") {
			t.Fatalf("RegisterOwnSet = %v", err)
		}
		if err := f.certs.LoadOwnSets(f.ctx); err == nil || !strings.Contains(err.Error(), "list own sets") {
			t.Fatalf("LoadOwnSets = %v", err)
		}
	})
}

// An own set serves only a pair that covers its registered names, and asks for
// a new order when the names change either way.
func TestOwnSetServesOnlyAPairForItsNames(t *testing.T) {
	f := newOwnSetFixture(t)
	set := f.register(t, "qits-public", ownName, "public.dev.qits.wohlben.eu")
	if got := f.mgr.OwnDueReason(set); got != "no certificate" {
		t.Fatalf("OwnDueReason = %q", got)
	}
	f.le.serve(t, set.TrustedStore(), []string{ownName, "public.dev.qits.wohlben.eu"}, f.env.Clock.Now(), 60)
	must(t, f.certs.ReloadSet(f.ctx, set, publiccert.SourceImported))
	held := set.Trusted()
	if held == nil || f.mgr.OwnDueReason(set) != "" {
		t.Fatalf("held = %+v, due = %q", held, f.mgr.OwnDueReason(set))
	}

	// A name dropped: the pair still covers the set and is served until the re-order lands.
	f.register(t, "qits-public", ownName)
	if set.Current() != held {
		t.Fatal("the held pair stopped being served when a name was dropped")
	}
	if got := f.mgr.OwnDueReason(set); got != "names changed: no longer public.dev.qits.wohlben.eu" {
		t.Fatalf("OwnDueReason = %q", got)
	}
	// A name added: the pair no longer covers the set and is not served.
	f.register(t, "qits-public", ownName, "new.qits.wohlben.eu")
	if set.Trusted() != nil || set.Current() != nil {
		t.Fatal("a pair missing a registered name is served")
	}
	off := publiccert.NewManager(publiccert.ManagerConfig{Mode: acme.ModeOff}, nil, nil, f.certs, nil, f.env.Clock.Now, nil)
	if got := off.OwnDueReason(set); got != "" {
		t.Fatalf("OwnDueReason with mode off = %q", got)
	}
}

func TestDeleteOwnSetFailures(t *testing.T) {
	t.Run("the delete is refused", func(t *testing.T) {
		f := newOwnSetFixture(t)
		set := f.register(t, "qits-public", ownName)
		if _, err := f.env.Pool.Exec(f.ctx, `
			create function refuse_delete() returns trigger language plpgsql as $$
			begin raise exception 'refused at commit'; end $$;
			create constraint trigger refuse_delete after delete on certificates_own_set
				deferrable initially deferred for each row execute function refuse_delete();`); err != nil {
			t.Fatal(err)
		}
		if _, err := f.certs.DeleteOwnSet(f.ctx, "qits-public"); err == nil || !strings.Contains(err.Error(), "refused at commit") {
			t.Fatalf("DeleteOwnSet = %v", err)
		}
		if f.certs.OwnSet("qits-public") != set || set.Dropped() {
			t.Fatal("a set whose delete failed was dropped anyway")
		}
	})
	for _, table := range []string{"certificates_holder", "certificates_own_set"} {
		t.Run("without "+table, func(t *testing.T) {
			f := newOwnSetFixture(t)
			f.register(t, "qits-public", ownName)
			dropTable(t, f.env.Pool, table)
			if _, err := f.certs.DeleteOwnSet(f.ctx, "qits-public"); err == nil {
				t.Fatal("DeleteOwnSet succeeded")
			}
			if f.certs.OwnSet("qits-public") == nil {
				t.Fatal("dropped although the database kept it")
			}
		})
	}
	t.Run("a closed pool", func(t *testing.T) {
		pool := testkit.Database(t)
		certs := publiccert.NewPublicCertificates(t.TempDir(), acme.ModeProduction, pool, nil, nil, nil, nil, nil, nil)
		pool.Close()
		if _, err := certs.DeleteOwnSet(context.Background(), "qits-public"); err == nil {
			t.Fatal("DeleteOwnSet succeeded on a closed pool")
		}
	})
	t.Run("without a database only memory and disk", func(t *testing.T) {
		dir := t.TempDir()
		certs := publiccert.NewPublicCertificates(dir, acme.ModeStaging, nil, nil, nil, nil, nil, nil, nil)
		set, changed, err := certs.RegisterOwnSet(context.Background(), "qits-public", []string{ownName})
		if err != nil || !changed || set.TrustedStore().Dir() != filepath.Join(dir, "own", "qits-public", "staging") {
			t.Fatalf("RegisterOwnSet = %+v, %v, %v", set, changed, err)
		}
		if existed, err := certs.DeleteOwnSet(context.Background(), "qits-public"); err != nil || !existed {
			t.Fatalf("DeleteOwnSet = %v, %v", existed, err)
		}
	})
}

func TestLoadOwnSetsSkipsWhatItCannotUse(t *testing.T) {
	f := newOwnSetFixture(t)
	f.register(t, "qits-public", ownName)
	f.register(t, "qits-spoiled", "spoiled.qits.wohlben.eu")
	spoilStore(t, acme.NewPemCertificateStore(filepath.Join(f.env.PublicDir, "own", "qits-spoiled", "production")))
	if _, err := f.env.Pool.Exec(f.ctx, `insert into certificates_own_set (application, names, registered_at, updated_at) values ('Not A Slug', 'x.qits.wohlben.eu', now(), now())`); err != nil {
		t.Fatal(err)
	}
	logs, log := newLogBuffer()
	again := publiccert.NewPublicCertificates(f.env.PublicDir, acme.ModeProduction, f.env.Pool, nil, nil, nil, nil, f.env.Clock.Now, log)
	must(t, again.LoadOwnSets(f.ctx))
	var names []string
	for _, s := range again.OwnSets() {
		names = append(names, s.Name())
	}
	if !slices.Equal(names, []string{"qits-public", "qits-spoiled"}) {
		t.Fatalf("loaded %v", names)
	}
	for _, line := range []string{"unfit name in the database; ignored", "own certificate set: loading its stores failed"} {
		if !strings.Contains(logs.String(), line) {
			t.Fatalf("no %q in %s", line, logs)
		}
	}
	// Loading again keeps the sets it already has.
	first := again.OwnSet("qits-public")
	must(t, again.LoadOwnSets(f.ctx))
	if again.OwnSet("qits-public") != first {
		t.Fatal("a second load replaced a loaded set")
	}
}

// ReloadSet behaves for an own set as Reload does for the wildcard.
func TestOwnSetReloadPaths(t *testing.T) {
	t.Run("nil and the wildcard", func(t *testing.T) {
		f := newOwnSetFixture(t)
		must(t, f.certs.ReloadSet(f.ctx, nil, publiccert.SourceImported))
		real := f.le.serve(t, f.certs.TrustedStore(), f.desired(t), f.env.Clock.Now(), 60)
		must(t, f.certs.ReloadSet(f.ctx, f.certs.Wildcard(), publiccert.SourceImported))
		if f.certs.Current().Serial != real.Serial {
			t.Fatal("ReloadSet of the wildcard did not reload it")
		}
	})
	t.Run("an unreadable store", func(t *testing.T) {
		f := newOwnSetFixture(t)
		set := f.register(t, "qits-public", ownName)
		tmp := f.temp.EnsureSet(f.ctx, set)
		spoilStore(t, set.TemporaryStore())
		must(t, f.certs.ReloadSet(f.ctx, set, publiccert.SourceImported))
		if !strings.Contains(f.logs.String(), "failed to load temporary certificate from disk") || set.Current() != tmp {
			t.Fatalf("log = %s", f.logs)
		}
		spoilStore(t, set.TrustedStore())
		if err := f.certs.ReloadSet(f.ctx, set, publiccert.SourceImported); err == nil || !strings.Contains(err.Error(), "own set qits-public") {
			t.Fatalf("ReloadSet = %v", err)
		}
	})
	t.Run("a temporary pair in the trusted store is refused", func(t *testing.T) {
		f := newOwnSetFixture(t)
		set := f.register(t, "qits-public", ownName)
		tmp := f.temp.EnsureSet(f.ctx, set)
		_, err := set.TrustedStore().Install(keyOf(t, tmp), tmp.ChainPEM, f.env.Clock.Now())
		must(t, err)
		must(t, f.certs.ReloadSet(f.ctx, set, publiccert.SourceImported))
		if set.Trusted() != nil || !strings.Contains(f.logs.String(), "refusing temporary platform-CA certificate found in trusted store") {
			t.Fatalf("log = %s", f.logs)
		}
	})
	t.Run("announcing and telling holders fail at the swap", func(t *testing.T) {
		f := newOwnSetFixture(t)
		set := f.register(t, "qits-public", ownName)
		tmp := f.temp.EnsureSet(f.ctx, set)
		must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-public", tmp.Serial))
		f.le.serve(t, set.TrustedStore(), []string{ownName}, f.env.Clock.Now(), 60)
		dropTable(t, f.env.Pool, "certificates_holder")
		dropTable(t, f.env.Pool, "certificates_public_serial")
		must(t, f.certs.ReloadSet(f.ctx, set, publiccert.SourceOrdered))
		if set.Trusted() == nil {
			t.Fatal("the Let's Encrypt pair is not served while the database is down")
		}
		for _, line := range []string{
			"own set qits-public: the temporary certificate " + tmp.Serial + " (platform CA) is replaced by the Let's Encrypt certificate",
			"failed to record/announce public certificate",
			"failed to notify holders on temporary->trusted swap",
		} {
			if !strings.Contains(f.logs.String(), line) {
				t.Fatalf("no %q in %s", line, f.logs)
			}
		}
		// The pass over every set reports each failing set.
		err := f.certs.PassExpiring(f.ctx)
		if err == nil || !strings.Contains(err.Error(), "own set qits-public") {
			t.Fatalf("PassExpiring = %v", err)
		}
		if _, err := f.certs.ListHoldersOfSet(f.ctx, "qits-public"); err == nil {
			t.Fatal("ListHoldersOfSet succeeded")
		}
	})
	t.Run("a temporary pair minted while the database is down", func(t *testing.T) {
		f := newOwnSetFixture(t)
		set := f.register(t, "qits-public", ownName)
		dropTable(t, f.env.Pool, "certificates_public_serial")
		if f.temp.EnsureSet(f.ctx, set) == nil || !strings.Contains(f.logs.String(), "failed to record/announce temporary certificate") {
			t.Fatalf("log = %s", f.logs)
		}
	})
}

// The daily and hourly passes go over the wildcard and every own set, and a
// failing set does not stop the others.
func TestPassesCoverEverySet(t *testing.T) {
	f := newOwnSetFixture(t)
	a := f.register(t, "qits-a", "a.qits.wohlben.eu")
	b := f.register(t, "qits-b", "b.qits.wohlben.eu")
	f.temp.EnsureOwnSets(f.ctx)
	wild := f.temp.EnsureSafely(f.ctx)
	if a.Current() == nil || b.Current() == nil || wild == nil {
		t.Fatal("EnsureOwnSets did not mint for every own set")
	}
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-a", a.Current().Serial))
	tmpB := b.Current()
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-b", tmpB.Serial))
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-mirror", wild.Serial))

	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
		t.Fatalf("Reconcile = %s", got)
	}
	f.bus.reset()
	must(t, f.certs.PassExpiring(f.ctx))
	var told []string
	for _, e := range f.bus.expiring() {
		told = append(told, e.Set+"/"+e.Holder)
	}
	slices.Sort(told)
	if !slices.Equal(told, []string{"qits-a/application:qits-a", "qits-b/application:qits-b", "wildcard/application:qits-mirror"}) {
		t.Fatalf("told %v", told)
	}

	if hs, err := f.certs.ListHoldersOfSet(f.ctx, "qits-a"); err != nil || len(hs) != 1 || hs[0].Holder != "application:qits-a" {
		t.Fatalf("ListHoldersOfSet = %+v, %v", hs, err)
	}

	dropTable(t, f.env.Pool, "certificates_holder")
	err := f.certs.PassTemporaryHolders(f.ctx)
	if err == nil || !strings.Contains(err.Error(), "own set qits-a") || !strings.Contains(err.Error(), "own set qits-b") {
		t.Fatalf("PassTemporaryHolders = %v", err)
	}
	// The daily pass reports the wildcard's failure and each own set's.
	err = f.certs.PassExpiring(f.ctx)
	if err == nil || strings.Count(err.Error(), "\n") != 2 || !strings.Contains(err.Error(), "own set qits-b") {
		t.Fatalf("PassExpiring = %v", err)
	}
}

// A set dropped while its temporary pair is minted leaves nothing behind.
func TestAnOwnSetDroppedWhileMintingLeavesNothing(t *testing.T) {
	f := newOwnSetFixture(t)
	set := f.register(t, "qits-public", ownName)
	f.bus.hook = func(ev eventstream.Event) {
		if p, ok := ev.Payload.(publiccertIssued); ok && p.Set == "qits-public" {
			if _, err := f.certs.DeleteOwnSet(f.ctx, "qits-public"); err != nil {
				t.Error(err)
			}
		}
	}
	if got := f.temp.EnsureSet(f.ctx, set); got != nil {
		t.Fatalf("EnsureSet = %+v, want nothing for a dropped set", got)
	}
	if exists(set.Dir()) {
		t.Fatal("the dropped set's store survived")
	}
}

// Each way an own set's reconcile can fail or yield; the wildcard is current
// throughout, so the outcome is the own set's.
func TestOwnSetReconcileOutcomes(t *testing.T) {
	setup := func(t *testing.T) (*wildcardFixture, *publiccert.CertSet) {
		f := newOwnSetFixture(t)
		f.imported(t, 60)
		return f, f.register(t, "qits-public", ownName)
	}
	ownOrders := func(f *wildcardFixture) int {
		n := 0
		for _, o := range f.orders() {
			if slices.Contains(o.names, ownName) {
				n++
			}
		}
		return n
	}

	t.Run("another task holds the lease", func(t *testing.T) {
		f, _ := setup(t)
		if _, err := f.env.Pool.Exec(f.ctx, `insert into certificates_acme_lease (lease_name, owner_id, expires_at) values ('certificate', 'other', $1)`,
			f.env.Clock.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeBusy || ownOrders(f) != 0 {
			t.Fatalf("Reconcile = %s", got)
		}
	})
	t.Run("the lease cannot be read", func(t *testing.T) {
		f, _ := setup(t)
		dropTable(t, f.env.Pool, "certificates_acme_lease")
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed || !strings.Contains(f.logs.String(), "own certificate reconcile: acquire lease failed") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
	})
	t.Run("this week's orders cannot be counted", func(t *testing.T) {
		f, set := setup(t)
		dropTable(t, f.env.Pool, "certificates_public_serial")
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed || ownOrders(f) != 0 ||
			!strings.Contains(f.logs.String(), "cannot count this week's own-set orders") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
		if set.Current() == nil || !set.Current().Temporary {
			t.Fatal("the set lost its temporary pair")
		}
	})
	t.Run("no orders client", func(t *testing.T) {
		f, _ := setup(t)
		m := publiccert.NewManager(publiccert.ManagerConfig{Mode: acme.ModeProduction, Domain: "wohlben.eu", Environments: []string{"dev"}, OwnOrdersPerWeek: 5},
			f.env.Pool, f.env.Projects, f.certs, nil, f.env.Clock.Now, nil)
		if got := m.Reconcile(f.ctx); got != publiccert.OutcomeFailed {
			t.Fatalf("Reconcile = %s", got)
		}
	})
	t.Run("the order fails", func(t *testing.T) {
		f, set := setup(t)
		f.setNext(func(context.Context, []string, *acme.PemCertificateStore) (*acme.LoadedPair, error) {
			return nil, errors.New("rate limited")
		})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed || set.Trusted() != nil ||
			!strings.Contains(f.logs.String(), "own certificate ACME order failed") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
	})
	t.Run("the ordered pair cannot be read back", func(t *testing.T) {
		f, _ := setup(t)
		f.setNext(func(_ context.Context, _ []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
			spoilStore(t, dest)
			return nil, nil
		})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed || !strings.Contains(f.logs.String(), "own certificate reload after ACME order failed") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
	})
	t.Run("an unreadable store under the lease still orders", func(t *testing.T) {
		f, set := setup(t)
		spoilStore(t, set.TrustedStore())
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered || set.Trusted() == nil ||
			!strings.Contains(f.logs.String(), "own certificate reconcile: reload under lease failed") {
			t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
		}
	})
	t.Run("another replica already ordered", func(t *testing.T) {
		f, set := setup(t)
		real := f.le.serve(t, set.TrustedStore(), []string{ownName}, f.env.Clock.Now(), 60)
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeCurrent || ownOrders(f) != 0 || set.Trusted().Serial != real.Serial {
			t.Fatalf("Reconcile = %s with %d own orders", got, ownOrders(f))
		}
	})
	t.Run("a set dropped while another is ordered is skipped", func(t *testing.T) {
		f, _ := setup(t)
		later := f.register(t, "qits-zz", "zz.qits.wohlben.eu")
		f.setNext(func(_ context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
			if slices.Contains(names, ownName) {
				if _, err := f.certs.DeleteOwnSet(f.ctx, "qits-zz"); err != nil {
					return nil, err
				}
			}
			return f.letsEncrypt(names, dest)
		})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
			t.Fatalf("Reconcile = %s", got)
		}
		for _, o := range f.orders() {
			if slices.Contains(o.names, "zz.qits.wohlben.eu") {
				t.Fatal("a dropped set was ordered")
			}
		}
		if exists(later.Dir()) {
			t.Fatal("the dropped set's store survived")
		}
	})
	t.Run("a set dropped while its order runs leaves nothing", func(t *testing.T) {
		f, set := setup(t)
		f.setNext(func(_ context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
			if _, err := f.certs.DeleteOwnSet(f.ctx, "qits-public"); err != nil {
				return nil, err
			}
			// The order lands after the delete removed the store.
			return f.letsEncrypt(names, dest)
		})
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeCurrent {
			t.Fatalf("Reconcile = %s", got)
		}
		if exists(set.Dir()) {
			t.Fatal("the order re-created a dropped set's store")
		}
	})
	t.Run("without a database the weekly count is zero", func(t *testing.T) {
		f, set := setup(t)
		m := publiccert.NewManager(publiccert.ManagerConfig{Mode: acme.ModeProduction, Domain: "wohlben.eu", Environments: []string{"dev"}, OwnOrdersPerWeek: 1},
			nil, f.env.Projects, f.certs, funcOrders(f.order), f.env.Clock.Now, nil)
		if got := m.Reconcile(f.ctx); got != publiccert.OutcomeOrdered || set.Trusted() == nil {
			t.Fatalf("Reconcile = %s", got)
		}
	})
	t.Run("a zero budget holds every own set back, never the wildcard", func(t *testing.T) {
		f := newWildcardFixture(t, fixtureOptions{ownOrdersPerWeek: 0})
		set := f.register(t, "qits-public", ownName)
		if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
			t.Fatalf("Reconcile = %s", got)
		}
		if f.certs.Trusted() == nil || set.Trusted() != nil || !set.Current().Temporary {
			t.Fatal("the budget held back the wildcard or let the own set through")
		}
		if !strings.Contains(f.logs.String(), "own certificate set qits-public is not ordered: 0 own-set orders were placed in the last 7 days, the budget is 0") {
			t.Fatalf("log = %s", f.logs)
		}
	})
}

// The own set's directories hold atomic version directories behind `current`.
func TestOwnSetStoreLayout(t *testing.T) {
	f := newOwnSetFixture(t)
	set := f.register(t, "qits-public", ownName)
	f.temp.EnsureSet(f.ctx, set)
	f.mgr.Reconcile(f.ctx)
	for _, store := range []*acme.PemCertificateStore{set.TrustedStore(), set.TemporaryStore()} {
		target, err := os.Readlink(filepath.Join(store.Dir(), "current"))
		if err != nil || !strings.HasPrefix(target, "versions"+string(filepath.Separator)) {
			t.Fatalf("%s/current -> %q (%v), want a relative versions/<ms>-<uuid> link", store.Dir(), target, err)
		}
		ents, _ := os.ReadDir(store.Dir())
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".current-") {
				t.Fatalf("a temporary symlink was left behind in %s", store.Dir())
			}
		}
	}
	if set.TrustedStore().Dir() != filepath.Join(f.env.PublicDir, "own", "qits-public", "production") ||
		set.TemporaryStore().Dir() != filepath.Join(f.env.PublicDir, "own", "qits-public", "temporary") {
		t.Fatalf("stores at %s and %s", set.TrustedStore().Dir(), set.TemporaryStore().Dir())
	}
}
