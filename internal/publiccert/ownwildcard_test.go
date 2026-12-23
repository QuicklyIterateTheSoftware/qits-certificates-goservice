package publiccert_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
)

const projectWildcard = "*.public.wohlben.eu"

// ordersFor counts the orders placed for exactly names.
func (f *wildcardFixture) ordersFor(names ...string) int {
	n := 0
	for _, o := range f.orders() {
		if slices.Equal(o.names, names) {
			n++
		}
	}
	return n
}

func (f *wildcardFixture) project(t *testing.T, slug string, present bool, eventID string) {
	t.Helper()
	_, err := f.env.Projects.Apply(f.ctx, slug, slug, present, true, eventID, f.env.Clock.Now())
	must(t, err)
}

func TestProjectExists(t *testing.T) {
	f := newOwnSetFixture(t)
	f.project(t, "public", true, "e1")
	f.project(t, "gone", true, "e2")
	f.project(t, "gone", false, "e3")
	for slug, want := range map[string]bool{"public": true, "gone": false, "never": false} {
		if got, err := f.env.Projects.Exists(f.ctx, slug); err != nil || got != want {
			t.Errorf("Exists(%s) = %t, %v, want %t", slug, got, err, want)
		}
	}
	dropTable(t, f.env.Pool, "certificates_project")
	if got, err := f.env.Projects.Exists(f.ctx, "public"); err == nil || got {
		t.Fatalf("Exists without its table = %t, %v", got, err)
	}
}

// A project deleted after registration stops no renewal: not of the set that
// names its wildcard, not of another own set, not of the shared certificate.
func TestADeletedProjectStopsNoRenewal(t *testing.T) {
	f := newOwnSetFixture(t)
	f.project(t, "public", true, "e1")
	set := f.register(t, "qits-ingress", projectWildcard)
	other := f.register(t, "qits-public", ownName)
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
		t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
	}
	shared := f.certs.Trusted()
	if f.ordersFor(projectWildcard) != 1 || set.Trusted() == nil || other.Trusted() == nil || shared == nil {
		t.Fatalf("orders = %v", f.orders())
	}
	if f.mgr.Reconcile(f.ctx) != publiccert.OutcomeCurrent || len(f.orders()) != 3 {
		t.Fatalf("a second pass ordered again: %v", f.orders())
	}

	f.project(t, "public", false, "e2")
	f.env.Clock.Set(f.env.Clock.Now().Add(70 * 24 * time.Hour)) // inside the renewal window
	first, second := set.Trusted().Serial, other.Trusted().Serial
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered {
		t.Fatalf("Reconcile = %s; log = %s", got, f.logs)
	}
	if set.Trusted().Serial == first || other.Trusted().Serial == second || f.certs.Trusted().Serial == shared.Serial {
		t.Fatal("a certificate was not renewed")
	}
	if slices.Contains(f.certs.Trusted().Names, projectWildcard) {
		t.Fatal("the shared certificate still names the deleted project")
	}
}

// A failing wildcard order is placed once an hour at most, however often the
// set is changed, dropped or registered again; other sets are ordered meanwhile.
func TestAFailedProjectWildcardOrderIsNotRepeatedAtOnce(t *testing.T) {
	f := newOwnSetFixture(t)
	f.imported(t, 80)
	f.setNext(func(_ context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
		if slices.Contains(names, projectWildcard) {
			return nil, errors.New("rate limited")
		}
		return f.letsEncrypt(names, dest)
	})
	wildcardOrders := func() int {
		n := 0
		for _, o := range f.orders() {
			if slices.Contains(o.names, projectWildcard) {
				n++
			}
		}
		return n
	}
	f.register(t, "qits-ingress", projectWildcard)
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeFailed || wildcardOrders() != 1 {
		t.Fatalf("Reconcile = %s with %d orders", got, wildcardOrders())
	}
	for range 3 {
		f.register(t, "qits-ingress", projectWildcard, "public.wohlben.eu")
		f.mgr.Reconcile(f.ctx)
		if _, err := f.certs.DeleteOwnSet(f.ctx, "qits-ingress"); err != nil {
			t.Fatal(err)
		}
		f.register(t, "qits-ingress", projectWildcard)
		f.mgr.Reconcile(f.ctx)
	}
	if wildcardOrders() != 1 || !strings.Contains(f.logs.String(), "an order for its wildcard failed or was in vain less than an hour ago") {
		t.Fatalf("%d orders within the hour; log = %s", wildcardOrders(), f.logs)
	}
	if cur := f.certs.OwnSet("qits-ingress").Current(); cur == nil || !cur.Temporary {
		t.Fatal("the set lost its temporary pair")
	}
	other := f.register(t, "qits-public", ownName)
	f.mgr.Reconcile(f.ctx)
	if other.Trusted() == nil {
		t.Fatal("another set was held back")
	}

	f.setNext(nil)
	f.env.Clock.Set(f.env.Clock.Now().Add(time.Hour))
	if got := f.mgr.Reconcile(f.ctx); got != publiccert.OutcomeOrdered || f.certs.OwnSet("qits-ingress").Trusted() == nil {
		t.Fatalf("after the hour: %s; log = %s", got, f.logs)
	}
}

// Sets of exact names are retried by each reconcile, as before.
func TestAFailedExactOrderIsNotHeldBack(t *testing.T) {
	f := newOwnSetFixture(t)
	f.imported(t, 80)
	f.setNext(func(context.Context, []string, *acme.PemCertificateStore) (*acme.LoadedPair, error) {
		return nil, errors.New("down")
	})
	f.register(t, "qits-public", ownName)
	f.mgr.Reconcile(f.ctx)
	f.mgr.Reconcile(f.ctx)
	if n := f.ordersFor(ownName); n != 2 {
		t.Fatalf("%d orders, want 2", n)
	}
}

func TestAProjectWildcardBelongsToOneApplication(t *testing.T) {
	refused := func(t *testing.T, err error) {
		t.Helper()
		var taken *publiccert.WildcardTakenError
		if !errors.As(err, &taken) || taken.Application != "qits-ingress" || taken.Name != projectWildcard {
			t.Fatalf("err = %v, want *WildcardTakenError", err)
		}
	}
	f := newOwnSetFixture(t)
	f.register(t, "qits-ingress", projectWildcard)
	_, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-other", []string{projectWildcard})
	refused(t, err)
	// Its own application may keep it, change around it, and give it up.
	f.register(t, "qits-ingress", projectWildcard, ownName)
	// Another wildcard, and an exact name another set also has, are free.
	f.register(t, "qits-other", "*.qits.wohlben.eu", "x.public.wohlben.eu")
	f.register(t, "qits-third", ownName)

	// A process that has not loaded the sets reads the rows.
	fresh := publiccert.NewPublicCertificates(f.env.PublicDir, acme.ModeOff, f.env.Pool, nil, nil, nil, nil, f.env.Clock.Now, nil)
	_, _, err = fresh.RegisterOwnSet(f.ctx, "qits-fourth", []string{projectWildcard})
	refused(t, err)
	// Without a database the sets in memory decide.
	mem := publiccert.NewPublicCertificates(t.TempDir(), acme.ModeOff, nil, nil, nil, nil, nil, f.env.Clock.Now, nil)
	_, _, err = mem.RegisterOwnSet(f.ctx, "qits-ingress", []string{projectWildcard})
	must(t, err)
	_, _, err = mem.RegisterOwnSet(f.ctx, "qits-other", []string{projectWildcard})
	refused(t, err)

	f.register(t, "qits-ingress", ownName)
	f.register(t, "qits-other", projectWildcard)

	// Rows that cannot be read refuse the wildcard.
	dropTable(t, f.env.Pool, "certificates_own_set")
	if _, _, err := f.certs.RegisterOwnSet(f.ctx, "qits-fifth", []string{"*.fifth.wohlben.eu"}); err == nil || !strings.Contains(err.Error(), "list own sets") {
		t.Fatalf("err = %v", err)
	}
}

// An order that lands after its set was dropped is not in the weekly budget, so
// registering the wildcard again does not order it at once.
func TestAnOrderForADroppedWildcardIsNotRepeatedAtOnce(t *testing.T) {
	f := newOwnSetFixture(t)
	f.imported(t, 80)
	f.setNext(func(_ context.Context, names []string, dest *acme.PemCertificateStore) (*acme.LoadedPair, error) {
		if _, err := f.certs.DeleteOwnSet(f.ctx, "qits-ingress"); err != nil {
			return nil, err
		}
		return f.letsEncrypt(names, dest)
	})
	for range 3 {
		f.register(t, "qits-ingress", projectWildcard)
		f.mgr.Reconcile(f.ctx)
	}
	if n := f.ordersFor(projectWildcard); n != 1 {
		t.Fatalf("%d orders within the hour, want 1", n)
	}
}
