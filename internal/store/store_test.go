package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-certificates-goservice/internal/store"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

var base = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func at(minutes int) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: base.Add(time.Duration(minutes) * time.Minute), Valid: true}
}

func queries(t *testing.T) *store.Queries {
	t.Helper()
	return store.New(testkit.Database(t))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestProjects(t *testing.T) {
	ctx := context.Background()
	pool := testkit.Database(t)
	q := store.New(pool)
	for _, p := range []store.UpsertProjectParams{
		{Slug: "alpha", ProjectID: "p-a", Present: true, SupportsEnvironments: true, EventID: "e-1", OccurredAt: at(10), FirstSeenAt: at(10)},
		{Slug: "beta", ProjectID: "p-b", Present: true, SupportsEnvironments: false, EventID: "e-2", OccurredAt: at(5), FirstSeenAt: at(5)},
		{Slug: "gone", ProjectID: "p-g", Present: false, SupportsEnvironments: true, EventID: "e-3", OccurredAt: at(1), FirstSeenAt: at(1)},
	} {
		must(t, q.UpsertProject(ctx, p))
	}
	// A later frame for alpha keeps the earliest first sighting and takes the rest.
	must(t, q.UpsertProject(ctx, store.UpsertProjectParams{
		Slug: "alpha", ProjectID: "p-a2", Present: true, SupportsEnvironments: false, EventID: "e-4", OccurredAt: at(20), FirstSeenAt: at(20),
	}))
	// An earlier first sighting moves it forward.
	must(t, q.UpsertProject(ctx, store.UpsertProjectParams{
		Slug: "beta", ProjectID: "p-b", Present: true, SupportsEnvironments: false, EventID: "e-5", OccurredAt: at(21), FirstSeenAt: at(0),
	}))

	present, err := q.ListPresentProjects(ctx)
	must(t, err)
	want := []store.ListPresentProjectsRow{{Slug: "beta", SupportsEnvironments: false}, {Slug: "alpha", SupportsEnvironments: false}}
	if len(present) != len(want) || present[0] != want[0] || present[1] != want[1] {
		t.Fatalf("ListPresentProjects = %+v, want %+v (oldest first sighting first, tombstones left out)", present, want)
	}

	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	row, err := q.WithTx(tx).GetProjectForUpdate(ctx, "alpha")
	must(t, err)
	if row.EventID != "e-4" || !row.Present || !row.OccurredAt.Time.Equal(at(20).Time) {
		t.Fatalf("GetProjectForUpdate = %+v", row)
	}
	if _, err := q.WithTx(tx).GetProjectForUpdate(ctx, "nobody"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown slug: err = %v, want ErrNoRows", err)
	}
	var firstSeen time.Time
	must(t, pool.QueryRow(ctx, `select first_seen_at from certificates_project where slug = 'alpha'`).Scan(&firstSeen))
	if !firstSeen.Equal(at(10).Time) {
		t.Fatalf("alpha first_seen_at = %v, want %v", firstSeen, at(10).Time)
	}
}

func TestAcmeLease(t *testing.T) {
	ctx := context.Background()
	q := queries(t)
	acquire := func(owner string, now, until int) int64 {
		t.Helper()
		n, err := q.AcquireAcmeLease(ctx, store.AcquireAcmeLeaseParams{OwnerID: owner, ExpiresAt: at(until), ExpiresAt_2: at(now)})
		must(t, err)
		return n
	}
	if acquire("a", 0, 10) != 1 {
		t.Fatal("a free lease was not taken")
	}
	if acquire("b", 5, 15) != 0 {
		t.Fatal("b took a lease a holds")
	}
	if acquire("a", 5, 15) != 1 {
		t.Fatal("the owner could not extend its own lease")
	}
	if acquire("b", 16, 30) != 1 {
		t.Fatal("b could not take an expired lease")
	}
	// Releasing a lease one does not hold leaves it.
	must(t, q.ReleaseAcmeLease(ctx, "a"))
	if acquire("a", 17, 40) != 0 {
		t.Fatal("a's release dropped b's lease")
	}
	must(t, q.ReleaseAcmeLease(ctx, "b"))
	if acquire("a", 17, 40) != 1 {
		t.Fatal("the lease was not free after b released it")
	}
}

func serial(s, issuer, source, set string, recorded int) store.RecordPublicSerialParams {
	return store.RecordPublicSerialParams{
		Serial: s, Names: "example.test,*.example.test", NotBefore: at(recorded - 60), NotAfter: at(recorded + 90*24*60),
		Issuer: issuer, Staging: false, Source: source, RecordedAt: at(recorded), SetName: set,
	}
}

const (
	letsEncrypt = "CN=R11,O=Let's Encrypt,C=US"
	platformCA  = "CN=qits platform CA 2026-11"
	platformCA2 = "O=qits,CN=qits platform CA 2026-12"
)

func TestPublicSerials(t *testing.T) {
	ctx := context.Background()
	q := queries(t)
	for _, p := range []store.RecordPublicSerialParams{
		serial("01", letsEncrypt, "ORDERED", "wildcard", 10),
		serial("02", platformCA, "ORDERED", "wildcard", 20),
		serial("03", platformCA2, "ORDERED", "wildcard", 30),
		serial("04", letsEncrypt, "IMPORTED", "wildcard", 40),
		serial("05", letsEncrypt, "ORDERED", "wildcard", 50),
		serial("a1", letsEncrypt, "ORDERED", "qits-ci", 35),
	} {
		n, err := q.RecordPublicSerial(ctx, p)
		must(t, err)
		if n != 1 {
			t.Fatalf("RecordPublicSerial(%s) = %d, want 1", p.Serial, n)
		}
	}
	// A serial is recorded once.
	if n, err := q.RecordPublicSerial(ctx, serial("01", platformCA, "IMPORTED", "qits-ci", 99)); err != nil || n != 0 {
		t.Fatalf("second RecordPublicSerial = %d, %v; want 0", n, err)
	}

	got, err := q.FindPublicSerial(ctx, "01")
	must(t, err)
	if got.Issuer != letsEncrypt || got.Source != "ORDERED" || got.SetName != "wildcard" || got.Announced || got.Staging ||
		got.Names != "example.test,*.example.test" || !got.RecordedAt.Time.Equal(at(10).Time) ||
		!got.NotBefore.Time.Equal(at(-50).Time) || !got.NotAfter.Time.Equal(at(10+90*24*60).Time) {
		t.Fatalf("FindPublicSerial = %+v", got)
	}
	if _, err := q.FindPublicSerial(ctx, "ff"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown serial: err = %v", err)
	}

	// The trusted predecessor skips the platform CA's temporary certificates,
	// other sets and anything recorded later.
	prev := func(of, set string) string {
		t.Helper()
		p, err := q.PreviousTrustedPublicSerial(ctx, store.PreviousTrustedPublicSerialParams{Serial: of, SetName: set})
		if errors.Is(err, pgx.ErrNoRows) {
			return ""
		}
		must(t, err)
		return p.Serial
	}
	for _, tc := range []struct{ of, set, want string }{
		{"05", "wildcard", "04"},
		{"04", "wildcard", "01"},
		{"03", "wildcard", "01"},
		{"01", "wildcard", ""},
		{"a1", "qits-ci", ""},
		{"a1", "wildcard", "01"}, // the set filter applies to the predecessor, not to $1
	} {
		if got := prev(tc.of, tc.set); got != tc.want {
			t.Errorf("PreviousTrustedPublicSerial(%s, %s) = %q, want %q", tc.of, tc.set, got, tc.want)
		}
	}

	unannounced := func() []string {
		t.Helper()
		rows, err := q.ListUnannouncedPublicSerials(ctx)
		must(t, err)
		var out []string
		for _, r := range rows {
			out = append(out, r.Serial)
		}
		return out
	}
	if got := unannounced(); !equal(got, []string{"01", "02", "03", "a1", "04", "05"}) {
		t.Fatalf("unannounced = %v, want them in recording order", got)
	}
	must(t, q.MarkPublicSerialAnnounced(ctx, "a1"))
	must(t, q.MarkPublicSerialAnnounced(ctx, "01"))
	if got := unannounced(); !equal(got, []string{"02", "03", "04", "05"}) {
		t.Fatalf("unannounced after marking = %v", got)
	}
	if got, _ := q.FindPublicSerial(ctx, "a1"); !got.Announced {
		t.Fatal("a1 not marked announced")
	}
}

func TestCountOwnSetOrdersSince(t *testing.T) {
	ctx := context.Background()
	q := queries(t)
	for _, p := range []store.RecordPublicSerialParams{
		serial("w1", letsEncrypt, "ORDERED", "wildcard", 30), // the wildcard is never counted
		serial("o0", letsEncrypt, "ORDERED", "qits-ci", 5),   // before the window
		serial("o1", letsEncrypt, "ORDERED", "qits-ci", 10),  // on its edge
		serial("o2", letsEncrypt, "ORDERED", "qits-idp", 20), // another own set
		serial("o3", letsEncrypt, "IMPORTED", "qits-ci", 30), // not an order
		serial("o4", platformCA, "ORDERED", "qits-ci", 30),   // temporary
		serial("o5", platformCA2, "ORDERED", "qits-idp", 30), // temporary
	} {
		_, err := q.RecordPublicSerial(ctx, p)
		must(t, err)
	}
	n, err := q.CountOwnSetOrdersSince(ctx, at(10))
	must(t, err)
	if n != 2 {
		t.Fatalf("CountOwnSetOrdersSince = %d, want 2", n)
	}
	if n, _ := q.CountOwnSetOrdersSince(ctx, at(31)); n != 0 {
		t.Fatalf("after every order: %d, want 0", n)
	}
}

func TestOwnSets(t *testing.T) {
	ctx := context.Background()
	q := queries(t)
	must(t, q.UpsertOwnSet(ctx, store.UpsertOwnSetParams{Application: "qits-idp", Names: "idp.qits.example.test", RegisteredAt: at(0)}))
	must(t, q.UpsertOwnSet(ctx, store.UpsertOwnSetParams{Application: "qits-ci", Names: "ci.qits.example.test", RegisteredAt: at(1)}))
	// Registering again changes the names and the update time, not the registration.
	must(t, q.UpsertOwnSet(ctx, store.UpsertOwnSetParams{Application: "qits-idp", Names: "idp.qits.example.test,login.example.test", RegisteredAt: at(9)}))

	got, err := q.GetOwnSet(ctx, "qits-idp")
	must(t, err)
	if got.Names != "idp.qits.example.test,login.example.test" || !got.RegisteredAt.Time.Equal(at(0).Time) || !got.UpdatedAt.Time.Equal(at(9).Time) {
		t.Fatalf("GetOwnSet = %+v", got)
	}
	if _, err := q.GetOwnSet(ctx, "nobody"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown set: err = %v", err)
	}
	all, err := q.ListOwnSets(ctx)
	must(t, err)
	if len(all) != 2 || all[0].Application != "qits-ci" || all[1].Application != "qits-idp" ||
		!all[0].RegisteredAt.Time.Equal(all[0].UpdatedAt.Time) {
		t.Fatalf("ListOwnSets = %+v", all)
	}
	for _, want := range []int64{1, 0} {
		n, err := q.DeleteOwnSet(ctx, "qits-ci")
		must(t, err)
		if n != want {
			t.Fatalf("DeleteOwnSet = %d, want %d", n, want)
		}
	}
	if all, _ := q.ListOwnSets(ctx); len(all) != 1 {
		t.Fatalf("after delete: %+v", all)
	}
}

func holderKeys(rows []store.CertificatesHolder) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.Holder+"/"+r.Serial)
	}
	return out
}

func TestHolders(t *testing.T) {
	ctx := context.Background()
	q := queries(t)
	for _, p := range []store.RecordPublicSerialParams{
		serial("w1", letsEncrypt, "ORDERED", "wildcard", 1),
		serial("w2", letsEncrypt, "ORDERED", "wildcard", 2),
		serial("c1", letsEncrypt, "ORDERED", "qits-ci", 3),
	} {
		_, err := q.RecordPublicSerial(ctx, p)
		must(t, err)
	}
	for _, h := range []store.UpsertHolderParams{
		{Holder: "application:qits-edge", Serial: "w2", SeenAt: at(10)},
		{Holder: "application:qits-edge", Serial: "w1", SeenAt: at(5)},
		{Holder: "application:qits-ci", Serial: "c1", SeenAt: at(6)},
		{Holder: "application:qits-ci", Serial: "w1", SeenAt: at(6)},
		{Holder: "application:legacy", Serial: "00unknown", SeenAt: at(1)}, // never recorded: the wildcard's
		{Holder: "application:qits-edge", Serial: "w1", SeenAt: at(11)},    // seen again
	} {
		must(t, q.UpsertHolder(ctx, h))
	}

	all, err := q.ListHolders(ctx)
	must(t, err)
	if got := holderKeys(all); !equal(got, []string{
		"application:legacy/00unknown", "application:qits-ci/c1", "application:qits-ci/w1",
		"application:qits-edge/w1", "application:qits-edge/w2",
	}) {
		t.Fatalf("ListHolders = %v", got)
	}
	if !all[3].SeenAt.Time.Equal(at(11).Time) {
		t.Fatalf("seen_at not refreshed: %v", all[3].SeenAt.Time)
	}

	wildcard, err := q.ListHoldersOfSet(ctx, "wildcard")
	must(t, err)
	if got := holderKeys(wildcard); !equal(got, []string{
		"application:legacy/00unknown", "application:qits-ci/w1", "application:qits-edge/w1", "application:qits-edge/w2",
	}) {
		t.Fatalf("ListHoldersOfSet(wildcard) = %v", got)
	}
	ci, err := q.ListHoldersOfSet(ctx, "qits-ci")
	must(t, err)
	if got := holderKeys(ci); !equal(got, []string{"application:qits-ci/c1"}) {
		t.Fatalf("ListHoldersOfSet(qits-ci) = %v", got)
	}

	// Acknowledging w2 drops the edge's other rows, nobody else's.
	must(t, q.DeleteOtherHolderSerials(ctx, store.DeleteOtherHolderSerialsParams{Holder: "application:qits-edge", Serial: "w2"}))
	// Dropping the ci set's rows of qits-ci keeps its wildcard row.
	must(t, q.DeleteHolderRowsOfSet(ctx, store.DeleteHolderRowsOfSetParams{SetName: "qits-ci", Holder: "application:qits-ci"}))
	all, err = q.ListHolders(ctx)
	must(t, err)
	if got := holderKeys(all); !equal(got, []string{
		"application:legacy/00unknown", "application:qits-ci/w1", "application:qits-edge/w2",
	}) {
		t.Fatalf("after deletes: %v", got)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- what the queries do with a database that fails -------------------------------------------

var errDB = errors.New("database gone")

// failing is a DBTX whose every call fails the way the test says.
type failing struct {
	rows pgx.Rows // returned by Query when set; else Query fails
}

func (f failing) Exec(context.Context, string, ...interface{}) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errDB
}

func (f failing) Query(context.Context, string, ...interface{}) (pgx.Rows, error) {
	if f.rows != nil {
		return f.rows, nil
	}
	return nil, errDB
}

func (f failing) QueryRow(context.Context, string, ...interface{}) pgx.Row { return badRow{} }

type badRow struct{}

func (badRow) Scan(...any) error { return errDB }

// badRows yields one row that does not scan, or, with endErr, no row and an
// error at the end of the iteration.
type badRows struct {
	pgx.Rows // methods the queries never call
	endErr   bool
	done     bool
}

func (r *badRows) Close()            {}
func (r *badRows) Err() error        { return errDB }
func (r *badRows) Scan(...any) error { return errDB }
func (r *badRows) Next() bool {
	if r.endErr || r.done {
		return false
	}
	r.done = true
	return true
}

func TestDatabaseErrorsAreReturned(t *testing.T) {
	ctx := context.Background()
	lists := map[string]func(q *store.Queries) (int, error){
		"ListHolders": func(q *store.Queries) (int, error) { r, err := q.ListHolders(ctx); return len(r), err },
		"ListHoldersOfSet": func(q *store.Queries) (int, error) {
			r, err := q.ListHoldersOfSet(ctx, "wildcard")
			return len(r), err
		},
		"ListOwnSets": func(q *store.Queries) (int, error) { r, err := q.ListOwnSets(ctx); return len(r), err },
		"ListPresentProjects": func(q *store.Queries) (int, error) {
			r, err := q.ListPresentProjects(ctx)
			return len(r), err
		},
		"ListUnannouncedPublicSerials": func(q *store.Queries) (int, error) {
			r, err := q.ListUnannouncedPublicSerials(ctx)
			return len(r), err
		},
	}
	for name, list := range lists {
		for mode, db := range map[string]store.DBTX{
			"query fails":     failing{},
			"scan fails":      failing{rows: &badRows{}},
			"iteration fails": failing{rows: &badRows{endErr: true}},
		} {
			n, err := list(store.New(db))
			if !errors.Is(err, errDB) || n != 0 {
				t.Errorf("%s, %s: %d rows, err %v", name, mode, n, err)
			}
		}
	}

	q := store.New(failing{})
	if n, err := q.AcquireAcmeLease(ctx, store.AcquireAcmeLeaseParams{}); !errors.Is(err, errDB) || n != 0 {
		t.Errorf("AcquireAcmeLease = %d, %v", n, err)
	}
	if n, err := q.DeleteOwnSet(ctx, "x"); !errors.Is(err, errDB) || n != 0 {
		t.Errorf("DeleteOwnSet = %d, %v", n, err)
	}
	if n, err := q.RecordPublicSerial(ctx, store.RecordPublicSerialParams{}); !errors.Is(err, errDB) || n != 0 {
		t.Errorf("RecordPublicSerial = %d, %v", n, err)
	}
	if _, err := q.CountOwnSetOrdersSince(ctx, at(0)); !errors.Is(err, errDB) {
		t.Errorf("CountOwnSetOrdersSince err = %v", err)
	}
	for name, err := range map[string]error{
		"UpsertHolder":              q.UpsertHolder(ctx, store.UpsertHolderParams{}),
		"MarkPublicSerialAnnounced": q.MarkPublicSerialAnnounced(ctx, "x"),
		"ReleaseAcmeLease":          q.ReleaseAcmeLease(ctx, "x"),
	} {
		if !errors.Is(err, errDB) {
			t.Errorf("%s err = %v", name, err)
		}
	}
}
