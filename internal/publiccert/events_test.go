package publiccert_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

var eventsBase = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// eventsFixture is the wildcard store with an announcer and an expiring pass on
// one database, a pinned clock, and a recording bus.
type eventsFixture struct {
	ctx      context.Context
	pool     *db.Pool
	clock    *testkit.Clock
	bus      *hookPublisher
	logs     *logBuffer
	le       *issuerCA
	ann      *publiccert.IssuedAnnouncer
	expiring *publiccert.ExpiringHolders
	certs    *publiccert.PublicCertificates
}

func newEventsFixture(t *testing.T) *eventsFixture {
	t.Helper()
	pool := testkit.Database(t)
	clock := &testkit.Clock{}
	clock.Set(eventsBase)
	bus := &hookPublisher{}
	logs, log := newLogBuffer()
	ann := publiccert.NewIssuedAnnouncer(pool, bus, clock.Now, log)
	exp := publiccert.NewExpiringHolders(pool, bus, clock.Now, log)
	certs := publiccert.NewPublicCertificates(t.TempDir(), acme.ModeProduction, pool, ann, exp, nil, nil, clock.Now, log)
	return &eventsFixture{ctx: context.Background(), pool: pool, clock: clock, bus: bus, logs: logs,
		le: letsEncryptCA(t), ann: ann, expiring: exp, certs: certs}
}

// serve installs a Let's Encrypt pair for names into the wildcard's store and
// reloads it, as an import does.
func (f *eventsFixture) serve(t *testing.T, names []string, daysLeft int) *acme.LoadedPair {
	t.Helper()
	pair := f.le.serve(t, f.certs.TrustedStore(), names, f.clock.Now(), daysLeft)
	if err := f.certs.Reload(f.ctx, publiccert.SourceImported); err != nil {
		t.Fatal(err)
	}
	// Serials recorded at the same instant would tie; time moves on between imports.
	f.clock.Set(f.clock.Now().Add(time.Second))
	return pair
}

func (f *eventsFixture) pass(t *testing.T) []string {
	t.Helper()
	f.bus.reset()
	if err := f.expiring.Pass(f.ctx, f.certs.Current()); err != nil {
		t.Fatal(err)
	}
	var holders []string
	for _, e := range f.bus.expiring() {
		holders = append(holders, e.Holder)
	}
	return holders
}

// Ported from CertificateIssuedTest#eachImportedSerialIsAnnouncedOnceWithItsNameChanges.
func TestEachImportedSerialIsAnnouncedOnceWithItsNameChanges(t *testing.T) {
	f := newEventsFixture(t)
	first := f.serve(t, []string{"wohlben.eu", "*.wohlben.eu"}, 60)
	issued := f.bus.issued()
	if len(issued) != 1 {
		t.Fatalf("events = %+v, want one CertificateIssued", issued)
	}
	e := issued[0]
	if e.Kind != "public" || e.Set != "wildcard" || e.Serial != first.Serial || e.PreviousSerial != nil ||
		!slices.Equal(e.AddedNames, []string{"wohlben.eu", "*.wohlben.eu"}) || len(e.RemovedNames) != 0 ||
		e.Source != publiccert.SourceImported || e.Temporary || e.Staging ||
		e.NotAfter != first.NotAfter.Format(time.RFC3339) {
		t.Fatalf("first CertificateIssued = %+v", e)
	}
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatalf("the payload carries a key: %s", raw)
	}
	if !f.certs.SerialExists(f.ctx, first.Serial) || f.certs.SerialExists(f.ctx, "00") {
		t.Fatal("SerialExists does not reflect the recorded serials")
	}

	// The same serial again.
	if err := f.certs.Reload(f.ctx, publiccert.SourceImported); err != nil {
		t.Fatal(err)
	}
	if n := len(f.bus.issued()); n != 1 {
		t.Fatalf("the same serial was announced again: %d events", n)
	}

	second := f.serve(t, []string{"wohlben.eu", "*.wohlben.eu", "*.acme.wohlben.eu"}, 89)
	third := f.serve(t, []string{"wohlben.eu", "*.acme.wohlben.eu"}, 89)
	issued = f.bus.issued()
	if len(issued) != 3 {
		t.Fatalf("events = %+v, want three", issued)
	}
	if issued[1].Serial != second.Serial || issued[1].PreviousSerial == nil || *issued[1].PreviousSerial != first.Serial ||
		!slices.Equal(issued[1].AddedNames, []string{"*.acme.wohlben.eu"}) || len(issued[1].RemovedNames) != 0 {
		t.Fatalf("second CertificateIssued = %+v", issued[1])
	}
	if issued[2].Serial != third.Serial || *issued[2].PreviousSerial != second.Serial ||
		len(issued[2].AddedNames) != 0 || !slices.Equal(issued[2].RemovedNames, []string{"*.wohlben.eu"}) {
		t.Fatalf("third CertificateIssued = %+v", issued[2])
	}
}

// Ported from CertificateIssuedTest#aSerialRecordedButNotAnnouncedIsAnnouncedAtTheNextStart,
// plus the same serial seen again before the next start.
func TestARecordedButUnannouncedSerialIsAnnouncedLater(t *testing.T) {
	for _, via := range []string{"replay at the next start", "the next reload"} {
		t.Run(via, func(t *testing.T) {
			f := newEventsFixture(t)
			pair := f.le.loaded(t, []string{"wohlben.eu"}, eventsBase.Add(-time.Hour), eventsBase.Add(60*24*time.Hour))
			f.bus.setFail(errBus)
			err := f.ann.RecordAndAnnounce(f.ctx, publiccert.WildcardSet, pair, publiccert.SourceImported)
			if err == nil || !strings.Contains(err.Error(), "publish CertificateIssued") {
				t.Fatalf("RecordAndAnnounce = %v, want the publish failure", err)
			}
			if !f.certs.SerialExists(f.ctx, pair.Serial) {
				t.Fatal("the serial was not recorded")
			}

			// While the bus is still down a replay logs and carries on.
			if err := f.ann.ReplayUnannounced(f.ctx); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(f.logs.String(), "failed to replay CertificateIssued") {
				t.Fatalf("no ERROR for the failed replay: %s", f.logs)
			}

			f.bus.setFail(nil)
			if via == "replay at the next start" {
				err = f.ann.ReplayUnannounced(f.ctx)
			} else {
				err = f.ann.RecordAndAnnounce(f.ctx, publiccert.WildcardSet, pair, publiccert.SourceImported)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := f.bus.issued(); len(got) != 1 || got[0].Serial != pair.Serial {
				t.Fatalf("events = %+v, want the one serial", got)
			}
			// Announced now: neither path tells it again.
			if err := f.ann.ReplayUnannounced(f.ctx); err != nil {
				t.Fatal(err)
			}
			if err := f.ann.RecordAndAnnounce(f.ctx, publiccert.WildcardSet, pair, publiccert.SourceImported); err != nil {
				t.Fatal(err)
			}
			if n := len(f.bus.issued()); n != 1 {
				t.Fatalf("announced %d times", n)
			}
		})
	}
}

func TestIssuedAnnouncerWithoutDatabaseOrBus(t *testing.T) {
	ctx := context.Background()
	pair := letsEncryptCA(t).loaded(t, []string{"wohlben.eu"}, eventsBase, eventsBase.Add(time.Hour))

	noPool := publiccert.NewIssuedAnnouncer(nil, &hookPublisher{}, nil, nil)
	if err := noPool.RecordAndAnnounce(ctx, publiccert.WildcardSet, pair, publiccert.SourceOrdered); err != nil {
		t.Fatal(err)
	}
	if err := noPool.ReplayUnannounced(ctx); err != nil {
		t.Fatal(err)
	}

	// Without a bus the serial is recorded and stays unannounced.
	pool := testkit.Database(t)
	noBus := publiccert.NewIssuedAnnouncer(pool, nil, nil, nil)
	if err := noBus.RecordAndAnnounce(ctx, publiccert.WildcardSet, pair, publiccert.SourceOrdered); err != nil {
		t.Fatal(err)
	}
	var announced bool
	var recordedAt time.Time
	if err := pool.QueryRow(ctx, `select announced, recorded_at from certificates_public_serial where serial = $1`, pair.Serial).Scan(&announced, &recordedAt); err != nil {
		t.Fatal(err)
	}
	if announced || time.Since(recordedAt) > time.Minute {
		t.Fatalf("announced=%v recordedAt=%v; want unannounced, recorded by the wall clock", announced, recordedAt)
	}
	if err := noBus.ReplayUnannounced(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestIssuedAnnouncerDatabaseErrors(t *testing.T) {
	f := newEventsFixture(t)
	pair := f.le.loaded(t, []string{"wohlben.eu"}, eventsBase.Add(-time.Hour), eventsBase.Add(time.Hour))
	dropTable(t, f.pool, "certificates_public_serial")
	if err := f.ann.RecordAndAnnounce(f.ctx, publiccert.WildcardSet, pair, publiccert.SourceOrdered); err == nil ||
		!strings.Contains(err.Error(), "record public serial") {
		t.Fatalf("RecordAndAnnounce = %v", err)
	}
	if err := f.ann.ReplayUnannounced(f.ctx); err == nil {
		t.Fatal("ReplayUnannounced succeeded without its table")
	}
}

// Ported from ExpiringHoldersTest#aHolderOnAnOldSerialIsWarnedDailyUntilItFetchesTheNewOne.
func TestAHolderOnAnOldSerialIsWarnedDailyUntilItFetchesTheNewOne(t *testing.T) {
	f := newEventsFixture(t)
	names := []string{"wohlben.eu", "*.wohlben.eu"}
	old := f.serve(t, names, 10)
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-mirror", old.Serial))
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-edge", old.Serial))
	current := f.serve(t, names, 90)
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-edge", current.Serial))

	if got := f.pass(t); len(got) != 0 {
		t.Fatalf("ten days left: told %v", got)
	}

	f.clock.Set(eventsBase.Add(4 * 24 * time.Hour))
	if got := f.pass(t); !slices.Equal(got, []string{"application:qits-mirror"}) {
		t.Fatalf("day 4: told %v", got)
	}
	e := f.bus.expiring()[0]
	if e.Kind != "public" || e.Set != "wildcard" || e.Serial != old.Serial || e.CurrentSerial != current.Serial ||
		e.NotAfter != old.NotAfter.Format(time.RFC3339) {
		t.Fatalf("CertificateExpiring = %+v", e)
	}

	f.clock.Set(eventsBase.Add(5 * 24 * time.Hour))
	if got := f.pass(t); len(got) != 1 {
		t.Fatalf("day 5: told %v, want again", got)
	}

	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-mirror", current.Serial))
	f.clock.Set(eventsBase.Add(6 * 24 * time.Hour))
	if got := f.pass(t); len(got) != 0 {
		t.Fatalf("after fetching the current serial: told %v", got)
	}
	holders, err := f.certs.ListHolders(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(holders) != 2 || holders[0].Holder != "application:qits-edge" || holders[1].Serial != current.Serial ||
		!holders[1].SeenAt.Equal(eventsBase.Add(5*24*time.Hour)) {
		t.Fatalf("holders = %+v, want each on the current serial only", holders)
	}
}

// Ported from ExpiringHoldersTest#aHolderServedTheNewSerialIsWarnedAboutTheOldUntilItAcknowledges.
func TestAHolderServedTheNewSerialIsWarnedAboutTheOldUntilItAcknowledges(t *testing.T) {
	f := newEventsFixture(t)
	names := []string{"wohlben.eu", "*.wohlben.eu"}
	old := f.serve(t, names, 10)
	must(t, f.certs.RecordHolderServed(f.ctx, "application:qits-deployments", old.Serial))
	must(t, f.certs.RecordHolderServed(f.ctx, "application:qits-mirror", old.Serial))
	current := f.serve(t, names, 90)
	must(t, f.certs.RecordHolderServed(f.ctx, "application:qits-deployments", current.Serial))
	must(t, f.certs.RecordHolderServed(f.ctx, "application:qits-mirror", current.Serial))

	f.clock.Set(eventsBase.Add(4 * 24 * time.Hour))
	if got := f.pass(t); !slices.Equal(got, []string{"application:qits-deployments", "application:qits-mirror"}) {
		t.Fatalf("told %v", got)
	}
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-mirror", current.Serial))
	f.clock.Set(eventsBase.Add(5 * 24 * time.Hour))
	if got := f.pass(t); !slices.Equal(got, []string{"application:qits-deployments"}) {
		t.Fatalf("told %v; the deployer never acknowledges", got)
	}
}

// Ported from ExpiringHoldersTest#anExpiredSerialIsNoLongerWarned, plus serials
// this service never recorded.
func TestAnExpiredOrUnknownSerialIsNotWarned(t *testing.T) {
	f := newEventsFixture(t)
	names := []string{"wohlben.eu", "*.wohlben.eu"}
	old := f.serve(t, names, 10)
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-mirror", old.Serial))
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-stranger", "0abc"))
	f.serve(t, names, 90)
	f.clock.Set(eventsBase.Add(11 * 24 * time.Hour))
	if got := f.pass(t); len(got) != 0 {
		t.Fatalf("told %v", got)
	}
}

// Ported from ExpiringHoldersTest#aCurrentCertificateWithinSevenDaysIsAnError, plus
// the WARN while the served certificate is the temporary one.
func TestTheServedCertificateIsReportedByTheDailyPass(t *testing.T) {
	f := newEventsFixture(t)
	f.serve(t, []string{"wohlben.eu"}, 30)
	f.pass(t)
	if strings.Contains(f.logs.String(), "no newer serial exists") {
		t.Fatalf("thirty days left logged an ERROR: %s", f.logs)
	}
	f.clock.Set(eventsBase.Add(24 * 24 * time.Hour))
	f.pass(t)
	if n := strings.Count(f.logs.String(), "level=ERROR msg=\"The public certificate expires soon and no newer serial exists"); n != 1 {
		t.Fatalf("ERROR lines = %d: %s", n, f.logs)
	}

	temp := newIssuerCA(t, "qits platform CA dev 2026-11", "qits").loaded(t, []string{"wohlben.eu"}, eventsBase, eventsBase.Add(14*24*time.Hour))
	if err := f.expiring.PassSet(f.ctx, "qits-public", temp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.logs.String(), "TEMPORARY platform-CA certificate") || !strings.Contains(f.logs.String(), "set=qits-public") {
		t.Fatalf("no WARN for a temporary served certificate: %s", f.logs)
	}
	// The temporary-only pass neither warns nor runs while the current pair is temporary.
	before := f.logs.String()
	if err := f.expiring.PassSetTemporaryOnly(f.ctx, "qits-public", temp); err != nil || f.logs.String() != before {
		t.Fatalf("temporary-only pass over a temporary current pair: err=%v, logged %q", err, strings.TrimPrefix(f.logs.String(), before))
	}
}

func TestExpiringHoldersEdges(t *testing.T) {
	f := newEventsFixture(t)
	names := []string{"wohlben.eu"}
	old := f.serve(t, names, 3)
	must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-mirror", old.Serial))
	current := f.serve(t, names, 90)

	t.Run("nothing served or no database", func(t *testing.T) {
		if err := f.expiring.Pass(f.ctx, nil); err != nil {
			t.Fatal(err)
		}
		if err := f.expiring.PassSetTemporaryOnly(f.ctx, publiccert.WildcardSet, nil); err != nil {
			t.Fatal(err)
		}
		if err := publiccert.NewExpiringHolders(nil, f.bus, nil, nil).Pass(f.ctx, current); err != nil {
			t.Fatal(err)
		}
		if len(f.bus.expiring()) != 0 {
			t.Fatal("events without anything to compare")
		}
	})

	t.Run("a trusted older serial is left to the daily pass", func(t *testing.T) {
		f.bus.reset()
		if err := f.expiring.PassSetTemporaryOnly(f.ctx, publiccert.WildcardSet, current); err != nil {
			t.Fatal(err)
		}
		if got := f.bus.expiring(); len(got) != 0 {
			t.Fatalf("told %+v", got)
		}
	})

	t.Run("a failed publish is logged and the pass goes on", func(t *testing.T) {
		f.bus.setFail(errBus)
		defer f.bus.setFail(nil)
		must(t, f.certs.RecordHolderAcknowledgement(f.ctx, "application:qits-edge", old.Serial))
		if err := f.expiring.Pass(f.ctx, current); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(f.logs.String(), "failed to publish CertificateExpiring"); n != 2 {
			t.Fatalf("logged %d publish failures, want one per holder: %s", n, f.logs)
		}
	})

	t.Run("without a bus it only logs", func(t *testing.T) {
		logs, log := newLogBuffer()
		quiet := publiccert.NewExpiringHolders(f.pool, nil, f.clock.Now, log)
		if err := quiet.Pass(f.ctx, current); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(logs.String(), "holder still holds superseded public certificate") {
			t.Fatalf("log = %s", logs)
		}
	})

	t.Run("a database error is returned", func(t *testing.T) {
		dropTable(t, f.pool, "certificates_holder")
		if err := f.expiring.Pass(f.ctx, current); err == nil {
			t.Fatal("Pass succeeded without its table")
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The project projection: present projects are listed oldest first, a
// missing projectId falls back to the slug, and a database failure is returned
// so the frame is retried.
func TestProjectProjection(t *testing.T) {
	pool := testkit.Database(t)
	ps := publiccert.NewProjectStore(pool)
	added := 0
	listener := publiccert.ProjectLifecycleListener(ps, func() { added++ }, nil)
	ctx := context.Background()
	t1 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

	frames := []eventstream.Frame{
		{ID: "e1", Name: "ProjectCreated", OccurredAt: t1, Payload: `{"projectId":"p1","slug":"acme","supportsEnvironments":false}`},
		{ID: "e2", Name: "ProjectCreated", OccurredAt: t1.Add(time.Minute), Payload: `{"slug":" Beta "}`},
		// The same instant, a larger event id: newer.
		{ID: "e3", Name: "ProjectChanged", OccurredAt: t1.Add(time.Minute), Payload: `{"slug":"beta","supportsEnvironments":true}`},
		// The same instant, a smaller event id: older, ignored.
		{ID: "e0", Name: "ProjectDeleted", OccurredAt: t1.Add(time.Minute), Payload: `{"slug":"beta"}`},
	}
	for _, f := range frames {
		must(t, listener.Handle(ctx, nil, f))
	}
	if added != 2 {
		t.Fatalf("onAdded ran %d times, want once per new project", added)
	}
	present, err := ps.ListPresent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []acme.ProjectEntry{{Slug: "acme", SupportsEnvironments: false}, {Slug: "beta", SupportsEnvironments: true}}
	if !slices.Equal(present, want) {
		t.Fatalf("present = %+v, want %+v", present, want)
	}
	var projectID string
	if err := pool.QueryRow(ctx, `select project_id from certificates_project where slug = 'beta'`).Scan(&projectID); err != nil || projectID != "beta" {
		t.Fatalf("project_id = %q (%v), want the slug", projectID, err)
	}

	t.Run("an upsert the database refuses", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `alter table certificates_project add constraint no_gamma check (slug <> 'gamma')`); err != nil {
			t.Fatal(err)
		}
		err := listener.Handle(ctx, nil, eventstream.Frame{ID: "e9", Name: "ProjectCreated", OccurredAt: t1, Payload: `{"slug":"gamma"}`})
		if err == nil || !strings.Contains(err.Error(), "apply project gamma from event e9") {
			t.Fatalf("Handle = %v", err)
		}
	})

	t.Run("a commit the database refuses", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `
			create function refuse_delta() returns trigger language plpgsql as $$
			begin
				if new.slug = 'delta' then raise exception 'refused at commit'; end if;
				return new;
			end $$;
			create constraint trigger refuse_delta after insert on certificates_project
				deferrable initially deferred for each row execute function refuse_delta();`); err != nil {
			t.Fatal(err)
		}
		if _, err := ps.Apply(ctx, "delta", "d", true, true, "e10", t1); err == nil || !strings.Contains(err.Error(), "refused at commit") {
			t.Fatalf("Apply = %v", err)
		}
	})

	t.Run("the table is gone", func(t *testing.T) {
		dropTable(t, pool, "certificates_project")
		if _, err := ps.ListPresent(ctx); err == nil {
			t.Fatal("ListPresent succeeded")
		}
		if _, err := ps.Apply(ctx, "acme", "p1", true, true, "e11", t1.Add(time.Hour)); err == nil {
			t.Fatal("Apply succeeded")
		}
	})

	t.Run("the pool is closed", func(t *testing.T) {
		closed := testkit.Database(t)
		closed.Close()
		if _, err := publiccert.NewProjectStore(closed).Apply(ctx, "acme", "p1", true, true, "e1", t1); err == nil {
			t.Fatal("Apply succeeded on a closed pool")
		}
	})
}
