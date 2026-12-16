package publiccert_test

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-certificates-goservice/migrations"
	"qits.wohlben.eu/qits-eventstream-golib"
)

func TestMain(m *testing.M) { testkit.Main(m) }

type capturePublisher struct {
	events []eventstream.Event
}

func (c *capturePublisher) Publish(_ context.Context, ev eventstream.Event) (string, error) {
	c.events = append(c.events, ev)
	return "ev-1", nil
}

func TestProjectProjectionOrderingAndPoisonFrames(t *testing.T) {
	pool := testkit.Database(t)
	ps := publiccert.NewProjectStore(pool)
	added := 0
	listener := publiccert.ProjectLifecycleListener(ps, func() { added++ }, nil)
	ctx := context.Background()

	t1 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)

	// Poison frames (invalid JSON, bad slug) are settled without error.
	if err := listener.Handle(ctx, nil, eventstream.Frame{ID: "e0", Name: "ProjectCreated", OccurredAt: t1, Payload: "{bad"}); err != nil {
		t.Fatalf("poison json should settle cleanly: %v", err)
	}
	if err := listener.Handle(ctx, nil, eventstream.Frame{ID: "e0b", Name: "ProjectCreated", OccurredAt: t1, Payload: `{"slug":"BAD_SLUG"}`}); err != nil {
		t.Fatalf("invalid slug should settle cleanly: %v", err)
	}

	// Add project.
	if err := listener.Handle(ctx, nil, eventstream.Frame{ID: "e1", Name: "ProjectCreated", OccurredAt: t1, Payload: `{"projectId":"p1","slug":"acme","supportsEnvironments":true}`}); err != nil {
		t.Fatal(err)
	}
	if added != 1 {
		t.Fatalf("added = %d, want 1", added)
	}

	// Delete project: changed, but NOT added so onAdded is NOT called.
	if err := listener.Handle(ctx, nil, eventstream.Frame{ID: "e2", Name: "ProjectDeleted", OccurredAt: t2, Payload: `{"projectId":"p1","slug":"acme"}`}); err != nil {
		t.Fatal(err)
	}
	if added != 1 {
		t.Fatalf("delete should not call onAdded, got %d", added)
	}

	// Out-of-order older event must be ignored.
	if err := listener.Handle(ctx, nil, eventstream.Frame{ID: "e0c", Name: "ProjectCreated", OccurredAt: t1, Payload: `{"projectId":"p1","slug":"acme"}`}); err != nil {
		t.Fatal(err)
	}
	present, err := ps.ListPresent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(present) != 0 {
		t.Fatalf("expected deleted project absent, got %v", present)
	}
}

func TestTemporaryToTrustedSwapEventsAndOwn443(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	ctx := context.Background()

	pub := &capturePublisher{}
	announcer := publiccert.NewIssuedAnnouncer(env.Pool, pub, env.Clock.Now, nil)
	expiring := publiccert.NewExpiringHolders(env.Pool, pub, env.Clock.Now, nil)
	exportDir := filepath.Join(t.TempDir(), "export")
	seedExport := publiccert.NewSeedExport(exportDir, nil)

	// Load fixture as initial 443 cert on disk, then build OwnPublicCertificate.
	fixDir := filepath.Join(testkit.FixturesDir(), "public-certificate")
	own443, err := publiccert.LoadOwnPublicCertificate(
		filepath.Join(fixDir, "chain.pem"),
		filepath.Join(fixDir, "key.pem"),
		[]string{"certificates.qits.example.test"},
		nil,
		func() time.Time { return time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC) },
		nil,
	)
	if err != nil {
		t.Fatalf("LoadOwnPublicCertificate: %v", err)
	}

	certs := publiccert.NewPublicCertificates(env.PublicDir, acme.ModeProduction, env.Pool, announcer, expiring, own443, seedExport, env.Clock.Now, nil)
	temp := publiccert.NewTemporaryCertificate(true, 14*24*time.Hour, certs, env.Leaves, env.Manager.DesiredNames, env.Clock.Now, nil)

	// Mint temporary certificate: announced with temporary=true, exported, and NEVER replaces non-temporary 443 cert.
	madeTemp := temp.EnsureSafely(ctx)
	if madeTemp == nil || !madeTemp.Temporary {
		t.Fatalf("expected temporary cert, got %+v", madeTemp)
	}
	if len(pub.events) != 1 || pub.events[0].Name != publiccert.EventCertificateIssued {
		t.Fatalf("expected 1 CertificateIssued event, got %+v", pub.events)
	}
	tempPayload, ok := pub.events[0].Payload.(publiccert.CertificateIssuedPayload)
	if !ok || !tempPayload.Temporary || tempPayload.PreviousSerial != nil {
		t.Fatalf("unexpected temp payload: %#v", pub.events[0].Payload)
	}
	// SeedExport must have created current/tls.crt and current/tls.key.
	if _, err := os.Stat(filepath.Join(exportDir, "current", "tls.crt")); err != nil {
		t.Fatalf("seed export missing tls.crt: %v", err)
	}
	// Temporary must NOT have replaced the trusted 443 cert.
	if own443.Serial() == madeTemp.Serial {
		t.Fatal("temporary certificate must never replace non-temporary 443 certificate")
	}

	// Record a holder holding the temporary serial.
	if err := certs.RecordHolderServed(ctx, "application:qits-mirror", madeTemp.Serial); err != nil {
		t.Fatal(err)
	}

	// Install trusted fixture cert into production store and reload -> triggers E1 (previousSerial=null, skipping temp!) + E2 for mirror!
	rawChain, _ := os.ReadFile(filepath.Join(fixDir, "chain.pem"))
	rawKey, _ := os.ReadFile(filepath.Join(fixDir, "key.pem"))
	pair, err := acme.ParseLoadedPair(rawChain, rawKey)
	if err != nil {
		t.Fatal(err)
	}
	signerKey, err := ca.ParsePrivateKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	mid := pair.NotBefore.Add(pair.NotAfter.Sub(pair.NotBefore) / 2)
	if _, err := certs.TrustedStore().Install(signerKey, pair.ChainPEM, mid); err != nil {
		t.Fatalf("install trusted fixture: %v", err)
	}
	if err := certs.Reload(ctx, publiccert.SourceOrdered); err != nil {
		t.Fatalf("reload trusted: %v", err)
	}
	// Expect: [0] temp E1, [1] trusted E1 (previousSerial == nil), [2] E2 CertificateExpiring for qits-mirror.
	if len(pub.events) != 3 {
		t.Fatalf("expected 3 published events (temp E1, trusted E1, mirror E2), got %d: %+v", len(pub.events), pub.events)
	}
	if pub.events[1].Name != publiccert.EventCertificateIssued {
		t.Fatalf("event[1] = %s, want CertificateIssued", pub.events[1].Name)
	}
	trustedE1, ok := pub.events[1].Payload.(publiccert.CertificateIssuedPayload)
	if !ok || trustedE1.Temporary || trustedE1.PreviousSerial != nil || trustedE1.Serial != pair.Serial {
		t.Fatalf("unexpected trusted E1 payload: %#v", pub.events[1].Payload)
	}
	if pub.events[2].Name != publiccert.EventCertificateExpiring {
		t.Fatalf("event[2] = %s, want CertificateExpiring", pub.events[2].Name)
	}
	mirrorE2, ok := pub.events[2].Payload.(publiccert.CertificateExpiringPayload)
	if !ok || mirrorE2.Holder != "application:qits-mirror" || mirrorE2.Serial != madeTemp.Serial || mirrorE2.CurrentSerial != pair.Serial {
		t.Fatalf("unexpected E2 payload: %#v", pub.events[2].Payload)
	}
}

func TestFlywayCutoverMigrationsHelper(t *testing.T) {
	pool := testkit.Database(t)
	ctx := context.Background()

	// Simulate a database copied from Java Flyway eventstream (outbox_event + flyway_schema_history, no schema_migrations).
	if _, err := pool.Exec(ctx, `
		drop table if exists schema_migrations, certificates_project, certificates_acme_lease, certificates_public_serial, certificates_holder;
		create table flyway_schema_history (installed_rank int primary key);
		create table outbox_event (
			id varchar(36) primary key, name varchar(255) not null, occurred_at timestamptz not null,
			payload text, description text, parent_id varchar(36), environment varchar(64),
			publisher varchar(255), origin_trace_id varchar(32), on_behalf_of varchar(255),
			status varchar(16) not null, attempts int not null, refusals int not null default 0,
			next_attempt_at timestamptz, last_error varchar(1024), created_at timestamptz not null, updated_at timestamptz not null
		);
		create table consumed_event (listener_id varchar(255), event_id varchar(255), handled_at timestamptz, primary key (listener_id, event_id));
		create table consumer_watermark (listener_id varchar(255) primary key, occurred_at timestamptz not null, event_id varchar(255));
		insert into outbox_event (id, name, occurred_at, status, attempts, refusals, created_at, updated_at)
		values ('ev-pending-1', 'CertificateIssued', now(), 'PENDING', 1, 0, now(), now());
	`); err != nil {
		t.Fatal(err)
	}

	if _, err := migrations.ApplyEventstream(ctx, pool, nil); err != nil {
		t.Fatalf("ApplyEventstream cutover failed: %v", err)
	}

	// Verify pending outbox row survived cutover and flyway_schema_history is gone.
	var count int
	if err := pool.QueryRow(ctx, `select count(*) from outbox_event where id = 'ev-pending-1'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected preserved outbox row, count=%d err=%v", count, err)
	}
	var hasFlyway bool
	if err := pool.QueryRow(ctx, `select exists (select 1 from information_schema.tables where table_schema = current_schema() and table_name = 'flyway_schema_history')`).Scan(&hasFlyway); err != nil || hasFlyway {
		t.Fatalf("expected flyway_schema_history removed, exists=%v err=%v", hasFlyway, err)
	}
}

type fixedSource struct{ cert *tls.Certificate }

func (f fixedSource) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return f.cert, nil
}

// A cold boot (qits-3607): nothing was handed over, so 443 serves the fallback
// (the own platform-CA host certificate) until the temporary certificate is
// offered, which then replaces it.
func TestOwn443ServesFallbackUntilTheFirstCertificate(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "example.test"})
	env.StageAnchors(t, testkit.ActiveFixtureID)
	ctx := context.Background()

	fallback := &tls.Certificate{}
	own443 := publiccert.NewOwnPublicCertificate([]string{"certificates.qits.example.test"}, fixedSource{fallback}, env.Clock.Now, nil)
	if got, err := own443.GetCertificate(nil); err != nil || got != fallback {
		t.Fatalf("before any certificate: got %p, %v; want the fallback", got, err)
	}

	certs := publiccert.NewPublicCertificates(env.PublicDir, acme.ModeProduction, env.Pool, nil, nil, own443, nil, env.Clock.Now, nil)
	temp := publiccert.NewTemporaryCertificate(true, 14*24*time.Hour, certs, env.Leaves, env.Manager.DesiredNames, env.Clock.Now, nil)
	made := temp.EnsureSafely(ctx)
	if made == nil || !made.Temporary {
		t.Fatalf("expected a temporary certificate, got %+v", made)
	}
	if own443.Serial() != made.Serial {
		t.Fatalf("443 serves %q, want the temporary %q", own443.Serial(), made.Serial)
	}
	got, err := own443.GetCertificate(nil)
	if err != nil || got == fallback {
		t.Fatalf("after the temporary certificate: got the fallback (%v)", err)
	}
}
