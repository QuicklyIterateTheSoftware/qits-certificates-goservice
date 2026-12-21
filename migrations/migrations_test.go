package migrations_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-certificates-goservice/migrations"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Run(m)) }

// emptySchema is a pool on a new, empty schema of the embedded Postgres: what
// a fresh database, or one copied from the Java service, looks like before
// the Go service first migrates it.
func emptySchema(t *testing.T) *db.Pool {
	t.Helper()
	ctx := context.Background()
	dsn := pgtest.DSN(t)
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "m_" + hex.EncodeToString(b)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop schema "+schema+" cascade")
		admin.Close()
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := db.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func exec(t *testing.T, pool *db.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func exists(t *testing.T, pool *db.Pool, table string) bool {
	t.Helper()
	var ok bool
	err := pool.QueryRow(context.Background(),
		`select exists (select 1 from information_schema.tables where table_schema = current_schema() and table_name = $1)`,
		table).Scan(&ok)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func count(t *testing.T, pool *db.Pool, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func logger() (*slog.Logger, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	return slog.New(slog.NewTextHandler(buf, nil)), buf
}

// flywayHistory is the table Flyway kept in the Java service's databases.
const flywayHistory = `create table flyway_schema_history (
    installed_rank int primary key, version varchar(50), description varchar(200) not null,
    type varchar(20) not null, script varchar(1000) not null, checksum int,
    installed_by varchar(100) not null, installed_on timestamp not null default now(),
    execution_time int not null, success boolean not null)`

// javaCertificatesSchema is qits-certificates-service's V1..V4, as Flyway left
// the certificates database.
var javaCertificatesSchema = []string{
	flywayHistory,
	`create table certificates_project (
	    slug varchar(63) primary key, project_id varchar(255) not null, present boolean not null,
	    supports_environments boolean not null default true, event_id varchar(255) not null,
	    occurred_at timestamptz not null, first_seen_at timestamptz not null)`,
	`create table certificates_acme_lease (lease_name text primary key, owner_id text not null, expires_at timestamptz not null)`,
	`create table certificates_public_serial (
	    serial varchar(64) primary key, names text not null, not_before timestamptz not null,
	    not_after timestamptz not null, issuer text not null, staging boolean not null,
	    source varchar(16) not null, recorded_at timestamptz not null, announced boolean not null default false)`,
	`create table certificates_holder (holder varchar(255) not null, serial varchar(64) not null, seen_at timestamptz not null, primary key (holder, serial))`,
	`insert into flyway_schema_history (installed_rank, version, description, type, script, installed_by, execution_time, success)
	 values (1, '1', 'public certificate', 'SQL', 'V1__public_certificate.sql', 'postgres', 5, true),
	        (4, '4', 'holder per serial', 'SQL', 'V4__holder_per_serial.sql', 'postgres', 5, true)`,
	`insert into certificates_project values ('alpha', 'p-1', true, false, 'e-1', '2026-11-01T00:00:00Z', '2026-10-01T00:00:00Z')`,
	`insert into certificates_public_serial (serial, names, not_before, not_after, issuer, staging, source, recorded_at, announced)
	 values ('0a1b', 'example.test', '2026-11-01Z', '2027-02-01Z', 'CN=R11,O=Let''s Encrypt,C=US', false, 'ORDERED', '2026-11-01Z', true)`,
	`insert into certificates_holder values ('application:qits-edge', '0a1b', '2026-11-02Z')`,
}

// DatasourceBaselineTest's concern for this service's own database: a fresh
// schema migrates to the full Go schema, and a second run applies nothing.
func TestApplyOnAFreshDatabase(t *testing.T) {
	pool := emptySchema(t)
	ctx := context.Background()
	n, err := migrations.Apply(ctx, pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("applied %d migrations, want 2", n)
	}
	for _, table := range []string{"certificates_project", "certificates_acme_lease", "certificates_public_serial", "certificates_holder", "certificates_own_set", db.DefaultTable} {
		if !exists(t, pool, table) {
			t.Errorf("table %s missing", table)
		}
	}
	if exists(t, pool, "flyway_schema_history") {
		t.Fatal("flyway_schema_history created")
	}
	exec(t, pool, `insert into certificates_public_serial (serial, names, not_before, not_after, issuer, staging, source, recorded_at)
		values ('01', 'a', now(), now(), 'i', false, 'ORDERED', now())`)
	if c := count(t, pool, `select count(*) from certificates_public_serial where set_name = 'wildcard'`); c != 1 {
		t.Fatalf("set_name does not default to wildcard")
	}
	again, err := migrations.Apply(ctx, pool, nil)
	if err != nil || again != 0 {
		t.Fatalf("second Apply = %d, %v; want 0, nil", again, err)
	}
}

func TestApplyCutsOverFromTheJavaDatabase(t *testing.T) {
	pool := emptySchema(t)
	for _, sql := range javaCertificatesSchema {
		exec(t, pool, sql)
	}
	log, buf := logger()
	n, err := migrations.Apply(context.Background(), pool, log)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("applied %d, want 2", n)
	}
	if exists(t, pool, "flyway_schema_history") {
		t.Fatal("the retired Flyway history is still there")
	}
	if !strings.Contains(buf.String(), "removing flyway_schema_history") {
		t.Fatalf("the cutover was not logged: %s", buf)
	}
	// The Java rows survive, and the served serial now belongs to the wildcard.
	if c := count(t, pool, `select count(*) from certificates_project where slug = 'alpha' and not supports_environments and first_seen_at = '2026-10-01Z'`); c != 1 {
		t.Fatal("project row lost")
	}
	if c := count(t, pool, `select count(*) from certificates_public_serial where serial = '0a1b' and announced and set_name = 'wildcard'`); c != 1 {
		t.Fatal("serial row lost or not in the wildcard set")
	}
	if c := count(t, pool, `select count(*) from certificates_holder where holder = 'application:qits-edge' and serial = '0a1b'`); c != 1 {
		t.Fatal("holder row lost")
	}
	if !exists(t, pool, "certificates_own_set") {
		t.Fatal("V0002 not applied")
	}
}

func TestApplyLeavesFlywayAloneOnceGoHasMigrated(t *testing.T) {
	pool := emptySchema(t)
	ctx := context.Background()
	if _, err := migrations.Apply(ctx, pool, nil); err != nil {
		t.Fatal(err)
	}
	// Anything named flyway_schema_history after the Go history exists is not
	// a cutover: it is not this service's to drop.
	exec(t, pool, flywayHistory)
	log, buf := logger()
	n, err := migrations.Apply(ctx, pool, log)
	if err != nil || n != 0 {
		t.Fatalf("Apply = %d, %v", n, err)
	}
	if !exists(t, pool, "flyway_schema_history") {
		t.Fatal("flyway_schema_history dropped although Go had already migrated")
	}
	if buf.Len() != 0 {
		t.Fatalf("logged a cutover: %s", buf)
	}
}

func TestApplyWithoutADatabaseFails(t *testing.T) {
	pool := emptySchema(t)
	pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := migrations.Apply(ctx, pool, nil); err == nil {
		t.Fatal("Apply on a closed pool succeeded")
	}
	if _, err := migrations.ApplyEventstream(ctx, pool, nil); err == nil {
		t.Fatal("ApplyEventstream on a closed pool succeeded")
	}
}

// javaOutbox is the Java eventstream's outbox_event, with the columns the
// cutover reads; attemptsType lets a test break it.
func javaOutbox(attemptsType string) string {
	return `create table outbox_event (
	    id text primary key, name text not null, occurred_at timestamptz not null, payload text,
	    description text, parent_id text, environment text, publisher text, origin_trace_id text,
	    on_behalf_of text, status text not null, attempts ` + attemptsType + ` not null, refusals int not null,
	    next_attempt_at timestamptz, last_error text, created_at timestamptz not null, updated_at timestamptz not null)`
}

const insertOutbox = `insert into outbox_event (id, name, occurred_at, payload, description, parent_id, environment,
	publisher, origin_trace_id, on_behalf_of, status, attempts, refusals, next_attempt_at, last_error, created_at, updated_at)
	values ($1, 'CertificateIssued', '2026-12-01T10:00:00Z', $2, null, null, 'dev', 'dev-qits-certificates', null, null,
	        $3, $4, 0, $5, $6, '2026-12-01T10:00:00Z', '2026-12-01T10:05:00Z')`

func TestApplyEventstreamOnAFreshDatabase(t *testing.T) {
	pool := emptySchema(t)
	ctx := context.Background()
	log, buf := logger()
	n, err := migrations.ApplyEventstream(ctx, pool, log)
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("applied %d eventstream migrations", n)
	}
	for _, table := range []string{"outbox_event", "consumed_event", "consumer_watermark"} {
		if !exists(t, pool, table) {
			t.Errorf("table %s missing", table)
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("a fresh database logged a cutover: %s", buf)
	}
	if again, err := migrations.ApplyEventstream(ctx, pool, log); err != nil || again != 0 {
		t.Fatalf("second ApplyEventstream = %d, %v", again, err)
	}
}

func TestApplyEventstreamCutsOverAndKeepsTheOwedEvents(t *testing.T) {
	pool := emptySchema(t)
	ctx := context.Background()
	exec(t, pool, flywayHistory)
	exec(t, pool, javaOutbox("int"))
	exec(t, pool, `create table consumed_event (listener_id text, event_id text, handled_at timestamptz, legacy_column text)`)
	exec(t, pool, `create table consumer_watermark (listener_id text primary key, legacy_cursor text)`)
	exec(t, pool, `insert into consumed_event values ('projects', 'e-1', now(), 'x')`)
	next := time.Date(2026, 12, 1, 10, 10, 0, 0, time.UTC)
	exec(t, pool, insertOutbox, "019a0000-0000-7000-8000-000000000001", `{"serial":"0a1b"}`, "PENDING", 3, next, "connection refused")
	exec(t, pool, insertOutbox, "019a0000-0000-7000-8000-000000000002", nil, "FAILED", 9, nil, "422")

	log, buf := logger()
	if _, err := migrations.ApplyEventstream(ctx, pool, log); err != nil {
		t.Fatal(err)
	}
	if exists(t, pool, "flyway_schema_history") {
		t.Fatal("flyway_schema_history kept")
	}
	if !strings.Contains(buf.String(), "preservedOutboxRows=2") {
		t.Fatalf("cutover log: %s", buf)
	}
	// The Java listener bookkeeping is gone: the durable listener replays
	// idempotently from the start.
	if c := count(t, pool, `select count(*) from consumed_event`); c != 0 {
		t.Fatalf("consumed_event kept %d legacy rows", c)
	}
	var (
		payload  *string
		status   string
		attempts int32
		nextAt   *time.Time
		lastErr  *string
	)
	err := pool.QueryRow(ctx, `select payload, status, attempts, next_attempt_at, last_error from outbox_event where id = $1`,
		"019a0000-0000-7000-8000-000000000001").Scan(&payload, &status, &attempts, &nextAt, &lastErr)
	if err != nil {
		t.Fatal(err)
	}
	if payload == nil || *payload != `{"serial":"0a1b"}` || status != "PENDING" || attempts != 3 ||
		nextAt == nil || !nextAt.Equal(next) || lastErr == nil || *lastErr != "connection refused" {
		t.Fatalf("pending row not restored as it was: %v %s %d %v %v", payload, status, attempts, nextAt, lastErr)
	}
	if c := count(t, pool, `select count(*) from outbox_event where status = 'FAILED' and payload is null and next_attempt_at is null`); c != 1 {
		t.Fatal("failed row not restored")
	}
}

func TestApplyEventstreamCutsOverWithoutAnOutbox(t *testing.T) {
	pool := emptySchema(t)
	exec(t, pool, flywayHistory)
	log, buf := logger()
	if _, err := migrations.ApplyEventstream(context.Background(), pool, log); err != nil {
		t.Fatal(err)
	}
	if exists(t, pool, "flyway_schema_history") || !exists(t, pool, "outbox_event") {
		t.Fatal("cutover did not recreate the schema")
	}
	if !strings.Contains(buf.String(), "preservedOutboxRows=0") {
		t.Fatalf("cutover log: %s", buf)
	}
	if c := count(t, pool, `select count(*) from outbox_event`); c != 0 {
		t.Fatalf("outbox has %d rows", c)
	}
}

func TestApplyEventstreamLeavesFlywayAloneOnceGoHasMigrated(t *testing.T) {
	pool := emptySchema(t)
	ctx := context.Background()
	if _, err := migrations.ApplyEventstream(ctx, pool, nil); err != nil {
		t.Fatal(err)
	}
	exec(t, pool, flywayHistory)
	exec(t, pool, insertOutbox, "019a0000-0000-7000-8000-000000000003", nil, "PENDING", 1, time.Now(), nil)
	if n, err := migrations.ApplyEventstream(ctx, pool, nil); err != nil || n != 0 {
		t.Fatalf("ApplyEventstream = %d, %v", n, err)
	}
	if !exists(t, pool, "flyway_schema_history") {
		t.Fatal("flyway_schema_history dropped although Go had already migrated")
	}
	if c := count(t, pool, `select count(*) from outbox_event`); c != 1 {
		t.Fatalf("outbox has %d rows, want the 1 it had", c)
	}
}

func TestApplyEventstreamCutoverFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup []string
		want  string
	}{
		{
			name:  "an outbox missing columns",
			setup: []string{`create table outbox_event (id text primary key)`},
			want:  "read legacy outbox_event",
		},
		{
			name: "an outbox row that does not scan",
			setup: []string{javaOutbox("text"),
				`insert into outbox_event values ('e', 'n', now(), null, null, null, null, null, null, null, 'PENDING', 'many', 0, null, null, now(), now())`},
			want: "scan legacy outbox_event",
		},
		{
			name: "an outbox row the Go schema refuses",
			setup: []string{javaOutbox("int"),
				`insert into outbox_event values ('e', 'n', now(), null, null, null, null, null, null, null, 'DELIVERED', 1, 0, null, null, now(), now())`},
			want: "restore outbox_event e",
		},
		{
			name:  "a legacy name that is not a table",
			setup: []string{`create view consumer_watermark as select 1 as listener_id`},
			want:  "drop legacy eventstream tables",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := emptySchema(t)
			exec(t, pool, flywayHistory)
			for _, sql := range tc.setup {
				exec(t, pool, sql)
			}
			_, err := migrations.ApplyEventstream(context.Background(), pool, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestApplyEventstreamRefusesATamperedHistory(t *testing.T) {
	pool := emptySchema(t)
	ctx := context.Background()
	if _, err := migrations.ApplyEventstream(ctx, pool, nil); err != nil {
		t.Fatal(err)
	}
	// An applied file whose checksum no longer matches: the library's schema
	// must not be migrated over a history it did not write.
	exec(t, pool, `update `+db.DefaultTable+` set sha256 = 'tampered'`)
	_, err := migrations.ApplyEventstream(ctx, pool, nil)
	if err == nil || !strings.Contains(err.Error(), "changed after it was applied") {
		t.Fatalf("err = %v, want the changed-file refusal", err)
	}
}
