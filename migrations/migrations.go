package migrations

import (
	"context"
	"embed"
	"fmt"
	"log/slog"
	"time"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

//go:embed *.sql
var FS embed.FS

// Apply runs the certificates database migrations. If the database was copied
// from Java qits-certificates-service during a renamed_from cutover (contains
// flyway_schema_history and no schema_migrations yet), it removes the retired
// Flyway history table while preserving the existing project/serial/holder rows.
func Apply(ctx context.Context, pool *db.Pool, log *slog.Logger) (int, error) {
	if err := dropFlywayHistoryIfCutover(ctx, pool, log); err != nil {
		return 0, err
	}
	return db.Migrate(ctx, pool, FS, db.MigrateOptions{})
}

// ApplyEventstream runs qits-eventstream-golib's migrations on the eventstream
// database. During a one-time renamed_from cutover from Java qits-certificates-service,
// if flyway_schema_history exists and schema_migrations does not, any pending
// outbox_event rows are preserved across recreating the clean Go eventstream schema
// (the durable project listener replays idempotently from epoch).
func ApplyEventstream(ctx context.Context, pool *db.Pool, log *slog.Logger) (int, error) {
	pending, hadCutover, err := prepareEventstreamCutover(ctx, pool, log)
	if err != nil {
		return 0, err
	}
	n, err := db.Migrate(ctx, pool, eventstream.Migrations, db.MigrateOptions{})
	if err != nil {
		return n, err
	}
	if hadCutover && len(pending) > 0 {
		if err := restorePendingOutbox(ctx, pool, pending); err != nil {
			return n, err
		}
	}
	return n, nil
}

func tableExists(ctx context.Context, pool *db.Pool, name string) (bool, error) {
	var exists bool
	err := pool.QueryRow(ctx,
		`select exists (select 1 from information_schema.tables where table_schema = current_schema() and table_name = $1)`,
		name,
	).Scan(&exists)
	return exists, err
}

func dropFlywayHistoryIfCutover(ctx context.Context, pool *db.Pool, log *slog.Logger) error {
	hasFlyway, err := tableExists(ctx, pool, "flyway_schema_history")
	if err != nil || !hasFlyway {
		return err
	}
	hasGo, err := tableExists(ctx, pool, db.DefaultTable)
	if err != nil || hasGo {
		return err
	}
	if log != nil {
		log.Info("cutover from Java certificates database: removing flyway_schema_history before Go migrations")
	}
	_, err = pool.Exec(ctx, `drop table if exists flyway_schema_history`)
	return err
}

type savedOutboxRow struct {
	id            string
	name          string
	occurredAt    time.Time
	payload       *string
	description   *string
	parentID      *string
	environment   *string
	publisher     *string
	originTraceID *string
	onBehalfOf    *string
	status        string
	attempts      int32
	refusals      int32
	nextAttemptAt *time.Time
	lastError     *string
	createdAt     time.Time
	updatedAt     time.Time
}

func prepareEventstreamCutover(ctx context.Context, pool *db.Pool, log *slog.Logger) ([]savedOutboxRow, bool, error) {
	hasFlyway, err := tableExists(ctx, pool, "flyway_schema_history")
	if err != nil || !hasFlyway {
		return nil, false, err
	}
	hasGo, err := tableExists(ctx, pool, db.DefaultTable)
	if err != nil || hasGo {
		return nil, false, err
	}

	var saved []savedOutboxRow
	hasOutbox, err := tableExists(ctx, pool, "outbox_event")
	if err != nil {
		return nil, false, err
	}
	if hasOutbox {
		rows, err := pool.Query(ctx, `
			select id, name, occurred_at, payload, description, parent_id,
			       environment, publisher, origin_trace_id, on_behalf_of,
			       status, attempts, refusals, next_attempt_at, last_error,
			       created_at, updated_at
			  from outbox_event`)
		if err != nil {
			return nil, false, fmt.Errorf("read legacy outbox_event: %w", err)
		}
		for rows.Next() {
			var r savedOutboxRow
			if err := rows.Scan(
				&r.id, &r.name, &r.occurredAt, &r.payload, &r.description, &r.parentID,
				&r.environment, &r.publisher, &r.originTraceID, &r.onBehalfOf,
				&r.status, &r.attempts, &r.refusals, &r.nextAttemptAt, &r.lastError,
				&r.createdAt, &r.updatedAt,
			); err != nil {
				rows.Close()
				return nil, false, fmt.Errorf("scan legacy outbox_event: %w", err)
			}
			saved = append(saved, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, false, fmt.Errorf("iterate legacy outbox_event: %w", err)
		}
	}

	if log != nil {
		log.Info("cutover from Java eventstream database: recreating clean Go eventstream schema",
			"preservedOutboxRows", len(saved))
	}
	if _, err := pool.Exec(ctx, `drop table if exists flyway_schema_history, outbox_event, consumed_event, consumer_watermark`); err != nil {
		return nil, false, fmt.Errorf("drop legacy eventstream tables: %w", err)
	}
	return saved, true, nil
}

func restorePendingOutbox(ctx context.Context, pool *db.Pool, rows []savedOutboxRow) error {
	for _, r := range rows {
		_, err := pool.Exec(ctx, `
			insert into outbox_event (
				id, name, occurred_at, payload, description, parent_id,
				environment, publisher, origin_trace_id, on_behalf_of,
				status, attempts, refusals, next_attempt_at, last_error,
				created_at, updated_at
			) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			on conflict (id) do nothing`,
			r.id, r.name, r.occurredAt, r.payload, r.description, r.parentID,
			r.environment, r.publisher, r.originTraceID, r.onBehalfOf,
			r.status, r.attempts, r.refusals, r.nextAttemptAt, r.lastError,
			r.createdAt, r.updatedAt,
		)
		if err != nil {
			return fmt.Errorf("restore outbox_event %s: %w", r.id, err)
		}
	}
	return nil
}
