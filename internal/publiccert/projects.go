package publiccert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/store"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

const ProjectListenerID = "certificates-project-names"

// ProjectStore manages the certificates_project projection table.
type ProjectStore struct {
	pool *db.Pool
}

// NewProjectStore wraps pool for project projection reads and writes.
func NewProjectStore(pool *db.Pool) *ProjectStore {
	return &ProjectStore{pool: pool}
}

// ListPresent returns all present projects ordered oldest-first by (first_seen_at, slug).
func (s *ProjectStore) ListPresent(ctx context.Context) ([]acme.ProjectEntry, error) {
	q := store.New(s.pool)
	rows, err := q.ListPresentProjects(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]acme.ProjectEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, acme.ProjectEntry{
			Slug:                 r.Slug,
			SupportsEnvironments: r.SupportsEnvironments,
		})
	}
	return out, nil
}

// Exists reports whether slug is a present project. An error means unknown, never no.
func (s *ProjectStore) Exists(ctx context.Context, slug string) (bool, error) {
	present, err := s.ListPresent(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(present, func(p acme.ProjectEntry) bool { return p.Slug == slug }), nil
}

// Apply updates certificates_project if (occurredAt, eventID) is newer than the
// currently recorded event for slug. Returns changed == true when presence flipped.
func (s *ProjectStore) Apply(
	ctx context.Context,
	slug, projectID string,
	present, supportsEnvironments bool,
	eventID string,
	occurredAt time.Time,
) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := store.New(tx)
	prevPresent := false
	existing, err := q.GetProjectForUpdate(ctx, slug)
	if err == nil {
		prevPresent = existing.Present
		recAt := existing.OccurredAt.Time.UTC()
		occ := occurredAt.UTC()
		newer := occ.After(recAt) || (occ.Equal(recAt) && eventID > existing.EventID)
		if !newer {
			return false, nil
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}

	ts := pgtype.Timestamptz{Time: occurredAt.UTC(), Valid: true}
	if err := q.UpsertProject(ctx, store.UpsertProjectParams{
		Slug:                 slug,
		ProjectID:            projectID,
		Present:              present,
		SupportsEnvironments: supportsEnvironments,
		EventID:              eventID,
		OccurredAt:           ts,
		FirstSeenAt:          ts,
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return prevPresent != present, nil
}

type projectEventPayload struct {
	ProjectID            string `json:"projectId"`
	Slug                 string `json:"slug"`
	SupportsEnvironments *bool  `json:"supportsEnvironments"`
}

// ProjectLifecycleListener returns the durable eventstream.Listener that
// maintains certificates_project and triggers reconciliation on newly added projects.
func ProjectLifecycleListener(projects *ProjectStore, onAdded func(), log *slog.Logger) eventstream.Listener {
	if log == nil {
		log = slog.Default()
	}
	return eventstream.Listener{
		ConsumerID:      ProjectListenerID,
		Names:           []string{"ProjectCreated", "ProjectChanged", "ProjectDeleted"},
		ReplayFromEpoch: true,
		Handle: func(ctx context.Context, _ pgx.Tx, f eventstream.Frame) error {
			var p projectEventPayload
			if err := json.Unmarshal([]byte(f.Payload), &p); err != nil {
				log.Warn("project lifecycle listener: ignoring unreadable payload",
					"eventId", f.ID, "name", f.Name, "err", err)
				return nil
			}
			slug := strings.ToLower(strings.TrimSpace(p.Slug))
			if slug == "" || !acme.IsValidSlug(slug) {
				log.Warn("project lifecycle listener: ignoring invalid slug",
					"eventId", f.ID, "name", f.Name, "slug", p.Slug)
				return nil
			}
			supportsEnv := true
			if p.SupportsEnvironments != nil {
				supportsEnv = *p.SupportsEnvironments
			}
			present := f.Name != "ProjectDeleted"
			projectID := strings.TrimSpace(p.ProjectID)
			if projectID == "" {
				projectID = slug
			}
			changed, err := projects.Apply(ctx, slug, projectID, present, supportsEnv, f.ID, f.OccurredAt)
			if err != nil {
				return fmt.Errorf("apply project %s from event %s: %w", slug, f.ID, err)
			}
			if changed && present && onAdded != nil {
				onAdded()
			}
			return nil
		},
	}
}
