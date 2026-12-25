package contracts_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	projectsgoldenmasters "qits.wohlben.eu/qits-projects-goservice-golden-masters"
)

// projectEventsPact is what the project listener (publiccert.ProjectListenerID)
// reads of the three qits-projects events it subscribes to, from the payloads
// the provider recorded, through the service's real listener
// (publiccert.ProjectLifecycleListener) over a migrated database. It reads
// slug and projectId of all three and supportsEnvironments of the two that
// carry it (ProjectDeleted does not); the names[] the events carry for the
// names listeners are not read here.
func projectEventsPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, projectsgoldenmasters.FS, "qits-projects-goservice")
	return gm.EventPact(t, "qits-certificates-goservice",
		contracts.GoldenEvent{
			Event: "ProjectCreated", State: "a project slug that names no project", OperationID: "createProject",
			Listener: publiccert.ProjectListenerID,
			Consumes: []string{"slug", "projectId", "supportsEnvironments"},
			Handle:   handleProjectEvent(t, "ProjectCreated", true),
		},
		contracts.GoldenEvent{
			Event: "ProjectChanged", State: "a project exists", OperationID: "reconcileProject",
			Listener: publiccert.ProjectListenerID,
			Consumes: []string{"slug", "projectId", "supportsEnvironments"},
			Handle:   handleProjectEvent(t, "ProjectChanged", true),
		},
		contracts.GoldenEvent{
			Event: "ProjectDeleted", State: "a project exists", OperationID: "deleteProject",
			Listener: publiccert.ProjectListenerID,
			Consumes: []string{"slug", "projectId"},
			Handle:   handleProjectEvent(t, "ProjectDeleted", false),
		},
	)
}

// handleProjectEvent gives the payload to the real listener over a fresh
// database and reads the projection back: a created or changed project is
// present with the payload's slug, a deleted one (made present first by the
// same payload as a ProjectChanged) is gone.
func handleProjectEvent(t *testing.T, name string, present bool) func(context.Context, []byte) error {
	return func(ctx context.Context, payload []byte) error {
		var sent struct{ Slug string }
		if err := json.Unmarshal(payload, &sent); err != nil {
			return err
		}
		projects := publiccert.NewProjectStore(testkit.Database(t))
		listener := publiccert.ProjectLifecycleListener(projects, nil, nil)
		at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if !present {
			if err := listener.Handle(ctx, nil, eventstream.Frame{ID: "e1", Name: "ProjectChanged", OccurredAt: at, Payload: string(payload)}); err != nil {
				return err
			}
		}
		if err := listener.Handle(ctx, nil, eventstream.Frame{ID: "e2", Name: name, OccurredAt: at.Add(time.Hour), Payload: string(payload)}); err != nil {
			return err
		}
		list, err := projects.ListPresent(ctx)
		if err != nil {
			return err
		}
		found := false
		for _, p := range list {
			found = found || p.Slug == sent.Slug
		}
		if found != present {
			return fmt.Errorf("%s: project %q present = %v, want %v", name, sent.Slug, found, present)
		}
		return nil
	}
}
