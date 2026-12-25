package contracts_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/store"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

// supersededSerial is the certificate the fixture certificate replaces.
const supersededSerial = "39e2c7d1a0b84f6e9d5c3b2a1f0e9d8c"

// recordingBus keeps the events the service publishes.
type recordingBus struct {
	mu     sync.Mutex
	events []eventstream.Event
}

func (b *recordingBus) Publish(_ context.Context, ev eventstream.Event) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, ev)
	return "00000000-0000-4000-8000-000000000001", nil
}

// Take returns the events published since the last Take and forgets them.
func (b *recordingBus) Take() []eventstream.Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	taken := b.events
	b.events = nil
	return taken
}

// published is an error unless exactly one event was published, named name. A
// scenario that published nothing would be recorded as an empty one, and pass.
func (b *recordingBus) published(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var names []string
	for _, ev := range b.events {
		names = append(names, ev.Name)
	}
	if !slices.Equal(names, []string{name}) {
		return fmt.Errorf("published %v, want one %s", names, name)
	}
	return nil
}

// TestGoldenEvents records the events the golden masters' requests and the
// scenarios publish, and holds them to the recording. TestGoldenMasters holds
// the answers.
func TestGoldenEvents(t *testing.T) {
	_, s := start(t)
	contracts.CheckGoldenMasters(t, golden(t, s))
}

// golden is how the golden masters are replayed for the events they publish:
// by TestGoldenEvents, and by TestConsumerPacts for a consumer that reads one.
func golden(t *testing.T, s *states) contracts.GoldenOptions {
	// A scenario is given no t, and the t of the last state is finished by then.
	scenario := func(run func(context.Context) error) func(context.Context) error {
		return func(ctx context.Context) error {
			s.t = t
			s.reset()
			s.env.Clock.Set(testkit.StagedAt)
			return run(ctx)
		}
	}
	return contracts.GoldenOptions{
		BaseURL:              s.env.TLSURL,
		AnswersHeldElsewhere: true,
		Setup: func(t *testing.T, state string) map[string]any {
			s.t = t
			setup, ok := s.handlers()[state]
			if !ok {
				t.Fatalf("no provider state %q", state)
			}
			s.reset()
			// registerOwnCertificate mints a certificate and publishes its serial,
			// which is no id the recording would freeze: the same one in every run.
			s.env.Leaves.SetEntropy(rand.NewChaCha8([32]byte{}))
			params := setup().params
			// The recorded header is sent as the state has it, so the state hands
			// over the bearer itself and not its fixed name.
			if authorization, ok := params["authorization"].(string); ok {
				params["authorization"] = s.resolveAuth(authorization)
			}
			return params
		},
		// The caller of a request that records none.
		Prepare: func(r *http.Request) {
			r.Header.Set("Accept", "application/json")
			if bearer := s.resolveAuth(""); bearer != "" {
				r.Header.Set("Authorization", bearer)
			}
		},
		PublishedEvents: func() []contracts.PublishedEvent {
			var out []contracts.PublishedEvent
			for _, ev := range s.bus.Take() {
				out = append(out, contracts.PublishedEvent{Name: ev.Name, Payload: ev.Payload})
			}
			return out
		},
		Scenarios: []contracts.EventScenario{
			{Name: "a-public-certificate-is-issued", Run: scenario(func(context.Context) error {
				s.bus.Take()
				s.env.ServePublicFixture(s.t)
				return s.bus.published(publiccert.EventCertificateIssued)
			})},
			// The first certificate has no previousSerial, and an event leaves out
			// what is null. This one replaces another, and drops one of its names.
			{Name: "a-public-certificate-is-renewed", Run: scenario(func(ctx context.Context) error {
				if err := s.recordSuperseded(ctx); err != nil {
					return err
				}
				s.bus.Take()
				s.env.ServePublicFixture(s.t)
				return s.bus.published(publiccert.EventCertificateIssued)
			})},
			{Name: "a-holder-keeps-a-superseded-certificate", Run: scenario(func(ctx context.Context) error {
				if err := s.recordSuperseded(ctx); err != nil {
					return err
				}
				if err := s.env.PublicCerts.RecordHolderServed(ctx, "application:qits-mirror", supersededSerial); err != nil {
					return err
				}
				s.env.ServePublicFixture(s.t)
				s.bus.Take()
				if err := s.env.PublicCerts.PassExpiring(ctx); err != nil {
					return err
				}
				return s.bus.published(publiccert.EventCertificateExpiring)
			})},
		},
	}
}

// recordSuperseded records the wildcard certificate that was served before the
// fixture's. It ends within the days a holder of it is warned in.
func (s *states) recordSuperseded(ctx context.Context) error {
	at := func(days int) pgtype.Timestamptz {
		return pgtype.Timestamptz{Time: testkit.StagedAt.Add(time.Duration(days) * 24 * time.Hour), Valid: true}
	}
	_, err := store.New(s.env.Pool).RecordPublicSerial(ctx, store.RecordPublicSerialParams{
		Serial:     supersededSerial,
		Names:      "example.test\n*.example.test\n*.retired.example.test",
		NotBefore:  at(-85),
		NotAfter:   at(5),
		Issuer:     "CN=Suite Encrypt R1,O=Suite",
		Source:     publiccert.SourceOrdered,
		RecordedAt: at(-85),
		SetName:    publiccert.WildcardSet,
	})
	return err
}
