// Package contracts_test holds qits-certificates-goservice to every platform
// contract check (qits-integrations-golib/contracts):
//
//   - TestOpenAPI: docs/openapi.yml against registered routes
//   - TestRoles: the callers docs/openapi.yml names against this service
//   - TestGoldenMasters: golden-masters/ replayed against this service
//   - TestGoldenEvents: the events those requests and the scenarios publish, recorded beside the answers
//   - TestConsumerPacts: every deployed consumer pact against qits-certificates-service
//   - TestOwnPacts: pacts/ for qits-idp-service, qits-events-service and the project events
//     the project listener reads (qits-projects-goservice)
//   - TestEveryCallHasAPact: call guard ensuring no unpacted outbound HTTP call
//   - TestEntityDiagram & TestEntityExposure: docs/database/ and docs/entities.json
package contracts_test

import (
	"net/http"
	"testing"

	"github.com/pact-foundation/pact-go/v2/models"
	"github.com/pact-foundation/pact-go/v2/provider"

	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	eventsgoldenmasters "qits.wohlben.eu/qits-events-golden-masters"
	"qits.wohlben.eu/qits-eventstream-golib"
	idpgoldenmasters "qits.wohlben.eu/qits-idp-golden-masters"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

func TestMain(m *testing.M) {
	contracts.RoleFindingsFail = true
	testkit.Main(m)
}

func start(t *testing.T) (*testkit.Env, *states) {
	bus := &recordingBus{}
	env := testkit.Start(t, testkit.Options{Bus: bus})
	s := newStates(t, env)
	s.bus = bus
	return env, s
}

func TestOpenAPI(t *testing.T) {
	env, _ := start(t)
	contracts.CheckOpenAPI(t, contracts.OpenAPIOptions{
		Register: func(m contracts.Mux) {
			env.Handler.Register(m)
		},
	})
}

func TestConsumerPacts(t *testing.T) {
	env, s := start(t)
	handlers := models.StateHandlers{}
	for name, setup := range s.handlers() {
		setup := setup
		handlers[name] = func(setUp bool, _ models.ProviderState) (models.ProviderStateResponse, error) {
			if !setUp {
				return nil, nil
			}
			s.t = t // an event's replay leaves its own, finished one
			s.reset()
			return models.ProviderStateResponse(setup().params), nil
		}
	}
	contracts.Verify(t, contracts.Options{
		Golden: golden(t, s),
		Request: provider.VerifyRequest{
			ProviderBaseURL: env.TLSURL,
			StateHandlers:   handlers,
			RequestFilter: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if resolved := s.resolveAuth(r.Header.Get("Authorization")); resolved != "" {
						r.Header.Set("Authorization", resolved)
					}
					// Deployed golden-master-derived pacts for getAnchors (e.g. qits-egress-goservice)
					// expect the JSON golden master without setting an Accept header (pact-ffi
					// sends */* by default); production keeps text/plain PEM as the default.
					if acc := r.Header.Get("Accept"); r.URL.Path == "/certificates/api/anchors" && (acc == "" || acc == "*/*") {
						r.Header.Set("Accept", "application/json")
					}
					next.ServeHTTP(w, r)
				})
			},
		},
	})
}

func ownPacts(t *testing.T) []contracts.ConsumerPact {
	return contracts.Merge(t,
		contracts.IdpPact(t, idpgoldenmasters.FS, contracts.IdpCalls{
			Discover:          auth.PactDiscover,
			JWKS:              auth.PactJWKS,
			Mint:              auth.PactMint,
			Grant:             auth.PactGrant,
			IntrospectToken:   auth.PactIntrospectToken,
			IntrospectSession: auth.PactIntrospectSession,
		}),
		contracts.EventsPact(t, eventsgoldenmasters.FS, contracts.EventsCalls{
			Publish:  eventstream.PactPublish,
			Body:     eventstream.PactEventBody,
			Newest:   eventstream.PactNewest,
			After:    eventstream.PactAfter,
			PageSize: eventstream.PactPageSize,
			Listeners: []contracts.CatchUpListener{{
				ConsumerID:      publiccert.ProjectListenerID,
				Names:           []string{"ProjectCreated", "ProjectChanged", "ProjectDeleted"},
				ReplayFromEpoch: true,
			}},
		}),
		projectEventsPact(t),
	)
}

func TestOwnPacts(t *testing.T) {
	for _, p := range ownPacts(t) {
		p.Run(t)
	}
}

func TestEveryCallHasAPact(t *testing.T) {
	contracts.Guard(t, contracts.GuardOptions{
		Pacts: ownPacts(t),
		Excluded: map[string]string{
			"internal/acme.HetznerDNS.do": "Calls Hetzner Cloud DNS API (directly or via qits-egress relay), not a qits service REST API",
		},
	})
}
