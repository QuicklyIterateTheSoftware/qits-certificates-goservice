package contracts_test

import (
	"context"
	"sync"
	"testing"

	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

const (
	systemTokenHeader = "Bearer contract-system-token"
	agentTokenHeader  = "Bearer contract-agent-token"
	fixtureSerial     = "d62b29e2c36936029d1da2921bb6e5"

	// Own certificate sets (qits-3417): the deployer registers them, the
	// application holding one fetches it.
	deployerTokenHeader = "Bearer contract-deployments-token"
	ownSetTokenHeader   = "Bearer contract-own-set-token"
	ownSetApplication   = "qits-public"
)

// ownSetNames is what the deployer registers for qits-public in the golden masters.
var ownSetNames = []string{"public.qits.wohlben.eu"}

type stateSetup struct {
	params        map[string]any
	defaultBearer string
}

type states struct {
	t   testing.TB
	env *testkit.Env
	bus *recordingBus // set by start

	mu            sync.Mutex
	currentBearer string
	tokenAliases  map[string]string // fixed contract header value -> real RS256 "Bearer <jwt>"
}

func newStates(t testing.TB, env *testkit.Env) *states {
	return &states{
		t:            t,
		env:          env,
		tokenAliases: map[string]string{},
	}
}

func (s *states) reset() {
	s.mu.Lock()
	s.currentBearer = ""
	s.tokenAliases = map[string]string{}
	s.mu.Unlock()
	s.env.Clock.Reset()
	s.env.EmptyPublic(s.t)
}

func (s *states) resolveAuth(incoming string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if incoming != "" {
		if mapped, ok := s.tokenAliases[incoming]; ok {
			return mapped
		}
		return incoming
	}
	return s.currentBearer
}

func (s *states) setCaller(bearer string, aliases map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentBearer = bearer
	for k, v := range aliases {
		s.tokenAliases[k] = v
	}
}

func (s *states) operatorBearer() string {
	return "Bearer " + s.env.Idp.Mint(s.t, []string{auth.RoleAdmin}, map[string]any{
		"sub": "operator",
	})
}

func (s *states) requesterBearer(sub string) string {
	return "Bearer " + s.env.Idp.Mint(s.t, []string{auth.RoleSystem}, map[string]any{
		"sub": sub,
	})
}

func (s *states) workloadServiceBearer() string {
	return "Bearer " + s.env.Idp.Mint(s.t, []string{auth.RoleSystem, "clients/dev-qits-edge"}, map[string]any{
		"sub":     "dev-qits-edge",
		"project": "*",
	})
}

// applicationBearer is an application's own qits:system bearer (application:<app>).
func (s *states) applicationBearer(app string) string {
	return "Bearer " + s.env.Idp.Mint(s.t, []string{auth.RoleSystem, "clients/dev-" + app}, map[string]any{
		"sub": "dev-" + app,
	})
}

// registerOwnSet registers qits-public's own set and mints its temporary pair.
func (s *states) registerOwnSet() string {
	set, _, err := s.env.PublicCerts.RegisterOwnSet(context.Background(), ownSetApplication, ownSetNames)
	if err != nil {
		s.t.Fatal(err)
	}
	made := s.env.Temporary.EnsureSet(context.Background(), set)
	if made == nil {
		s.t.Fatal("failed to mint the own set's temporary certificate")
	}
	return made.Serial
}

func (s *states) agentBearer() string {
	return "Bearer " + s.env.Idp.Mint(s.t, []string{auth.RoleSystem, "qits:agent", "agents/6fe232fc-0000-4000-8000-000000000001"}, map[string]any{
		"sub":     "6fe232fc-0000-4000-8000-000000000001",
		"project": "8273c743-e0bb-4d93-90d4-391aa10d9151",
	})
}

func (s *states) personBearer() string {
	return "Bearer " + s.env.Idp.Mint(s.t, []string{auth.RoleAdmin}, map[string]any{
		"sub":             "6b0c1f4e-0000-4000-8000-00000000000a",
		"credential_type": "cli",
	})
}

func (s *states) handlers() map[string]func() stateSetup {
	return map[string]func() stateSetup{
		"one ACTIVE anchor": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			b := s.operatorBearer()
			s.setCaller(b, nil)
			return stateSetup{
				params:        map[string]any{"activeAnchorId": testkit.ActiveFixtureID},
				defaultBearer: b,
			}
		},
		"one ACTIVE and one PENDING anchor": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID, testkit.PendingFixtureID)
			b := s.operatorBearer()
			s.setCaller(b, nil)
			return stateSetup{
				params: map[string]any{
					"activeAnchorId":  testkit.ActiveFixtureID,
					"pendingAnchorId": testkit.PendingFixtureID,
				},
				defaultBearer: b,
			}
		},
		"leaf issued": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			b := s.requesterBearer("dev-qits-egress")
			s.setCaller(b, nil)
			return stateSetup{
				params:        map[string]any{"activeAnchorId": testkit.ActiveFixtureID},
				defaultBearer: b,
			}
		},
		"leaf name refused": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			b := s.requesterBearer("dev-qits-egress")
			s.setCaller(b, nil)
			return stateSetup{
				params:        map[string]any{"activeAnchorId": testkit.ActiveFixtureID},
				defaultBearer: b,
			}
		},
		"not a leaf requester": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			b := s.requesterBearer("dev-qits-ci")
			s.setCaller(b, nil)
			return stateSetup{
				params:        map[string]any{"activeAnchorId": testkit.ActiveFixtureID},
				defaultBearer: b,
			}
		},
		"workload certificate issued": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			b := s.workloadServiceBearer()
			s.setCaller(b, nil)
			return stateSetup{
				params:        map[string]any{"activeAnchorId": testkit.ActiveFixtureID},
				defaultBearer: b,
			}
		},
		"workload certificate refused": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			b := s.personBearer()
			s.setCaller(b, nil)
			return stateSetup{
				params:        map[string]any{"activeAnchorId": testkit.ActiveFixtureID},
				defaultBearer: b,
			}
		},
		"workload csr refused": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			b := s.workloadServiceBearer()
			s.setCaller(b, nil)
			return stateSetup{
				params:        map[string]any{"activeAnchorId": testkit.ActiveFixtureID},
				defaultBearer: b,
			}
		},
		"a public certificate is held": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			pair := s.env.ServePublicFixture(s.t)
			realSys := s.workloadServiceBearer()
			s.setCaller(realSys, map[string]string{systemTokenHeader: realSys})
			return stateSetup{
				params: map[string]any{
					"authorization": systemTokenHeader,
					"serial":        pair.Serial,
				},
				defaultBearer: realSys,
			}
		},
		"a holder of the current public certificate": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			pair := s.env.ServePublicFixture(s.t)
			realSys := s.workloadServiceBearer()
			s.setCaller(realSys, map[string]string{systemTokenHeader: realSys})
			return stateSetup{
				params: map[string]any{
					"authorization": systemTokenHeader,
					"serial":        pair.Serial,
				},
				defaultBearer: realSys,
			}
		},
		"an agent asks for the public certificate": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			pair := s.env.ServePublicFixture(s.t)
			realAgent := s.agentBearer()
			s.setCaller(realAgent, map[string]string{agentTokenHeader: realAgent})
			return stateSetup{
				params: map[string]any{
					"authorization": agentTokenHeader,
					"serial":        pair.Serial,
				},
				defaultBearer: realAgent,
			}
		},
		"no public certificate yet": func() stateSetup {
			// Empty anchors so no temporary certificate can be minted either (A1 -> 503).
			s.env.StageAnchors(s.t)
			s.env.EmptyPublic(s.t)
			realSys := s.workloadServiceBearer()
			s.setCaller(realSys, map[string]string{systemTokenHeader: realSys})
			return stateSetup{
				params: map[string]any{
					"authorization": systemTokenHeader,
					"serial":        fixtureSerial,
				},
				defaultBearer: realSys,
			}
		},
		"an own certificate set is registered": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			deployer := s.applicationBearer("qits-deployments")
			s.setCaller(deployer, map[string]string{deployerTokenHeader: deployer})
			return stateSetup{
				params: map[string]any{
					"authorization": deployerTokenHeader,
					"application":   ownSetApplication,
				},
				defaultBearer: deployer,
			}
		},
		"an own certificate name is refused": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			deployer := s.applicationBearer("qits-deployments")
			s.setCaller(deployer, map[string]string{deployerTokenHeader: deployer})
			return stateSetup{
				params: map[string]any{
					"authorization": deployerTokenHeader,
					"application":   ownSetApplication,
				},
				defaultBearer: deployer,
			}
		},
		"not an own certificate registrar": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			realSys := s.workloadServiceBearer()
			s.setCaller(realSys, map[string]string{systemTokenHeader: realSys})
			return stateSetup{
				params: map[string]any{
					"authorization": systemTokenHeader,
					"application":   ownSetApplication,
				},
				defaultBearer: realSys,
			}
		},
		"an application with an own certificate set": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			s.env.ServePublicFixture(s.t) // the wildcard is held, and never served to qits-public
			serial := s.registerOwnSet()
			holder := s.applicationBearer(ownSetApplication)
			s.setCaller(holder, map[string]string{ownSetTokenHeader: holder})
			return stateSetup{
				params: map[string]any{
					"authorization": ownSetTokenHeader,
					"application":   ownSetApplication,
					"serial":        serial,
				},
				defaultBearer: holder,
			}
		},
		"an own certificate set is deleted": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			s.registerOwnSet()
			deployer := s.applicationBearer("qits-deployments")
			s.setCaller(deployer, map[string]string{deployerTokenHeader: deployer})
			return stateSetup{
				params: map[string]any{
					"authorization": deployerTokenHeader,
					"application":   ownSetApplication,
				},
				defaultBearer: deployer,
			}
		},
		"a temporary public certificate is held": func() stateSetup {
			s.env.StageAnchors(s.t, testkit.ActiveFixtureID)
			s.env.EmptyPublic(s.t)
			made := s.env.Temporary.EnsureSafely(context.Background())
			if made == nil {
				s.t.Fatal("failed to mint temporary public certificate")
			}
			realSys := s.workloadServiceBearer()
			s.setCaller(realSys, map[string]string{systemTokenHeader: realSys})
			return stateSetup{
				params: map[string]any{
					"authorization": systemTokenHeader,
					"serial":        made.Serial,
				},
				defaultBearer: realSys,
			}
		},
	}
}
