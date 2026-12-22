package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-certificates-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

// TestRoles holds the callers docs/openapi.yml names to the running service,
// behind its ingress gate. Every token is an application's and names a
// project, so a refusal is for the role alone. What an application is refused beyond its role (the
// leaf requesters, the own certificate registrars) is tested in internal/api.
func TestRoles(t *testing.T) {
	env := testkit.Start(t, testkit.Options{UseIngressGate: true})
	s := newStates(t, env)
	application := "qits-deployments" // the caller the state is about

	contracts.CheckRoles(t, contracts.RolesOptions{
		Golden: contracts.GoldenOptions{
			BaseURL: env.TLSURL,
			Setup: func(t *testing.T, state string) map[string]any {
				setup, ok := s.handlers()[state]
				if !ok {
					t.Fatalf("no provider state %q", state)
				}
				application = "qits-deployments"
				if state == "leaf issued" {
					application = "qits-egress"
				}
				s.reset()
				return setup().params
			},
		},
		Authorization: func(t *testing.T, roles ...string) string {
			client := "dev-" + application
			groups := append([]string{"clients/" + client}, roles...)
			return "Bearer " + env.Idp.Mint(t, groups, map[string]any{"sub": client, "project": "qits"})
		},
	})
}
