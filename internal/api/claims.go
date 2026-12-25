package api

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

// extractTokenClaims builds ca.TokenClaims from a verified auth.Claims,
// reading extra JWT claims ("agent", "project", publicgrant.Claim) from the verified raw JWT payload.
func extractTokenClaims(c *auth.Claims) *ca.TokenClaims {
	if c == nil {
		return nil
	}
	tc := &ca.TokenClaims{
		Subject:        c.Subject,
		Groups:         c.Groups,
		CredentialType: c.CredentialType,
		HasAct:         len(c.Act) > 0 && string(c.Act) != "null",
	}
	if c.Raw != "" {
		parts := strings.Split(c.Raw, ".")
		if len(parts) == 3 {
			if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
				var extra struct {
					Agent   string `json:"agent"`
					Project string `json:"project"`
				}
				if err := json.Unmarshal(payload, &extra); err == nil {
					tc.Agent = extra.Agent
					tc.Project = extra.Project
				}
				// Decoded apart and kept raw: whatever its value is, it costs the
				// claims above nothing. Issue judges it.
				var all map[string]json.RawMessage
				if err := json.Unmarshal(payload, &all); err == nil {
					tc.PublicEndpoints = all[publicgrant.Claim]
				}
			}
		}
	}
	return tc
}
