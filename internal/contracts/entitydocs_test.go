package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/entitydocs"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

var entityDocs = entitydocs.Options{
	Units:   []entitydocs.Unit{{Name: "certificates", Schema: "migrations"}},
	OpenAPI: contracts.OpenAPIFile,
	Tables: map[string]entitydocs.Marking{
		"certificates_project":       entitydocs.Projection("qits-projects:Project"),
		"certificates_acme_lease":    entitydocs.Technical("distributed ACME order lease"),
		"certificates_public_serial": entitydocs.Domain("getPublicCertificate", "getPublicCertificateStatus"),
		"certificates_holder":        entitydocs.Domain("getPublicCertificate", "getPublicCertificateStatus"),
		"certificates_own_set":       entitydocs.Domain("registerOwnCertificate", "deleteOwnCertificate", "getPublicCertificateStatus"),
	},
}

func TestEntityDiagram(t *testing.T) {
	o := entityDocs
	o.DSN = pgtest.DSN(t)
	entitydocs.CheckDiagrams(t, o)
}

func TestEntityExposure(t *testing.T) {
	o := entityDocs
	o.DSN = pgtest.DSN(t)
	entitydocs.CheckExposure(t, o)
}
