package api

import (
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
)

// AnchorDto matches docs/openapi.yml#/components/schemas/AnchorDto.
type AnchorDto struct {
	ID          string  `json:"id"`
	Status      string  `json:"status"`
	Subject     string  `json:"subject"`
	Serial      string  `json:"serial"`
	NotBefore   string  `json:"notBefore"`
	NotAfter    string  `json:"notAfter"`
	SHA256      string  `json:"sha256"`
	ActivatesAt string  `json:"activatesAt"`
	RetiresAt   *string `json:"retiresAt"`
}

// AnchorsDto matches docs/openapi.yml#/components/schemas/AnchorsDto.
type AnchorsDto struct {
	Version string      `json:"version"`
	Anchors []AnchorDto `json:"anchors"`
}

// ErrorBody matches docs/openapi.yml#/components/schemas/ErrorBody.
type ErrorBody struct {
	Error    string `json:"error"`
	AnchorID string `json:"anchorId,omitempty"`
}

// NameRefused matches docs/openapi.yml#/components/schemas/NameRefused.
type NameRefused struct {
	Error string `json:"error"`
	Name  string `json:"name"`
}

// LeafRequest matches docs/openapi.yml#/components/schemas/LeafRequest.
type LeafRequest struct {
	CSR string `json:"csr"`
}

// LeafDto matches docs/openapi.yml#/components/schemas/LeafDto.
type LeafDto struct {
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	Serial      string `json:"serial"`
	NotAfter    string `json:"notAfter"`
	AnchorID    string `json:"anchorId"`
}

// WorkloadCertificateRequest matches docs/openapi.yml#/components/schemas/WorkloadCertificateRequest.
type WorkloadCertificateRequest struct {
	CSR string `json:"csr"`
}

// WorkloadCertificateDto matches docs/openapi.yml#/components/schemas/WorkloadCertificateDto.
type WorkloadCertificateDto struct {
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	Serial      string `json:"serial"`
	NotAfter    string `json:"notAfter"`
	AnchorID    string `json:"anchorId"`
	Principal   string `json:"principal"`
}

// PublicCertificateDto matches docs/openapi.yml#/components/schemas/PublicCertificateDto.
type PublicCertificateDto struct {
	Kind        string   `json:"kind"`
	Set         string   `json:"set"`
	Serial      string   `json:"serial"`
	Names       []string `json:"names"`
	NotBefore   string   `json:"notBefore"`
	NotAfter    string   `json:"notAfter"`
	Issuer      string   `json:"issuer"`
	Staging     bool     `json:"staging"`
	Certificate string   `json:"certificate"`
	Chain       string   `json:"chain"`
	Key         string   `json:"key"`
	Temporary   bool     `json:"temporary"`
}

// HolderDto matches docs/openapi.yml#/components/schemas/HolderDto.
type HolderDto struct {
	Holder string `json:"holder"`
	Serial string `json:"serial"`
	SeenAt string `json:"seenAt"`
}

// PublicCertificateStatusDto matches docs/openapi.yml#/components/schemas/PublicCertificateStatusDto.
type PublicCertificateStatusDto struct {
	Serial    *string           `json:"serial"`
	Names     []string          `json:"names"`
	NotBefore *string           `json:"notBefore"`
	NotAfter  *string           `json:"notAfter"`
	Staging   *bool             `json:"staging"`
	Mode      string            `json:"mode"`
	Holders   []HolderDto       `json:"holders"`
	Temporary *bool             `json:"temporary"`
	OwnSets   []OwnSetStatusDto `json:"ownSets"`
}

// OwnSetStatusDto matches docs/openapi.yml#/components/schemas/OwnSetStatusDto:
// one own certificate set, never its key.
type OwnSetStatusDto struct {
	Application string      `json:"application"`
	Serial      *string     `json:"serial"`
	Names       []string    `json:"names"`
	NotBefore   *string     `json:"notBefore"`
	NotAfter    *string     `json:"notAfter"`
	Temporary   *bool       `json:"temporary"`
	Staging     *bool       `json:"staging"`
	Holders     []HolderDto `json:"holders"`
}

// OwnCertificateRequest matches docs/openapi.yml#/components/schemas/OwnCertificateRequest.
type OwnCertificateRequest struct {
	Names []string `json:"names"`
}

func toAnchorDto(a ca.Anchor) AnchorDto {
	var retiresAt *string
	if a.State.RetiresAt != nil {
		s := a.State.RetiresAt.UTC().Format(time.RFC3339)
		retiresAt = &s
	}
	return AnchorDto{
		ID:          a.State.ID,
		Status:      string(a.State.Status),
		Subject:     a.Subject,
		Serial:      a.Serial,
		NotBefore:   a.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    a.State.NotAfter.UTC().Format(time.RFC3339),
		SHA256:      a.State.SHA256,
		ActivatesAt: a.State.ActivatesAt.UTC().Format(time.RFC3339),
		RetiresAt:   retiresAt,
	}
}

func toPublicCertificateDto(p *acme.LoadedPair, set string) PublicCertificateDto {
	names := p.Names
	if names == nil {
		names = []string{}
	}
	return PublicCertificateDto{
		Kind:        "public",
		Set:         set,
		Serial:      p.Serial,
		Names:       names,
		NotBefore:   p.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    p.NotAfter.UTC().Format(time.RFC3339),
		Issuer:      p.Issuer,
		Staging:     p.Staging,
		Certificate: p.CertPEM,
		Chain:       p.ChainPEM,
		Key:         p.KeyPEM,
		Temporary:   p.Temporary,
	}
}

func toHolderDtos(holders []publiccert.HolderRecord) []HolderDto {
	hs := make([]HolderDto, 0, len(holders))
	for _, h := range holders {
		hs = append(hs, HolderDto{
			Holder: h.Holder,
			Serial: h.Serial,
			SeenAt: h.SeenAt.UTC().Format(time.RFC3339),
		})
	}
	return hs
}

func toOwnSetStatusDto(set *publiccert.CertSet, holders []publiccert.HolderRecord) OwnSetStatusDto {
	names := set.Names()
	if names == nil {
		names = []string{}
	}
	dto := OwnSetStatusDto{
		Application: set.Name(),
		Names:       names,
		Holders:     toHolderDtos(holders),
	}
	if p := set.Current(); p != nil {
		ser := p.Serial
		nb := p.NotBefore.UTC().Format(time.RFC3339)
		na := p.NotAfter.UTC().Format(time.RFC3339)
		stg := p.Staging
		tmp := p.Temporary
		dto.Serial = &ser
		dto.NotBefore = &nb
		dto.NotAfter = &na
		dto.Staging = &stg
		dto.Temporary = &tmp
	}
	return dto
}

func toPublicCertificateStatusDto(p *acme.LoadedPair, holders []publiccert.HolderRecord, ownSets []OwnSetStatusDto) PublicCertificateStatusDto {
	if ownSets == nil {
		ownSets = []OwnSetStatusDto{}
	}
	dto := PublicCertificateStatusDto{
		Mode:    "writer",
		Holders: toHolderDtos(holders),
		OwnSets: ownSets,
	}
	if p != nil {
		ser := p.Serial
		nb := p.NotBefore.UTC().Format(time.RFC3339)
		na := p.NotAfter.UTC().Format(time.RFC3339)
		stg := p.Staging
		tmp := p.Temporary
		names := p.Names
		if names == nil {
			names = []string{}
		}
		dto.Serial = &ser
		dto.Names = names
		dto.NotBefore = &nb
		dto.NotAfter = &na
		dto.Staging = &stg
		dto.Temporary = &tmp
	}
	return dto
}
