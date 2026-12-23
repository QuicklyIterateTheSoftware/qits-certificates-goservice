package api

import (
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
)

// seconds is a time as the answers have it: UTC, to the second.
func seconds(t time.Time) time.Time { return t.UTC().Truncate(time.Second) }

func toAnchorDto(a ca.Anchor) apigen.AnchorDto {
	var retiresAt *time.Time
	if a.State.RetiresAt != nil {
		s := seconds(*a.State.RetiresAt)
		retiresAt = &s
	}
	return apigen.AnchorDto{
		ID:          a.State.ID,
		Status:      string(a.State.Status),
		Subject:     a.Subject,
		Serial:      a.Serial,
		NotBefore:   seconds(a.NotBefore),
		NotAfter:    seconds(a.State.NotAfter),
		Sha256:      a.State.SHA256,
		ActivatesAt: seconds(a.State.ActivatesAt),
		RetiresAt:   retiresAt,
	}
}

func toPublicCertificateDto(p *acme.LoadedPair, set string) apigen.PublicCertificateDto {
	names := p.Names
	if names == nil {
		names = []string{}
	}
	return apigen.PublicCertificateDto{
		Kind:        "public",
		Set:         set,
		Serial:      p.Serial,
		Names:       names,
		NotBefore:   seconds(p.NotBefore),
		NotAfter:    seconds(p.NotAfter),
		Issuer:      p.Issuer,
		Staging:     p.Staging,
		Certificate: p.CertPEM,
		Chain:       p.ChainPEM,
		Key:         p.KeyPEM,
		Temporary:   p.Temporary,
	}
}

func toHolderDtos(holders []publiccert.HolderRecord) []apigen.HolderDto {
	hs := make([]apigen.HolderDto, 0, len(holders))
	for _, h := range holders {
		hs = append(hs, apigen.HolderDto{
			Holder: h.Holder,
			Serial: h.Serial,
			SeenAt: seconds(h.SeenAt),
		})
	}
	return hs
}

func toOwnSetStatusDto(set *publiccert.CertSet, holders []publiccert.HolderRecord) apigen.OwnSetStatusDto {
	names := set.Names()
	if names == nil {
		names = []string{}
	}
	dto := apigen.OwnSetStatusDto{
		Application: set.Name(),
		Names:       names,
		Holders:     toHolderDtos(holders),
		Serial:      nil, NotBefore: nil, NotAfter: nil, Temporary: nil, Staging: nil,
	}
	if p := set.Current(); p != nil {
		ser := p.Serial
		nb := seconds(p.NotBefore)
		na := seconds(p.NotAfter)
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

func toPublicCertificateStatusDto(p *acme.LoadedPair, holders []publiccert.HolderRecord, ownSets []apigen.OwnSetStatusDto) apigen.PublicCertificateStatusDto {
	if ownSets == nil {
		ownSets = []apigen.OwnSetStatusDto{}
	}
	dto := apigen.PublicCertificateStatusDto{
		Mode:    "writer",
		Holders: toHolderDtos(holders),
		OwnSets: ownSets,
		Serial:  nil, Names: nil, NotBefore: nil, NotAfter: nil, Staging: nil, Temporary: nil,
	}
	if p != nil {
		ser := p.Serial
		nb := seconds(p.NotBefore)
		na := seconds(p.NotAfter)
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
