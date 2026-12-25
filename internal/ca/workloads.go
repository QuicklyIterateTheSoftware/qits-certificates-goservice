package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

const maxWorkloadCN = 64

var workloadNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// TokenClaims is the minimal JWT claim view needed by WorkloadPrincipal.
type TokenClaims struct {
	Subject        string
	Groups         []string
	Agent          string
	Project        string
	CredentialType string
	HasAct         bool
	// PublicEndpoints is the claim publicgrant.Claim as the token has it, not
	// yet checked; empty when the token has none.
	PublicEndpoints json.RawMessage
}

// WorkloadPrincipal is the resolved workload identity from a platform JWT.
type WorkloadPrincipal struct {
	Kind    string // "application", "agent", "project", "subject"
	Name    string
	Project string // optional project scope (for agents/projects)
}

// String returns "<kind>:<name>".
func (p WorkloadPrincipal) String() string {
	return p.Kind + ":" + p.Name
}

// PrincipalFromClaims resolves a WorkloadPrincipal from JWT claims and environment.
func PrincipalFromClaims(claims *TokenClaims, env string) WorkloadPrincipal {
	if claims == nil {
		return WorkloadPrincipal{Kind: "subject", Name: "-"}
	}
	sub := strings.TrimSpace(claims.Subject)
	prefix := env + "-"
	if env != "" && strings.HasPrefix(sub, prefix) && len(sub) > len(prefix) &&
		hasGroup(claims.Groups, "clients/"+sub) && hasGroup(claims.Groups, "qits:system") {
		return WorkloadPrincipal{
			Kind: "application",
			Name: sub[len(prefix):],
		}
	}
	if ag := strings.TrimSpace(claims.Agent); ag != "" {
		return WorkloadPrincipal{
			Kind:    "agent",
			Name:    ag,
			Project: strings.TrimSpace(claims.Project),
		}
	}
	if proj := strings.TrimSpace(claims.Project); proj != "" {
		return WorkloadPrincipal{
			Kind:    "project",
			Name:    proj,
			Project: proj,
		}
	}
	if sub == "" {
		sub = "-"
	}
	return WorkloadPrincipal{Kind: "subject", Name: sub}
}

// WorkloadIssuanceRefusal returns the exact refusal message if claims may not
// receive a workload certificate, or "" if permitted.
func WorkloadIssuanceRefusal(claims *TokenClaims, env string) (WorkloadPrincipal, string) {
	if claims == nil {
		return WorkloadPrincipal{Kind: "subject", Name: "-"}, "no workload principal"
	}
	p := PrincipalFromClaims(claims, env)
	if claims.HasAct {
		return p, "an exchanged token"
	}
	if strings.TrimSpace(claims.CredentialType) != "" {
		return p, "a person's token"
	}
	if p.Kind == "subject" {
		return p, "no workload principal"
	}
	if !workloadNameRE.MatchString(p.Name) {
		return p, "a name unfit for a certificate"
	}
	if p.Project != "" && !workloadNameRE.MatchString(p.Project) {
		return p, "a name unfit for a certificate"
	}
	return p, ""
}

func hasGroup(groups []string, want string) bool {
	for _, g := range groups {
		if g == want {
			return true
		}
	}
	return false
}

// IssuedWorkloadCertificate is a signed workload client certificate.
type IssuedWorkloadCertificate struct {
	Certificate string
	Chain       string
	Serial      string
	NotAfter    time.Time
	AnchorID    string
	Principal   string
	Cert        *x509.Certificate
}

// WorkloadCertificates signs client certificates for authenticated workloads.
type WorkloadCertificates struct {
	anchors     *Anchors
	environment string
	domain      string // QITS_DOMAIN; empty: no public paths are stated
	validity    time.Duration
	now         func() time.Time
	rng         io.Reader
	audit       *slog.Logger
	mu          sync.Mutex
}

// NewWorkloadCertificates constructs a WorkloadCertificates issuer, failing fast
// if validity <= 0 or validity > leafValidity.
func NewWorkloadCertificates(anchors *Anchors, env string, validity, leafValidity time.Duration, now func() time.Time, audit *slog.Logger) (*WorkloadCertificates, error) {
	if validity <= 0 {
		return nil, fmt.Errorf("workload certificate validity (%s) must be positive", validity)
	}
	if validity > leafValidity {
		return nil, fmt.Errorf("workload certificate validity (%s) must not exceed leaf validity (%s)", validity, leafValidity)
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if audit == nil {
		audit = slog.Default()
	}
	return &WorkloadCertificates{
		anchors:     anchors,
		environment: env,
		validity:    validity,
		now:         now,
		rng:         rand.Reader,
		audit:       audit,
	}, nil
}

// SetDomain sets QITS_DOMAIN, below which the public host of an application has
// to be. Call it before the first Issue. Without it no certificate states what
// its service may publish.
func (w *WorkloadCertificates) SetDomain(domain string) { w.domain = domain }

// SetClock overrides the clock (tests only).
func (w *WorkloadCertificates) SetClock(fn func() time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = fn
}

// SetEntropy overrides the random reader (tests only).
func (w *WorkloadCertificates) SetEntropy(r io.Reader) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r == nil {
		w.rng = rand.Reader
	} else {
		w.rng = r
	}
}

func (w *WorkloadCertificates) clockAndEntropy() (time.Time, io.Reader) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now().UTC(), w.rng
}

// AuditNoBearer audits an unauthenticated request to POST /workload-certificates.
func (w *WorkloadCertificates) AuditNoBearer() {
	w.auditDecision("REFUSED", "-", "-", nil, "", "", time.Time{}, "no bearer")
}

// Issue validates the caller's claims and CSR key and signs a workload certificate.
func (w *WorkloadCertificates) Issue(claims *TokenClaims, csrPEM string) (*IssuedWorkloadCertificate, error) {
	requester := "-"
	if claims != nil && claims.Subject != "" {
		requester = claims.Subject
	}
	principal, refusal := WorkloadIssuanceRefusal(claims, w.environment)
	principalStr := principal.String()
	if claims == nil {
		principalStr = "-"
	}
	if refusal != "" {
		w.auditDecision("REFUSED", requester, principalStr, nil, "", "", time.Time{}, refusal)
		return nil, &LeafRefusedError{Kind: RefusalForbidden, Reason: refusal}
	}

	csr, err := ParseAndVerifyCSR(csrPEM)
	if err != nil {
		w.auditDecision("REFUSED", requester, principalStr, nil, "", "", time.Time{}, err.Error())
		return nil, err
	}

	var uris []*url.URL
	var namesForAudit []string
	principalURI := "urn:qits:principal:" + principalStr
	u, err := url.Parse(principalURI)
	if err != nil {
		return nil, &StoreError{Msg: "invalid principal URI", Err: err}
	}
	uris = append(uris, u)
	namesForAudit = append(namesForAudit, principalURI)

	if principal.Kind == "agent" && principal.Project != "" {
		projURI := "urn:qits:project:" + principal.Project
		pu, err := url.Parse(projURI)
		if err != nil {
			return nil, &StoreError{Msg: "invalid project URI", Err: err}
		}
		uris = append(uris, pu)
		namesForAudit = append(namesForAudit, projURI)
	}

	var dnsNames []string
	if principal.Kind == "application" && w.environment != "" {
		alias := strings.ToLower(w.environment + "-" + principal.Name)
		if len(alias) <= 63 && dnsLabelRE.MatchString(alias) {
			dnsNames = append(dnsNames, alias)
			namesForAudit = append(namesForAudit, alias)
		}
	}

	// What the service may publish at the public ingress (qits-5263). A
	// statement that cannot be taken costs only itself: the service needs its
	// certificate for other things too.
	if principal.Kind == "application" && len(claims.PublicEndpoints) > 0 {
		grant, err := w.publicURIs(claims.PublicEndpoints)
		if err != nil {
			w.audit.Error("a workload certificate leaves out what its service may publish: the token's "+publicgrant.Claim+" is not usable",
				"principal", Printable(principalStr), "reason", printableText(err.Error()))
		}
		for _, g := range grant {
			uris = append(uris, g)
			namesForAudit = append(namesForAudit, g.String())
		}
	}

	now, rng := w.clockAndEntropy()
	signer, err := w.anchors.Signer()
	if err != nil {
		w.auditDecision("REFUSED", requester, principalStr, namesForAudit, "", "", time.Time{}, "the ACTIVE anchor's key cannot be read")
		return nil, err
	}
	if signer == nil {
		w.auditDecision("REFUSED", requester, principalStr, namesForAudit, "", "", time.Time{}, "no anchor is ACTIVE")
		return nil, &LeafRefusedError{Kind: RefusalNoAnchor, Reason: "no anchor is ACTIVE"}
	}
	if !signer.Anchor.State.NotAfter.After(now) {
		w.auditDecision("REFUSED", requester, principalStr, namesForAudit, "", signer.Anchor.State.ID, time.Time{}, "the ACTIVE anchor has expired")
		return nil, &LeafRefusedError{Kind: RefusalNoAnchor, Reason: "the ACTIVE anchor has expired"}
	}

	issued, err := signWorkloadCert(now, rng, signer, principalStr, uris, dnsNames, csr.PublicKey, w.validity)
	if err != nil {
		w.auditDecision("REFUSED", requester, principalStr, namesForAudit, "", signer.Anchor.State.ID, time.Time{}, err.Error())
		return nil, err
	}
	w.auditDecision("ISSUED", requester, principalStr, namesForAudit, issued.Serial, issued.AnchorID, issued.NotAfter, "")
	return issued, nil
}

// publicURIs are the URI names that state the grant in raw, or none and the
// reason.
func (w *WorkloadCertificates) publicURIs(raw json.RawMessage) ([]*url.URL, error) {
	if w.domain == "" {
		return nil, errors.New("the platform's domain is not known")
	}
	grant, err := publicgrant.Parse(raw)
	if err != nil {
		return nil, err
	}
	if err := grant.Validate(w.domain); err != nil {
		return nil, err
	}
	return grant.URIs()
}

// printableText is at most 255 bytes of s, each outside printable ASCII as '?'.
// Unlike Printable it keeps spaces.
func printableText(s string) string {
	b := []byte(s[:min(len(s), 255)])
	for i, c := range b {
		if c < 0x20 || c >= 0x7f {
			b[i] = '?'
		}
	}
	return string(b)
}

func signWorkloadCert(
	now time.Time,
	rng io.Reader,
	signer *Signer,
	principal string,
	uris []*url.URL,
	dnsNames []string,
	pub crypto.PublicKey,
	validity time.Duration,
) (*IssuedWorkloadCertificate, error) {
	serial, err := serials.Random(rng)
	if err != nil {
		return nil, &StoreError{Msg: "cannot generate workload serial", Err: err}
	}
	ski, err := SubjectKeyID(pub)
	if err != nil {
		return nil, &StoreError{Msg: "cannot compute workload SKI", Err: err}
	}
	aki := signer.Anchor.Cert.SubjectKeyId
	if len(aki) == 0 {
		aki, err = SubjectKeyID(signer.Anchor.Cert.PublicKey)
		if err != nil {
			return nil, &StoreError{Msg: "cannot compute anchor AKI", Err: err}
		}
	}

	notBefore := now.Add(-backdate).Truncate(time.Second)
	notAfter := now.Add(validity).Truncate(time.Second)
	if signer.Anchor.Cert.NotAfter.Before(notAfter) {
		notAfter = signer.Anchor.Cert.NotAfter.UTC()
	}

	ku := x509.KeyUsageDigitalSignature
	if _, isRSA := pub.(*rsa.PublicKey); isRSA {
		ku |= x509.KeyUsageKeyEncipherment
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if len(dnsNames) > 0 {
		eku = append(eku, x509.ExtKeyUsageServerAuth)
	}

	cn := principal
	if len(cn) > maxWorkloadCN {
		cn = cn[:maxWorkloadCN]
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              ku,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  uris,
		DNSNames:              dnsNames,
		SubjectKeyId:          ski,
		AuthorityKeyId:        aki,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rng, tmpl, signer.Anchor.Cert, pub, signer.Key)
	if err != nil {
		return nil, &StoreError{Msg: "cannot sign workload certificate", Err: err}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, &StoreError{Msg: "cannot parse signed workload certificate", Err: err}
	}
	if err := cert.CheckSignatureFrom(signer.Anchor.Cert); err != nil {
		return nil, &StoreError{Msg: "signed workload certificate verification failed", Err: err}
	}

	certPEM := string(EncodeCert(der))
	return &IssuedWorkloadCertificate{
		Certificate: certPEM,
		Chain:       certPEM + signer.Anchor.CertPEM,
		Serial:      serials.Format(cert.SerialNumber),
		NotAfter:    cert.NotAfter.UTC(),
		AnchorID:    signer.Anchor.State.ID,
		Principal:   principal,
		Cert:        cert,
	}, nil
}

func (w *WorkloadCertificates) auditDecision(decision, requester, principal string, names []string, serial, anchorID string, notAfter time.Time, reason string) {
	req := dash(Printable(requester))
	prin := dash(Printable(principal))
	ns := "-"
	if len(names) > 0 {
		ns = strings.Join(names, ",")
	}
	ser := dash(serial)
	anc := dash(anchorID)
	na := "-"
	if !notAfter.IsZero() {
		na = notAfter.UTC().Format(time.RFC3339)
	}
	rsn := dash(reason)
	w.audit.Info(fmt.Sprintf("certificates decision=%s kind=workload requester=%s principal=%s names=%s serial=%s anchor=%s notAfter=%s reason=%s",
		decision, req, prin, ns, ser, anc, na, rsn))
}
