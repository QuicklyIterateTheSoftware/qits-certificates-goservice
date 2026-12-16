package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
)

const (
	MaxCSRLength = 16384
	MaxLeafNames = 10
)

var (
	oidExtensionRequest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
	oidSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}

	ipv4LikeRE   = regexp.MustCompile(`^[0-9]+(\.[0-9]+){3}$`)
	dnsLabelRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	allDigitsRE  = regexp.MustCompile(`^[0-9]+$`)
)

// LeafRefusalKind classifies why a leaf request was refused.
type LeafRefusalKind int

const (
	RefusalForbidden LeafRefusalKind = iota + 1
	RefusalCSR
	RefusalName
	RefusalNoAnchor
)

// LeafRefusedError is returned when Leaves refuses to sign a CSR.
type LeafRefusedError struct {
	Kind   LeafRefusalKind
	Reason string
	Name   string // set only for RefusalName
	Why    string // audit detail for RefusalName
}

func (e *LeafRefusedError) Error() string {
	if e.Kind == RefusalName {
		return fmt.Sprintf("name refused: %s is %s", e.Name, e.Why)
	}
	return e.Reason
}

// LeafPolicy validates leaf requesters, CSR keys, and requested SAN names.
type LeafPolicy struct {
	requesters map[string]bool
	domain     string
}

// NewLeafPolicy builds a LeafPolicy from a list of allowed requester subjects
// and the platform domain (QITS_DOMAIN).
func NewLeafPolicy(requesters []string, domain string, log *slog.Logger) *LeafPolicy {
	set := make(map[string]bool, len(requesters))
	for _, r := range requesters {
		r = strings.TrimSpace(r)
		if r != "" {
			set[r] = true
		}
	}
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" && log != nil {
		log.Warn("qits.certificates.domain is blank; platform hosts will not be refused by leaf policy")
	}
	return &LeafPolicy{requesters: set, domain: d}
}

// AllowsRequester reports whether subject is an authorized leaf requester.
func (p *LeafPolicy) AllowsRequester(subject string) bool {
	return p.requesters[subject]
}

// ParseAndVerifyCSR parses a PKCS#10 PEM CSR, validates its key (EC P-256 or
// RSA >= 2048), and verifies its signature.
func ParseAndVerifyCSR(csrPEM string) (*x509.CertificateRequest, error) {
	if strings.TrimSpace(csrPEM) == "" {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the request carries no csr"}
	}
	if len(csrPEM) > MaxCSRLength {
		return nil, &LeafRefusedError{
			Kind:   RefusalCSR,
			Reason: fmt.Sprintf("the csr is longer than %d characters", MaxCSRLength),
		}
	}
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr is not a PKCS#10 PEM"}
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr is not a PKCS#10 PEM"}
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr is not a PKCS#10 PEM"}
	}
	if err := CheckLeafKey(csr.PublicKey); err != nil {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: err.Error()}
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr's signature does not verify"}
	}
	return csr, nil
}

// ExtractAndValidateNames extracts SANs from the CSR's extensionRequest attribute
// and enforces LeafPolicy's exact name rules.
func (p *LeafPolicy) ExtractAndValidateNames(csr *x509.CertificateRequest) ([]string, error) {
	// Parse raw CertificationRequest attributes directly to match Java's exact
	// checks on duplicate extensionRequest attributes and GeneralName tags.
	var rawCSR struct {
		Info struct {
			Version    int
			Subject    asn1.RawValue
			PublicKey  asn1.RawValue
			Attributes []struct {
				Type   asn1.ObjectIdentifier
				Values asn1.RawValue `asn1:"set"`
			} `asn1:"tag:0"`
		}
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(csr.Raw, &rawCSR); err != nil {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr's extensionRequest is malformed"}
	}

	var extReqValues []asn1.RawValue
	for _, attr := range rawCSR.Info.Attributes {
		if !attr.Type.Equal(oidExtensionRequest) {
			continue
		}
		rest := attr.Values.Bytes
		count := 0
		for len(rest) > 0 {
			var v asn1.RawValue
			var err error
			rest, err = asn1.Unmarshal(rest, &v)
			if err != nil {
				return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr's extensionRequest is malformed"}
			}
			extReqValues = append(extReqValues, v)
			count++
		}
		if count == 0 {
			return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr's extensionRequest is malformed"}
		}
	}
	if len(extReqValues) == 0 {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr requests no names"}
	}
	if len(extReqValues) > 1 {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr carries more than one extensionRequest"}
	}

	var exts []pkix.Extension
	if _, err := asn1.Unmarshal(extReqValues[0].FullBytes, &exts); err != nil {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr's extensionRequest is malformed"}
	}

	var sanExt *pkix.Extension
	for i := range exts {
		if exts[i].Id.Equal(oidSubjectAltName) {
			sanExt = &exts[i]
			break
		}
	}
	if sanExt == nil {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr requests no names"}
	}

	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(sanExt.Value, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr's extensionRequest is malformed"}
	}

	seen := make(map[string]bool)
	var all []string
	var refusedAddresses []string

	data := seq.Bytes
	for len(data) > 0 {
		var gn asn1.RawValue
		data, err = asn1.Unmarshal(data, &gn)
		if err != nil {
			return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr's extensionRequest is malformed"}
		}
		if gn.Class != asn1.ClassContextSpecific {
			return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr requests a name that is not a dNSName"}
		}
		switch gn.Tag {
		case 2: // dNSName
			name := strings.ToLower(Printable(string(gn.Bytes)))
			if !seen[name] {
				seen[name] = true
				all = append(all, name)
			}
		case 7: // iPAddress
			var ipStr string
			if len(gn.Bytes) == 4 || len(gn.Bytes) == 16 {
				ipStr = net.IP(gn.Bytes).String()
			} else {
				ipStr = fmt.Sprintf("an IP address of %d bytes", len(gn.Bytes))
			}
			if !seen[ipStr] {
				seen[ipStr] = true
				all = append(all, ipStr)
			}
			refusedAddresses = append(refusedAddresses, ipStr)
		default:
			return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr requests a name that is not a dNSName"}
		}
	}

	if len(all) == 0 {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "the csr requests no names"}
	}
	if len(all) > MaxLeafNames {
		return nil, &LeafRefusedError{
			Kind:   RefusalCSR,
			Reason: fmt.Sprintf("the csr requests %d names, more than %d", len(all), MaxLeafNames),
		}
	}
	if len(refusedAddresses) > 0 {
		return nil, &LeafRefusedError{
			Kind:   RefusalName,
			Reason: "name refused",
			Name:   refusedAddresses[0],
			Why:    "an IP address",
		}
	}
	for _, name := range all {
		if why := p.Refusal(name); why != "" {
			return nil, &LeafRefusedError{
				Kind:   RefusalName,
				Reason: "name refused",
				Name:   name,
				Why:    why,
			}
		}
	}
	return all, nil
}

// Refusal checks a single lower-cased DNS name against LeafPolicy's rules in
// the exact Java refusal order. Returns "" if allowed.
func (p *LeafPolicy) Refusal(name string) string {
	if strings.Contains(name, "*") {
		return "a wildcard"
	}
	if strings.Contains(name, ":") || ipv4LikeRE.MatchString(name) {
		return "an IP address"
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return "localhost"
	}
	if !strings.Contains(name, ".") {
		return "a single-label name"
	}
	if !isValidHostname(name) {
		return "not a valid hostname"
	}
	if strings.HasSuffix(name, ".internal") {
		return "under .internal"
	}
	if strings.HasSuffix(name, ".local") {
		return "under .local"
	}
	if p.domain != "" {
		platform := "qits." + p.domain
		if name == platform || strings.HasSuffix(name, "."+platform) {
			return "a platform host under " + platform
		}
	}
	return ""
}

func isValidHostname(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !dnsLabelRE.MatchString(l) {
			return false
		}
	}
	if allDigitsRE.MatchString(labels[len(labels)-1]) {
		return false
	}
	return true
}

// IssuedLeaf is a signed leaf certificate and its metadata.
type IssuedLeaf struct {
	Certificate string
	Chain       string
	Serial      string
	NotAfter    time.Time
	AnchorID    string
	Cert        *x509.Certificate
}

// Leaves signs leaf certificates (external leaves, the own host certificate, and
// temporary platform-CA public certificates) and audits every decision.
type Leaves struct {
	anchors  *Anchors
	policy   *LeafPolicy
	validity time.Duration
	now      func() time.Time
	rng      io.Reader
	audit    *slog.Logger
	mu       sync.Mutex
}

// NewLeaves constructs a Leaves issuer.
func NewLeaves(anchors *Anchors, policy *LeafPolicy, validity time.Duration, now func() time.Time, audit *slog.Logger) *Leaves {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if audit == nil {
		audit = slog.Default()
	}
	return &Leaves{
		anchors:  anchors,
		policy:   policy,
		validity: validity,
		now:      now,
		rng:      rand.Reader,
		audit:    audit,
	}
}

// SetClock overrides the clock (tests only).
func (l *Leaves) SetClock(fn func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = fn
}

// SetEntropy overrides the random source (tests only, e.g. for deterministic golden masters).
func (l *Leaves) SetEntropy(r io.Reader) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r == nil {
		l.rng = rand.Reader
	} else {
		l.rng = r
	}
}

func (l *Leaves) clockAndEntropy() (time.Time, io.Reader) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.now().UTC(), l.rng
}

// AuditRefused logs a door-level refusal (e.g. missing qits:system role).
func (l *Leaves) AuditRefused(requester, reason string) {
	l.auditDecision("REFUSED", requester, nil, "", "", time.Time{}, reason)
}

// Issue signs a leaf certificate for a CSR requested by requester (who already
// passed the qits:system role check at the door).
func (l *Leaves) Issue(requester, csrPEM string) (*IssuedLeaf, error) {
	if !l.policy.AllowsRequester(requester) {
		l.auditDecision("REFUSED", requester, nil, "", "", time.Time{}, "not a leaf requester")
		return nil, &LeafRefusedError{Kind: RefusalForbidden, Reason: "not a leaf requester"}
	}
	csr, err := ParseAndVerifyCSR(csrPEM)
	if err != nil {
		l.auditDecision("REFUSED", requester, nil, "", "", time.Time{}, err.Error())
		return nil, err
	}
	names, err := l.policy.ExtractAndValidateNames(csr)
	if err != nil {
		l.auditDecision("REFUSED", requester, nil, "", "", time.Time{}, err.Error())
		return nil, err
	}
	return l.signNames(requester, names, csr.PublicKey, l.validity)
}

// IssueOwn signs a leaf for this service's own host names (certificates.qits.<domain>),
// served on its TLS port until a public or temporary certificate is held (qits-3607).
func (l *Leaves) IssueOwn(dnsNames []string, pub crypto.PublicKey) (*IssuedLeaf, error) {
	if len(dnsNames) == 0 {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "no names for the own host certificate"}
	}
	return l.signNames("self", dnsNames, pub, l.validity)
}

// IssueTemporaryPublic signs a temporary platform-CA public certificate for all
// desired domain names (including wildcards), valid for validity (capped by anchor).
func (l *Leaves) IssueTemporaryPublic(names []string, pub crypto.PublicKey, validity time.Duration) (*IssuedLeaf, error) {
	if len(names) == 0 {
		return nil, &LeafRefusedError{Kind: RefusalCSR, Reason: "no names for temporary certificate"}
	}
	return l.signNames("self", names, pub, validity)
}

func (l *Leaves) signNames(requester string, names []string, pub crypto.PublicKey, validity time.Duration) (*IssuedLeaf, error) {
	now, rng := l.clockAndEntropy()
	signer, err := l.anchors.Signer()
	if err != nil {
		l.auditDecision("REFUSED", requester, names, "", "", time.Time{}, "the ACTIVE anchor's key cannot be read")
		return nil, err
	}
	if signer == nil {
		l.auditDecision("REFUSED", requester, names, "", "", time.Time{}, "no anchor is ACTIVE")
		return nil, &LeafRefusedError{Kind: RefusalNoAnchor, Reason: "no anchor is ACTIVE"}
	}
	if !signer.Anchor.State.NotAfter.After(now) {
		l.auditDecision("REFUSED", requester, names, "", signer.Anchor.State.ID, time.Time{}, "the ACTIVE anchor has expired")
		return nil, &LeafRefusedError{Kind: RefusalNoAnchor, Reason: "the ACTIVE anchor has expired"}
	}

	leaf, err := signServerLeaf(now, rng, signer, names, pub, validity)
	if err != nil {
		l.auditDecision("REFUSED", requester, names, "", signer.Anchor.State.ID, time.Time{}, err.Error())
		return nil, err
	}
	l.auditDecision("ISSUED", requester, names, leaf.Serial, leaf.AnchorID, leaf.NotAfter, "")
	return leaf, nil
}

func signServerLeaf(now time.Time, rng io.Reader, signer *Signer, names []string, pub crypto.PublicKey, validity time.Duration) (*IssuedLeaf, error) {
	serial, err := serials.Random(rng)
	if err != nil {
		return nil, &StoreError{Msg: "cannot generate leaf serial", Err: err}
	}
	ski, err := SubjectKeyID(pub)
	if err != nil {
		return nil, &StoreError{Msg: "cannot compute leaf SKI", Err: err}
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

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: names[0],
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              ku,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              names,
		SubjectKeyId:          ski,
		AuthorityKeyId:        aki,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rng, tmpl, signer.Anchor.Cert, pub, signer.Key)
	if err != nil {
		return nil, &StoreError{Msg: "cannot sign leaf certificate", Err: err}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, &StoreError{Msg: "cannot parse signed leaf certificate", Err: err}
	}
	if err := cert.CheckSignatureFrom(signer.Anchor.Cert); err != nil {
		return nil, &StoreError{Msg: "signed leaf verification failed", Err: err}
	}

	certPEM := string(EncodeCert(der))
	chainPEM := certPEM + signer.Anchor.CertPEM
	return &IssuedLeaf{
		Certificate: certPEM,
		Chain:       chainPEM,
		Serial:      serials.Format(cert.SerialNumber),
		NotAfter:    cert.NotAfter.UTC(),
		AnchorID:    signer.Anchor.State.ID,
		Cert:        cert,
	}, nil
}

func (l *Leaves) auditDecision(decision, requester string, names []string, serial, anchorID string, notAfter time.Time, reason string) {
	req := dash(Printable(requester))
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
	l.audit.Info(fmt.Sprintf("certificates decision=%s requester=%s names=%s serial=%s anchor=%s notAfter=%s reason=%s",
		decision, req, ns, ser, anc, na, rsn))
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Printable replaces any byte outside (0x20, 0x7f) with '?' and truncates to
// 255 characters, matching Java's LeafPolicy.printable.
func Printable(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s) && sb.Len() < 255; i++ {
		c := s[i]
		if c > 0x20 && c < 0x7f {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('?')
		}
	}
	return sb.String()
}
