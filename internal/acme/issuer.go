package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	xacme "golang.org/x/crypto/acme"

	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
)

const (
	DirectoryProduction = "https://acme-v02.api.letsencrypt.org/directory"
	DirectoryStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Mode selects the ACME environment.
type Mode string

const (
	ModeOff        Mode = "off"
	ModeStaging    Mode = "staging"
	ModeProduction Mode = "production"
)

// ParseMode parses an ACME mode string (case-insensitive).
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off":
		return ModeOff, nil
	case "staging":
		return ModeStaging, nil
	case "production":
		return ModeProduction, nil
	default:
		return "", fmt.Errorf("invalid ACME mode %q (expected off, staging, or production)", raw)
	}
}

// DirectoryURL returns the Let's Encrypt ACME directory URL for mode.
func (m Mode) DirectoryURL() string {
	switch m {
	case ModeStaging:
		return DirectoryStaging
	case ModeProduction:
		return DirectoryProduction
	default:
		return ""
	}
}

// Orders is the seam to Let's Encrypt replaced by a stub in tests. The issued
// pair is installed in dest: the wildcard's trusted store or an own set's.
type Orders interface {
	Order(ctx context.Context, names []string, dest *PemCertificateStore) (*LoadedPair, error)
}

// Issuer orders wildcard/multi-SAN certificates from an ACME CA using DNS-01.
type Issuer struct {
	DirectoryURL string
	AccountDir   string
	Email        string
	Store        *PemCertificateStore // default destination when Order is given none
	DNS          DNSChallengeProvider
	Propagation  PropagationChecker
	Now          func() time.Time
	Log          *slog.Logger
}

// AccountKeyPath returns <AccountDir>/account.key.
func (i *Issuer) AccountKeyPath() string {
	return filepath.Join(i.AccountDir, "account.key")
}

// Order executes the full ACME DNS-01 flow for names and installs the issued
// certificate in dest (i.Store when dest is nil).
func (i *Issuer) Order(ctx context.Context, names []string, dest *PemCertificateStore) (*LoadedPair, error) {
	if len(names) == 0 {
		return nil, errors.New("acme: no names to order")
	}
	if dest == nil {
		dest = i.Store
	}
	if dest == nil {
		return nil, errors.New("acme: no store to install the certificate in")
	}
	nowFn := i.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	log := i.Log
	if log == nil {
		log = slog.Default()
	}

	accountKey, err := loadOrCreateAccountKey(i.AccountKeyPath())
	if err != nil {
		return nil, err
	}

	client := &xacme.Client{
		Key:          accountKey,
		DirectoryURL: i.DirectoryURL,
	}

	// Register or locate existing account.
	acct := &xacme.Account{Contact: []string{"mailto:" + i.Email}}
	if _, err := client.Register(ctx, acct, xacme.AcceptTOS); err != nil && !errors.Is(err, xacme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("acme: register account: %w", err)
	}

	order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(names...))
	if err != nil {
		return nil, fmt.Errorf("acme: authorize order: %w", err)
	}

	type presentedChallenge struct {
		authzURL string
		ch       *xacme.Challenge
		fqdn     string
		digest   string
	}
	var presented []presentedChallenge

	// Clean up all presented DNS-01 TXT records in reverse order regardless of outcome.
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		for idx := len(presented) - 1; idx >= 0; idx-- {
			p := presented[idx]
			if err := i.DNS.Cleanup(cleanCtx, p.fqdn, p.digest); err != nil {
				log.Warn("acme: DNS-01 cleanup failed", "fqdn", p.fqdn, "err", err)
			}
		}
	}()

	// Present ALL DNS-01 challenges BEFORE accepting any (apex and *.domain share _acme-challenge.<domain>).
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, fmt.Errorf("acme: get authorization: %w", err)
		}
		if authz.Status == xacme.StatusValid {
			continue
		}
		var dnsCh *xacme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				dnsCh = ch
				break
			}
		}
		if dnsCh == nil {
			return nil, fmt.Errorf("acme: no dns-01 challenge offered for %s", authz.Identifier.Value)
		}
		digest, err := client.DNS01ChallengeRecord(dnsCh.Token)
		if err != nil {
			return nil, fmt.Errorf("acme: compute dns-01 digest: %w", err)
		}
		fqdn := "_acme-challenge." + strings.TrimPrefix(authz.Identifier.Value, "*.")
		if err := i.DNS.Present(ctx, fqdn, digest); err != nil {
			return nil, fmt.Errorf("acme: present dns-01 for %s: %w", fqdn, err)
		}
		presented = append(presented, presentedChallenge{
			authzURL: authzURL,
			ch:       dnsCh,
			fqdn:     fqdn,
			digest:   digest,
		})
	}

	// Wait for authoritative DNS propagation for every presented challenge.
	for _, p := range presented {
		if err := i.Propagation.Wait(ctx, p.fqdn, p.digest); err != nil {
			return nil, err
		}
	}

	// Accept challenges and wait for authorizations.
	for _, p := range presented {
		if _, err := client.Accept(ctx, p.ch); err != nil {
			return nil, fmt.Errorf("acme: accept challenge for %s: %w", p.fqdn, err)
		}
	}
	for _, p := range presented {
		waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		_, err := client.WaitAuthorization(waitCtx, p.authzURL)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("acme: wait authorization for %s: %w", p.fqdn, err)
		}
	}

	// Wait for order to reach READY (or VALID).
	orderCtx, orderCancel := context.WithTimeout(ctx, 5*time.Minute)
	order, err = client.WaitOrder(orderCtx, order.URI)
	orderCancel()
	if err != nil {
		return nil, fmt.Errorf("acme: wait order ready: %w", err)
	}

	// Generate fresh EC P-256 leaf key and finalize order.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("acme: generate leaf key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: names[0]},
		DNSNames: names,
	}, leafKey)
	if err != nil {
		return nil, fmt.Errorf("acme: create CSR: %w", err)
	}

	certCtx, certCancel := context.WithTimeout(ctx, 5*time.Minute)
	derChain, _, err := client.CreateOrderCert(certCtx, order.FinalizeURL, csrDER, true)
	certCancel()
	if err != nil {
		return nil, fmt.Errorf("acme: finalize order: %w", err)
	}

	var chainPEM strings.Builder
	for _, der := range derChain {
		chainPEM.Write(ca.EncodeCert(der))
	}

	return dest.Install(leafKey, chainPEM.String(), nowFn())
}

func loadOrCreateAccountKey(path string) (crypto.Signer, error) {
	if raw, err := os.ReadFile(path); err == nil {
		return ca.ParsePrivateKey(raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("acme: read account key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("acme: mkdir account dir: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("acme: generate account key: %w", err)
	}
	pemBytes, err := ca.EncodePKCS8Key(key)
	if err != nil {
		return nil, err
	}
	tmp := path + ".new"
	if err := writeFileMode(tmp, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("acme: write account key: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("acme: rename account key: %w", err)
	}
	return key, nil
}
