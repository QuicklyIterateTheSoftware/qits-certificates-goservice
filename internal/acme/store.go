package acme

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
	"qits.wohlben.eu/qits-integrations-golib/ids"
)

const (
	certFileName = "lets-encrypt.crt"
	keyFileName  = "lets-encrypt.key"
)

// LoadedPair is a validated certificate + private key loaded from a PemCertificateStore.
type LoadedPair struct {
	Leaf      *x509.Certificate
	Serial    string
	Names     []string
	NotBefore time.Time
	NotAfter  time.Time
	Issuer    string
	Staging   bool
	Temporary bool
	CertPEM   string
	ChainPEM  string
	KeyPEM    string // always PKCS#8 "BEGIN PRIVATE KEY"
	TLSCert   tls.Certificate
}

// IsTemporaryIssuer reports whether an RFC 2253 issuer string names the platform CA.
func IsTemporaryIssuer(issuer string) bool {
	for _, part := range strings.Split(issuer, ",") {
		if strings.HasPrefix(strings.TrimSpace(part), "CN=qits platform CA ") {
			return true
		}
	}
	return false
}

// IsStagingIssuer reports whether an issuer string names a Let's Encrypt staging CA.
func IsStagingIssuer(issuer string) bool {
	return strings.Contains(strings.ToUpper(issuer), "STAGING")
}

// PemCertificateStore manages versioned certificate generations on disk with an
// atomic relative `current -> versions/<epochMilli>-<uuidv7>` symlink.
type PemCertificateStore struct {
	dir string
}

// NewPemCertificateStore returns a store rooted at dir.
func NewPemCertificateStore(dir string) *PemCertificateStore {
	return &PemCertificateStore{dir: dir}
}

// Dir returns the store root directory.
func (s *PemCertificateStore) Dir() string { return s.dir }

// Install validates that key matches the leaf in chainPEM and that the leaf is
// valid at now, writes a new version directory, and atomically flips `current`.
func (s *PemCertificateStore) Install(key crypto.Signer, chainPEM string, now time.Time) (*LoadedPair, error) {
	certs, pems, err := ca.ParseCertChain([]byte(chainPEM))
	if err != nil {
		return nil, fmt.Errorf("pem store: parse chain: %w", err)
	}
	leaf := certs[0]
	if err := ca.VerifyKeyMatchesCert(leaf, key); err != nil {
		return nil, fmt.Errorf("pem store: key check: %w", err)
	}
	now = now.UTC()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("pem store: leaf certificate is not valid at %s (valid %s..%s)",
			now.Format(time.RFC3339), leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	keyPEM, err := ca.EncodePKCS8Key(key)
	if err != nil {
		return nil, fmt.Errorf("pem store: encode key: %w", err)
	}
	fullChain := strings.Join(pems, "")

	versionsDir := filepath.Join(s.dir, "versions")
	if err := os.MkdirAll(versionsDir, 0o755); err != nil {
		return nil, fmt.Errorf("pem store: mkdir versions: %w", err)
	}
	gen := fmt.Sprintf("%d-%s", now.UnixMilli(), ids.New().String())
	genDir := filepath.Join(versionsDir, gen)
	if err := os.Mkdir(genDir, 0o755); err != nil {
		return nil, fmt.Errorf("pem store: mkdir generation: %w", err)
	}

	if err := writeGenerationFile(filepath.Join(genDir, certFileName), []byte(fullChain), 0o644); err != nil {
		return nil, fmt.Errorf("pem store: write cert: %w", err)
	}
	if err := writeGenerationFile(filepath.Join(genDir, keyFileName), keyPEM, 0o640); err != nil {
		return nil, fmt.Errorf("pem store: write key: %w", err)
	}

	tmpLink := filepath.Join(s.dir, ".current-"+ids.New().String())
	relTarget := filepath.Join("versions", gen)
	if err := os.Symlink(relTarget, tmpLink); err != nil {
		return nil, fmt.Errorf("pem store: create temp symlink: %w", err)
	}
	if err := os.Rename(tmpLink, filepath.Join(s.dir, "current")); err != nil {
		_ = os.Remove(tmpLink)
		return nil, fmt.Errorf("pem store: switch current symlink: %w", err)
	}

	return buildLoadedPair(certs, pems, fullChain, string(keyPEM))
}

// Load reads and validates <dir>/current/{lets-encrypt.crt, lets-encrypt.key}.
// Returns (nil, nil) if <dir>/current does not exist.
func (s *PemCertificateStore) Load() (*LoadedPair, error) {
	cur := filepath.Join(s.dir, "current")
	if _, err := os.Stat(cur); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("pem store: stat current: %w", err)
	}
	rawChain, err := os.ReadFile(filepath.Join(cur, certFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("pem store: read cert: %w", err)
	}
	rawKey, err := os.ReadFile(filepath.Join(cur, keyFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("pem store: read key: %w", err)
	}
	return ParseLoadedPair(rawChain, rawKey)
}

// ParseLoadedPair parses a certificate chain PEM and private key PEM (PKCS#8,
// SEC1 EC, or PKCS#1 RSA), validates the pair, and normalizes keyPEM to PKCS#8.
func ParseLoadedPair(rawChain, rawKey []byte) (*LoadedPair, error) {
	certs, pems, err := ca.ParseCertChain(rawChain)
	if err != nil {
		return nil, err
	}
	key, err := ca.ParsePrivateKey(rawKey)
	if err != nil {
		return nil, err
	}
	if err := ca.VerifyKeyMatchesCert(certs[0], key); err != nil {
		return nil, err
	}
	pkcs8PEM, err := ca.EncodePKCS8Key(key)
	if err != nil {
		return nil, err
	}
	fullChain := strings.Join(pems, "")
	return buildLoadedPair(certs, pems, fullChain, string(pkcs8PEM))
}

func buildLoadedPair(certs []*x509.Certificate, pems []string, fullChain, pkcs8PEM string) (*LoadedPair, error) {
	leaf := certs[0]
	tlsCert, err := tls.X509KeyPair([]byte(fullChain), []byte(pkcs8PEM))
	if err != nil {
		return nil, fmt.Errorf("build tls.Certificate: %w", err)
	}
	tlsCert.Leaf = leaf
	issuer := ca.FormatIssuerRFC2253(leaf)
	names := make([]string, len(leaf.DNSNames))
	copy(names, leaf.DNSNames)
	return &LoadedPair{
		Leaf:      leaf,
		Serial:    serials.Format(leaf.SerialNumber),
		Names:     names,
		NotBefore: leaf.NotBefore.UTC(),
		NotAfter:  leaf.NotAfter.UTC(),
		Issuer:    issuer,
		Staging:   IsStagingIssuer(issuer),
		Temporary: IsTemporaryIssuer(issuer),
		CertPEM:   pems[0],
		ChainPEM:  fullChain,
		KeyPEM:    pkcs8PEM,
		TLSCert:   tlsCert,
	}, nil
}

// writeGenerationFile writes one file of a new generation; a test seam so a
// failed write can be shown to leave `current` where it was.
var writeGenerationFile = writeFileMode

func writeFileMode(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if mode != 0o600 {
		return os.Chmod(path, mode)
	}
	return nil
}
