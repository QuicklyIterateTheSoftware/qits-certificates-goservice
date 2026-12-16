package publiccert

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
)

type heldWildcard struct {
	cert      *tls.Certificate
	serial    string
	temporary bool
}

// CertSource gives a certificate per handshake (tlsserve.CertSource).
type CertSource interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// OwnPublicCertificate implements tlsserve.CertSource for port 443, the
// service's one TLS port (qits-3607). It starts from the deployer's
// QITS_TLS_CERT_FILE / QITS_TLS_KEY_FILE secrets when it was handed them, and
// takes each newer non-staging certificate directly from PublicCertificates in
// memory. While it holds none (a cold boot: no certificate exists for the
// deployer to hand over), each handshake gets the fallback, the platform-CA
// certificate for the service's own host name.
type OwnPublicCertificate struct {
	servedHosts []string
	fallback    CertSource
	now         func() time.Time
	log         *slog.Logger
	current     atomic.Pointer[heldWildcard]
}

// NewOwnPublicCertificate returns an OwnPublicCertificate that holds nothing
// yet: it serves fallback until the first certificate is offered.
func NewOwnPublicCertificate(servedHosts []string, fallback CertSource, now func() time.Time, log *slog.Logger) *OwnPublicCertificate {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	return &OwnPublicCertificate{servedHosts: servedHosts, fallback: fallback, now: now, log: log}
}

// LoadOwnPublicCertificate loads the initial 443 TLS pair from certFile and keyFile.
func LoadOwnPublicCertificate(certFile, keyFile string, servedHosts []string, fallback CertSource, now func() time.Time, log *slog.Logger) (*OwnPublicCertificate, error) {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	rawCert, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read QITS_TLS_CERT_FILE: %w", err)
	}
	rawKey, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read QITS_TLS_KEY_FILE: %w", err)
	}

	o := &OwnPublicCertificate{
		servedHosts: servedHosts,
		fallback:    fallback,
		now:         now,
		log:         log,
	}

	if pair, err := acme.ParseLoadedPair(rawCert, rawKey); err == nil {
		tc := pair.TLSCert
		o.current.Store(&heldWildcard{
			cert:      &tc,
			serial:    pair.Serial,
			temporary: pair.Temporary,
		})
		return o, nil
	} else {
		// Unparseable metadata pair: still attempt raw tls.X509KeyPair with WARN
		// so the first valid certificate from the store replaces it cleanly.
		tc, xerr := tls.X509KeyPair(rawCert, rawKey)
		if xerr != nil {
			return nil, fmt.Errorf("load initial 443 TLS pair: %w (x509: %v)", err, xerr)
		}
		log.Warn("initial 443 TLS pair metadata unreadable; serving until store certificate replaces it", "err", err)
		o.current.Store(&heldWildcard{cert: &tc})
		return o, nil
	}
}

// GetCertificate implements tlsserve.CertSource: the held certificate, else the fallback.
func (o *OwnPublicCertificate) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	h := o.current.Load()
	if h == nil || h.cert == nil {
		if o.fallback != nil {
			return o.fallback.GetCertificate(hello)
		}
		return nil, errors.New("no 443 TLS certificate held")
	}
	return h.cert, nil
}

// Offer considers next for live in-memory replacement on port 443.
// A temporary certificate never replaces a non-temporary one, staging is never
// served, expired certs are refused, and every served host must be covered.
func (o *OwnPublicCertificate) Offer(next *acme.LoadedPair) bool {
	if o == nil || next == nil {
		return false
	}
	if next.Staging {
		return false
	}
	if !next.NotAfter.After(o.now().UTC()) {
		return false
	}
	cur := o.current.Load()
	if cur != nil && cur.serial != "" && cur.serial == next.Serial {
		return false
	}
	if cur != nil && next.Temporary && !cur.temporary && cur.serial != "" {
		return false
	}
	for _, host := range o.servedHosts {
		if !acme.CoversHost(next.Names, host) {
			o.log.Warn("refusing 443 certificate update: does not cover served host",
				"serial", next.Serial, "host", host)
			return false
		}
	}
	tc := next.TLSCert
	o.current.Store(&heldWildcard{
		cert:      &tc,
		serial:    next.Serial,
		temporary: next.Temporary,
	})
	o.log.Info("updated own 443 TLS certificate in memory",
		"serial", next.Serial, "temporary", next.Temporary, "notAfter", next.NotAfter)
	return true
}

// Serial returns the serial of the certificate currently served on 443.
func (o *OwnPublicCertificate) Serial() string {
	if o == nil {
		return ""
	}
	h := o.current.Load()
	if h == nil {
		return ""
	}
	return h.serial
}

// SeedExport exports the current public certificate to an optional directory
// during cold boot (<exportDir>/versions/<serial>/{tls.key,tls.crt} + current symlink).
type SeedExport struct {
	dir  string
	log  *slog.Logger
	mu   sync.Mutex
	last string
}

// NewSeedExport returns nil if dir is blank, otherwise an active SeedExport.
func NewSeedExport(dir string, log *slog.Logger) *SeedExport {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	if log == nil {
		log = slog.Default()
	}
	return &SeedExport{dir: dir, log: log}
}

// Export writes pair to exportDir if its serial has not been exported yet.
// Errors are logged at ERROR and never returned to callers.
func (e *SeedExport) Export(pair *acme.LoadedPair) {
	if e == nil || pair == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.last == pair.Serial {
		return
	}
	if err := e.export(pair); err != nil {
		e.log.Error("seed export failed", "dir", e.dir, "serial", pair.Serial, "err", err)
		return
	}
	e.last = pair.Serial
}

func (e *SeedExport) export(pair *acme.LoadedPair) error {
	versionsDir := filepath.Join(e.dir, "versions")
	if err := os.MkdirAll(versionsDir, 0o755); err != nil {
		return err
	}
	target := filepath.Join(versionsDir, pair.Serial)
	if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
		staging := filepath.Join(versionsDir, ".new-"+pair.Serial)
		_ = os.RemoveAll(staging)
		if err := os.Mkdir(staging, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(staging, "tls.key"), []byte(pair.KeyPEM), 0o640); err != nil {
			_ = os.RemoveAll(staging)
			return err
		}
		if err := os.WriteFile(filepath.Join(staging, "tls.crt"), []byte(pair.ChainPEM), 0o644); err != nil {
			_ = os.RemoveAll(staging)
			return err
		}
		if err := os.Rename(staging, target); err != nil {
			_ = os.RemoveAll(staging)
			return err
		}
	}

	tmpLink := filepath.Join(e.dir, ".current-"+pair.Serial)
	_ = os.Remove(tmpLink)
	if err := os.Symlink(filepath.Join("versions", pair.Serial), tmpLink); err != nil {
		return err
	}
	if err := os.Rename(tmpLink, filepath.Join(e.dir, "current")); err != nil {
		_ = os.Remove(tmpLink)
		return err
	}

	// Prune versions/, keeping current + 1 most recently modified other version.
	entries, err := os.ReadDir(versionsDir)
	if err != nil {
		return nil
	}
	type verEntry struct {
		name  string
		mtime time.Time
	}
	var others []verEntry
	for _, ent := range entries {
		if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") || ent.Name() == pair.Serial {
			continue
		}
		fi, err := ent.Info()
		if err != nil {
			continue
		}
		others = append(others, verEntry{name: ent.Name(), mtime: fi.ModTime()})
	}
	sort.Slice(others, func(i, j int) bool {
		return others[i].mtime.After(others[j].mtime)
	})
	for i := 1; i < len(others); i++ {
		_ = os.RemoveAll(filepath.Join(versionsDir, others[i].name))
	}
	return nil
}
