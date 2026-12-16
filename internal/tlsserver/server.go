// Package tlsserver holds what qits-certificates adds to its one TLS port (qits-3607):
// the gate that keeps the key endpoint off plain HTTP, and the platform-CA
// certificate for its own host name that the port serves until a public (or
// temporary) certificate is held.
package tlsserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
)

type tlsCtxKey struct{}

// WithTLS marks ctx as having arrived over TLS.
func WithTLS(ctx context.Context) context.Context {
	return context.WithValue(ctx, tlsCtxKey{}, true)
}

// IsTLS reports whether the request arrived over TLS (the one TLS port, 443).
func IsTLS(ctx context.Context) bool {
	v, _ := ctx.Value(tlsCtxKey{}).(bool)
	return v
}

// AsTLS marks every request as having arrived over TLS. Tests use it for a
// plain httptest server that stands in for the TLS port.
func AsTLS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(WithTLS(r.Context())))
	})
}

// TLSOnly marks a request that arrived over TLS, and answers GET
// /certificates/api/public-certificate (with or without trailing slash) with
// 404 {"error":"not found"} BEFORE authentication when it did not: the key is
// served on the TLS port only, never on plain HTTP (8080).
func TLSOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			next.ServeHTTP(w, r.WithContext(WithTLS(r.Context())))
			return
		}
		if isPublicCertificateKeyPath(r.URL.Path) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isPublicCertificateKeyPath(p string) bool {
	trimmed := strings.TrimSuffix(p, "/")
	return trimmed == "/certificates/api/public-certificate"
}

type heldServerLeaf struct {
	cert      *tls.Certificate
	notBefore time.Time
	notAfter  time.Time
	serial    string
}

// HostCertificate maintains an ephemeral in-memory EC P-256 platform-CA leaf
// for the service's own host names (certificates.qits.<domain>), renewed at 2/3
// of its lifetime. The key is never written to disk. The TLS port serves it
// only while no public or temporary certificate is held: on a cold boot, before
// the deployer could hand over any certificate, a client that trusts the
// platform anchors can already fetch the first one (qits-3607).
type HostCertificate struct {
	names  []string
	leaves *ca.Leaves
	now    func() time.Time
	log    *slog.Logger

	mu   sync.Mutex
	held atomic.Pointer[heldServerLeaf]
}

// HostNames returns the names the service's own certificate is issued for:
// servedHosts (QITS_SERVED_HOSTS) when the deployer named any, else
// certificates.qits.<domain>.
func HostNames(domain string, servedHosts []string) []string {
	var names []string
	for _, h := range servedHosts {
		if h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")); h != "" {
			names = append(names, h)
		}
	}
	if len(names) == 0 {
		names = []string{"certificates.qits." + strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))}
	}
	return names
}

// NewHostCertificate creates a HostCertificate for names (see HostNames).
func NewHostCertificate(names []string, leaves *ca.Leaves, now func() time.Time, log *slog.Logger) *HostCertificate {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	return &HostCertificate{
		names:  append([]string(nil), names...),
		leaves: leaves,
		now:    now,
		log:    log,
	}
}

// Names returns the names the certificate is issued for.
func (o *HostCertificate) Names() []string { return append([]string(nil), o.names...) }

// Ensure issues or renews the leaf if absent or past 2/3 of its life.
func (o *HostCertificate) Ensure() error {
	o.mu.Lock()
	defer o.mu.Unlock()

	now := o.now().UTC()
	if cur := o.held.Load(); cur != nil {
		life := cur.notAfter.Sub(cur.notBefore)
		renewAt := cur.notBefore.Add((life * 2) / 3)
		if now.Before(renewAt) && now.Before(cur.notAfter) {
			return nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leaf, err := o.leaves.IssueOwn(o.names, &key.PublicKey)
	if err != nil {
		return err
	}
	keyPEM, err := ca.EncodePKCS8Key(key)
	if err != nil {
		return err
	}
	tc, err := tls.X509KeyPair([]byte(leaf.Chain), keyPEM)
	if err != nil {
		return err
	}
	tc.Leaf = leaf.Cert
	o.held.Store(&heldServerLeaf{
		cert:      &tc,
		notBefore: leaf.Cert.NotBefore.UTC(),
		notAfter:  leaf.Cert.NotAfter.UTC(),
		serial:    leaf.Serial,
	})
	o.log.Info("issued own platform-CA host certificate",
		"names", strings.Join(o.names, ","), "serial", leaf.Serial, "notAfter", leaf.NotAfter)
	return nil
}

// GetCertificate implements tls.Config.GetCertificate (and tlsserve.CertSource).
func (o *HostCertificate) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	h := o.held.Load()
	if h == nil || h.cert == nil {
		return nil, errors.New("own host certificate not yet issued")
	}
	return h.cert, nil
}

// ServeLegacyKeyListener runs the old 8443 key listener for the duration of the
// qits-3607 transition: callers released before it still dial
// https://<env>-qits-certificates:8443, and the new ones dial the service host
// name on 443. Every request is marked as TLS. It goes away, with the alias,
// once no caller dials 8443.
func ServeLegacyKeyListener(ctx context.Context, ln net.Listener, handler http.Handler, cert *HostCertificate, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: cert.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}
	srv := &http.Server{
		Handler:           AsTLS(handler),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(tls.NewListener(ln, tlsCfg)) }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
