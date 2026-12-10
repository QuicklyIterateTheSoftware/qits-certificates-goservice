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

type keyListenerCtxKey struct{}

// WithKeyListener marks ctx as having arrived on the 8443 key TLS listener.
func WithKeyListener(ctx context.Context) context.Context {
	return context.WithValue(ctx, keyListenerCtxKey{}, true)
}

// IsKeyListener reports whether the request arrived on the 8443 key TLS listener.
func IsKeyListener(ctx context.Context) bool {
	v, _ := ctx.Value(keyListenerCtxKey{}).(bool)
	return v
}

// MarkKeyListener wraps next so every request carries the 8443 key-listener marker.
func MarkKeyListener(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(WithKeyListener(r.Context())))
	})
}

// KeyListenerOnly blocks GET /certificates/api/public-certificate (with or without
// trailing slash) with 404 {"error":"not found"} BEFORE authentication whenever
// the request did NOT arrive on the 8443 key listener.
func KeyListenerOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsKeyListener(r.Context()) && isPublicCertificateKeyPath(r.URL.Path) {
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

// OwnServerCertificate maintains an ephemeral in-memory EC P-256 platform-CA
// leaf certificate for <env>-qits-certificates, served on port 8443 and renewed
// at 2/3 of its lifetime. The key is never written to disk.
type OwnServerCertificate struct {
	dnsName string
	leaves  *ca.Leaves
	now     func() time.Time
	log     *slog.Logger

	mu   sync.Mutex
	held atomic.Pointer[heldServerLeaf]
}

// NewOwnServerCertificate creates an OwnServerCertificate for <env>-qits-certificates.
func NewOwnServerCertificate(env string, leaves *ca.Leaves, now func() time.Time, log *slog.Logger) *OwnServerCertificate {
	if env == "" {
		env = "dev"
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	return &OwnServerCertificate{
		dnsName: env + "-qits-certificates",
		leaves:  leaves,
		now:     now,
		log:     log,
	}
}

// Ensure issues or renews the 8443 leaf certificate if absent or past 2/3 life.
func (o *OwnServerCertificate) Ensure() error {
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
	leaf, err := o.leaves.IssueOwn(o.dnsName, &key.PublicKey)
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
	o.log.Info("issued own 8443 key-listener certificate",
		"dnsName", o.dnsName, "serial", leaf.Serial, "notAfter", leaf.NotAfter)
	return nil
}

// GetCertificate implements tls.Config.GetCertificate for the 8443 server.
func (o *OwnServerCertificate) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	h := o.held.Load()
	if h == nil || h.cert == nil {
		return nil, errors.New("8443 server certificate not yet issued")
	}
	return h.cert, nil
}

// ServeKeyListener runs the 8443 TLS listener with platform-CA leaf auth and
// stops gracefully when ctx is cancelled.
func ServeKeyListener(ctx context.Context, ln net.Listener, handler http.Handler, ownCert *OwnServerCertificate, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: ownCert.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}
	srv := &http.Server{
		Handler:           MarkKeyListener(handler),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(tls.NewListener(ln, tlsCfg))
	}()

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
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
