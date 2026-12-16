// Command qits-certificates-goservice is the platform certificate authority,
// leaf/workload certificate issuer, and public TLS certificate lifecycle
// service in Go, replacing native Quarkus qits-certificates-service (qits-3708).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/api"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/config"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ingress"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/tlsserver"
	"qits.wohlben.eu/qits-certificates-goservice/migrations"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-integrations-golib/telemetry"
	"qits.wohlben.eu/qits-integrations-golib/tlsserve"
)

const (
	Publisher   = "qits-certificates-goservice"
	AuditLogger = "eu.wohlben.qits.certificates.audit"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := run(ctx)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "qits-certificates-goservice stopped: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) (err error) {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	tokens, err := auth.FromEnv()
	if err != nil {
		return err
	}

	shutdown, err := telemetry.Setup(ctx, telemetry.Options{Tokens: tokens})
	exporting := true
	switch {
	case errors.Is(err, telemetry.ErrNoEndpoint):
		shutdown, exporting = func(context.Context) error { return nil }, false
	case err != nil:
		return err
	}
	defer shutdown(context.Background())

	log := newLogger(Publisher, exporting, os.Stderr)
	auditLog := newLogger(AuditLogger, exporting, os.Stderr)
	slog.SetDefault(log)
	defer func() {
		if err != nil {
			log.Error("qits-certificates-goservice stopped", "error", err)
		}
	}()

	// 1. Open and migrate certificates database.
	pool, err := db.OpenFromEnv(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	pool.Patience = cfg.DBRetryDeadline
	if _, err := migrations.Apply(ctx, pool, log); err != nil {
		return fmt.Errorf("apply certificates migrations: %w", err)
	}

	// 2. Initialize CA anchors, leaves, and workload certificate issuers.
	anchorPolicy := ca.AnchorPolicy{
		Environment:  cfg.Environment,
		Validity:     cfg.AnchorValidity,
		Overlap:      cfg.AnchorOverlap,
		RenewBefore:  cfg.AnchorRenewBefore,
		LeafValidity: cfg.LeafValidity,
	}
	anchorStore := ca.NewAnchorStore(cfg.CADir, log)
	anchors := ca.NewAnchors(anchorStore, anchorPolicy, nil, log)

	leafPolicy := ca.NewLeafPolicy(cfg.LeafRequesters, cfg.Domain, log)
	leaves := ca.NewLeaves(anchors, leafPolicy, cfg.LeafValidity, nil, auditLog)

	workloads, err := ca.NewWorkloadCertificates(anchors, cfg.Environment, cfg.WorkloadValidity, cfg.LeafValidity, nil, auditLog)
	if err != nil {
		return err
	}

	// Startup anchor tick: does not crash process on store error (readiness stays DOWN).
	if startErr := anchors.Start(); startErr != nil {
		log.Error("startup anchor tick failed; readiness will report DOWN", "err", startErr)
	}

	// 3. Issue the own host certificate (ephemeral EC P-256 leaf signed by the ACTIVE anchor)
	// for certificates.qits.<domain>: the TLS port serves it while no public or temporary
	// certificate is held, so a cold boot can fetch its first certificate (qits-3607).
	hostCert := tlsserver.NewHostCertificate(tlsserver.HostNames(cfg.Domain, cfg.Ingress.ServedHosts), leaves, nil, log)
	if err := hostCert.Ensure(); err != nil {
		log.Error("initial own host certificate issuance failed", "err", err)
	}

	// qits-3607 transition: the old 8443 key listener keeps its platform-CA certificate for
	// <env>-qits-certificates until every caller dials the host name; then it goes, with the alias.
	var legacyCert *tlsserver.HostCertificate
	if cfg.LegacyKeyTLSAddr != "" {
		legacyCert = tlsserver.NewHostCertificate([]string{cfg.Environment + "-qits-certificates"}, leaves, nil, log)
		if err := legacyCert.Ensure(); err != nil {
			log.Error("initial 8443 legacy key-listener certificate issuance failed", "err", err)
		}
	}

	// 4. The one TLS port (443): the deployer's certificate files when it handed them over,
	// replaced in memory by each newer certificate; the host certificate until one is held.
	var own443 *publiccert.OwnPublicCertificate
	if cfg.Ingress.TLS && (cfg.Ingress.CertFile != "" || cfg.Ingress.KeyFile != "") {
		own443, err = publiccert.LoadOwnPublicCertificate(cfg.Ingress.CertFile, cfg.Ingress.KeyFile, cfg.Ingress.ServedHosts, hostCert, nil, log)
		if err != nil {
			return fmt.Errorf("load 443 TLS certificate: %w", err)
		}
	} else {
		own443 = publiccert.NewOwnPublicCertificate(cfg.Ingress.ServedHosts, hostCert, nil, log)
	}

	// 5. Open eventstream DB & initialize eventstream bus (if enabled).
	projects := publiccert.NewProjectStore(pool)
	var (
		esPool *db.Pool
		bus    *eventstream.Bus
		mgr    *publiccert.Manager
	)
	if cfg.EventstreamEnabled {
		esCfg, err := db.ConfigFromPrefix("QITS_RESOURCE_EVENTSTREAM")
		if err != nil {
			return fmt.Errorf("eventstream db config: %w", err)
		}
		esPool, err = db.Open(ctx, esCfg)
		if err != nil {
			return fmt.Errorf("open eventstream db: %w", err)
		}
		defer esPool.Close()
		esPool.Patience = cfg.DBRetryDeadline
		if _, err := migrations.ApplyEventstream(ctx, esPool, log); err != nil {
			return fmt.Errorf("apply eventstream migrations: %w", err)
		}

		listener := publiccert.ProjectLifecycleListener(projects, func() {
			if mgr != nil {
				mgr.RequestReconcile(ctx)
			}
		}, log)

		bus, err = eventstream.New(eventstream.Options{
			Tokens:    tokens,
			Client:    httpx.NewClient(nil),
			DB:        esPool,
			Publisher: Publisher,
			Logger:    log,
			Listeners: []eventstream.Listener{listener},
		})
		if err != nil {
			return fmt.Errorf("init eventstream bus: %w", err)
		}
	}

	// 6. Initialize public certificate store, announcer, expiring scanner, ACME issuer, temporary cert.
	var publisher publiccert.EventPublisher
	if bus != nil {
		publisher = bus
	}
	announcer := publiccert.NewIssuedAnnouncer(pool, publisher, nil, log)
	expiring := publiccert.NewExpiringHolders(pool, publisher, nil, log)
	seedExport := publiccert.NewSeedExport(cfg.ExportDir, log)

	publicCerts := publiccert.NewPublicCertificates(
		cfg.PublicDir, cfg.ACMEMode, pool, announcer, expiring, own443, seedExport, nil, log,
	)

	var orders acme.Orders
	if cfg.ACMEMode != acme.ModeOff {
		hetzner := acme.NewHetznerDNS(cfg.HetznerAPIURL, cfg.Domain, cfg.HetznerTokenFile, tokens, httpx.NewClient(nil))
		prop := acme.NewAuthoritativeDNS(cfg.ACMEDNSTimeout)
		orders = &acme.Issuer{
			DirectoryURL: cfg.ACMEMode.DirectoryURL(),
			AccountDir:   filepath.Join(cfg.PublicDir, "acme", string(cfg.ACMEMode)),
			Email:        cfg.ACMEEmail,
			Store:        publicCerts.TrustedStore(),
			DNS:          hetzner,
			Propagation:  prop,
			Log:          log,
		}
	}

	mgr = publiccert.NewManager(publiccert.ManagerConfig{
		Mode:            cfg.ACMEMode,
		Domain:          cfg.Domain,
		Environments:    cfg.ACMEEnvironments,
		AdditionalNames: cfg.ACMEAdditionalNames,
		RenewBefore:     cfg.ACMERenewBefore,
		Debounce:        cfg.ACMEDebounce,
	}, pool, projects, publicCerts, orders, nil, log)

	temporary := publiccert.NewTemporaryCertificate(
		cfg.TemporaryEnabled, cfg.TemporaryValidity, publicCerts, leaves, mgr.DesiredNames, nil, log,
	)
	mgr.SetTemporary(temporary)

	// Load existing public certificates from volume, report own-store state, replay unannounced serials.
	if err := publicCerts.Reload(ctx, publiccert.SourceImported); err != nil {
		log.Error("startup reload of public certificate store failed", "err", err)
	}
	publicCerts.LogOwnStoreReport()
	if cfg.TemporaryAtStart && publicCerts.Trusted() == nil {
		temporary.EnsureSafely(ctx)
	}
	if err := announcer.ReplayUnannounced(ctx); err != nil {
		log.Warn("startup replay of unannounced public serials failed", "err", err)
	}

	// 7. Health probes (certificates-anchors, database).
	var probes health.Registry
	probes.AddReadiness("certificates-anchors", func(context.Context) error {
		r := anchors.Readiness()
		if !r.Up {
			return errors.New(r.Reason)
		}
		return nil
	})
	probes.AddReadiness("database", pool.Ping)

	// 8. Wire HTTP handlers & direct-ingress gate.
	validator := auth.NewValidator()
	appHandler := api.New(api.Handler{
		Anchors:     anchors,
		Leaves:      leaves,
		Workloads:   workloads,
		PublicCerts: publicCerts,
		Temporary:   temporary,
		Environment: cfg.Environment,
		Validator:   validator,
		Probes:      &probes,
		Log:         log,
		Audit:       auditLog,
	})
	gated := ingress.Wrap(appHandler, ingress.Options{
		Gate:     &auth.Normalizer{Validator: validator, Client: tokens, Domain: cfg.Domain, Log: log},
		Sessions: &auth.SessionGate{Client: tokens, Domain: cfg.Domain, Log: log},
		CORS:     cfg.Ingress.CORS,
		Domain:   cfg.Domain,
	})

	// On plain 8080, GET /certificates/api/public-certificate answers 404 BEFORE auth; the key
	// is served on the TLS port only.
	publicHandler := tlsserver.TLSOnly(gated)

	// 9. Start background loops.
	bgCtx, bgCancel := context.WithCancel(ctx)
	defer bgCancel()
	var bgWG sync.WaitGroup

	if bus != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			bus.Run(bgCtx)
		}()
	}

	// Daily anchor rotation tick (24h).
	startTicker(bgCtx, &bgWG, 24*time.Hour, func() {
		if tickErr := anchors.Tick(); tickErr != nil {
			log.Error("scheduled anchor tick failed", "err", tickErr)
		}
	})

	// Own host certificate renewal check (1m).
	startTicker(bgCtx, &bgWG, time.Minute, func() {
		if ensureErr := hostCert.Ensure(); ensureErr != nil {
			log.Warn("scheduled own host certificate ensure failed", "err", ensureErr)
		}
	})

	if legacyCert != nil {
		startTicker(bgCtx, &bgWG, time.Minute, func() {
			if ensureErr := legacyCert.Ensure(); ensureErr != nil {
				log.Warn("scheduled 8443 legacy certificate ensure failed", "err", ensureErr)
			}
		})
	}

	// Temporary platform-CA certificate check (1h).
	startTicker(bgCtx, &bgWG, time.Hour, func() {
		temporary.EnsureSafely(bgCtx)
	})

	// Periodic ACME reconcile (12h) + optional startup debounced reconcile.
	if cfg.ACMEReconcileAtStart && cfg.ACMEMode != acme.ModeOff {
		mgr.RequestReconcile(bgCtx)
	}
	startTicker(bgCtx, &bgWG, 12*time.Hour, func() {
		mgr.Reconcile(bgCtx)
	})

	// Daily 06:00 UTC CertificateExpiring scan.
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		runDailyAt(bgCtx, 6, 0, func() {
			if passErr := expiring.Pass(bgCtx, publicCerts.Current()); passErr != nil {
				log.Error("daily expiring holders pass failed", "err", passErr)
			}
		})
	}()

	// 10. Start listeners: :8080 (plain) and :443 (the one TLS port, qits-3607).
	plainLn, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen plain %s: %w", cfg.Addr, err)
	}
	tlsLn, err := net.Listen("tcp", cfg.TLSAddr)
	if err != nil {
		_ = plainLn.Close()
		return fmt.Errorf("listen TLS %s: %w", cfg.TLSAddr, err)
	}

	var legacyLn net.Listener
	if legacyCert != nil {
		if legacyLn, err = net.Listen("tcp", cfg.LegacyKeyTLSAddr); err != nil {
			_ = plainLn.Close()
			_ = tlsLn.Close()
			return fmt.Errorf("listen legacy key TLS %s: %w", cfg.LegacyKeyTLSAddr, err)
		}
	}

	log.Info("qits-certificates-goservice listening",
		"plain", plainLn.Addr().String(),
		"tls", tlsLn.Addr().String(),
		"hostNames", hostCert.Names(),
		"legacyKeyTLS", cfg.LegacyKeyTLSAddr,
		"acmeMode", cfg.ACMEMode,
	)

	serveCtx, serveCancel := context.WithCancel(ctx)
	defer serveCancel()
	errCh := make(chan error, 2)
	running := 1
	go func() {
		errCh <- tlsserve.Serve(serveCtx, publicHandler, tlsserve.Options{
			Source:        own443,
			TLSListener:   tlsLn,
			PlainListener: plainLn,
			Hosts:         hostCert.Names(),
			Log:           log,
			Linger:        15 * time.Second,
		})
	}()
	if legacyLn != nil {
		running++
		go func() {
			errCh <- tlsserver.ServeLegacyKeyListener(serveCtx, legacyLn, gated, legacyCert, log)
		}()
	}
	var errs []error
	for i := 0; i < running; i++ {
		errs = append(errs, <-errCh)
		serveCancel()
	}
	bgCancel()
	bgWG.Wait()
	return errors.Join(errs...)
}

func startTicker(ctx context.Context, wg *sync.WaitGroup, d time.Duration, fn func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				fn()
			}
		}
	}()
}

func runDailyAt(ctx context.Context, hour, minute int, fn func()) {
	for {
		now := time.Now().UTC()
		next := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, time.UTC)
		if !next.After(now) {
			next = next.Add(24 * time.Hour)
		}
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			fn()
		}
	}
}
