package publiccert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/ids"
)

// HolderRecord represents one (holder, serial) row in certificates_holder.
type HolderRecord struct {
	Holder string
	Serial string
	SeenAt time.Time
}

// PublicCertificates owns the certificate sets (the wildcard and every own set,
// qits-3417) with their trusted and temporary on-disk stores, holder tracking,
// serial announcement, and, for the wildcard only, the 443 in-memory reload and
// the seed export.
type PublicCertificates struct {
	publicDir  string
	mode       acme.Mode
	pool       *db.Pool
	announcer  *IssuedAnnouncer
	expiring   *ExpiringHolders
	own443     *OwnPublicCertificate
	seedExport *SeedExport
	now        func() time.Time
	log        *slog.Logger

	wildcard *CertSet
	ownMu    sync.RWMutex
	own      map[string]*CertSet
}

// NewPublicCertificates initializes the trusted and temporary certificate stores.
func NewPublicCertificates(
	publicDir string,
	mode acme.Mode,
	pool *db.Pool,
	announcer *IssuedAnnouncer,
	expiring *ExpiringHolders,
	own443 *OwnPublicCertificate,
	seedExport *SeedExport,
	now func() time.Time,
	log *slog.Logger,
) *PublicCertificates {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	return &PublicCertificates{
		publicDir:  publicDir,
		mode:       mode,
		pool:       pool,
		announcer:  announcer,
		expiring:   expiring,
		own443:     own443,
		seedExport: seedExport,
		now:        now,
		log:        log,
		// The wildcard keeps the directories it always had.
		wildcard: newCertSet(WildcardSet, publicDir, mode),
		own:      map[string]*CertSet{},
	}
}

// TrustedStore returns the wildcard's PemCertificateStore for Let's Encrypt certificates.
func (p *PublicCertificates) TrustedStore() *acme.PemCertificateStore { return p.wildcard.trustedStore }

// TemporaryStore returns the wildcard's PemCertificateStore for temporary platform-CA certificates.
func (p *PublicCertificates) TemporaryStore() *acme.PemCertificateStore {
	return p.wildcard.temporaryStore
}

// Trusted returns the wildcard's held Let's Encrypt certificate, or nil if none.
func (p *PublicCertificates) Trusted() *acme.LoadedPair { return p.wildcard.Trusted() }

// Temporary returns the wildcard's held temporary platform-CA certificate, or nil if none.
func (p *PublicCertificates) Temporary() *acme.LoadedPair { return p.wildcard.Temporary() }

// Current returns the wildcard certificate served: trusted always wins over temporary.
func (p *PublicCertificates) Current() *acme.LoadedPair { return p.wildcard.Current() }

// Clear resets in-memory state (tests only).
func (p *PublicCertificates) Clear() {
	p.wildcard.clear()
	p.ownMu.Lock()
	for _, s := range p.own {
		s.dropped.Store(true)
	}
	p.own = map[string]*CertSet{}
	p.ownMu.Unlock()
}

// Reload loads the wildcard's trusted and temporary stores from disk.
func (p *PublicCertificates) Reload(ctx context.Context, source string) error {
	w := p.wildcard
	hadTemp := w.temporary.Load()
	hadTrusted := w.trusted.Load()

	pair, err := w.trustedStore.Load()
	if err != nil {
		return fmt.Errorf("reload trusted public certificate: %w", err)
	}
	if pair != nil && pair.Temporary {
		p.log.Error("refusing temporary platform-CA certificate found in trusted store", "serial", pair.Serial)
		pair = nil
	}
	w.trusted.Store(pair)

	if pair != nil {
		if hadTrusted == nil && hadTemp != nil {
			p.log.Info(fmt.Sprintf(
				"the temporary certificate %s (platform CA) is replaced by the Let's Encrypt certificate %s; holders of %s are told by CertificateIssued and CertificateExpiring",
				hadTemp.Serial, pair.Serial, hadTemp.Serial))
		}
		if p.announcer != nil {
			if err := p.announcer.RecordAndAnnounce(ctx, WildcardSet, pair, source); err != nil {
				p.log.Error("failed to record/announce public certificate", "serial", pair.Serial, "err", err)
			}
		}
		if p.seedExport != nil {
			p.seedExport.Export(pair)
		}
		if p.own443 != nil {
			p.own443.Offer(pair)
		}
		if hadTrusted == nil && hadTemp != nil && p.expiring != nil {
			if err := p.expiring.PassSet(ctx, WildcardSet, pair); err != nil {
				p.log.Error("failed to notify holders on temporary->trusted swap", "err", err)
			}
		}
	}

	// Also load temporary store if present on disk.
	tempPair, err := w.temporaryStore.Load()
	if err != nil {
		p.log.Warn("failed to load temporary certificate from disk", "err", err)
	} else {
		w.temporary.Store(tempPair)
		if pair == nil && tempPair != nil {
			if p.seedExport != nil {
				p.seedExport.Export(tempPair)
			}
			if p.own443 != nil {
				p.own443.Offer(tempPair)
			}
		}
	}
	return nil
}

// ReloadTemporary reloads <publicDir>/temporary (the wildcard's), records/announces
// its serial, exports via SeedExport, and offers to OwnPublicCertificate.
func (p *PublicCertificates) ReloadTemporary(ctx context.Context, source string) (*acme.LoadedPair, error) {
	w := p.wildcard
	tempPair, err := w.temporaryStore.Load()
	if err != nil {
		return nil, fmt.Errorf("reload temporary certificate: %w", err)
	}
	w.temporary.Store(tempPair)
	if tempPair != nil {
		if p.announcer != nil {
			if err := p.announcer.RecordAndAnnounce(ctx, WildcardSet, tempPair, source); err != nil {
				p.log.Error("failed to record/announce temporary certificate", "serial", tempPair.Serial, "err", err)
			}
		}
		if w.trusted.Load() == nil {
			if p.seedExport != nil {
				p.seedExport.Export(tempPair)
			}
			if p.own443 != nil {
				p.own443.Offer(tempPair)
			}
		}
	}
	return tempPair, nil
}

// LogOwnStoreReport logs the startup OwnStoreReport summary.
func (p *PublicCertificates) LogOwnStoreReport() {
	if p.mode == acme.ModeOff {
		p.log.Info("own store: ACME mode off; this service orders nothing")
		return
	}
	acctPath := filepath.Join(p.publicDir, "acme", string(p.mode), "account.key")
	certDesc := "holds no Let's Encrypt certificate"
	if t := p.wildcard.trusted.Load(); t != nil {
		certDesc = fmt.Sprintf("serves certificate %s until %s", t.Serial, t.NotAfter.Format(time.RFC3339))
	}
	raw, err := os.ReadFile(acctPath)
	if err != nil {
		p.log.Error(fmt.Sprintf("own store: NO %s ACME account key at %s; the next order registers a new account. The store %s",
			p.mode, acctPath, certDesc))
		return
	}
	key, err := ca.ParsePrivateKey(raw)
	if err != nil {
		p.log.Error(fmt.Sprintf("own store: unreadable %s ACME account key at %s. The store %s",
			p.mode, acctPath, certDesc))
		return
	}
	fp, _ := ca.PublicKeySHA256(key.Public())
	if len(fp) > 16 {
		fp = fp[:16]
	}
	p.log.Info(fmt.Sprintf("own store: the %s ACME account key is present (public key sha256 %s) and the store %s",
		p.mode, fp, certDesc))
}

// SerialExists reports whether serial exists in certificates_public_serial.
func (p *PublicCertificates) SerialExists(ctx context.Context, serial string) bool {
	if p.pool == nil {
		return false
	}
	_, err := store.New(p.pool).FindPublicSerial(ctx, serial)
	return err == nil
}

// RecordHolderAcknowledgement upserts (holder, serial) and deletes holder's other serials.
func (p *PublicCertificates) RecordHolderAcknowledgement(ctx context.Context, holder, serial string) error {
	if p.pool == nil {
		return nil
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := store.New(tx)
	if err := q.UpsertHolder(ctx, store.UpsertHolderParams{
		Holder: holder,
		Serial: serial,
		SeenAt: pgtype.Timestamptz{Time: p.now().UTC(), Valid: true},
	}); err != nil {
		return err
	}
	if err := q.DeleteOtherHolderSerials(ctx, store.DeleteOtherHolderSerialsParams{
		Holder: holder,
		Serial: serial,
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RecordHolderServed upserts (holder, serial) while keeping other rows for holder.
func (p *PublicCertificates) RecordHolderServed(ctx context.Context, holder, serial string) error {
	if p.pool == nil {
		return nil
	}
	return store.New(p.pool).UpsertHolder(ctx, store.UpsertHolderParams{
		Holder: holder,
		Serial: serial,
		SeenAt: pgtype.Timestamptz{Time: p.now().UTC(), Valid: true},
	})
}

// ListHolders returns all holder rows ordered by (holder, serial).
func (p *PublicCertificates) ListHolders(ctx context.Context) ([]HolderRecord, error) {
	if p.pool == nil {
		return []HolderRecord{}, nil
	}
	rows, err := store.New(p.pool).ListHolders(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]HolderRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, HolderRecord{
			Holder: r.Holder,
			Serial: r.Serial,
			SeenAt: r.SeenAt.Time.UTC(),
		})
	}
	return out, nil
}

// TemporaryCertificate mints and renews the temporary platform-CA public certificate
// until a Let's Encrypt certificate is held.
type TemporaryCertificate struct {
	enabled      bool
	validity     time.Duration
	certs        *PublicCertificates
	leaves       *ca.Leaves
	desiredNames func(ctx context.Context) ([]string, error)
	now          func() time.Time
	rng          io.Reader
	log          *slog.Logger
	mu           sync.Mutex
}

// NewTemporaryCertificate constructs a TemporaryCertificate manager.
func NewTemporaryCertificate(
	enabled bool,
	validity time.Duration,
	certs *PublicCertificates,
	leaves *ca.Leaves,
	desiredNames func(ctx context.Context) ([]string, error),
	now func() time.Time,
	log *slog.Logger,
) *TemporaryCertificate {
	if validity <= 0 {
		validity = 14 * 24 * time.Hour
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	return &TemporaryCertificate{
		enabled:      enabled,
		validity:     validity,
		certs:        certs,
		leaves:       leaves,
		desiredNames: desiredNames,
		now:          now,
		rng:          rand.Reader,
		log:          log,
	}
}

// SetClock overrides the clock (tests only).
func (t *TemporaryCertificate) SetClock(fn func() time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.now = fn
}

// SetEntropy overrides the random reader (tests only).
func (t *TemporaryCertificate) SetEntropy(r io.Reader) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r == nil {
		t.rng = rand.Reader
	} else {
		t.rng = r
	}
}

// EnsureSafely ensures a temporary platform-CA certificate exists for the
// wildcard whenever enabled and no trusted Let's Encrypt certificate is held.
// Returns nil if disabled, a trusted cert exists, or no ACTIVE anchor/domain is
// available.
func (t *TemporaryCertificate) EnsureSafely(ctx context.Context) *acme.LoadedPair {
	return t.EnsureSet(ctx, t.certs.wildcard)
}

// EnsureOwnSets ensures every own set that holds no Let's Encrypt pair holds a
// temporary one.
func (t *TemporaryCertificate) EnsureOwnSets(ctx context.Context) {
	for _, set := range t.certs.OwnSets() {
		t.EnsureSet(ctx, set)
	}
}

// EnsureSet ensures set holds a temporary platform-CA certificate for its names
// while it holds no Let's Encrypt one: the wildcard for the project-derived
// names, an own set for exactly its registered names.
func (t *TemporaryCertificate) EnsureSet(ctx context.Context, set *CertSet) *acme.LoadedPair {
	if set == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.enabled || set.Dropped() {
		return nil
	}
	if set.Trusted() != nil {
		return nil
	}
	var desired []string
	if set.IsWildcard() {
		var err error
		desired, err = t.desiredNames(ctx)
		if err != nil {
			t.log.Warn("temporary certificate: cannot compute desired names", "err", err)
			return nil
		}
	} else {
		desired = set.Names()
	}
	if len(desired) == 0 {
		return nil
	}

	now := t.now().UTC()
	existing := set.Temporary()
	if existing != nil {
		covered, _ := acme.CoversDesired(existing.Names, desired)
		// An own set holds exactly its names, never a name it dropped.
		exact := set.IsWildcard() || sameNames(existing.Names, desired)
		life := existing.NotAfter.Sub(existing.NotBefore)
		renewAt := existing.NotBefore.Add((life * 2) / 3)
		if covered && exact && now.Before(renewAt) && now.Before(existing.NotAfter) {
			return existing
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), t.rng)
	if err != nil {
		t.log.Error("temporary certificate: key generation failed", "set", set.name, "err", err)
		return existing
	}
	leaf, err := t.leaves.IssueTemporaryPublic(desired, &key.PublicKey, t.validity)
	if err != nil {
		// No ACTIVE anchor is expected before first boot or in no-public-certificate state.
		var ref *ca.LeafRefusedError
		if errors.As(err, &ref) && ref.Kind == ca.RefusalNoAnchor {
			return nil
		}
		t.log.Warn("temporary certificate: signing failed", "set", set.name, "err", err)
		return existing
	}
	if _, err := set.TemporaryStore().Install(key, leaf.Chain, now); err != nil {
		t.log.Error("temporary certificate: install failed", "set", set.name, "err", err)
		return existing
	}
	loaded, err := t.certs.reloadSetTemporary(ctx, set, SourceOrdered)
	if err != nil {
		t.log.Error("temporary certificate: reload failed", "set", set.name, "err", err)
		return existing
	}
	if set.Dropped() {
		// Deleted while minting: leave nothing behind (unless registered anew).
		if t.certs.OwnSet(set.name) == nil {
			_ = os.RemoveAll(set.dir)
		}
		return nil
	}
	return loaded
}

// ReconcileOutcome classifies one reconcile pass.
type ReconcileOutcome string

const (
	OutcomeOff     ReconcileOutcome = "OFF"
	OutcomeCurrent ReconcileOutcome = "CURRENT"
	OutcomeBusy    ReconcileOutcome = "BUSY"
	OutcomeOrdered ReconcileOutcome = "ORDERED"
	OutcomeFailed  ReconcileOutcome = "FAILED"
)

// Manager orchestrates desired SAN computation, ACME reconciliation, Postgres
// lease acquisition, debounced project-added triggers, and scheduled passes.
type Manager struct {
	mode             acme.Mode
	domain           string
	environments     []string
	additionalNames  []string
	renewBefore      time.Duration
	leaseTTL         time.Duration
	debounce         time.Duration
	ownOrdersPerWeek int
	ownerID          string

	pool      *db.Pool
	projects  *ProjectStore
	certs     *PublicCertificates
	temporary *TemporaryCertificate
	orders    acme.Orders
	now       func() time.Time
	log       *slog.Logger

	reconcileMu sync.Mutex
	// wildcardHeld holds a project wildcard back from ACME until the given time,
	// after an order that named it failed or was in vain. Guarded by reconcileMu.
	wildcardHeld map[string]time.Time

	debounceMu sync.Mutex
	pending    bool
	timer      *time.Timer
	running    bool
}

// ManagerConfig holds configuration for Manager.
type ManagerConfig struct {
	Mode            acme.Mode
	Domain          string
	Environments    []string
	AdditionalNames []string
	RenewBefore     time.Duration
	LeaseTTL        time.Duration
	Debounce        time.Duration
	// OwnOrdersPerWeek caps the Let's Encrypt orders placed for own sets in
	// any rolling 7 days (QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK). The wildcard
	// is never held back by it.
	OwnOrdersPerWeek int
}

// NewManager creates a PublicCertificateManager.
func NewManager(
	cfg ManagerConfig,
	pool *db.Pool,
	projects *ProjectStore,
	certs *PublicCertificates,
	orders acme.Orders,
	now func() time.Time,
	log *slog.Logger,
) *Manager {
	if cfg.RenewBefore <= 0 {
		cfg.RenewBefore = 30 * 24 * time.Hour
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = 30 * time.Minute
	}
	if cfg.Debounce <= 0 {
		cfg.Debounce = 30 * time.Second
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		mode:             cfg.Mode,
		domain:           cfg.Domain,
		environments:     cfg.Environments,
		additionalNames:  cfg.AdditionalNames,
		renewBefore:      cfg.RenewBefore,
		leaseTTL:         cfg.LeaseTTL,
		debounce:         cfg.Debounce,
		ownOrdersPerWeek: max(cfg.OwnOrdersPerWeek, 0),
		ownerID:          ids.New().String(),
		pool:             pool,
		projects:         projects,
		certs:            certs,
		orders:           orders,
		now:              now,
		log:              log,
	}
}

// SetTemporary binds the TemporaryCertificate helper so reconcile keeps it synced.
func (m *Manager) SetTemporary(t *TemporaryCertificate) {
	m.temporary = t
}

// DesiredNames computes the capped SAN list from the current project projection.
func (m *Manager) DesiredNames(ctx context.Context) ([]string, error) {
	if strings.TrimSpace(m.domain) == "" {
		return nil, errors.New("no domain configured")
	}
	var entries []acme.ProjectEntry
	if m.projects != nil {
		var err error
		entries, err = m.projects.ListPresent(ctx)
		if err != nil {
			return nil, fmt.Errorf("list present projects: %w", err)
		}
	}
	res, err := acme.ComputeCapped(m.domain, entries, m.environments, m.additionalNames)
	if err != nil {
		return nil, err
	}
	if len(res.Dropped) > 0 {
		var droppedNames []string
		for _, d := range res.Dropped {
			droppedNames = append(droppedNames, fmt.Sprintf("%s (%s)", d.Slug, strings.Join(d.Tiers, ", ")))
		}
		m.log.Error("public certificate SAN cap (100) reached; dropping projects",
			"keptNames", len(res.Names), "dropped", strings.Join(droppedNames, "; "))
	} else if len(res.Names) > 90 {
		m.log.Warn("public certificate approaching 100-SAN cap", "names", len(res.Names))
	}
	return res.Names, nil
}

// DueReason returns the reason a new ACME order is due, or "" if the held cert is current.
func (m *Manager) DueReason(trusted *acme.LoadedPair, desired []string) string {
	if m.mode == acme.ModeOff {
		return ""
	}
	if trusted == nil {
		return "no certificate"
	}
	if m.mode == acme.ModeStaging && !trusted.Staging {
		return ""
	}
	if ok, missing := acme.CoversDesired(trusted.Names, desired); !ok {
		return fmt.Sprintf("missing %d name(s): %s", len(missing), strings.Join(missing, ", "))
	}
	if trusted.NotAfter.Before(m.now().UTC().Add(m.renewBefore)) {
		return fmt.Sprintf("expires %s", trusted.NotAfter.Format(time.RFC3339))
	}
	if m.mode == acme.ModeProduction && trusted.Staging {
		return "a staging certificate while the mode is production"
	}
	return ""
}

// Reconcile reconciles the wildcard first and then each own set: whether a new
// Let's Encrypt order is due, the Postgres lease, the order, and the reload of
// the set's store. The outcome is the more pressing of the two.
func (m *Manager) Reconcile(ctx context.Context) ReconcileOutcome {
	if !m.reconcileMu.TryLock() {
		return OutcomeBusy
	}
	defer m.reconcileMu.Unlock()

	wildcard := m.reconcileWildcard(ctx)
	own := m.reconcileOwnSets(ctx)
	return moreUrgent(wildcard, own)
}

var outcomeRank = map[ReconcileOutcome]int{
	OutcomeOff: 0, OutcomeCurrent: 1, OutcomeOrdered: 2, OutcomeFailed: 3, OutcomeBusy: 4,
}

func moreUrgent(a, b ReconcileOutcome) ReconcileOutcome {
	if outcomeRank[b] > outcomeRank[a] {
		return b
	}
	return a
}

func (m *Manager) reconcileWildcard(ctx context.Context) ReconcileOutcome {
	// Keep temporary cert up to date with newly added project names while no trusted cert exists.
	if m.temporary != nil && m.certs.Trusted() == nil && m.certs.Temporary() != nil {
		m.temporary.EnsureSafely(ctx)
	}

	if m.mode == acme.ModeOff {
		return OutcomeOff
	}

	desired, err := m.DesiredNames(ctx)
	if err != nil {
		m.log.Error("public certificate reconcile: cannot compute desired names", "err", err)
		return OutcomeFailed
	}

	reason := m.DueReason(m.certs.Trusted(), desired)
	if reason == "" {
		return OutcomeCurrent
	}

	acquired, err := m.acquireLease(ctx)
	if err != nil {
		m.log.Error("public certificate reconcile: acquire lease failed", "err", err)
		return OutcomeFailed
	}
	if !acquired {
		m.log.Info("public certificate reconcile: another task holds the ACME lease")
		return OutcomeBusy
	}
	defer m.releaseLease()

	// Reload from disk under the lease and re-evaluate.
	if err := m.certs.Reload(ctx, SourceImported); err != nil {
		m.log.Warn("public certificate reconcile: reload under lease failed", "err", err)
	}
	reason = m.DueReason(m.certs.Trusted(), desired)
	if reason == "" {
		return OutcomeCurrent
	}

	m.log.Info("ordering public certificate via ACME", "mode", m.mode, "reason", reason, "names", len(desired))
	if m.orders == nil {
		m.log.Error("public certificate reconcile: no ACME orders client configured")
		return OutcomeFailed
	}
	if _, err := m.orders.Order(ctx, desired, m.certs.TrustedStore()); err != nil {
		m.log.Error("public certificate ACME order failed", "mode", m.mode, "reason", reason, "err", err)
		return OutcomeFailed
	}
	if err := m.certs.Reload(ctx, SourceOrdered); err != nil {
		m.log.Error("public certificate reload after ACME order failed", "err", err)
		return OutcomeFailed
	}
	return OutcomeOrdered
}

// OwnDueReason returns the reason a new order is due for an own set, or "":
// as DueReason against the set's registered names, and also when the held
// certificate names a host the set no longer registers.
func (m *Manager) OwnDueReason(set *CertSet) string {
	names := set.Names()
	if reason := m.DueReason(set.Trusted(), names); reason != "" {
		return reason
	}
	if m.mode == acme.ModeOff {
		return ""
	}
	if held := set.Trusted(); held != nil {
		if ok, extra := acme.CoversDesired(names, held.Names); !ok {
			return fmt.Sprintf("names changed: no longer %s", strings.Join(extra, ", "))
		}
	}
	return ""
}

// ownOrdersThisWeek counts the Let's Encrypt orders placed for own sets in the
// last 7 days (temporary platform-CA certificates are not orders).
func (m *Manager) ownOrdersThisWeek(ctx context.Context) (int64, error) {
	if m.pool == nil {
		return 0, nil
	}
	since := m.now().UTC().Add(-7 * 24 * time.Hour)
	return store.New(m.pool).CountOwnSetOrdersSince(ctx, pgtype.Timestamptz{Time: since, Valid: true})
}

// wildcardOrderPause is how long a project wildcard is not ordered again after an
// order that named it failed, or was placed for a set dropped meanwhile. Such an
// order counts against Let's Encrypt's limits but not against the own-set budget, so without the pause a series of
// name changes, or of drops and registrations, would order once per change.
const wildcardOrderPause = time.Hour

// wildcardPaused returns the latest time until which one of names is held back.
func (m *Manager) wildcardPaused(names []string) (time.Time, bool) {
	var until time.Time
	for _, n := range names {
		if t := m.wildcardHeld[n]; t.After(until) {
			until = t
		}
	}
	return until, until.After(m.now())
}

// pauseWildcards holds back every wildcard in names after such an order; exact
// names are never held back.
func (m *Manager) pauseWildcards(names []string) {
	for _, n := range names {
		if !isWildcardName(n) {
			continue
		}
		if m.wildcardHeld == nil {
			m.wildcardHeld = map[string]time.Time{}
		}
		m.wildcardHeld[n] = m.now().Add(wildcardOrderPause)
	}
}

// reconcileOwnSets keeps each own set's temporary pair while it holds no Let's
// Encrypt one, and orders for every set that is due under the same lease the
// wildcard takes, within the weekly own-set budget. A set is ordered for the
// names it is registered with, and the projects are not asked again: a project
// deleted since stops no renewal, of this set or of another.
func (m *Manager) reconcileOwnSets(ctx context.Context) ReconcileOutcome {
	sets := m.certs.OwnSets()
	if m.temporary != nil {
		for _, set := range sets {
			if set.Trusted() == nil {
				m.temporary.EnsureSet(ctx, set)
			}
		}
	}
	if m.mode == acme.ModeOff {
		return OutcomeOff
	}
	var due []*CertSet
	for _, set := range sets {
		if m.OwnDueReason(set) != "" {
			due = append(due, set)
		}
	}
	if len(due) == 0 {
		return OutcomeCurrent
	}

	acquired, err := m.acquireLease(ctx)
	if err != nil {
		m.log.Error("own certificate reconcile: acquire lease failed", "err", err)
		return OutcomeFailed
	}
	if !acquired {
		m.log.Info("own certificate reconcile: another task holds the ACME lease")
		return OutcomeBusy
	}
	defer m.releaseLease()

	outcome := OutcomeCurrent
	for _, set := range due {
		if set.Dropped() {
			continue
		}
		if err := m.certs.ReloadSet(ctx, set, SourceImported); err != nil {
			m.log.Warn("own certificate reconcile: reload under lease failed", "set", set.Name(), "err", err)
		}
		reason := m.OwnDueReason(set)
		if reason == "" {
			continue
		}
		placed, err := m.ownOrdersThisWeek(ctx)
		if err != nil {
			m.log.Error("own certificate reconcile: cannot count this week's own-set orders", "set", set.Name(), "err", err)
			outcome = moreUrgent(outcome, OutcomeFailed)
			continue
		}
		if placed >= int64(m.ownOrdersPerWeek) {
			m.log.Warn(fmt.Sprintf(
				"own certificate set %s is not ordered: %d own-set orders were placed in the last 7 days, the budget is %d (QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK); it keeps its temporary certificate",
				set.Name(), placed, m.ownOrdersPerWeek), "set", set.Name(), "reason", reason)
			continue
		}
		if m.orders == nil {
			m.log.Error("own certificate reconcile: no ACME orders client configured", "set", set.Name())
			outcome = moreUrgent(outcome, OutcomeFailed)
			continue
		}
		names := set.Names()
		if until, paused := m.wildcardPaused(names); paused {
			m.log.Warn("own certificate set is not ordered: an order for its wildcard failed or was in vain less than an hour ago",
				"set", set.Name(), "until", until.UTC().Format(time.RFC3339), "reason", reason)
			continue
		}
		m.log.Info("ordering own certificate via ACME", "set", set.Name(), "mode", m.mode, "reason", reason, "names", strings.Join(names, ","))
		if _, err := m.orders.Order(ctx, names, set.TrustedStore()); err != nil {
			m.pauseWildcards(names)
			m.log.Error("own certificate ACME order failed", "set", set.Name(), "mode", m.mode, "reason", reason, "err", err)
			outcome = moreUrgent(outcome, OutcomeFailed)
			continue
		}
		if set.Dropped() {
			// Issued for nobody, and not recorded, so the budget does not count it.
			m.pauseWildcards(names)
			if m.certs.OwnSet(set.Name()) == nil {
				_ = os.RemoveAll(set.Dir())
			}
			continue
		}
		if err := m.certs.ReloadSet(ctx, set, SourceOrdered); err != nil {
			m.pauseWildcards(names)
			m.log.Error("own certificate reload after ACME order failed", "set", set.Name(), "err", err)
			outcome = moreUrgent(outcome, OutcomeFailed)
			continue
		}
		outcome = moreUrgent(outcome, OutcomeOrdered)
	}
	return outcome
}

// RequestReconcile coalesces reconcile requests using the configured debounce window.
func (m *Manager) RequestReconcile(ctx context.Context) {
	m.debounceMu.Lock()
	defer m.debounceMu.Unlock()
	if m.pending {
		return
	}
	m.pending = true
	delay := m.debounce
	if delay < time.Second {
		delay = time.Second
	}
	m.timer = time.AfterFunc(delay, func() {
		m.debounceMu.Lock()
		m.pending = false
		m.debounceMu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if m.Reconcile(ctx) == OutcomeBusy {
			m.RequestReconcile(ctx)
		}
	})
}

func (m *Manager) acquireLease(ctx context.Context) (bool, error) {
	if m.pool == nil {
		return true, nil
	}
	now := m.now().UTC()
	n, err := store.New(m.pool).AcquireAcmeLease(ctx, store.AcquireAcmeLeaseParams{
		OwnerID:     m.ownerID,
		ExpiresAt:   pgtype.Timestamptz{Time: now.Add(m.leaseTTL), Valid: true},
		ExpiresAt_2: pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (m *Manager) releaseLease() {
	if m.pool == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.New(m.pool).ReleaseAcmeLease(rctx, m.ownerID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		m.log.Warn("release ACME lease failed", "err", err)
	}
}
