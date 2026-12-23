package publiccert

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/store"
)

// WildcardSet names the shared wildcard certificate: the set every service
// without `tls: own` is served, and the set_name of its serials.
const WildcardSet = "wildcard"

// CertSet is one certificate this service keeps: the wildcard, or an
// application's own set (qits-3417). Each holds a trusted (Let's Encrypt) and a
// temporary (platform CA) pair, in stores of its own:
//
//   - the wildcard: <publicDir>/{production|staging,temporary}
//   - an own set:   <publicDir>/own/<application>/{production|staging,temporary}
type CertSet struct {
	name           string
	dir            string
	trustedStore   *acme.PemCertificateStore
	temporaryStore *acme.PemCertificateStore

	// names is the registered name list of an own set; nil for the wildcard,
	// whose names derive from the project projection (Manager.DesiredNames).
	names   atomic.Pointer[[]string]
	dropped atomic.Bool

	trusted   atomic.Pointer[acme.LoadedPair]
	temporary atomic.Pointer[acme.LoadedPair]
}

func newCertSet(name, dir string, mode acme.Mode) *CertSet {
	trustedSubdir := "production"
	if mode == acme.ModeStaging {
		trustedSubdir = "staging"
	}
	return &CertSet{
		name:           name,
		dir:            dir,
		trustedStore:   acme.NewPemCertificateStore(filepath.Join(dir, trustedSubdir)),
		temporaryStore: acme.NewPemCertificateStore(filepath.Join(dir, "temporary")),
	}
}

// Name returns "wildcard" or the application the own set belongs to.
func (s *CertSet) Name() string { return s.name }

// IsWildcard reports whether s is the shared wildcard certificate.
func (s *CertSet) IsWildcard() bool { return s.name == WildcardSet }

// Dir returns the set's directory.
func (s *CertSet) Dir() string { return s.dir }

// TrustedStore returns the store of the set's Let's Encrypt certificates.
func (s *CertSet) TrustedStore() *acme.PemCertificateStore { return s.trustedStore }

// TemporaryStore returns the store of the set's temporary platform-CA certificates.
func (s *CertSet) TemporaryStore() *acme.PemCertificateStore { return s.temporaryStore }

// Names returns a copy of an own set's registered names (nil for the wildcard).
func (s *CertSet) Names() []string {
	p := s.names.Load()
	if p == nil {
		return nil
	}
	return append([]string(nil), (*p)...)
}

func (s *CertSet) setNames(names []string) {
	cp := append([]string(nil), names...)
	s.names.Store(&cp)
}

// Dropped reports whether the set was deleted while a caller still held it.
func (s *CertSet) Dropped() bool { return s.dropped.Load() }

// servable reports whether pair may be served for the set: the wildcard
// serves what it holds, an own set only a pair that covers its registered names.
func (s *CertSet) servable(pair *acme.LoadedPair) bool {
	if pair == nil {
		return false
	}
	if s.IsWildcard() {
		return true
	}
	ok, _ := acme.CoversDesired(pair.Names, s.Names())
	return ok
}

// Trusted returns the held Let's Encrypt pair, or nil (also nil for an own set
// whose pair does not cover its registered names).
func (s *CertSet) Trusted() *acme.LoadedPair {
	if p := s.trusted.Load(); s.servable(p) {
		return p
	}
	return nil
}

// Temporary returns the held temporary platform-CA pair, or nil (also nil for
// an own set whose pair does not name exactly its registered names: a new one
// is minted cheaply, where a Let's Encrypt pair naming a dropped host is kept
// until its re-order lands).
func (s *CertSet) Temporary() *acme.LoadedPair {
	p := s.temporary.Load()
	if p == nil || (!s.IsWildcard() && !sameNames(p.Names, s.Names())) {
		return nil
	}
	return p
}

// Current returns the pair served for the set: trusted wins over temporary.
func (s *CertSet) Current() *acme.LoadedPair {
	if t := s.Trusted(); t != nil {
		return t
	}
	return s.Temporary()
}

func (s *CertSet) clear() {
	s.trusted.Store(nil)
	s.temporary.Store(nil)
}

// sameNames reports whether a and b hold the same names, in any order and case.
func sameNames(a, b []string) bool {
	okA, _ := acme.CoversDesired(a, b)
	okB, _ := acme.CoversDesired(b, a)
	return okA && okB
}

// Set returns the set by name: the wildcard for "wildcard", else the own set
// of that application, or nil when none is registered.
func (p *PublicCertificates) Set(name string) *CertSet {
	if name == WildcardSet {
		return p.wildcard
	}
	return p.OwnSet(name)
}

// Wildcard returns the shared wildcard set.
func (p *PublicCertificates) Wildcard() *CertSet { return p.wildcard }

// OwnSet returns application's own set, or nil when it has none.
func (p *PublicCertificates) OwnSet(application string) *CertSet {
	p.ownMu.RLock()
	defer p.ownMu.RUnlock()
	return p.own[application]
}

// OwnSets returns every registered own set, ordered by application.
func (p *PublicCertificates) OwnSets() []*CertSet {
	p.ownMu.RLock()
	out := make([]*CertSet, 0, len(p.own))
	for _, s := range p.own {
		out = append(out, s)
	}
	p.ownMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func (p *PublicCertificates) ownDir(application string) string {
	return filepath.Join(p.publicDir, "own", application)
}

func validOwnSetName(application string) error {
	if application == WildcardSet || !acme.IsValidSlug(application) {
		return fmt.Errorf("%q cannot name an own certificate set", application)
	}
	return nil
}

// WildcardTakenError refuses a wildcard that another application's own set
// names (qits-5004): a certificate for it would let a second service answer for
// every host of the first one.
type WildcardTakenError struct {
	Name        string
	Application string
}

func (e *WildcardTakenError) Error() string {
	return fmt.Sprintf("%s is in the own certificate set of %s", e.Name, e.Application)
}

func isWildcardName(name string) bool { return strings.HasPrefix(name, "*.") }

// wildcardTaken returns a *WildcardTakenError when another application's
// registered set names one of names' wildcards. q is nil without a database.
// The caller holds ownMu.
func (p *PublicCertificates) wildcardTaken(ctx context.Context, q *store.Queries, application string, names []string) error {
	if !slices.ContainsFunc(names, isWildcardName) {
		return nil
	}
	held := map[string][]string{}
	for app, set := range p.own {
		held[app] = set.Names()
	}
	if q != nil {
		// The rows decide too: a set that failed to load at startup keeps its names.
		rows, err := q.ListOwnSets(ctx)
		if err != nil {
			return fmt.Errorf("list own sets: %w", err)
		}
		for _, row := range rows {
			held[row.Application] = append(held[row.Application], splitNames(row.Names)...)
		}
	}
	delete(held, application)
	for _, n := range names {
		if !isWildcardName(n) {
			continue
		}
		for app, theirs := range held {
			if slices.Contains(theirs, n) {
				return &WildcardTakenError{Name: n, Application: app}
			}
		}
	}
	return nil
}

// RegisterOwnSet upserts application's own set with names (already validated
// and normalised, see acme.ValidateOwnNames). It reports whether the set is new
// or its names changed; a changed set no longer serves a pair that does not
// cover the new names. A wildcard belongs to one application: naming another
// set's is refused with *WildcardTakenError, and nothing changes.
func (p *PublicCertificates) RegisterOwnSet(ctx context.Context, application string, names []string) (*CertSet, bool, error) {
	if err := validOwnSetName(application); err != nil {
		return nil, false, err
	}
	if len(names) == 0 {
		return nil, false, errors.New("an own certificate set needs at least one name")
	}
	p.ownMu.Lock()
	defer p.ownMu.Unlock()

	var q *store.Queries
	if p.pool != nil {
		q = store.New(p.pool)
	}
	if err := p.wildcardTaken(ctx, q, application, names); err != nil {
		return nil, false, err
	}

	changed := true
	if q != nil {
		row, err := q.GetOwnSet(ctx, application)
		switch {
		case err == nil:
			changed = !sameNames(splitNames(row.Names), names)
		case errors.Is(err, pgx.ErrNoRows):
		default:
			return nil, false, fmt.Errorf("read own set %s: %w", application, err)
		}
		if changed {
			if err := q.UpsertOwnSet(ctx, store.UpsertOwnSetParams{
				Application:  application,
				Names:        strings.Join(names, "\n"),
				RegisteredAt: pgtype.Timestamptz{Time: p.now().UTC(), Valid: true},
			}); err != nil {
				return nil, false, fmt.Errorf("upsert own set %s: %w", application, err)
			}
		}
	}

	set := p.own[application]
	if set == nil {
		set = newCertSet(application, p.ownDir(application), p.mode)
		set.setNames(names)
		p.own[application] = set
		if err := p.ReloadSet(ctx, set, SourceImported); err != nil {
			p.log.Warn("own certificate set: loading its stores failed", "set", application, "err", err)
		}
	} else {
		if !changed && !sameNames(set.Names(), names) {
			changed = true
		}
		set.setNames(names)
	}
	if changed {
		p.log.Info("own certificate set registered", "set", application, "names", strings.Join(names, ","))
	}
	return set, changed, nil
}

// DeleteOwnSet drops application's own set: its row, its stores on disk and
// the holder rows of application:<application> for the set's serials. Renewal
// stops with it. Deleting a set that does not exist is not an error.
func (p *PublicCertificates) DeleteOwnSet(ctx context.Context, application string) (bool, error) {
	if err := validOwnSetName(application); err != nil {
		return false, err
	}
	p.ownMu.Lock()
	defer p.ownMu.Unlock()

	existed := false
	if p.pool != nil {
		tx, err := p.pool.Begin(ctx)
		if err != nil {
			return false, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		q := store.New(tx)
		n, err := q.DeleteOwnSet(ctx, application)
		if err != nil {
			return false, fmt.Errorf("delete own set %s: %w", application, err)
		}
		existed = n > 0
		if err := q.DeleteHolderRowsOfSet(ctx, store.DeleteHolderRowsOfSetParams{
			SetName: application,
			Holder:  "application:" + application,
		}); err != nil {
			return false, fmt.Errorf("delete holders of own set %s: %w", application, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
	}
	if set := p.own[application]; set != nil {
		existed = true
		set.dropped.Store(true)
		set.clear()
		delete(p.own, application)
	}
	if err := os.RemoveAll(p.ownDir(application)); err != nil {
		return existed, fmt.Errorf("remove own set %s from disk: %w", application, err)
	}
	if existed {
		p.log.Info("own certificate set dropped", "set", application)
	}
	return existed, nil
}

// LoadOwnSets loads every registered own set from the database and its stores
// from disk (startup).
func (p *PublicCertificates) LoadOwnSets(ctx context.Context) error {
	if p.pool == nil {
		return nil
	}
	rows, err := store.New(p.pool).ListOwnSets(ctx)
	if err != nil {
		return fmt.Errorf("list own sets: %w", err)
	}
	p.ownMu.Lock()
	defer p.ownMu.Unlock()
	for _, row := range rows {
		if err := validOwnSetName(row.Application); err != nil {
			p.log.Error("own certificate set: unfit name in the database; ignored", "set", row.Application)
			continue
		}
		set := p.own[row.Application]
		if set == nil {
			set = newCertSet(row.Application, p.ownDir(row.Application), p.mode)
			p.own[row.Application] = set
		}
		set.setNames(splitNames(row.Names))
		if err := p.ReloadSet(ctx, set, SourceImported); err != nil {
			p.log.Error("own certificate set: loading its stores failed", "set", row.Application, "err", err)
		}
	}
	return nil
}

// ReloadSet loads set's trusted and temporary stores from disk, recording and
// announcing a new serial. The wildcard reloads as Reload does.
func (p *PublicCertificates) ReloadSet(ctx context.Context, set *CertSet, source string) error {
	if set == nil {
		return nil
	}
	if set.IsWildcard() {
		return p.Reload(ctx, source)
	}
	hadTemp := set.Temporary()
	hadTrusted := set.Trusted()

	pair, err := set.trustedStore.Load()
	if err != nil {
		return fmt.Errorf("reload trusted certificate of own set %s: %w", set.name, err)
	}
	if pair != nil && pair.Temporary {
		p.log.Error("refusing temporary platform-CA certificate found in trusted store", "set", set.name, "serial", pair.Serial)
		pair = nil
	}
	set.trusted.Store(pair)
	if pair != nil && p.announcer != nil {
		if err := p.announcer.RecordAndAnnounce(ctx, set.name, pair, source); err != nil {
			p.log.Error("failed to record/announce public certificate", "set", set.name, "serial", pair.Serial, "err", err)
		}
	}
	if now := set.Trusted(); now != nil && hadTrusted == nil && hadTemp != nil {
		p.log.Info(fmt.Sprintf(
			"own set %s: the temporary certificate %s (platform CA) is replaced by the Let's Encrypt certificate %s",
			set.name, hadTemp.Serial, now.Serial))
		if p.expiring != nil {
			if err := p.expiring.PassSet(ctx, set.name, now); err != nil {
				p.log.Error("failed to notify holders on temporary->trusted swap", "set", set.name, "err", err)
			}
		}
	}

	tempPair, err := set.temporaryStore.Load()
	if err != nil {
		p.log.Warn("failed to load temporary certificate from disk", "set", set.name, "err", err)
		return nil
	}
	set.temporary.Store(tempPair)
	return nil
}

// reloadSetTemporary reloads an own set's temporary store and records and
// announces its serial.
func (p *PublicCertificates) reloadSetTemporary(ctx context.Context, set *CertSet, source string) (*acme.LoadedPair, error) {
	if set.IsWildcard() {
		return p.ReloadTemporary(ctx, source)
	}
	tempPair, err := set.temporaryStore.Load()
	if err != nil {
		return nil, fmt.Errorf("reload temporary certificate of own set %s: %w", set.name, err)
	}
	set.temporary.Store(tempPair)
	if tempPair != nil && p.announcer != nil {
		if err := p.announcer.RecordAndAnnounce(ctx, set.name, tempPair, source); err != nil {
			p.log.Error("failed to record/announce temporary certificate", "set", set.name, "serial", tempPair.Serial, "err", err)
		}
	}
	return tempPair, nil
}

// ListHoldersOfSet returns the holder rows of the set's serials.
func (p *PublicCertificates) ListHoldersOfSet(ctx context.Context, set string) ([]HolderRecord, error) {
	if p.pool == nil {
		return []HolderRecord{}, nil
	}
	rows, err := store.New(p.pool).ListHoldersOfSet(ctx, set)
	if err != nil {
		return nil, err
	}
	out := make([]HolderRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, HolderRecord{Holder: r.Holder, Serial: r.Serial, SeenAt: r.SeenAt.Time.UTC()})
	}
	return out, nil
}

// PassTemporaryHolders runs the temporary-only pass of ExpiringHolders over the
// wildcard and every own set whose current pair is not temporary, so a holder
// that took a temporary pair is told when the real one has arrived.
func (p *PublicCertificates) PassTemporaryHolders(ctx context.Context) error {
	if p.expiring == nil {
		return nil
	}
	var errs []error
	if err := p.expiring.PassSetTemporaryOnly(ctx, WildcardSet, p.wildcard.Current()); err != nil {
		errs = append(errs, err)
	}
	for _, set := range p.OwnSets() {
		if err := p.expiring.PassSetTemporaryOnly(ctx, set.name, set.Current()); err != nil {
			errs = append(errs, fmt.Errorf("own set %s: %w", set.name, err))
		}
	}
	return errors.Join(errs...)
}

// PassExpiring runs ExpiringHolders over the wildcard and every own set.
func (p *PublicCertificates) PassExpiring(ctx context.Context) error {
	if p.expiring == nil {
		return nil
	}
	var errs []error
	if err := p.expiring.PassSet(ctx, WildcardSet, p.wildcard.Current()); err != nil {
		errs = append(errs, err)
	}
	for _, set := range p.OwnSets() {
		if err := p.expiring.PassSet(ctx, set.name, set.Current()); err != nil {
			errs = append(errs, fmt.Errorf("own set %s: %w", set.name, err))
		}
	}
	return errors.Join(errs...)
}
