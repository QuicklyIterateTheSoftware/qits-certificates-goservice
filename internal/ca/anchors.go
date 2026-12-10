package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
	"qits.wohlben.eu/qits-integrations-golib/ids"
)

const backdate = 5 * time.Minute

// AnchorPolicy holds the CA's anchor timing and identity parameters.
type AnchorPolicy struct {
	Environment  string
	Validity     time.Duration
	Overlap      time.Duration
	RenewBefore  time.Duration
	LeafValidity time.Duration
}

// DefaultAnchorPolicy returns the platform defaults matching application.properties.
func DefaultAnchorPolicy(env string) AnchorPolicy {
	if env == "" {
		env = "dev"
	}
	return AnchorPolicy{
		Environment:  env,
		Validity:     1826 * 24 * time.Hour,
		Overlap:      30 * 24 * time.Hour,
		RenewBefore:  365 * 24 * time.Hour,
		LeafValidity: 7 * 24 * time.Hour,
	}
}

func (p AnchorPolicy) retiringFor() time.Duration {
	return p.LeafValidity + 24*time.Hour
}

// PendingAnchorExistsError is returned by Rotate when a PENDING anchor already exists.
type PendingAnchorExistsError struct {
	AnchorID string
}

func (e *PendingAnchorExistsError) Error() string {
	return "an anchor is already PENDING"
}

// Bundle is the published trust bundle (ACTIVE first, then PENDING, then RETIRING).
type Bundle struct {
	Version string
	PEM     string
	Anchors []Anchor
}

// Readiness describes whether the CA is ready to serve and sign.
type Readiness struct {
	Up        bool
	Reason    string
	Active    *Anchor
	Published int
}

// Signer holds the ACTIVE anchor and its freshly loaded private key for one signing call.
type Signer struct {
	Anchor Anchor
	Key    *ecdsa.PrivateKey
}

type anchorSnapshot struct {
	loaded  bool
	anchors []Anchor
	bundle  Bundle
}

// Anchors manages the CA anchor lifecycle, read-before-tick invariant, and lock-free snapshots.
type Anchors struct {
	store  *AnchorStore
	policy AnchorPolicy
	now    func() time.Time
	rng    io.Reader
	log    *slog.Logger

	mu   sync.Mutex
	snap atomic.Pointer[anchorSnapshot]
}

// NewAnchors constructs an Anchors manager. Call Start() or Load() before use.
func NewAnchors(store *AnchorStore, policy AnchorPolicy, now func() time.Time, log *slog.Logger) *Anchors {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	a := &Anchors{
		store:  store,
		policy: policy,
		now:    now,
		rng:    rand.Reader,
		log:    log,
	}
	a.snap.Store(&anchorSnapshot{})
	return a
}

// Directory returns <caDir>/anchors.
func (a *Anchors) Directory() string { return a.store.Directory() }

// SetClock replaces the clock (tests only).
func (a *Anchors) SetClock(fn func() time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.now = fn
}

// SetEntropy replaces the random reader (tests only).
func (a *Anchors) SetEntropy(r io.Reader) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r == nil {
		a.rng = rand.Reader
	} else {
		a.rng = r
	}
}

// Load reads the anchor volume and publishes the snapshot without advancing state.
func (a *Anchors) Load() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	held, err := a.store.Load()
	if err != nil {
		return err
	}
	a.publish(held)
	return nil
}

// Start runs the startup tick.
func (a *Anchors) Start() error {
	return a.Tick()
}

// Tick reloads from disk first (read-before-tick invariant) and advances the
// anchor state machine according to the current clock.
func (a *Anchors) Tick() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	held, err := a.store.Load()
	if err != nil {
		return err
	}
	defer func() {
		// Any writes that succeeded before a later write failed remain published.
		a.publish(held)
	}()

	now := a.now().UTC()
	held, err = a.advance(now, held)
	return err
}

func (a *Anchors) advance(now time.Time, held []Anchor) ([]Anchor, error) {
	// 1. Demote duplicate ACTIVE anchors: keep oldest (createdAt asc, id asc).
	var activeIdx []int
	for i := range held {
		if held[i].State.Status == StatusActive {
			activeIdx = append(activeIdx, i)
		}
	}
	if len(activeIdx) >= 2 {
		sort.Slice(activeIdx, func(i, j int) bool {
			ai, aj := held[activeIdx[i]].State, held[activeIdx[j]].State
			if !ai.CreatedAt.Equal(aj.CreatedAt) {
				return ai.CreatedAt.Before(aj.CreatedAt)
			}
			return ai.ID < aj.ID
		})
		keptID := held[activeIdx[0]].State.ID
		retiresAt := now.Add(a.policy.retiringFor())
		for _, idx := range activeIdx[1:] {
			st := held[idx].State
			st.Status = StatusRetiring
			st.RetiresAt = &retiresAt
			if err := a.store.SaveState(st); err != nil {
				return held, err
			}
			held[idx].State = st
			a.log.Error("demoted duplicate ACTIVE anchor to RETIRING",
				"demoted", st.ID, "kept", keptID, "retiresAt", retiresAt)
		}
	}

	// Locate current ACTIVE and PENDING indices.
	findStatus := func(st Status) int {
		best := -1
		for i := range held {
			if held[i].State.Status != st {
				continue
			}
			if best == -1 ||
				held[i].State.CreatedAt.Before(held[best].State.CreatedAt) ||
				(held[i].State.CreatedAt.Equal(held[best].State.CreatedAt) && held[i].State.ID < held[best].State.ID) {
				best = i
			}
		}
		return best
	}

	activePos := findStatus(StatusActive)
	pendingPos := findStatus(StatusPending)

	// 2. Recover missing ACTIVE / First Boot.
	if activePos == -1 {
		if pendingPos != -1 {
			st := held[pendingPos].State
			st.Status = StatusActive
			st.ActivatesAt = now
			if err := a.store.SaveState(st); err != nil {
				return held, err
			}
			held[pendingPos].State = st
			activePos = pendingPos
			pendingPos = -1
			a.log.Info("promoted PENDING anchor to ACTIVE on recovery", "anchorId", st.ID)
		} else {
			entries, err := a.store.Entries()
			if err != nil {
				return held, err
			}
			if len(entries) > 0 {
				return held, &StoreError{
					Msg: fmt.Sprintf("no ACTIVE or PENDING anchor is readable, but %s holds %s; no new anchor is made",
						a.store.Directory(), strings.Join(entries, ", ")),
				}
			}
			created, err := a.mintAndCreate(now, StatusActive, now)
			if err != nil {
				return held, err
			}
			held = append(held, created)
			activePos = len(held) - 1
			a.log.Info("created first ACTIVE anchor", "anchorId", created.State.ID, "subject", created.Subject)
		}
	}

	// 3. Activation: if PENDING is due, demote ACTIVE first, then promote PENDING.
	if pendingPos != -1 && !held[pendingPos].State.ActivatesAt.After(now) {
		retiresAt := now.Add(a.policy.retiringFor())
		oldSt := held[activePos].State
		oldSt.Status = StatusRetiring
		oldSt.RetiresAt = &retiresAt
		if err := a.store.SaveState(oldSt); err != nil {
			return held, err
		}
		held[activePos].State = oldSt

		newSt := held[pendingPos].State
		newSt.Status = StatusActive
		newSt.ActivatesAt = now
		if err := a.store.SaveState(newSt); err != nil {
			return held, err
		}
		held[pendingPos].State = newSt
		a.log.Info("activated PENDING anchor",
			"active", newSt.ID, "retiring", oldSt.ID, "retiresAt", retiresAt)
		activePos = pendingPos
		pendingPos = -1
	}

	// 4. Retirement & stray retired key cleanup.
	for i := range held {
		st := held[i].State
		if st.Status == StatusRetiring && st.RetiresAt != nil && !st.RetiresAt.After(now) {
			st.Status = StatusRetired
			if err := a.store.SaveState(st); err != nil {
				return held, err
			}
			held[i].State = st
			if err := a.store.DeleteKey(st.ID); err != nil {
				return held, err
			}
			a.log.Info("retired anchor and deleted key.pem", "anchorId", st.ID)
		} else if st.Status == StatusRetired && a.store.HasKey(st.ID) {
			if err := a.store.DeleteKey(st.ID); err != nil {
				return held, err
			}
			a.log.Info("deleted stray key.pem of RETIRED anchor", "anchorId", st.ID)
		}
	}

	// 5. Automatic renewal when ACTIVE is within renewBefore of expiry.
	if pendingPos == -1 && activePos != -1 {
		remaining := held[activePos].State.NotAfter.Sub(now)
		if remaining < a.policy.RenewBefore {
			activatesAt := now.Add(a.policy.Overlap)
			created, err := a.mintAndCreate(now, StatusPending, activatesAt)
			if err != nil {
				return held, err
			}
			held = append(held, created)
			a.log.Info("created automatic renewal PENDING anchor",
				"anchorId", created.State.ID, "activatesAt", activatesAt)
		}
	}

	return held, nil
}

// Rotate starts a manual rotation by minting a new PENDING anchor activating
// after policy.Overlap. Returns PendingAnchorExistsError if a PENDING anchor exists.
func (a *Anchors) Rotate() (Anchor, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	cur := a.snap.Load()
	if !cur.loaded {
		return Anchor{}, &StoreError{Msg: "the anchors are not loaded yet"}
	}
	for _, h := range cur.anchors {
		if h.State.Status == StatusPending {
			return Anchor{}, &PendingAnchorExistsError{AnchorID: h.State.ID}
		}
	}
	now := a.now().UTC()
	activatesAt := now.Add(a.policy.Overlap)
	created, err := a.mintAndCreate(now, StatusPending, activatesAt)
	if err != nil {
		return Anchor{}, err
	}
	next := make([]Anchor, len(cur.anchors)+1)
	copy(next, cur.anchors)
	next[len(cur.anchors)] = created
	a.publish(next)
	a.log.Info("manual rotation created PENDING anchor",
		"anchorId", created.State.ID, "activatesAt", activatesAt)
	return created, nil
}

func (a *Anchors) mintAndCreate(now time.Time, status Status, activatesAt time.Time) (Anchor, error) {
	id := ids.New().String()
	key, err := ecdsa.GenerateKey(elliptic.P384(), a.rng)
	if err != nil {
		return Anchor{}, &StoreError{Msg: "cannot generate anchor EC P-384 key", Err: err}
	}
	serial, err := serials.Random(a.rng)
	if err != nil {
		return Anchor{}, &StoreError{Msg: "cannot generate anchor serial", Err: err}
	}
	ski, err := SubjectKeyID(&key.PublicKey)
	if err != nil {
		return Anchor{}, &StoreError{Msg: "cannot compute anchor SKI", Err: err}
	}
	notBefore := now.Add(-backdate).Truncate(time.Second)
	notAfter := now.Add(a.policy.Validity).Truncate(time.Second)
	cn := fmt.Sprintf("qits platform CA %s %s", a.policy.Environment, now.UTC().Format("2006-01"))

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"qits"},
			CommonName:   cn,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}
	der, err := x509.CreateCertificate(a.rng, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return Anchor{}, &StoreError{Msg: "cannot sign anchor certificate", Err: err}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Anchor{}, &StoreError{Msg: "cannot parse minted anchor certificate", Err: err}
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return Anchor{}, &StoreError{Msg: "minted anchor certificate self-check failed", Err: err}
	}
	keyPEM, err := EncodePKCS8Key(key)
	if err != nil {
		return Anchor{}, &StoreError{Msg: "cannot encode anchor private key", Err: err}
	}
	certPEM := string(EncodeCert(der))
	st := State{
		ID:          id,
		Status:      status,
		CreatedAt:   now,
		ActivatesAt: activatesAt,
		RetiresAt:   nil,
		NotAfter:    cert.NotAfter.UTC(),
		SHA256:      CertSHA256(cert),
	}
	anchor := Anchor{
		State:     st,
		Cert:      cert,
		CertPEM:   certPEM,
		Subject:   FormatSubjectRFC1779(cert),
		Serial:    serials.Format(cert.SerialNumber),
		NotBefore: cert.NotBefore.UTC(),
	}
	if err := a.store.Create(anchor, keyPEM); err != nil {
		return Anchor{}, err
	}
	return anchor, nil
}

func (a *Anchors) publish(held []Anchor) {
	cp := make([]Anchor, len(held))
	copy(cp, held)
	a.snap.Store(&anchorSnapshot{
		loaded:  true,
		anchors: cp,
		bundle:  buildBundle(cp),
	})
}

func statusOrder(st Status) int {
	switch st {
	case StatusActive:
		return 0
	case StatusPending:
		return 1
	case StatusRetiring:
		return 2
	default:
		return 3
	}
}

func buildBundle(held []Anchor) Bundle {
	var pub []Anchor
	for _, h := range held {
		if h.State.Status == StatusRetired {
			continue
		}
		pub = append(pub, h)
	}
	sort.Slice(pub, func(i, j int) bool {
		oi, oj := statusOrder(pub[i].State.Status), statusOrder(pub[j].State.Status)
		if oi != oj {
			return oi < oj
		}
		if !pub[i].State.CreatedAt.Equal(pub[j].State.CreatedAt) {
			return pub[i].State.CreatedAt.Before(pub[j].State.CreatedAt)
		}
		return pub[i].State.ID < pub[j].State.ID
	})
	var sb strings.Builder
	for _, h := range pub {
		sb.WriteString(h.CertPEM)
	}
	pemText := sb.String()
	sum := sha256.Sum256([]byte(pemText))
	return Bundle{
		Version: hex.EncodeToString(sum[:]),
		PEM:     pemText,
		Anchors: pub,
	}
}

// All returns all loaded anchors (including RETIRED).
func (a *Anchors) All() []Anchor {
	s := a.snap.Load()
	out := make([]Anchor, len(s.anchors))
	copy(out, s.anchors)
	return out
}

// Bundle returns the published bundle (ACTIVE, PENDING, RETIRING).
func (a *Anchors) Bundle() Bundle {
	return a.snap.Load().bundle
}

// Active returns the single ACTIVE anchor, if present.
func (a *Anchors) Active() (Anchor, bool) {
	s := a.snap.Load()
	if !s.loaded {
		return Anchor{}, false
	}
	for _, h := range s.anchors {
		if h.State.Status == StatusActive {
			return h, true
		}
	}
	return Anchor{}, false
}

// Signer reads the ACTIVE anchor's key.pem from disk and verifies it.
// Returns (nil, nil) if no ACTIVE anchor is loaded; returns an error if key.pem cannot be read.
func (a *Anchors) Signer() (*Signer, error) {
	s := a.snap.Load()
	if !s.loaded {
		return nil, nil
	}
	var active *Anchor
	for i := range s.anchors {
		if s.anchors[i].State.Status == StatusActive {
			active = &s.anchors[i]
			break
		}
	}
	if active == nil {
		return nil, nil
	}
	key, err := a.store.LoadKey(*active)
	if err != nil {
		return nil, err
	}
	return &Signer{Anchor: *active, Key: key}, nil
}

// Readiness checks that anchors are loaded, exactly one ACTIVE anchor exists,
// and its key.pem still reads back and verifies from disk.
func (a *Anchors) Readiness() Readiness {
	s := a.snap.Load()
	if !s.loaded {
		return Readiness{Up: false, Reason: "the anchors are not loaded yet"}
	}
	var actives []Anchor
	for _, h := range s.anchors {
		if h.State.Status == StatusActive {
			actives = append(actives, h)
		}
	}
	if len(actives) == 0 {
		return Readiness{Up: false, Reason: "no anchor is ACTIVE"}
	}
	if len(actives) > 1 {
		return Readiness{Up: false, Reason: fmt.Sprintf("%d anchors are ACTIVE", len(actives))}
	}
	active := actives[0]
	if _, err := a.store.LoadKey(active); err != nil {
		return Readiness{Up: false, Reason: "the ACTIVE anchor's key cannot be read"}
	}
	return Readiness{
		Up:        true,
		Active:    &active,
		Published: len(s.bundle.Anchors),
	}
}

// IsStoreError reports whether err is a *StoreError.
func IsStoreError(err error) bool {
	var se *StoreError
	return errors.As(err, &se)
}
