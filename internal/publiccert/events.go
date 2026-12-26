package publiccert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/store"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

const (
	EventCertificateIssued   = "CertificateIssued"
	EventCertificateExpiring = "CertificateExpiring"

	SourceOrdered  = "ORDERED"
	SourceImported = "IMPORTED"

	expiringLeadWindow = 7 * 24 * time.Hour
)

// eventKeep is how long qits-events keeps each event published here. The publisher decides: the
// events consumers rebuild their state from are for good, and every other one is kept at least
// 8 days, as waits read 7 days back (qits-5391).
var eventKeep = map[string]eventstream.Keep{
	EventCertificateIssued:   eventstream.KeepDays(30),
	EventCertificateExpiring: eventstream.KeepDays(30),
}

// publish sets ev's Keep and hands it to bus. An event without one is not published.
func publish(ctx context.Context, bus EventPublisher, ev eventstream.Event) error {
	keep, ok := eventKeep[ev.Name]
	if !ok {
		return fmt.Errorf("no Keep declared for event %s", ev.Name)
	}
	ev.Keep = keep
	_, err := bus.Publish(ctx, ev)
	return err
}

// EventPublisher is the eventstream publish seam.
type EventPublisher interface {
	Publish(ctx context.Context, ev eventstream.Event) (string, error)
}

// CertificateIssuedPayload matches docs/events/CertificateIssued.json.
type CertificateIssuedPayload struct {
	Kind           string   `json:"kind"`
	Set            string   `json:"set"`
	Serial         string   `json:"serial"`
	PreviousSerial *string  `json:"previousSerial"`
	Names          []string `json:"names"`
	AddedNames     []string `json:"addedNames"`
	RemovedNames   []string `json:"removedNames"`
	NotBefore      string   `json:"notBefore"`
	NotAfter       string   `json:"notAfter"`
	Staging        bool     `json:"staging"`
	Source         string   `json:"source"`
	Temporary      bool     `json:"temporary"`
}

// CertificateExpiringPayload matches docs/events/CertificateExpiring.json.
type CertificateExpiringPayload struct {
	Kind          string `json:"kind"`
	Set           string `json:"set"`
	Holder        string `json:"holder"`
	Serial        string `json:"serial"`
	NotAfter      string `json:"notAfter"`
	CurrentSerial string `json:"currentSerial"`
}

// IssuedAnnouncer records public certificate serials and publishes CertificateIssued.
type IssuedAnnouncer struct {
	pool *db.Pool
	bus  EventPublisher
	now  func() time.Time
	log  *slog.Logger
}

// NewIssuedAnnouncer creates an IssuedAnnouncer. bus may be nil in tests without eventstream.
func NewIssuedAnnouncer(pool *db.Pool, bus EventPublisher, now func() time.Time, log *slog.Logger) *IssuedAnnouncer {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	return &IssuedAnnouncer{pool: pool, bus: bus, now: now, log: log}
}

// RecordAndAnnounce inserts serial for set ("wildcard" or an own set's
// application) if new and publishes CertificateIssued once.
func (a *IssuedAnnouncer) RecordAndAnnounce(ctx context.Context, set string, pair *acme.LoadedPair, source string) error {
	if a.pool == nil || pair == nil {
		return nil
	}
	q := store.New(a.pool)
	n, err := q.RecordPublicSerial(ctx, store.RecordPublicSerialParams{
		Serial:     pair.Serial,
		Names:      strings.Join(pair.Names, "\n"),
		NotBefore:  pgtype.Timestamptz{Time: pair.NotBefore.UTC(), Valid: true},
		NotAfter:   pgtype.Timestamptz{Time: pair.NotAfter.UTC(), Valid: true},
		Issuer:     pair.Issuer,
		Staging:    pair.Staging,
		Source:     source,
		RecordedAt: pgtype.Timestamptz{Time: a.now().UTC(), Valid: true},
		SetName:    set,
	})
	if err != nil {
		return fmt.Errorf("record public serial %s: %w", pair.Serial, err)
	}
	if n == 0 {
		// Already recorded; check if still unannounced.
		row, err := q.FindPublicSerial(ctx, pair.Serial)
		if err != nil || row.Announced {
			return err
		}
		return a.announceRow(ctx, row)
	}
	row, err := q.FindPublicSerial(ctx, pair.Serial)
	if err != nil {
		return err
	}
	return a.announceRow(ctx, row)
}

// ReplayUnannounced announces any serials recorded previously that were not yet announced.
func (a *IssuedAnnouncer) ReplayUnannounced(ctx context.Context) error {
	if a.pool == nil || a.bus == nil {
		return nil
	}
	q := store.New(a.pool)
	rows, err := q.ListUnannouncedPublicSerials(ctx)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := a.announceRow(ctx, row); err != nil {
			a.log.Error("failed to replay CertificateIssued", "serial", row.Serial, "err", err)
		}
	}
	return nil
}

func (a *IssuedAnnouncer) announceRow(ctx context.Context, row store.CertificatesPublicSerial) error {
	if a.bus == nil {
		return nil
	}
	q := store.New(a.pool)
	names := splitNames(row.Names)

	var prevSerial *string
	var prevNames []string
	// The previous serial, and the names added and removed, are those of the same set.
	prev, err := q.PreviousTrustedPublicSerial(ctx, store.PreviousTrustedPublicSerialParams{
		Serial:  row.Serial,
		SetName: row.SetName,
	})
	if err == nil {
		s := prev.Serial
		prevSerial = &s
		prevNames = splitNames(prev.Names)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("lookup previous serial for %s: %w", row.Serial, err)
	}

	added, removed := diffNames(prevNames, names)
	payload := CertificateIssuedPayload{
		Kind:           "public",
		Set:            row.SetName,
		Serial:         row.Serial,
		PreviousSerial: prevSerial,
		Names:          names,
		AddedNames:     added,
		RemovedNames:   removed,
		NotBefore:      row.NotBefore.Time.UTC().Format(time.RFC3339),
		NotAfter:       row.NotAfter.Time.UTC().Format(time.RFC3339),
		Staging:        row.Staging,
		Source:         row.Source,
		Temporary:      acme.IsTemporaryIssuer(row.Issuer),
	}
	desc := fmt.Sprintf("Public certificate %s issued (%s)", row.Serial, row.Source)
	if row.SetName != WildcardSet {
		desc = fmt.Sprintf("Own certificate %s of %s issued (%s)", row.Serial, row.SetName, row.Source)
	}
	if err := publish(ctx, a.bus, eventstream.Event{
		Name:        EventCertificateIssued,
		Payload:     payload,
		Description: desc,
	}); err != nil {
		return fmt.Errorf("publish CertificateIssued for %s: %w", row.Serial, err)
	}
	if err := q.MarkPublicSerialAnnounced(ctx, row.Serial); err != nil {
		return fmt.Errorf("mark serial %s announced: %w", row.Serial, err)
	}
	return nil
}

// ExpiringHolders emits CertificateExpiring for holders still on an older or temporary serial.
type ExpiringHolders struct {
	pool *db.Pool
	bus  EventPublisher
	now  func() time.Time
	log  *slog.Logger
}

// NewExpiringHolders constructs an ExpiringHolders scanner.
func NewExpiringHolders(pool *db.Pool, bus EventPublisher, now func() time.Time, log *slog.Logger) *ExpiringHolders {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if log == nil {
		log = slog.Default()
	}
	return &ExpiringHolders{pool: pool, bus: bus, now: now, log: log}
}

// Pass checks every holder of the wildcard against current and publishes
// CertificateExpiring as due.
func (e *ExpiringHolders) Pass(ctx context.Context, current *acme.LoadedPair) error {
	return e.PassSet(ctx, WildcardSet, current)
}

// PassSet checks every holder of set's serials against current, the set's
// served pair, and publishes CertificateExpiring as due.
func (e *ExpiringHolders) PassSet(ctx context.Context, set string, current *acme.LoadedPair) error {
	return e.passSet(ctx, set, current, false)
}

// PassSetTemporaryOnly is PassSet restricted to holders whose held serial is a
// temporary platform-CA serial, and only while current is not temporary. It is
// cheap enough to run hourly: a holder that took a temporary pair while the real
// certificate was being issued learns of the replacement without waiting for the
// daily expiring pass. It logs none of PassSet's service-level warnings.
func (e *ExpiringHolders) PassSetTemporaryOnly(ctx context.Context, set string, current *acme.LoadedPair) error {
	if current == nil || current.Temporary {
		return nil
	}
	return e.passSet(ctx, set, current, true)
}

func (e *ExpiringHolders) passSet(ctx context.Context, set string, current *acme.LoadedPair, temporaryOnly bool) error {
	if current == nil || e.pool == nil {
		return nil
	}
	now := e.now().UTC()
	if temporaryOnly {
		// the service-level warnings belong to the daily pass
	} else if current.Temporary {
		e.log.Warn("The public certificate served is the TEMPORARY platform-CA certificate",
			"set", set, "serial", current.Serial, "notAfter", current.NotAfter)
	} else if !now.Before(current.NotAfter.Add(-expiringLeadWindow)) {
		e.log.Error("The public certificate expires soon and no newer serial exists. Check this service's orders.",
			"set", set, "serial", current.Serial, "notAfter", current.NotAfter)
	}

	q := store.New(e.pool)
	holders, err := q.ListHoldersOfSet(ctx, set)
	if err != nil {
		return err
	}
	for _, h := range holders {
		if h.Serial == current.Serial {
			continue
		}
		held, err := q.FindPublicSerial(ctx, h.Serial)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			return err
		}
		if temporaryOnly && !acme.IsTemporaryIssuer(held.Issuer) {
			continue
		}
		notAfter := held.NotAfter.Time.UTC()
		from := notAfter.Add(-expiringLeadWindow)
		if acme.IsTemporaryIssuer(held.Issuer) {
			from = now
		}
		if now.Before(from) || !now.Before(notAfter) {
			continue
		}
		payload := CertificateExpiringPayload{
			Kind:          "public",
			Set:           set,
			Holder:        h.Holder,
			Serial:        h.Serial,
			NotAfter:      notAfter.Format(time.RFC3339),
			CurrentSerial: current.Serial,
		}
		e.log.Warn("holder still holds superseded public certificate",
			"set", set, "holder", h.Holder, "serial", h.Serial, "notAfter", notAfter, "currentSerial", current.Serial)
		if e.bus == nil {
			continue
		}
		desc := fmt.Sprintf("Holder %s still holds public certificate %s (expires %s; current %s)",
			h.Holder, h.Serial, payload.NotAfter, current.Serial)
		if err := publish(ctx, e.bus, eventstream.Event{
			Name:        EventCertificateExpiring,
			Payload:     payload,
			Description: desc,
		}); err != nil {
			e.log.Error("failed to publish CertificateExpiring", "holder", h.Holder, "serial", h.Serial, "err", err)
		}
	}
	return nil
}

func splitNames(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, "\n")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func diffNames(prev, next []string) (added, removed []string) {
	prevSet := make(map[string]bool, len(prev))
	for _, n := range prev {
		prevSet[n] = true
	}
	nextSet := make(map[string]bool, len(next))
	for _, n := range next {
		nextSet[n] = true
	}
	added = []string{}
	for _, n := range next {
		if !prevSet[n] {
			added = append(added, n)
		}
	}
	removed = []string{}
	for _, n := range prev {
		if !nextSet[n] {
			removed = append(removed, n)
		}
	}
	return added, removed
}
