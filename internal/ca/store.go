package ca

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
)

// Status is an anchor's lifecycle status on disk.
type Status string

const (
	StatusPending  Status = "PENDING"
	StatusActive   Status = "ACTIVE"
	StatusRetiring Status = "RETIRING"
	StatusRetired  Status = "RETIRED"
)

// State is the on-disk state.json representation of an anchor.
type State struct {
	ID          string     `json:"id"`
	Status      Status     `json:"status"`
	CreatedAt   time.Time  `json:"createdAt"`
	ActivatesAt time.Time  `json:"activatesAt"`
	RetiresAt   *time.Time `json:"retiresAt"`
	NotAfter    time.Time  `json:"notAfter"`
	SHA256      string     `json:"sha256"`
}

// Anchor is a loaded anchor snapshot in memory. It never holds a private key.
type Anchor struct {
	State     State
	Cert      *x509.Certificate
	CertPEM   string
	Subject   string
	Serial    string
	NotBefore time.Time
}

// StoreError indicates a failure reading or writing the CA volume.
type StoreError struct {
	Msg string
	Err error
}

func (e *StoreError) Error() string {
	if e.Err != nil {
		return e.Msg + ": " + e.Err.Error()
	}
	return e.Msg
}

func (e *StoreError) Unwrap() error { return e.Err }

// AnchorStore reads and writes <caDir>/anchors/<id>/{cert.pem,key.pem,state.json}.
// Every file write uses a 0600 sibling temp file, fsync, chmod, and atomic rename.
// Unreadable directories are logged at ERROR and never deleted.
type AnchorStore struct {
	dir string
	log *slog.Logger
}

// NewAnchorStore returns an AnchorStore rooted at <caDir>/anchors.
func NewAnchorStore(caDir string, log *slog.Logger) *AnchorStore {
	if log == nil {
		log = slog.Default()
	}
	return &AnchorStore{
		dir: filepath.Join(caDir, "anchors"),
		log: log,
	}
}

// Directory returns <caDir>/anchors.
func (s *AnchorStore) Directory() string { return s.dir }

// Entries returns the sorted names of all non-dot entries under <caDir>/anchors.
// Returns nil, nil if the directory does not yet exist.
func (s *AnchorStore) Entries() ([]string, error) {
	info, err := os.Stat(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, &StoreError{Msg: "cannot stat anchors directory", Err: err}
	}
	if !info.IsDir() {
		return nil, &StoreError{Msg: fmt.Sprintf("anchors path %s is not a directory", s.dir)}
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, &StoreError{Msg: "cannot list anchors directory", Err: err}
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

// Load reads every readable anchor directory under <caDir>/anchors.
// Non-directory entries and unreadable/corrupt anchor directories are logged at
// ERROR and left in place untouched.
func (s *AnchorStore) Load() ([]Anchor, error) {
	info, err := os.Stat(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, &StoreError{Msg: "cannot stat anchors directory", Err: err}
	}
	if !info.IsDir() {
		return nil, &StoreError{Msg: fmt.Sprintf("anchors path %s is not a directory", s.dir)}
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, &StoreError{Msg: "cannot list anchors directory", Err: err}
	}
	var anchors []Anchor
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		full := filepath.Join(s.dir, name)
		fi, err := os.Stat(full)
		if err != nil || !fi.IsDir() {
			s.log.Error("anchor entry is not a directory: ignored, and left in place", "entry", name)
			continue
		}
		a, err := s.loadOne(name, full)
		if err != nil {
			s.log.Error("anchor directory is ignored, and left in place", "entry", name, "reason", err.Error())
			continue
		}
		anchors = append(anchors, a)
	}
	return anchors, nil
}

func (s *AnchorStore) loadOne(name, dir string) (Anchor, error) {
	rawState, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return Anchor{}, fmt.Errorf("state.json cannot be read")
	}
	var st State
	if err := json.Unmarshal(rawState, &st); err != nil {
		return Anchor{}, fmt.Errorf("state.json is invalid JSON")
	}
	if st.ID == "" || st.ID != name {
		return Anchor{}, fmt.Errorf("state.json id does not match directory name")
	}
	switch st.Status {
	case StatusPending, StatusActive, StatusRetiring, StatusRetired:
	default:
		return Anchor{}, fmt.Errorf("state.json has unknown status")
	}
	if st.CreatedAt.IsZero() || st.ActivatesAt.IsZero() || st.NotAfter.IsZero() || st.SHA256 == "" {
		return Anchor{}, fmt.Errorf("state.json is missing required fields")
	}
	st.CreatedAt = st.CreatedAt.UTC()
	st.ActivatesAt = st.ActivatesAt.UTC()
	st.NotAfter = st.NotAfter.UTC()
	if st.RetiresAt != nil {
		t := st.RetiresAt.UTC()
		st.RetiresAt = &t
	}

	rawCert, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return Anchor{}, fmt.Errorf("cert.pem cannot be read")
	}
	cert, err := ParseCert(rawCert)
	if err != nil {
		return Anchor{}, fmt.Errorf("cert.pem is not a valid certificate")
	}
	if CertSHA256(cert) != strings.ToLower(st.SHA256) {
		return Anchor{}, fmt.Errorf("cert.pem sha256 does not match state.json")
	}

	if st.Status != StatusRetired {
		rawKey, err := os.ReadFile(filepath.Join(dir, "key.pem"))
		if err != nil {
			return Anchor{}, fmt.Errorf("key.pem cannot be read")
		}
		key, err := ParseECPrivateKey(rawKey)
		if err != nil {
			return Anchor{}, fmt.Errorf("key.pem is not a valid EC private key")
		}
		if err := VerifyAnchorKeyPair(cert, key); err != nil {
			return Anchor{}, fmt.Errorf("key.pem does not match cert.pem")
		}
	}

	certPEM := string(rawCert)
	if !strings.HasSuffix(certPEM, "\n") {
		certPEM += "\n"
	}
	return Anchor{
		State:     st,
		Cert:      cert,
		CertPEM:   certPEM,
		Subject:   FormatSubjectRFC1779(cert),
		Serial:    serials.Format(cert.SerialNumber),
		NotBefore: cert.NotBefore.UTC(),
	}, nil
}

// Create writes a new anchor atomically via a hidden staging directory .new-<id>.
func (s *AnchorStore) Create(a Anchor, keyPEM []byte) error {
	if err := ensureDir(s.dir, 0o700); err != nil {
		return &StoreError{Msg: "cannot create anchors directory", Err: err}
	}
	staging := filepath.Join(s.dir, ".new-"+a.State.ID)
	target := filepath.Join(s.dir, a.State.ID)
	_ = os.RemoveAll(staging)
	if err := os.Mkdir(staging, 0o700); err != nil {
		return &StoreError{Msg: "cannot create anchor staging directory", Err: err}
	}
	defer func() { _ = os.RemoveAll(staging) }()

	if err := atomicWrite(filepath.Join(staging, "cert.pem"), []byte(a.CertPEM), 0o644); err != nil {
		return &StoreError{Msg: "cannot write cert.pem", Err: err}
	}
	if err := atomicWrite(filepath.Join(staging, "key.pem"), keyPEM, 0o600); err != nil {
		return &StoreError{Msg: "cannot write key.pem", Err: err}
	}
	stateBytes, err := marshalState(a.State)
	if err != nil {
		return &StoreError{Msg: "cannot encode state.json", Err: err}
	}
	if err := atomicWrite(filepath.Join(staging, "state.json"), stateBytes, 0o644); err != nil {
		return &StoreError{Msg: "cannot write state.json", Err: err}
	}
	if err := os.Rename(staging, target); err != nil {
		return &StoreError{Msg: "cannot move anchor directory into place", Err: err}
	}
	return nil
}

// SaveState atomically updates state.json for an existing anchor.
func (s *AnchorStore) SaveState(st State) error {
	stateBytes, err := marshalState(st)
	if err != nil {
		return &StoreError{Msg: "cannot encode state.json", Err: err}
	}
	path := filepath.Join(s.dir, st.ID, "state.json")
	if err := atomicWrite(path, stateBytes, 0o644); err != nil {
		return &StoreError{Msg: "cannot write state.json", Err: err}
	}
	return nil
}

// DeleteKey removes key.pem from an anchor directory if present.
func (s *AnchorStore) DeleteKey(id string) error {
	path := filepath.Join(s.dir, id, "key.pem")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &StoreError{Msg: "cannot delete retired key.pem", Err: err}
	}
	return nil
}

// HasKey reports whether key.pem currently exists in the anchor's directory.
func (s *AnchorStore) HasKey(id string) bool {
	_, err := os.Stat(filepath.Join(s.dir, id, "key.pem"))
	return err == nil
}

// LoadKey reads key.pem from disk for anchor and verifies it matches anchor.Cert.
func (s *AnchorStore) LoadKey(a Anchor) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, a.State.ID, "key.pem"))
	if err != nil {
		return nil, &StoreError{Msg: "cannot read active anchor key.pem", Err: err}
	}
	key, err := ParseECPrivateKey(raw)
	if err != nil {
		return nil, &StoreError{Msg: "active anchor key.pem is invalid", Err: err}
	}
	if err := VerifyAnchorKeyPair(a.Cert, key); err != nil {
		return nil, &StoreError{Msg: "active anchor key.pem does not match cert.pem", Err: err}
	}
	return key, nil
}

func marshalState(st State) ([]byte, error) {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func ensureDir(dir string, mode os.FileMode) error {
	if err := os.MkdirAll(dir, mode); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}

// atomicWrite is the writer Create and SaveState use; a seam so tests can fail
// one write part-way through an anchor's creation.
var atomicWrite = writeAtomic

// writeAtomic creates a 0600 sibling temp file, writes & fsyncs, chmods to
// mode, and atomically renames over target.
func writeAtomic(target string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(target)
	base := filepath.Base(target)
	tmp := filepath.Join(dir, "."+base+".tmp")
	_ = os.Remove(tmp)

	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if mode != 0o600 {
		if err := os.Chmod(tmp, mode); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, target); err != nil {
		return err
	}
	committed = true
	return nil
}
