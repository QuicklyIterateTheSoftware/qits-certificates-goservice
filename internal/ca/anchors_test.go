package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFirstBootMakesOneActiveAnchorOnTheVolume(t *testing.T) {
	caDir := t.TempDir()
	a := anchorsOn(caDir, newClock(t0))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}

	active := only(t, a, StatusActive)
	if len(a.All()) != 1 {
		t.Fatalf("held %d anchors, want 1", len(a.All()))
	}
	dir := anchorDir(caDir, active.State.ID)
	if a.Directory() != filepath.Join(caDir, "anchors") {
		t.Errorf("Directory() = %s", a.Directory())
	}
	for name, want := range map[string]os.FileMode{"cert.pem": 0o644, "key.pem": 0o600, "state.json": 0o644, "": 0o700 | os.ModeDir} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != want {
			t.Errorf("mode of %q = %v, want %v", name, fi.Mode(), want)
		}
	}
	key, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(key), "-----BEGIN PRIVATE KEY-----\n") {
		t.Errorf("key.pem is not PKCS#8: %.30q", key)
	}
	if got := entries(t, caDir); !equalStrings(got, []string{active.State.ID}) {
		t.Errorf("anchors dir = %v: a staging directory was left behind", got)
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 3 {
		t.Errorf("anchor dir holds %d entries, want 3: a temp file was left behind", len(files))
	}

	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.ID != active.State.ID || st.Status != StatusActive || !st.CreatedAt.Equal(t0) ||
		!st.ActivatesAt.Equal(t0) || st.RetiresAt != nil ||
		!st.NotAfter.Equal(t0.Add(1826*24*time.Hour)) || st.SHA256 != CertSHA256(active.Cert) {
		t.Errorf("state.json = %+v", st)
	}

	r := a.Readiness()
	if !r.Up || r.Active == nil || r.Active.State.ID != active.State.ID || r.Published != 1 {
		t.Errorf("readiness = %+v", r)
	}
}

func TestTheAnchorIsAP384CaWithTheSpecifiedSubjectAndExtensions(t *testing.T) {
	a := anchorsOn(t.TempDir(), newClock(t0))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	active := only(t, a, StatusActive)
	cert := active.Cert

	if active.Subject != "CN=qits platform CA dev 2026-11, O=qits" {
		t.Errorf("Subject = %q", active.Subject)
	}
	if cert.Subject.String() != cert.Issuer.String() {
		t.Errorf("not self-issued: %s / %s", cert.Subject, cert.Issuer)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Errorf("signature algorithm = %v", cert.SignatureAlgorithm)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		t.Errorf("public key is not P-384: %T", cert.PublicKey)
	}
	if !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		t.Errorf("basic constraints: CA=%v pathLen=%d zero=%v", cert.IsCA, cert.MaxPathLen, cert.MaxPathLenZero)
	}
	if !hasCriticalExtension(cert, oidBasicConstraints) || !hasCriticalExtension(cert, oidKeyUsage) {
		t.Error("basicConstraints and keyUsage must be critical")
	}
	if cert.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("key usage = %v, want keyCertSign|cRLSign only", cert.KeyUsage)
	}
	if len(cert.SubjectKeyId) == 0 {
		t.Error("no subject key identifier")
	}
	if cert.SerialNumber.BitLen() != 128 {
		t.Errorf("serial has %d bits", cert.SerialNumber.BitLen())
	}
	if !cert.NotBefore.Equal(t0.Add(-5*time.Minute)) || !cert.NotAfter.Equal(t0.Add(1826*24*time.Hour)) {
		t.Errorf("validity %s .. %s", cert.NotBefore, cert.NotAfter)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Errorf("self signature: %v", err)
	}
	if active.Serial != cert.SerialNumber.Text(16) || !active.NotBefore.Equal(cert.NotBefore) {
		t.Errorf("snapshot serial %s notBefore %s", active.Serial, active.NotBefore)
	}
}

func TestARestartReloadsTheSameAnchor(t *testing.T) {
	caDir := t.TempDir()
	clock := newClock(t0)
	a := anchorsOn(caDir, clock)
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	first := only(t, a, StatusActive)

	restarted := anchorsOn(caDir, clock)
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	if len(restarted.All()) != 1 {
		t.Fatalf("held %d after restart", len(restarted.All()))
	}
	again := restarted.All()[0]
	if again.State.ID != first.State.ID || !reflect.DeepEqual(again.State, first.State) || again.CertPEM != first.CertPEM {
		t.Errorf("restart loaded %+v, want %+v", again.State, first.State)
	}
	if restarted.Bundle().Version != a.Bundle().Version {
		t.Error("bundle version changed across a restart")
	}
}

func TestTheRotationPathRunsOnTheClock(t *testing.T) {
	caDir := t.TempDir()
	clock := newClock(t0)
	store := NewAnchorStore(caDir, discard())
	a := NewAnchors(store, DefaultAnchorPolicy("dev"), clock.Now, discard())
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	first := only(t, a, StatusActive)
	firstOnly := a.Bundle().PEM
	tick := func() {
		t.Helper()
		if err := a.Tick(); err != nil {
			t.Fatal(err)
		}
	}
	day := 24 * time.Hour

	// A year and a day before notAfter is still outside renew-before: nothing happens.
	clock.Set(first.State.NotAfter.Add(-366 * day))
	tick()
	if got := statuses(a); !reflect.DeepEqual(got, []Status{StatusActive}) {
		t.Fatalf("statuses = %v", got)
	}

	// Inside renew-before: a PENDING anchor, ACTIVE after the overlap.
	clock.Set(first.State.NotAfter.Add(-364 * day))
	renewAt := clock.Now()
	tick()
	pending := only(t, a, StatusPending)
	if !pending.State.ActivatesAt.Equal(renewAt.Add(30 * day)) {
		t.Errorf("activatesAt = %s", pending.State.ActivatesAt)
	}
	if got := anchorIDs(a.Bundle().Anchors); !equalStrings(got, []string{first.State.ID, pending.State.ID}) {
		t.Errorf("bundle = %v", got)
	}
	if a.Bundle().PEM != firstOnly+pending.CertPEM {
		t.Error("bundle PEM is not ACTIVE then PENDING")
	}
	tick()
	only(t, a, StatusPending) // never two PENDING

	// Before activatesAt: still PENDING.
	clock.Set(pending.State.ActivatesAt.Add(-time.Second))
	tick()
	if only(t, a, StatusPending).State.ID != pending.State.ID {
		t.Fatal("PENDING changed before activatesAt")
	}

	// At activatesAt: ACTIVE, the old one RETIRING for leaf validity plus a day.
	clock.Set(pending.State.ActivatesAt)
	activation := clock.Now()
	tick()
	if only(t, a, StatusActive).State.ID != pending.State.ID {
		t.Fatal("PENDING did not become ACTIVE")
	}
	retiring := only(t, a, StatusRetiring)
	if retiring.State.ID != first.State.ID || !retiring.State.RetiresAt.Equal(activation.Add(8*day)) {
		t.Errorf("retiring = %+v", retiring.State)
	}
	if got := anchorIDs(a.Bundle().Anchors); !equalStrings(got, []string{pending.State.ID, first.State.ID}) {
		t.Errorf("bundle = %v, want ACTIVE first", got)
	}
	if a.Bundle().PEM != pending.CertPEM+first.CertPEM {
		t.Error("bundle PEM is not ACTIVE then RETIRING")
	}
	if r := a.Readiness(); !r.Up || r.Active.State.ID != pending.State.ID {
		t.Errorf("readiness = %+v", r)
	}

	// At retiresAt: RETIRED, out of the bundle, its key deleted and its certificate kept.
	clock.Set(*retiring.State.RetiresAt)
	tick()
	if only(t, a, StatusRetired).State.ID != first.State.ID {
		t.Fatal("RETIRING did not retire")
	}
	dir := anchorDir(caDir, first.State.ID)
	if _, err := os.Stat(filepath.Join(dir, "key.pem")); !os.IsNotExist(err) {
		t.Errorf("retired key.pem still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); err != nil {
		t.Errorf("retired cert.pem gone: %v", err)
	}
	if got := anchorIDs(a.Bundle().Anchors); !equalStrings(got, []string{pending.State.ID}) || a.Bundle().PEM != pending.CertPEM {
		t.Errorf("bundle = %v", got)
	}

	// The whole history survives a restart.
	restarted := anchorsOn(caDir, clock)
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	byIDs := func(list []Anchor) map[string]State {
		m := map[string]State{}
		for _, h := range list {
			m[h.State.ID] = h.State
		}
		return m
	}
	if !reflect.DeepEqual(byIDs(a.All()), byIDs(restarted.All())) {
		t.Errorf("history after restart:\n%v\nwant\n%v", byIDs(restarted.All()), byIDs(a.All()))
	}
}

func TestARotationByRequestIsPendingAndOnlyOnce(t *testing.T) {
	a := anchorsOn(t.TempDir(), newClock(t0))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	made, err := a.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if made.State.Status != StatusPending || !made.State.ActivatesAt.Equal(t0.Add(30*24*time.Hour)) {
		t.Errorf("rotated = %+v", made.State)
	}
	_, err = a.Rotate()
	var pe *PendingAnchorExistsError
	if !errors.As(err, &pe) || pe.AnchorID != made.State.ID || pe.Error() != "an anchor is already PENDING" {
		t.Fatalf("second Rotate = %v", err)
	}
}

func TestRotateRefusesBeforeTheAnchorsAreLoaded(t *testing.T) {
	a := anchorsOn(t.TempDir(), newClock(t0))
	_, err := a.Rotate()
	if !IsStoreError(err) || err.Error() != "the anchors are not loaded yet" {
		t.Fatalf("Rotate = %v", err)
	}
}

func TestAPendingAnchorTakesOverWhenNoneIsActive(t *testing.T) {
	caDir := t.TempDir()
	clock := newClock(t0)
	store := NewAnchorStore(caDir, discard())
	a := NewAnchors(store, DefaultAnchorPolicy("dev"), clock.Now, discard())
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	first := only(t, a, StatusActive)
	pending, err := a.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	// A crash after the old ACTIVE was demoted and before the PENDING was promoted.
	st := first.State
	st.Status = StatusRetiring
	retires := t0.Add(8 * 24 * time.Hour)
	st.RetiresAt = &retires
	if err := store.SaveState(st); err != nil {
		t.Fatal(err)
	}

	restarted := anchorsOn(caDir, clock)
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	r := restarted.Readiness()
	if !r.Up || r.Active.State.ID != pending.State.ID || !r.Active.State.ActivatesAt.Equal(t0) {
		t.Errorf("readiness = %+v", r)
	}
}

func TestACorruptDirectoryIsIgnoredAndKept(t *testing.T) {
	caDir := t.TempDir()
	clock := newClock(t0)
	a := anchorsOn(caDir, clock)
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	good := only(t, a, StatusActive)
	anchors := filepath.Join(caDir, "anchors")

	malformed := filepath.Join(anchors, "malformed")
	if err := os.Mkdir(malformed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(malformed, "state.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The good anchor's certificate and state, beside a key that is not its own.
	other, foreign := mintedAnchor(t, t0)
	mismatched := filepath.Join(anchors, "mismatched")
	copyDir(t, anchorDir(caDir, good.State.ID), mismatched)
	foreignKey, _ := os.ReadFile(filepath.Join(anchorDir(other, foreign.State.ID), "key.pem"))
	if err := os.WriteFile(filepath.Join(mismatched, "key.pem"), foreignKey, 0o600); err != nil {
		t.Fatal(err)
	}
	st := good.State
	st.ID, st.Status = "mismatched", StatusPending
	if err := NewAnchorStore(caDir, nil).SaveState(st); err != nil {
		t.Fatal(err)
	}
	stray := filepath.Join(anchors, "stray.txt")
	if err := os.WriteFile(stray, []byte("not an anchor"), 0o600); err != nil {
		t.Fatal(err)
	}

	var logs logCapture
	restarted := NewAnchors(NewAnchorStore(caDir, logs.logger()), DefaultAnchorPolicy("dev"), clock.Now, discard())
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	if got := anchorIDs(restarted.All()); !equalStrings(got, []string{good.State.ID}) {
		t.Errorf("held %v, want only the good anchor", got)
	}
	if !restarted.Readiness().Up {
		t.Error("not ready")
	}
	for _, p := range []string{filepath.Join(malformed, "state.json"), filepath.Join(mismatched, "key.pem"), stray} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
	errs := strings.Join(logs.lines("ERROR"), "\n")
	for _, want := range []string{"entry=malformed", "state.json is invalid JSON", "entry=mismatched", "key.pem does not match cert.pem", "entry=stray.txt"} {
		if !strings.Contains(errs, want) {
			t.Errorf("ERROR log lacks %q:\n%s", want, errs)
		}
	}
}

func TestReadinessIsDownWithoutAnActiveAnchorOrItsKey(t *testing.T) {
	caDir := t.TempDir()
	a := anchorsOn(caDir, newClock(t0))
	if r := a.Readiness(); r.Up || r.Reason != "the anchors are not loaded yet" {
		t.Errorf("before load: %+v", r)
	}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if r := a.Readiness(); r.Up || r.Reason != "0 ACTIVE anchors are loaded, not 1" {
		t.Errorf("empty volume: %+v", r)
	}
	if _, ok := a.Active(); ok {
		t.Error("Active() on an empty volume")
	}
	if s, err := a.Signer(); s != nil || err != nil {
		t.Errorf("Signer() on an empty volume = %v, %v", s, err)
	}

	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	active := only(t, a, StatusActive)
	if err := os.Remove(filepath.Join(anchorDir(caDir, active.State.ID), "key.pem")); err != nil {
		t.Fatal(err)
	}
	r := a.Readiness()
	if r.Up || r.Reason != "the ACTIVE anchor's key cannot be read" || strings.Contains(r.Reason, "PRIVATE KEY") {
		t.Errorf("key gone: %+v", r)
	}
	if _, err := a.Signer(); !IsStoreError(err) {
		t.Errorf("Signer() without key.pem = %v", err)
	}
}

func TestReadinessIsDownWithTwoActiveAnchorsLoaded(t *testing.T) {
	caDir := t.TempDir()
	oneActive(t, caDir)
	strayActive(t, caDir, t0.Add(5*time.Minute))
	a := anchorsOn(caDir, newClock(t0))
	if err := a.Load(); err != nil { // load only: nothing is demoted yet
		t.Fatal(err)
	}
	if r := a.Readiness(); r.Up || r.Reason != "2 ACTIVE anchors are loaded, not 1" {
		t.Errorf("readiness = %+v", r)
	}
}

func TestTheBundleVersionIsTheSha256OfItsPem(t *testing.T) {
	a := anchorsOn(t.TempDir(), newClock(t0))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	b := a.Bundle()
	sum := sha256.Sum256([]byte(b.PEM))
	if b.Version != hex.EncodeToString(sum[:]) || len(b.Version) != 64 {
		t.Errorf("version = %s", b.Version)
	}
}

func TestTheBundleParsesAsCertificatesOnly(t *testing.T) {
	a := anchorsOn(t.TempDir(), newClock(t0))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rotate(); err != nil {
		t.Fatal(err)
	}
	p := a.Bundle().PEM
	if strings.Contains(p, "PRIVATE KEY") {
		t.Fatal("the bundle carries a private key")
	}
	certs := parseChain(t, p)
	if len(certs) != 2 || !certs[0].Equal(only(t, a, StatusActive).Cert) {
		t.Errorf("bundle holds %d certificates, ACTIVE first expected", len(certs))
	}
}

// --- AnchorsStartupTest: the qits-3257 incident ---

func TestATickBeforeTheStartupLoadReadsTheVolumeAndMakesNothing(t *testing.T) {
	caDir := t.TempDir()
	existing := oneActive(t, caDir)
	restarted := anchorsOn(caDir, newClock(t0))
	if r := restarted.Readiness(); r.Up || r.Reason != "the anchors are not loaded yet" {
		t.Errorf("readiness = %+v", r)
	}
	if s, err := restarted.Signer(); s != nil || err != nil {
		t.Errorf("Signer() before load = %v, %v", s, err)
	}
	if _, ok := restarted.Active(); ok {
		t.Error("Active() before load")
	}

	if err := restarted.Tick(); err != nil {
		t.Fatal(err)
	}
	if got := entries(t, caDir); !equalStrings(got, []string{existing}) {
		t.Errorf("entries = %v", got)
	}
	if r := restarted.Readiness(); !r.Up {
		t.Errorf("readiness = %+v", r)
	}
}

func TestTheScheduledTickRacingTheStartupRunNeverMakesAnAnchor(t *testing.T) {
	caDir := t.TempDir()
	existing := oneActive(t, caDir)
	for i := 0; i < 50; i++ {
		restarted := anchorsOn(caDir, newClock(t0))
		var wg sync.WaitGroup
		errs := make(chan error, 3)
		start := make(chan struct{})
		run := func(fn func() error) {
			defer wg.Done()
			<-start
			errs <- fn()
		}
		wg.Add(3)
		go run(restarted.Tick)
		go run(func() error {
			_, err := restarted.Signer()
			restarted.Readiness()
			return err
		})
		go run(restarted.Start)
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("iteration %d: %v", i, err)
			}
		}
		if got := entries(t, caDir); !equalStrings(got, []string{existing}) {
			t.Fatalf("iteration %d: entries = %v", i, got)
		}
		if r := restarted.Readiness(); !r.Up {
			t.Fatalf("iteration %d: %+v", i, r)
		}
	}
}

func TestAnUnreadableAnchorIsNotAnEmptyVolume(t *testing.T) {
	caDir := t.TempDir()
	existing := oneActive(t, caDir)
	if err := os.WriteFile(filepath.Join(anchorDir(caDir, existing), "state.json"), []byte("{half written"), 0o644); err != nil {
		t.Fatal(err)
	}
	restarted := anchorsOn(caDir, newClock(t0))
	err := restarted.Tick()
	if !IsStoreError(err) || !strings.Contains(err.Error(), existing) || !strings.Contains(err.Error(), "no new anchor is made") {
		t.Fatalf("Tick = %v", err)
	}
	if got := entries(t, caDir); !equalStrings(got, []string{existing}) {
		t.Errorf("entries = %v: something was made beside the unreadable anchor", got)
	}
	if restarted.Readiness().Up {
		t.Error("ready without an anchor")
	}
}

func TestASecondActiveAnchorIsDemotedAndReadinessComesUp(t *testing.T) {
	caDir := t.TempDir()
	first := oneActive(t, caDir)
	stray := strayActive(t, caDir, t0.Add(5*time.Minute))
	restartAt := t0.Add(2 * time.Hour)
	var logs logCapture
	restarted := NewAnchors(NewAnchorStore(caDir, discard()), DefaultAnchorPolicy("dev"), newClock(restartAt).Now, logs.logger())

	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}

	if n := len(entries(t, caDir)); n != 2 {
		t.Errorf("%d entries: something was made or removed", n)
	}
	if byID(t, restarted, first).State.Status != StatusActive {
		t.Error("the oldest anchor is not ACTIVE")
	}
	demoted := byID(t, restarted, stray.State.ID)
	if demoted.State.Status != StatusRetiring || !demoted.State.RetiresAt.Equal(restartAt.Add(8*24*time.Hour)) {
		t.Errorf("demoted = %+v", demoted.State)
	}
	r := restarted.Readiness()
	if !r.Up || r.Active.State.ID != first {
		t.Errorf("readiness = %+v", r)
	}
	s, err := restarted.Signer()
	if err != nil || s.Anchor.State.ID != first || !s.Key.PublicKey.Equal(s.Anchor.Cert.PublicKey) {
		t.Errorf("Signer() = %+v, %v", s, err)
	}
	if !anyLine(logs.lines("ERROR"), first, stray.State.ID) {
		t.Errorf("no ERROR naming both anchors:\n%s", logs.String())
	}
	raw, _ := os.ReadFile(filepath.Join(anchorDir(caDir, stray.State.ID), "state.json"))
	var onDisk State
	if err := json.Unmarshal(raw, &onDisk); err != nil || onDisk.Status != StatusRetiring {
		t.Errorf("on disk = %+v, %v", onDisk, err)
	}
	if got := anchorIDs(restarted.Bundle().Anchors); !equalStrings(got, []string{first, stray.State.ID}) {
		t.Errorf("bundle = %v, want ACTIVE then RETIRING", got)
	}
}

func TestThreeActiveAnchorsKeepTheOldestAndDemoteTheOthers(t *testing.T) {
	caDir := t.TempDir()
	first := oneActive(t, caDir)
	second := strayActive(t, caDir, t0.Add(5*time.Minute))
	third := strayActive(t, caDir, t0.Add(10*time.Minute))
	var logs logCapture
	restarted := NewAnchors(NewAnchorStore(caDir, discard()), DefaultAnchorPolicy("dev"), newClock(t0).Now, logs.logger())

	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	if n := len(entries(t, caDir)); n != 3 {
		t.Errorf("%d entries", n)
	}
	if byID(t, restarted, first).State.Status != StatusActive ||
		byID(t, restarted, second.State.ID).State.Status != StatusRetiring ||
		byID(t, restarted, third.State.ID).State.Status != StatusRetiring {
		t.Errorf("statuses = %v", statuses(restarted))
	}
	if r := restarted.Readiness(); !r.Up || r.Active.State.ID != first {
		t.Errorf("readiness = %+v", r)
	}
	errs := logs.lines("ERROR")
	if !anyLine(errs, second.State.ID, first) || !anyLine(errs, third.State.ID, first) {
		t.Errorf("ERROR log:\n%s", strings.Join(errs, "\n"))
	}
}

func TestActiveAnchorsMadeAtTheSameInstantKeepTheLowestID(t *testing.T) {
	caDir := t.TempDir()
	var made []string
	for i := 0; i < 3; i++ {
		made = append(made, strayActive(t, caDir, t0).State.ID)
	}
	sort.Strings(made)
	restarted := anchorsOn(caDir, newClock(t0))
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	if byID(t, restarted, made[0]).State.Status != StatusActive ||
		byID(t, restarted, made[1]).State.Status != StatusRetiring ||
		byID(t, restarted, made[2]).State.Status != StatusRetiring {
		t.Errorf("statuses = %v", statuses(restarted))
	}
	// Equal createdAt within a status: the bundle orders by id.
	if got := anchorIDs(restarted.Bundle().Anchors); !equalStrings(got, made) {
		t.Errorf("bundle = %v, want %v", got, made)
	}
}

func TestADemotedAnchorIsRetiredOnceItsRetiresAtHasPassed(t *testing.T) {
	caDir := t.TempDir()
	first := oneActive(t, caDir)
	stray := strayActive(t, caDir, t0.Add(5*time.Minute))
	clock := newClock(t0)
	restarted := anchorsOn(caDir, clock)
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	demoted := byID(t, restarted, stray.State.ID)
	if demoted.State.Status != StatusRetiring {
		t.Fatalf("status = %s", demoted.State.Status)
	}

	clock.Set(*demoted.State.RetiresAt)
	if err := restarted.Tick(); err != nil {
		t.Fatal(err)
	}
	dir := anchorDir(caDir, stray.State.ID)
	if byID(t, restarted, stray.State.ID).State.Status != StatusRetired {
		t.Error("not RETIRED")
	}
	if _, err := os.Stat(filepath.Join(dir, "key.pem")); !os.IsNotExist(err) {
		t.Error("its key is kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); err != nil {
		t.Error("its certificate is gone")
	}
	if got := anchorIDs(restarted.Bundle().Anchors); !equalStrings(got, []string{first}) {
		t.Errorf("bundle = %v", got)
	}
	if !restarted.Readiness().Up {
		t.Error("not ready")
	}
}

func TestAStrayKeyOfARetiredAnchorIsDeleted(t *testing.T) {
	caDir := t.TempDir()
	first := oneActive(t, caDir)
	stray := strayActive(t, caDir, t0.Add(time.Minute))
	st := stray.State
	st.Status = StatusRetired
	store := NewAnchorStore(caDir, discard())
	if err := store.SaveState(st); err != nil {
		t.Fatal(err)
	}
	if !store.HasKey(st.ID) {
		t.Fatal("precondition: the retired anchor still has key.pem")
	}
	a := anchorsOn(caDir, newClock(t0))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	if store.HasKey(st.ID) {
		t.Error("the RETIRED anchor's key.pem was kept")
	}
	if !store.HasKey(first) {
		t.Error("the ACTIVE anchor's key.pem was deleted")
	}
}

func anyLine(lines []string, all ...string) bool {
	for _, l := range lines {
		ok := true
		for _, s := range all {
			ok = ok && strings.Contains(l, s)
		}
		if ok {
			return true
		}
	}
	return false
}

// A write that fails part-way leaves every earlier write published and the
// error surfaced; nothing is made or removed.
func TestATickThatCannotWriteFailsAndKeepsWhatItRead(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name  string
		setup func(t *testing.T, caDir string) (clock *mutableClock)
		want  func(t *testing.T, a *Anchors)
	}{
		{
			name: "demoting a duplicate ACTIVE",
			setup: func(t *testing.T, caDir string) *mutableClock {
				oneActive(t, caDir)
				stray := strayActive(t, caDir, t0.Add(time.Minute))
				blockWrites(t, anchorDir(caDir, stray.State.ID), "state.json")
				return newClock(t0)
			},
			want: func(t *testing.T, a *Anchors) {
				if r := a.Readiness(); r.Up || r.Reason != "2 ACTIVE anchors are loaded, not 1" {
					t.Errorf("readiness = %+v", r)
				}
			},
		},
		{
			name: "promoting a PENDING when none is ACTIVE",
			setup: func(t *testing.T, caDir string) *mutableClock {
				id := oneActive(t, caDir)
				store := NewAnchorStore(caDir, discard())
				a := anchorsOn(caDir, newClock(t0))
				_ = a.Load()
				st := a.All()[0].State
				st.Status = StatusPending
				_ = store.SaveState(st)
				blockWrites(t, anchorDir(caDir, id), "state.json")
				return newClock(t0)
			},
			want: func(t *testing.T, a *Anchors) {
				if st := statuses(a); !reflect.DeepEqual(st, []Status{StatusPending}) {
					t.Errorf("statuses = %v", st)
				}
			},
		},
		{
			name: "demoting the ACTIVE on activation",
			setup: func(t *testing.T, caDir string) *mutableClock {
				id := oneActive(t, caDir)
				a := anchorsOn(caDir, newClock(t0))
				_ = a.Load()
				if _, err := a.Rotate(); err != nil {
					t.Fatal(err)
				}
				blockWrites(t, anchorDir(caDir, id), "state.json")
				return newClock(t0.Add(31 * day))
			},
			want: func(t *testing.T, a *Anchors) {
				only(t, a, StatusActive)
				only(t, a, StatusPending)
			},
		},
		{
			name: "promoting the PENDING on activation",
			setup: func(t *testing.T, caDir string) *mutableClock {
				oneActive(t, caDir)
				a := anchorsOn(caDir, newClock(t0))
				_ = a.Load()
				p, err := a.Rotate()
				if err != nil {
					t.Fatal(err)
				}
				blockWrites(t, anchorDir(caDir, p.State.ID), "state.json")
				return newClock(t0.Add(31 * day))
			},
			want: func(t *testing.T, a *Anchors) {
				// The old ACTIVE was already demoted when the promotion failed.
				only(t, a, StatusRetiring)
				only(t, a, StatusPending)
			},
		},
		{
			name: "retiring a RETIRING anchor",
			setup: func(t *testing.T, caDir string) *mutableClock {
				oneActive(t, caDir)
				stray := strayActive(t, caDir, t0.Add(time.Minute))
				if err := anchorsOn(caDir, newClock(t0)).Start(); err != nil { // demotes stray
					t.Fatal(err)
				}
				blockWrites(t, anchorDir(caDir, stray.State.ID), "state.json")
				return newClock(t0.Add(9 * day))
			},
			want: func(t *testing.T, a *Anchors) { only(t, a, StatusRetiring) },
		},
		{
			name: "deleting the stray key of a RETIRED anchor",
			setup: func(t *testing.T, caDir string) *mutableClock {
				oneActive(t, caDir)
				stray := strayActive(t, caDir, t0.Add(time.Minute))
				st := stray.State
				st.Status = StatusRetired
				_ = NewAnchorStore(caDir, nil).SaveState(st)
				key := filepath.Join(anchorDir(caDir, st.ID), "key.pem")
				_ = os.Remove(key)
				if err := os.MkdirAll(filepath.Join(key, "occupied"), 0o700); err != nil {
					t.Fatal(err)
				}
				return newClock(t0)
			},
			want: func(t *testing.T, a *Anchors) { only(t, a, StatusRetired) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caDir := t.TempDir()
			clock := tc.setup(t, caDir)
			before := entries(t, caDir)
			a := anchorsOn(caDir, clock)
			if err := a.Tick(); !IsStoreError(err) {
				t.Fatalf("Tick = %v, want a store error", err)
			}
			if got := entries(t, caDir); !equalStrings(got, before) {
				t.Errorf("entries %v -> %v", before, got)
			}
			tc.want(t, a)
		})
	}
}

func TestNoEntropyMakesNoAnchor(t *testing.T) {
	t.Run("first boot", func(t *testing.T) {
		caDir := t.TempDir()
		a := anchorsOn(caDir, newClock(t0))
		a.SetEntropy(failingReader{})
		if err := a.Start(); !IsStoreError(err) || !strings.Contains(err.Error(), "no entropy") {
			t.Fatalf("Start = %v", err)
		}
		if got := entries(t, caDir); len(got) != 0 {
			t.Errorf("entries = %v", got)
		}
		a.SetEntropy(nil) // back to crypto/rand
		if err := a.Start(); err != nil {
			t.Fatalf("Start with entropy restored: %v", err)
		}
		only(t, a, StatusActive)
	})
	t.Run("automatic renewal", func(t *testing.T) {
		caDir := t.TempDir()
		clock := newClock(t0)
		a := anchorsOn(caDir, clock)
		if err := a.Start(); err != nil {
			t.Fatal(err)
		}
		clock.Set(only(t, a, StatusActive).State.NotAfter.Add(-24 * time.Hour))
		a.SetEntropy(failingReader{})
		if err := a.Tick(); !IsStoreError(err) {
			t.Fatalf("Tick = %v", err)
		}
		if len(entries(t, caDir)) != 1 {
			t.Error("a renewal was made without entropy")
		}
	})
	t.Run("manual rotation", func(t *testing.T) {
		caDir := t.TempDir()
		a := anchorsOn(caDir, newClock(t0))
		if err := a.Start(); err != nil {
			t.Fatal(err)
		}
		a.SetEntropy(failingReader{})
		if _, err := a.Rotate(); !IsStoreError(err) {
			t.Fatalf("Rotate = %v", err)
		}
		if got := statuses(a); !reflect.DeepEqual(got, []Status{StatusActive}) {
			t.Errorf("statuses = %v", got)
		}
	})
}

func TestTickSurfacesAnUnreadableVolume(t *testing.T) {
	caDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(caDir, "anchors"), []byte("a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := anchorsOn(caDir, newClock(t0))
	if err := a.Tick(); !IsStoreError(err) {
		t.Errorf("Tick = %v", err)
	}
	if err := a.Load(); !IsStoreError(err) {
		t.Errorf("Load = %v", err)
	}
	if r := a.Readiness(); r.Reason != "the anchors are not loaded yet" {
		t.Errorf("readiness = %+v", r)
	}
}

func TestSetClockMovesTheStateMachine(t *testing.T) {
	a := anchorsOn(t.TempDir(), newClock(t0))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	notAfter := only(t, a, StatusActive).State.NotAfter
	a.SetClock(func() time.Time { return notAfter.Add(-24 * time.Hour) })
	if err := a.Tick(); err != nil {
		t.Fatal(err)
	}
	only(t, a, StatusPending)
}

func TestDefaultAnchorPolicy(t *testing.T) {
	p := DefaultAnchorPolicy("")
	day := 24 * time.Hour
	want := AnchorPolicy{Environment: "dev", Validity: 1826 * day, Overlap: 30 * day, RenewBefore: 365 * day, LeafValidity: 7 * day}
	if p != want {
		t.Errorf("DefaultAnchorPolicy(\"\") = %+v", p)
	}
	if p.retiringFor() != 8*day {
		t.Errorf("retiringFor = %s", p.retiringFor())
	}
	if DefaultAnchorPolicy("prod").Environment != "prod" {
		t.Error("environment not kept")
	}
	// nil clock and logger fall back to the defaults
	a := NewAnchors(NewAnchorStore(t.TempDir(), nil), p, nil, nil)
	if d := time.Since(a.now()); d < 0 || d > time.Minute {
		t.Errorf("default clock is off by %s", d)
	}
}
