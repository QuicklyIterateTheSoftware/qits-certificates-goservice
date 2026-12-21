package ca

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// goodAnchorFiles returns the files of a freshly minted ACTIVE anchor, plus a
// key that belongs to another anchor.
func goodAnchorFiles(t *testing.T) (id string, files map[string][]byte, foreignKey []byte) {
	t.Helper()
	other, a := mintedAnchor(t, t0)
	files = map[string][]byte{}
	for _, n := range []string{"cert.pem", "key.pem", "state.json"} {
		b, err := os.ReadFile(filepath.Join(anchorDir(other, a.State.ID), n))
		if err != nil {
			t.Fatal(err)
		}
		files[n] = b
	}
	fo, f := mintedAnchor(t, t0)
	foreignKey, err := os.ReadFile(filepath.Join(anchorDir(fo, f.State.ID), "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return a.State.ID, files, foreignKey
}

func editState(t *testing.T, raw []byte, edit func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Every reason an anchor directory is unreadable: it is logged at ERROR with
// its reason, skipped, and left on the volume exactly as it was.
func TestAnUnreadableAnchorDirectoryIsLoggedAndKept(t *testing.T) {
	id, good, foreignKey := goodAnchorFiles(t)
	cases := []struct {
		name   string
		dir    string // directory name; the anchor id when empty
		mutate func(files map[string][]byte)
		reason string
	}{
		{"no state.json", "", func(f map[string][]byte) { delete(f, "state.json") }, "state.json cannot be read"},
		{"state.json not JSON", "", func(f map[string][]byte) { f["state.json"] = []byte("{half") }, "state.json is invalid JSON"},
		{"directory named otherwise", "renamed", func(map[string][]byte) {}, "state.json id does not match directory name"},
		{"unknown status", "", func(f map[string][]byte) {
			f["state.json"] = editState(t, f["state.json"], func(m map[string]any) { m["status"] = "LIMBO" })
		}, "state.json has unknown status"},
		{"no sha256", "", func(f map[string][]byte) {
			f["state.json"] = editState(t, f["state.json"], func(m map[string]any) { delete(m, "sha256") })
		}, "state.json is missing required fields"},
		{"no notAfter", "", func(f map[string][]byte) {
			f["state.json"] = editState(t, f["state.json"], func(m map[string]any) { delete(m, "notAfter") })
		}, "state.json is missing required fields"},
		{"no cert.pem", "", func(f map[string][]byte) { delete(f, "cert.pem") }, "cert.pem cannot be read"},
		{"cert.pem not a certificate", "", func(f map[string][]byte) { f["cert.pem"] = []byte("garbage") }, "cert.pem is not a valid certificate"},
		{"cert.pem of another sha256", "", func(f map[string][]byte) {
			f["state.json"] = editState(t, f["state.json"], func(m map[string]any) { m["sha256"] = strings.Repeat("0", 64) })
		}, "cert.pem sha256 does not match state.json"},
		{"no key.pem", "", func(f map[string][]byte) { delete(f, "key.pem") }, "key.pem cannot be read"},
		{"key.pem not a key", "", func(f map[string][]byte) { f["key.pem"] = []byte("garbage") }, "key.pem is not a valid EC private key"},
		{"key.pem of another anchor", "", func(f map[string][]byte) { f["key.pem"] = foreignKey }, "key.pem does not match cert.pem"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caDir := t.TempDir()
			name := tc.dir
			if name == "" {
				name = id
			}
			files := map[string][]byte{}
			for k, v := range good {
				files[k] = v
			}
			tc.mutate(files)
			dir := anchorDir(caDir, name)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for n, b := range files {
				if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			var logs logCapture
			held, err := NewAnchorStore(caDir, logs.logger()).Load()
			if err != nil || len(held) != 0 {
				t.Fatalf("Load = %v, %v; want nothing held", anchorIDs(held), err)
			}
			if !anyLine(logs.lines("ERROR"), "entry="+name, tc.reason) {
				t.Errorf("ERROR log lacks %q:\n%s", tc.reason, logs.String())
			}
			for n, want := range files {
				got, err := os.ReadFile(filepath.Join(dir, n))
				if err != nil || string(got) != string(want) {
					t.Errorf("%s changed or removed: %v", n, err)
				}
			}
		})
	}
}

func TestAnAnchorDirectoryWithoutPermissionIsLoggedAndKept(t *testing.T) {
	caDir := t.TempDir()
	id := oneActive(t, caDir)
	dir := anchorDir(caDir, id)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		t.Skip("permissions are not enforced for this user")
	}

	var logs logCapture
	a := NewAnchors(NewAnchorStore(caDir, logs.logger()), DefaultAnchorPolicy("dev"), newClock(t0).Now, discard())
	if err := a.Tick(); !IsStoreError(err) {
		t.Fatalf("Tick = %v: an unreadable anchor is not an empty volume", err)
	}
	if !anyLine(logs.lines("ERROR"), "entry="+id, "state.json cannot be read") {
		t.Errorf("ERROR log:\n%s", logs.String())
	}
	_ = os.Chmod(dir, 0o700)
	if got := entries(t, caDir); !equalStrings(got, []string{id}) {
		t.Errorf("entries = %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "key.pem")); err != nil {
		t.Errorf("key.pem removed: %v", err)
	}
}

func TestLoadSkipsDotEntriesAndNonDirectories(t *testing.T) {
	caDir := t.TempDir()
	id := oneActive(t, caDir)
	anchors := filepath.Join(caDir, "anchors")
	if err := os.Mkdir(filepath.Join(anchors, ".new-leftover"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(anchors, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(anchors, "nowhere"), filepath.Join(anchors, "dangling")); err != nil {
		t.Fatal(err)
	}
	var logs logCapture
	store := NewAnchorStore(caDir, logs.logger())
	held, err := store.Load()
	if err != nil || !equalStrings(anchorIDs(held), []string{id}) {
		t.Fatalf("Load = %v, %v", anchorIDs(held), err)
	}
	errs := logs.lines("ERROR")
	if !anyLine(errs, "entry=stray.txt", "not a directory") || !anyLine(errs, "entry=dangling", "not a directory") {
		t.Errorf("ERROR log:\n%s", logs.String())
	}
	if anyLine(errs, ".new-leftover") {
		t.Error("a dot entry was reported")
	}
	names, err := store.Entries()
	if err != nil || !equalStrings(names, []string{id, "dangling", "stray.txt"}) {
		t.Errorf("Entries = %v, %v", names, err)
	}
}

func TestLoadAcceptsWhatOlderWritersLeft(t *testing.T) {
	caDir := t.TempDir()
	id := oneActive(t, caDir)
	dir := anchorDir(caDir, id)
	statePath := filepath.Join(dir, "state.json")
	raw, _ := os.ReadFile(statePath)
	st := editState(t, raw, func(m map[string]any) {
		m["sha256"] = strings.ToUpper(m["sha256"].(string))
		m["status"] = "RETIRING"
		m["retiresAt"] = "2026-12-03T11:00:00+01:00"
		m["createdAt"] = "2026-11-25T11:00:00+01:00"
	})
	if err := os.WriteFile(statePath, st, 0o644); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	cert, _ := os.ReadFile(certPath)
	if err := os.WriteFile(certPath, []byte(strings.TrimRight(string(cert), "\n")), 0o644); err != nil {
		t.Fatal(err)
	}

	held, err := NewAnchorStore(caDir, discard()).Load()
	if err != nil || len(held) != 1 {
		t.Fatalf("Load = %d, %v", len(held), err)
	}
	h := held[0]
	if h.CertPEM != string(cert) {
		t.Error("CertPEM was not given its trailing newline")
	}
	if h.State.CreatedAt.Location() != time.UTC || !h.State.CreatedAt.Equal(t0) {
		t.Errorf("createdAt = %v", h.State.CreatedAt)
	}
	if h.State.RetiresAt == nil || h.State.RetiresAt.Location() != time.UTC || !h.State.RetiresAt.Equal(t0.Add(8*24*time.Hour)) {
		t.Errorf("retiresAt = %v", h.State.RetiresAt)
	}
}

func TestARetiredAnchorLoadsWithoutItsKey(t *testing.T) {
	caDir := t.TempDir()
	id := oneActive(t, caDir)
	store := NewAnchorStore(caDir, discard())
	held, _ := store.Load()
	st := held[0].State
	st.Status = StatusRetired
	if err := store.SaveState(st); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteKey(id); err != nil {
		t.Fatal(err)
	}
	if store.HasKey(id) {
		t.Fatal("key.pem still there")
	}
	if err := store.DeleteKey(id); err != nil {
		t.Errorf("deleting an absent key: %v", err)
	}
	held, err := store.Load()
	if err != nil || len(held) != 1 || held[0].State.Status != StatusRetired {
		t.Fatalf("Load = %+v, %v", held, err)
	}
	if _, err := store.LoadKey(held[0]); !IsStoreError(err) || !strings.Contains(err.Error(), "cannot read active anchor key.pem") {
		t.Errorf("LoadKey without key.pem = %v", err)
	}
}

func TestTheAnchorsDirectoryItselfCannotBeRead(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		store := NewAnchorStore(t.TempDir(), nil)
		held, err := store.Load()
		names, err2 := store.Entries()
		if held != nil || err != nil || names != nil || err2 != nil {
			t.Errorf("Load = %v, %v; Entries = %v, %v", held, err, names, err2)
		}
	})
	t.Run("a file", func(t *testing.T) {
		caDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(caDir, "anchors"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		store := NewAnchorStore(caDir, nil)
		for name, err := range map[string]error{"Load": second(store.Load()), "Entries": second(store.Entries())} {
			if !IsStoreError(err) || !strings.Contains(err.Error(), "is not a directory") {
				t.Errorf("%s = %v", name, err)
			}
		}
		if err := store.Create(Anchor{State: State{ID: "x"}}, nil); !IsStoreError(err) || !strings.Contains(err.Error(), "cannot create anchors directory") {
			t.Errorf("Create = %v", err)
		}
	})
	t.Run("not listable", func(t *testing.T) {
		caDir := t.TempDir()
		anchors := filepath.Join(caDir, "anchors")
		if err := os.Mkdir(anchors, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(anchors, 0o700) })
		if _, err := os.ReadDir(anchors); err == nil {
			t.Skip("permissions are not enforced for this user")
		}
		store := NewAnchorStore(caDir, nil)
		for name, err := range map[string]error{"Load": second(store.Load()), "Entries": second(store.Entries())} {
			if !IsStoreError(err) || !strings.Contains(err.Error(), "cannot list anchors directory") {
				t.Errorf("%s = %v", name, err)
			}
		}
	})
	t.Run("not searchable", func(t *testing.T) {
		caDir := t.TempDir()
		if err := os.Mkdir(filepath.Join(caDir, "anchors"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(caDir, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(caDir, 0o700) })
		if _, err := os.Stat(filepath.Join(caDir, "anchors")); err == nil {
			t.Skip("permissions are not enforced for this user")
		}
		store := NewAnchorStore(caDir, nil)
		for name, err := range map[string]error{"Load": second(store.Load()), "Entries": second(store.Entries())} {
			if !IsStoreError(err) || !strings.Contains(err.Error(), "cannot stat anchors directory") {
				t.Errorf("%s = %v", name, err)
			}
		}
	})
}

func second[T any](_ T, err error) error { return err }

func TestCreateLeavesNothingBehindWhenItFails(t *testing.T) {
	mintedVolume, minted := mintedAnchor(t, t0)
	t.Run("the target already exists", func(t *testing.T) {
		caDir := t.TempDir()
		target := anchorDir(caDir, minted.State.ID)
		if err := os.MkdirAll(filepath.Join(target, "occupied"), 0o700); err != nil {
			t.Fatal(err)
		}
		err := NewAnchorStore(caDir, nil).Create(minted, []byte("key"))
		if !IsStoreError(err) || !strings.Contains(err.Error(), "cannot move anchor directory into place") {
			t.Fatalf("Create = %v", err)
		}
		if got := entries(t, caDir); !equalStrings(got, []string{minted.State.ID}) {
			t.Errorf("entries = %v: the staging directory was left behind", got)
		}
		if _, err := os.Stat(filepath.Join(target, "occupied")); err != nil {
			t.Error("the existing directory was touched")
		}
	})
	t.Run("the staging directory cannot be cleared", func(t *testing.T) {
		caDir := t.TempDir()
		staging := filepath.Join(caDir, "anchors", ".new-"+minted.State.ID)
		if err := os.MkdirAll(staging, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staging, "pinned"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(staging, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(staging, 0o700) })
		if err := os.Remove(filepath.Join(staging, "pinned")); err == nil {
			t.Skip("permissions are not enforced for this user")
		}
		err := NewAnchorStore(caDir, nil).Create(minted, []byte("key"))
		if !IsStoreError(err) || !strings.Contains(err.Error(), "cannot create anchor staging directory") {
			t.Fatalf("Create = %v", err)
		}
	})
	t.Run("an old staging directory is replaced", func(t *testing.T) {
		caDir := t.TempDir()
		staging := filepath.Join(caDir, "anchors", ".new-"+minted.State.ID)
		if err := os.MkdirAll(staging, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staging, "half-written"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		key, err := os.ReadFile(filepath.Join(anchorDir(mintedVolume, minted.State.ID), "key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if err := NewAnchorStore(caDir, nil).Create(minted, key); err != nil {
			t.Fatal(err)
		}
		if got := entries(t, caDir); !equalStrings(got, []string{minted.State.ID}) {
			t.Errorf("entries = %v", got)
		}
		held, err := NewAnchorStore(caDir, discard()).Load()
		if err != nil || len(held) != 1 {
			t.Errorf("Load = %d, %v", len(held), err)
		}
		if _, err := os.Stat(filepath.Join(anchorDir(caDir, minted.State.ID), "half-written")); !os.IsNotExist(err) {
			t.Error("the old staging content was moved into place")
		}
	})
}

func TestSaveStateIsAtomicAndFailsLoudly(t *testing.T) {
	caDir := t.TempDir()
	id := oneActive(t, caDir)
	store := NewAnchorStore(caDir, discard())
	held, _ := store.Load()
	st := held[0].State

	t.Run("no temp file is left after a write", func(t *testing.T) {
		st.Status = StatusRetiring
		at := t0.Add(time.Hour)
		st.RetiresAt = &at
		if err := store.SaveState(st); err != nil {
			t.Fatal(err)
		}
		files, _ := os.ReadDir(anchorDir(caDir, id))
		for _, f := range files {
			if strings.HasPrefix(f.Name(), ".") {
				t.Errorf("left behind: %s", f.Name())
			}
		}
		fi, _ := os.Stat(filepath.Join(anchorDir(caDir, id), "state.json"))
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("mode = %v", fi.Mode())
		}
		raw, _ := os.ReadFile(filepath.Join(anchorDir(caDir, id), "state.json"))
		if !strings.HasSuffix(string(raw), "}\n") || !strings.Contains(string(raw), `"status": "RETIRING"`) {
			t.Errorf("state.json = %s", raw)
		}
	})
	t.Run("the anchor directory is gone", func(t *testing.T) {
		gone := st
		gone.ID = "gone"
		if err := store.SaveState(gone); !IsStoreError(err) || !strings.Contains(err.Error(), "cannot write state.json") {
			t.Errorf("SaveState = %v", err)
		}
	})
	t.Run("state.json cannot be replaced", func(t *testing.T) {
		dir := filepath.Join(caDir, "anchors", "blocked")
		if err := os.MkdirAll(filepath.Join(dir, "state.json", "occupied"), 0o700); err != nil {
			t.Fatal(err)
		}
		blocked := st
		blocked.ID = "blocked"
		err := store.SaveState(blocked)
		if !IsStoreError(err) {
			t.Fatalf("SaveState = %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, ".state.json.tmp")); !os.IsNotExist(err) {
			t.Error("the temp file was left behind after a failed rename")
		}
	})
}

func TestDeleteKeyFailsLoudly(t *testing.T) {
	caDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(caDir, "anchors", "x", "key.pem", "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := NewAnchorStore(caDir, nil).DeleteKey("x")
	var se *StoreError
	if !errors.As(err, &se) || se.Msg != "cannot delete retired key.pem" || se.Unwrap() == nil {
		t.Errorf("DeleteKey = %v", err)
	}
}

func TestLoadKeyVerifiesTheKeyOnDisk(t *testing.T) {
	caDir := t.TempDir()
	id := oneActive(t, caDir)
	store := NewAnchorStore(caDir, discard())
	held, _ := store.Load()
	a := held[0]
	key, err := store.LoadKey(a)
	if err != nil || !key.PublicKey.Equal(a.Cert.PublicKey) {
		t.Fatalf("LoadKey = %v", err)
	}
	keyPath := filepath.Join(anchorDir(caDir, id), "key.pem")

	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadKey(a); !IsStoreError(err) || !strings.Contains(err.Error(), "active anchor key.pem is invalid") {
		t.Errorf("garbage key: %v", err)
	}

	other, foreign := mintedAnchor(t, t0)
	fk, _ := os.ReadFile(filepath.Join(anchorDir(other, foreign.State.ID), "key.pem"))
	if err := os.WriteFile(keyPath, fk, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = store.LoadKey(a)
	if !IsStoreError(err) || !strings.Contains(err.Error(), "active anchor key.pem does not match cert.pem") {
		t.Errorf("foreign key: %v", err)
	}
	if strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Error("the error leaks key material")
	}
}

func TestStoreErrorFormatting(t *testing.T) {
	if got := (&StoreError{Msg: "plain"}).Error(); got != "plain" {
		t.Errorf("Error() = %q", got)
	}
	inner := errors.New("inner")
	e := &StoreError{Msg: "outer", Err: inner}
	if e.Error() != "outer: inner" || !errors.Is(e, inner) {
		t.Errorf("Error() = %q", e.Error())
	}
	if IsStoreError(inner) || !IsStoreError(e) {
		t.Error("IsStoreError")
	}
}

// failWritesOf makes the atomic write of the named file fail for this test.
func failWritesOf(t *testing.T, name string) {
	t.Helper()
	prev := atomicWrite
	atomicWrite = func(target string, data []byte, mode os.FileMode) error {
		if filepath.Base(target) == name {
			return errors.New("disk full")
		}
		return prev(target, data, mode)
	}
	t.Cleanup(func() { atomicWrite = prev })
}

// A write failing at any step of Create leaves neither the anchor nor its
// staging directory behind, so a half-made anchor is never loaded.
func TestCreateIsAllOrNothing(t *testing.T) {
	for _, file := range []string{"cert.pem", "key.pem", "state.json"} {
		t.Run(file, func(t *testing.T) {
			failWritesOf(t, file)
			caDir := t.TempDir()
			a := anchorsOn(caDir, newClock(t0))
			err := a.Start()
			if !IsStoreError(err) || !strings.Contains(err.Error(), "cannot write "+file+": disk full") {
				t.Fatalf("Start = %v", err)
			}
			if got := entries(t, caDir); len(got) != 0 {
				t.Errorf("entries = %v", got)
			}
			if r := a.Readiness(); r.Up {
				t.Errorf("readiness = %+v", r)
			}
		})
	}
}
