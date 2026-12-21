package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testCA is a throwaway issuer for certificates the tests hand to the store.
type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  string
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test"}},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{key: key, cert: cert, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// issue signs a leaf for pub and returns its PEM followed by the CA's.
func (c *testCA) issue(t *testing.T, pub crypto.PublicKey, serial int64, names []string, notBefore, notAfter time.Time) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + c.pem
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPemCertificateStoreInstallWritesAVersionAndFlipsCurrent(t *testing.T) {
	dir := t.TempDir()
	store := NewPemCertificateStore(dir)
	if store.Dir() != dir {
		t.Fatalf("Dir = %q", store.Dir())
	}
	ca := newTestCA(t, "R11")
	now := time.Now().UTC()

	key1 := newECKey(t)
	first, err := store.Install(key1, ca.issue(t, &key1.PublicKey, 0xA1, []string{"wohlben.eu", "*.wohlben.eu"}, now.Add(-time.Hour), now.Add(time.Hour)), now)
	if err != nil {
		t.Fatalf("Install 1: %v", err)
	}
	if !reflect.DeepEqual(first.Names, []string{"wohlben.eu", "*.wohlben.eu"}) || first.Serial != "a1" {
		t.Fatalf("first = names %v serial %q", first.Names, first.Serial)
	}
	if first.Staging || first.Temporary || !strings.Contains(first.Issuer, "CN=R11") {
		t.Fatalf("flags: staging=%v temporary=%v issuer=%q", first.Staging, first.Temporary, first.Issuer)
	}
	if strings.Count(first.ChainPEM, "BEGIN CERTIFICATE") != 2 || strings.Count(first.CertPEM, "BEGIN CERTIFICATE") != 1 {
		t.Fatalf("chain/cert PEM shape wrong")
	}

	key2 := newECKey(t)
	later := now.Add(time.Second)
	second, err := store.Install(key2, ca.issue(t, &key2.PublicKey, 0xB2, []string{"wohlben.eu"}, now.Add(-time.Hour), now.Add(time.Hour)), later)
	if err != nil {
		t.Fatalf("Install 2: %v", err)
	}

	target, err := os.Readlink(filepath.Join(dir, "current"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.IsAbs(target) || !strings.HasPrefix(target, "versions/") {
		t.Fatalf("current -> %q, want a relative versions/ link", target)
	}
	gens, _ := os.ReadDir(filepath.Join(dir, "versions"))
	if len(gens) != 2 {
		t.Fatalf("generations = %d, want 2", len(gens))
	}
	crt, _ := os.Stat(filepath.Join(dir, "current", certFileName))
	key, _ := os.Stat(filepath.Join(dir, "current", keyFileName))
	if crt.Mode().Perm() != 0o644 || key.Mode().Perm() != 0o640 {
		t.Fatalf("modes cert=%v key=%v", crt.Mode().Perm(), key.Mode().Perm())
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, ".current-*"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary links left: %v", leftovers)
	}

	loaded, err := store.Load()
	if err != nil || loaded == nil {
		t.Fatalf("Load: %v %v", loaded, err)
	}
	if loaded.Serial != second.Serial || loaded.KeyPEM != second.KeyPEM {
		t.Fatalf("Load returned serial %q, want the second install %q", loaded.Serial, second.Serial)
	}
}

func TestPemCertificateStoreInstallRefusals(t *testing.T) {
	ca := newTestCA(t, "R11")
	now := time.Now().UTC()
	key := newECKey(t)
	other := newECKey(t)
	valid := ca.issue(t, &key.PublicKey, 2, []string{"wohlben.eu"}, now.Add(-time.Hour), now.Add(time.Hour))

	cases := []struct {
		label string
		key   crypto.Signer
		chain string
		at    time.Time
		want  string
	}{
		{"no certificate", key, "garbage", now, "parse chain"},
		{"key does not match", other, valid, now, "key check"},
		{"not yet valid", key, valid, now.Add(-2 * time.Hour), "not valid at"},
		{"expired", key, valid, now.Add(2 * time.Hour), "not valid at"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			dir := t.TempDir()
			_, err := NewPemCertificateStore(dir).Install(tc.key, tc.chain, tc.at)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if _, statErr := os.Lstat(filepath.Join(dir, "current")); !os.IsNotExist(statErr) {
				t.Fatalf("a refused install flipped current")
			}
			if strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatalf("error leaks key material: %v", err)
			}
		})
	}
}

func TestPemCertificateStoreInstallFilesystemFailures(t *testing.T) {
	ca := newTestCA(t, "R11")
	now := time.Now().UTC()
	key := newECKey(t)
	chain := ca.issue(t, &key.PublicKey, 3, []string{"wohlben.eu"}, now.Add(-time.Hour), now.Add(time.Hour))

	t.Run("root is a file", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(root, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewPemCertificateStore(root).Install(key, chain, now); err == nil || !strings.Contains(err.Error(), "mkdir versions") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("versions not writable", func(t *testing.T) {
		root := t.TempDir()
		versions := filepath.Join(root, "versions")
		if err := os.Mkdir(versions, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(versions, 0o700) })
		if _, err := NewPemCertificateStore(root).Install(key, chain, now); err == nil || !strings.Contains(err.Error(), "mkdir generation") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("root not writable for the link", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "versions"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(root, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
		if _, err := NewPemCertificateStore(root).Install(key, chain, now); err == nil || !strings.Contains(err.Error(), "temp symlink") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("current is a directory", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "current", "occupied"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := NewPemCertificateStore(root).Install(key, chain, now); err == nil || !strings.Contains(err.Error(), "switch current") {
			t.Fatalf("err = %v", err)
		}
		leftovers, _ := filepath.Glob(filepath.Join(root, ".current-*"))
		if len(leftovers) != 0 {
			t.Fatalf("temporary link left behind: %v", leftovers)
		}
	})
}

func TestPemCertificateStoreLoad(t *testing.T) {
	ca := newTestCA(t, "R11")
	now := time.Now().UTC()
	key := newECKey(t)
	chain := ca.issue(t, &key.PublicKey, 4, []string{"wohlben.eu"}, now.Add(-time.Hour), now.Add(time.Hour))
	keyPEM, _ := x509.MarshalPKCS8PrivateKey(key)
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPEM})

	// layout writes <root>/current/{crt,key}; a nil value leaves the file out, a
	// "dir" value makes a directory in its place.
	layout := func(t *testing.T, crt, k any) string {
		t.Helper()
		root := t.TempDir()
		cur := filepath.Join(root, "current")
		if err := os.MkdirAll(cur, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]any{certFileName: crt, keyFileName: k} {
			switch v := v.(type) {
			case []byte:
				if err := os.WriteFile(filepath.Join(cur, name), v, 0o600); err != nil {
					t.Fatal(err)
				}
			case string:
				if err := os.Mkdir(filepath.Join(cur, name), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}
		return root
	}

	t.Run("no current", func(t *testing.T) {
		pair, err := NewPemCertificateStore(t.TempDir()).Load()
		if pair != nil || err != nil {
			t.Fatalf("pair=%v err=%v", pair, err)
		}
	})
	t.Run("root is a file", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "f")
		_ = os.WriteFile(f, nil, 0o600)
		if _, err := NewPemCertificateStore(f).Load(); err == nil || !strings.Contains(err.Error(), "stat current") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("cert missing", func(t *testing.T) {
		pair, err := NewPemCertificateStore(layout(t, nil, keyBytes)).Load()
		if pair != nil || err != nil {
			t.Fatalf("pair=%v err=%v", pair, err)
		}
	})
	t.Run("key missing", func(t *testing.T) {
		pair, err := NewPemCertificateStore(layout(t, []byte(chain), nil)).Load()
		if pair != nil || err != nil {
			t.Fatalf("pair=%v err=%v", pair, err)
		}
	})
	t.Run("cert unreadable", func(t *testing.T) {
		if _, err := NewPemCertificateStore(layout(t, "dir", keyBytes)).Load(); err == nil || !strings.Contains(err.Error(), "read cert") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("key unreadable", func(t *testing.T) {
		if _, err := NewPemCertificateStore(layout(t, []byte(chain), "dir")).Load(); err == nil || !strings.Contains(err.Error(), "read key") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("pair loads", func(t *testing.T) {
		pair, err := NewPemCertificateStore(layout(t, []byte(chain), keyBytes)).Load()
		if err != nil || pair == nil || pair.Serial != "4" {
			t.Fatalf("pair=%v err=%v", pair, err)
		}
	})
}

func TestParseLoadedPairKeyFormatsAndRefusals(t *testing.T) {
	ca := newTestCA(t, "(STAGING) Ersatz Edamame E1")
	now := time.Now().UTC()

	ecKey := newECKey(t)
	ecChain := ca.issue(t, &ecKey.PublicKey, 5, []string{"wohlben.eu"}, now.Add(-time.Hour), now.Add(time.Hour))
	sec1, _ := x509.MarshalECPrivateKey(ecKey)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaChain := ca.issue(t, &rsaKey.PublicKey, 6, []string{"wohlben.eu"}, now.Add(-time.Hour), now.Add(time.Hour))
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})

	for label, tc := range map[string]struct {
		chain string
		key   []byte
	}{
		"SEC1 EC":    {ecChain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})},
		"PKCS#1 RSA": {rsaChain, pkcs1},
	} {
		pair, err := ParseLoadedPair([]byte(tc.chain), tc.key)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if !strings.HasPrefix(pair.KeyPEM, "-----BEGIN PRIVATE KEY-----") {
			t.Errorf("%s: key not normalised to PKCS#8", label)
		}
		if !pair.Staging || pair.Temporary {
			t.Errorf("%s: staging=%v temporary=%v for issuer %q", label, pair.Staging, pair.Temporary, pair.Issuer)
		}
		if pair.TLSCert.Leaf != pair.Leaf || len(pair.TLSCert.Certificate) != 2 {
			t.Errorf("%s: tls certificate not built from the chain", label)
		}
	}

	refusals := map[string]struct {
		chain string
		key   []byte
	}{
		"bad chain":    {"nope", pkcs1},
		"bad key":      {ecChain, []byte("nope")},
		"key mismatch": {ecChain, pkcs1},
	}
	for label, tc := range refusals {
		if _, err := ParseLoadedPair([]byte(tc.chain), tc.key); err == nil {
			t.Errorf("%s: expected a refusal", label)
		}
	}
}

func TestIssuerClassification(t *testing.T) {
	cases := []struct {
		issuer             string
		staging, temporary bool
	}{
		{"CN=R11,O=Let's Encrypt,C=US", false, false},
		{"CN=(STAGING) Ersatz Edamame E1,O=(STAGING) Let's Encrypt,C=US", true, false},
		{"CN=(staging) lower", true, false},
		{"CN=qits platform CA 2026-12,O=qits", false, true},
		{"O=qits, CN=qits platform CA x", false, true},
		{"CN=qits platform CA", false, false}, // the prefix needs the trailing space and a suffix
		{"OU=CN=qits platform CA x", false, false},
	}
	for _, tc := range cases {
		if got := IsStagingIssuer(tc.issuer); got != tc.staging {
			t.Errorf("IsStagingIssuer(%q) = %v", tc.issuer, got)
		}
		if got := IsTemporaryIssuer(tc.issuer); got != tc.temporary {
			t.Errorf("IsTemporaryIssuer(%q) = %v", tc.issuer, got)
		}
	}
}

func TestWriteFileModeFailures(t *testing.T) {
	dir := t.TempDir()
	if err := writeFileMode(filepath.Join(dir, "missing", "f"), []byte("x"), 0o600); err == nil {
		t.Fatal("open into a missing directory succeeded")
	}
	p := filepath.Join(dir, "f")
	if err := writeFileMode(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", st.Mode().Perm())
	}

	t.Run("write fails", func(t *testing.T) {
		if _, err := os.Stat("/dev/full"); err != nil {
			t.Skip("no /dev/full")
		}
		if err := writeFileMode("/dev/full", []byte("x"), 0o600); err == nil {
			t.Fatal("a write to a full device succeeded")
		}
	})
	t.Run("fsync fails", func(t *testing.T) {
		fifo := filepath.Join(t.TempDir(), "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		// A non-blocking reader lets the writer open; fsync on a pipe is EINVAL.
		r, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if err := writeFileMode(fifo, []byte("x"), 0o600); err == nil {
			t.Fatal("fsync on a pipe succeeded")
		}
	})
}

func TestPemCertificateStoreAFailedWriteLeavesCurrentAlone(t *testing.T) {
	ca := newTestCA(t, "R11")
	now := time.Now().UTC()
	key := newECKey(t)
	chain := ca.issue(t, &key.PublicKey, 7, []string{"wohlben.eu"}, now.Add(-time.Hour), now.Add(time.Hour))

	for _, failing := range []string{certFileName, keyFileName} {
		t.Run(failing, func(t *testing.T) {
			dir := t.TempDir()
			store := NewPemCertificateStore(dir)
			held, err := store.Install(key, chain, now)
			if err != nil {
				t.Fatal(err)
			}
			orig := writeGenerationFile
			t.Cleanup(func() { writeGenerationFile = orig })
			writeGenerationFile = func(path string, data []byte, mode os.FileMode) error {
				if filepath.Base(path) == failing {
					return errors.New("disk full")
				}
				return orig(path, data, mode)
			}
			if _, err := store.Install(key, chain, now.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "disk full") {
				t.Fatalf("err = %v", err)
			}
			got, err := store.Load()
			if err != nil || got == nil || got.KeyPEM != held.KeyPEM || got.ChainPEM != held.ChainPEM {
				t.Fatalf("current moved after a failed write: %v %v", got, err)
			}
		})
	}
}
