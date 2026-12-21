package publiccert_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
)

const servedHost = "certificates.qits.example.test"

var ownNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return ownNow }

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Ported from OwnPublicCertificateTest#itStartsOnTheDeployersEcPair / RsaPair:
// the deployer's pair is served as handed over, in whichever key encoding.
func TestOwn443StartsOnTheDeployersPair(t *testing.T) {
	le := letsEncryptCA(t)
	names := []string{"example.test", "*.qits.example.test"}
	for _, tc := range []struct {
		name string
		key  func(t *testing.T) (any, []byte)
	}{
		{"pkcs8 EC", func(t *testing.T) (any, []byte) {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, _ := x509.MarshalPKCS8PrivateKey(k)
			return k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		}},
		{"SEC1 EC", func(t *testing.T) (any, []byte) {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, _ := x509.MarshalECPrivateKey(k)
			return k, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		}},
		{"PKCS1 RSA", func(t *testing.T) (any, []byte) {
			k, _ := rsa.GenerateKey(rand.Reader, 2048)
			return k, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			key, keyPEM := tc.key(t)
			var pub any
			switch k := key.(type) {
			case *ecdsa.PrivateKey:
				pub = &k.PublicKey
			case *rsa.PrivateKey:
				pub = &k.PublicKey
			}
			chain := le.sign(t, names, ownNow.Add(-24*time.Hour), ownNow.Add(60*24*time.Hour), pub)
			certFile := writeFile(t, dir, "tls.crt", chain)
			keyFile := writeFile(t, dir, "tls.key", string(keyPEM))

			own, err := publiccert.LoadOwnPublicCertificate(certFile, keyFile, []string{servedHost}, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			want, err := acme.ParseLoadedPair([]byte(chain), keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			if own.Serial() != want.Serial || want.Serial == "" {
				t.Fatalf("serves serial %q, want %q", own.Serial(), want.Serial)
			}
			got, err := own.GetCertificate(nil)
			if err != nil || got == nil || len(got.Certificate) != 2 {
				t.Fatalf("GetCertificate = %+v, %v; want the deployer's two-certificate chain", got, err)
			}
		})
	}
}

// Ported from OwnPublicCertificateTest#aMissingFileStopsTheStart and
// #aPairItCannotReadIsStillServed: in Go a pair the TLS stack cannot parse at
// all cannot be served, so it stops the start too; a pair only our metadata
// reader refuses (a stray non-certificate block) is still served, without a
// serial, until the store replaces it.
func TestOwn443DeployerFiles(t *testing.T) {
	le := letsEncryptCA(t)
	dir := t.TempDir()
	key, chain := le.issue(t, []string{"*.qits.example.test"}, ownNow.Add(-time.Hour), ownNow.Add(60*24*time.Hour))
	goodCert := writeFile(t, dir, "good.crt", chain)
	goodKey := writeFile(t, dir, "good.key", string(pkcs8(t, key)))
	odd := writeFile(t, dir, "odd.crt", "not a certificate")
	oddKey := writeFile(t, dir, "odd.key", "not a key")
	// tls.X509KeyPair skips foreign blocks; our chain reader refuses them.
	extra := writeFile(t, dir, "extra.crt", chain+string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte{1}})))

	for _, tc := range []struct {
		name, cert, key, wantErr string
	}{
		{"missing certificate", filepath.Join(dir, "gone.crt"), goodKey, "QITS_TLS_CERT_FILE"},
		{"missing key", goodCert, filepath.Join(dir, "gone.key"), "QITS_TLS_KEY_FILE"},
		{"unreadable pair", odd, oddKey, "load initial 443 TLS pair"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := publiccert.LoadOwnPublicCertificate(tc.cert, tc.key, nil, nil, fixedNow, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one naming %s", err, tc.wantErr)
			}
		})
	}

	t.Run("metadata unreadable but servable", func(t *testing.T) {
		logs, log := newLogBuffer()
		own, err := publiccert.LoadOwnPublicCertificate(extra, goodKey, []string{servedHost}, nil, fixedNow, log)
		if err != nil {
			t.Fatal(err)
		}
		if own.Serial() != "" {
			t.Fatalf("serial = %q, want none for an unreadable pair", own.Serial())
		}
		if c, err := own.GetCertificate(nil); err != nil || c == nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		if !strings.Contains(logs.String(), "metadata unreadable") {
			t.Fatalf("no WARN about the unreadable pair: %s", logs)
		}
		// OwnPublicCertificateTest#aStoreCertificateReplacesFilesItCouldNotRead: even
		// a temporary one, since what is held has no serial to compare.
		temp := newIssuerCA(t, "qits platform CA dev 2026-11", "qits").loaded(t,
			[]string{"*.qits.example.test"}, ownNow.Add(-time.Hour), ownNow.Add(14*24*time.Hour))
		if !temp.Temporary {
			t.Fatal("fixture is not temporary")
		}
		if !own.Offer(temp) || own.Serial() != temp.Serial {
			t.Fatalf("a store certificate did not replace the unreadable pair: serial %q", own.Serial())
		}
	})
}

// Which certificate the 443 listener takes (qits-3258, qits-3607).
func TestOwn443Offer(t *testing.T) {
	le := letsEncryptCA(t)
	staging := stagingCA(t)
	platform := newIssuerCA(t, "qits platform CA dev 2026-11", "qits")
	names := []string{"example.test", "*.qits.example.test"}
	valid := func(c *issuerCA, n []string) *acme.LoadedPair {
		return c.loaded(t, n, ownNow.Add(-time.Hour), ownNow.Add(60*24*time.Hour))
	}
	held := valid(le, names)

	for _, tc := range []struct {
		name string
		next *acme.LoadedPair
		want bool
	}{
		{"nothing", nil, false},
		{"staging is never served", valid(staging, names), false},
		{"expired", le.loaded(t, names, ownNow.Add(-48*time.Hour), ownNow), false},
		{"the same serial", held, false},
		{"temporary never replaces Let's Encrypt", valid(platform, names), false},
		{"a served host is not covered", valid(le, []string{"example.test", "*.other.example.test"}), false},
		// OwnPublicCertificateTest#aWildcardCoversOneLabelOnly
		{"a wildcard covers one label only", valid(le, []string{"*.example.test"}), false},
		{"a newer one covering every host", valid(le, names), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs, log := newLogBuffer()
			own := publiccert.NewOwnPublicCertificate([]string{servedHost, "Example.Test"}, nil, fixedNow, log)
			if !own.Offer(held) {
				t.Fatal("the first certificate was refused")
			}
			if got := own.Offer(tc.next); got != tc.want {
				t.Fatalf("Offer = %v, want %v", got, tc.want)
			}
			wantSerial := held.Serial
			if tc.want {
				wantSerial = tc.next.Serial
			}
			if own.Serial() != wantSerial {
				t.Fatalf("serves %q, want %q", own.Serial(), wantSerial)
			}
			if strings.Contains(tc.name, "covered") || strings.Contains(tc.name, "one label") {
				if !strings.Contains(logs.String(), "does not cover served host") {
					t.Fatalf("no WARN naming the uncovered host: %s", logs)
				}
			}
		})
	}

	t.Run("temporary replaces temporary", func(t *testing.T) {
		own := publiccert.NewOwnPublicCertificate([]string{servedHost}, nil, fixedNow, nil)
		first, second := valid(platform, names), valid(platform, names)
		if !own.Offer(first) || !own.Offer(second) || own.Serial() != second.Serial {
			t.Fatalf("serves %q, want the newer temporary %q", own.Serial(), second.Serial)
		}
	})

	t.Run("nil receiver", func(t *testing.T) {
		var own *publiccert.OwnPublicCertificate
		if own.Offer(held) || own.Serial() != "" {
			t.Fatal("a nil 443 source took a certificate")
		}
	})

	t.Run("nothing held and no fallback", func(t *testing.T) {
		own := publiccert.NewOwnPublicCertificate(nil, nil, nil, nil)
		if own.Serial() != "" {
			t.Fatalf("serial %q before any certificate", own.Serial())
		}
		if c, err := own.GetCertificate(&tls.ClientHelloInfo{}); err == nil || c != nil {
			t.Fatalf("GetCertificate = %v, %v; want an error", c, err)
		}
		// The default clock is the wall clock: a pair valid now is taken.
		now := time.Now()
		if !own.Offer(le.loaded(t, []string{"x.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))) {
			t.Fatal("a currently valid pair was refused under the default clock")
		}
	})
}

func exportedFile(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "current", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func versionsIn(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(dir, "versions"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

// Ported from SeedExportTest: current/tls.{crt,key} follow the exported pair
// through an atomic symlink, one version per serial, the same serial is written
// once, old versions are pruned to the previous one, and the key is not
// world-readable.
func TestSeedExport(t *testing.T) {
	if publiccert.NewSeedExport("  ", nil) != nil {
		t.Fatal("a blank directory should disable the export")
	}
	var none *publiccert.SeedExport
	none.Export(&acme.LoadedPair{Serial: "x"}) // a disabled export ignores every pair

	le := letsEncryptCA(t)
	dir := filepath.Join(t.TempDir(), "seed")
	exp := publiccert.NewSeedExport(dir, nil)
	exp.Export(nil)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("exporting nothing created %s: %v", dir, err)
	}

	pairs := make([]*acme.LoadedPair, 3)
	for i := range pairs {
		pairs[i] = le.loaded(t, []string{"*.wohlben.eu"}, ownNow.Add(-time.Hour), ownNow.Add(90*24*time.Hour))
	}

	exp.Export(pairs[0])
	if exportedFile(t, dir, "tls.crt") != pairs[0].ChainPEM || exportedFile(t, dir, "tls.key") != pairs[0].KeyPEM {
		t.Fatal("current/ does not hold the exported pair")
	}
	fi, err := os.Stat(filepath.Join(dir, "current", "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("tls.key mode = %v, want rw-r-----", fi.Mode().Perm())
	}
	if target, _ := os.Readlink(filepath.Join(dir, "current")); target != filepath.Join("versions", pairs[0].Serial) {
		t.Fatalf("current -> %q, want versions/%s", target, pairs[0].Serial)
	}

	// The same serial again writes nothing.
	verDir := filepath.Join(dir, "versions", pairs[0].Serial)
	if err := os.WriteFile(filepath.Join(verDir, "marker"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exp.Export(pairs[0])
	if _, err := os.Stat(filepath.Join(verDir, "marker")); err != nil {
		t.Fatal("re-exporting the same serial rewrote its version")
	}

	// Stray entries in versions/ are left alone by the pruning.
	if err := os.WriteFile(filepath.Join(dir, "versions", "stray-file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(verDir, old, old)
	exp.Export(pairs[1])
	exp.Export(pairs[2])
	want := []string{pairs[1].Serial, pairs[2].Serial, "stray-file"}
	slices.Sort(want)
	if got := versionsIn(t, dir); !slices.Equal(got, want) {
		t.Fatalf("versions = %v, want %v (current plus the previous one)", got, want)
	}
	if exportedFile(t, dir, "tls.crt") != pairs[2].ChainPEM {
		t.Fatal("current/ does not follow the newest export")
	}

	// Going back to a version still on disk only moves the symlink.
	exp.Export(pairs[1])
	if exportedFile(t, dir, "tls.crt") != pairs[1].ChainPEM {
		t.Fatal("current/ did not move back to an existing version")
	}
}

// An export that cannot be written is logged at ERROR and retried with the
// next pair; it never fails the caller.
func TestSeedExportFailureIsLogged(t *testing.T) {
	le := letsEncryptCA(t)
	parent := t.TempDir()
	dir := writeFile(t, parent, "seed", "a file where the directory should be")
	logs, log := newLogBuffer()
	exp := publiccert.NewSeedExport(dir, log)
	pair := le.loaded(t, []string{"*.wohlben.eu"}, ownNow.Add(-time.Hour), ownNow.Add(time.Hour))
	exp.Export(pair)
	if !strings.Contains(logs.String(), "seed export failed") || strings.Contains(logs.String(), "PRIVATE KEY") {
		t.Fatalf("log = %s", logs)
	}

	// Once the directory can be made, the same serial is exported after all.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	exp.Export(pair)
	if exportedFile(t, dir, "tls.crt") != pair.ChainPEM {
		t.Fatal("a failed export was not retried")
	}
}

// Whatever is in the way of a step of the export, the export fails whole,
// logs at ERROR, and the next export of that serial tries again.
func TestSeedExportStepsThatCannotBeTaken(t *testing.T) {
	le := letsEncryptCA(t)
	pair := le.loaded(t, []string{"*.wohlben.eu"}, ownNow.Add(-time.Hour), ownNow.Add(time.Hour))
	for _, tc := range []struct {
		name  string
		block func(t *testing.T, dir string) (unblock func())
	}{
		{"a dangling link where the version goes", func(t *testing.T, dir string) func() {
			target := filepath.Join(dir, "versions", pair.Serial)
			must(t, os.MkdirAll(filepath.Dir(target), 0o755))
			must(t, os.Symlink("nowhere", target))
			return func() { must(t, os.Remove(target)) }
		}},
		{"a directory where the new link goes", func(t *testing.T, dir string) func() {
			p := filepath.Join(dir, ".current-"+pair.Serial, "x")
			must(t, os.MkdirAll(p, 0o755))
			return func() { must(t, os.RemoveAll(filepath.Dir(p))) }
		}},
		{"a directory where current goes", func(t *testing.T, dir string) func() {
			p := filepath.Join(dir, "current", "x")
			must(t, os.MkdirAll(p, 0o755))
			return func() { must(t, os.RemoveAll(filepath.Dir(p))) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "seed")
			unblock := tc.block(t, dir)
			logs, log := newLogBuffer()
			exp := publiccert.NewSeedExport(dir, log)
			exp.Export(pair)
			if !strings.Contains(logs.String(), "seed export failed") {
				t.Fatalf("log = %s", logs)
			}
			if exists(filepath.Join(dir, "versions", ".new-"+pair.Serial)) {
				t.Fatal("a staging directory was left behind")
			}
			unblock()
			exp.Export(pair)
			if exportedFile(t, dir, "tls.key") != pair.KeyPEM {
				t.Fatal("the export was not retried")
			}
		})
	}
}
