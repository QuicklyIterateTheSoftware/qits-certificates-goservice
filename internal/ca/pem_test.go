package ca

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func selfSigned(t *testing.T, key crypto.Signer, subject pkix.Name) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      subject,
		NotBefore:    t0,
		NotAfter:     t0.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// The readers take PKCS#8, SEC1 and PKCS#1 keys; the writers always emit PKCS#8.
func TestParsePrivateKeyReadsEveryAcceptedEncoding(t *testing.T) {
	ec := ecKey(t, elliptic.P256())
	rk := rsaKey(t, 2048)
	ed := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pkcs8 := func(k any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	sec1, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		pem  []byte
		want crypto.PublicKey
	}{
		{"PKCS#8 EC", pemBlock("PRIVATE KEY", pkcs8(ec)), &ec.PublicKey},
		{"PKCS#8 RSA", pemBlock("PRIVATE KEY", pkcs8(rk)), &rk.PublicKey},
		{"PKCS#8 Ed25519", pemBlock("PRIVATE KEY", pkcs8(ed)), ed.Public()},
		{"SEC1 EC", pemBlock("EC PRIVATE KEY", sec1), &ec.PublicKey},
		{"PKCS#1 RSA", pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk)), &rk.PublicKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, err := ParsePrivateKey(tc.pem)
			if err != nil {
				t.Fatal(err)
			}
			if !k.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(tc.want) {
				t.Error("parsed a different key")
			}
		})
	}

	enc, err := EncodePKCS8Key(ec)
	if err != nil || !strings.HasPrefix(string(enc), "-----BEGIN PRIVATE KEY-----\n") || !strings.HasSuffix(string(enc), "-----\n") {
		t.Fatalf("EncodePKCS8Key = %q, %v", enc, err)
	}
	back, err := ParseECPrivateKey(enc)
	if err != nil || !back.Equal(ec) {
		t.Errorf("round trip: %v", err)
	}
	if back, err := ParseECPrivateKey(pemBlock("EC PRIVATE KEY", sec1)); err != nil || !back.Equal(ec) {
		t.Errorf("SEC1 through ParseECPrivateKey: %v", err)
	}
}

func TestParsePrivateKeyRefusesMalformedInput(t *testing.T) {
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xder, err := x509.MarshalPKCS8PrivateKey(x25519)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", nil, "no PEM block found"},
		{"not PEM", []byte("garbage"), "no PEM block found"},
		{"a certificate", pemBlock("CERTIFICATE", []byte{1}), `unsupported private key PEM block "CERTIFICATE"`},
		{"bad PKCS#8", pemBlock("PRIVATE KEY", []byte{1, 2, 3}), "parse pkcs8 private key"},
		{"bad SEC1", pemBlock("EC PRIVATE KEY", []byte{1, 2, 3}), "parse ec private key"},
		{"bad PKCS#1", pemBlock("RSA PRIVATE KEY", []byte{1, 2, 3}), "parse rsa private key"},
		{"PKCS#8 that cannot sign", pemBlock("PRIVATE KEY", xder), "unsupported private key type *ecdh.PrivateKey"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, err := ParsePrivateKey(tc.in)
			if k != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ParsePrivateKey = %v, %v; want error containing %q", k, err, tc.want)
			}
			if _, err2 := ParseECPrivateKey(tc.in); err2 == nil || err2.Error() != err.Error() {
				t.Errorf("ParseECPrivateKey = %v", err2)
			}
		})
	}
	rk := pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey(t, 2048)))
	if _, err := ParseECPrivateKey(rk); err == nil || !strings.Contains(err.Error(), "expected EC private key, got *rsa.PrivateKey") {
		t.Errorf("ParseECPrivateKey(RSA) = %v", err)
	}
}

func TestEncodePKCS8KeyRefusesAnUnknownKey(t *testing.T) {
	if b, err := EncodePKCS8Key(struct{}{}); b != nil || err == nil || !strings.Contains(err.Error(), "marshal pkcs8 key") {
		t.Errorf("EncodePKCS8Key = %q, %v", b, err)
	}
}

func TestParseCertAndChain(t *testing.T) {
	a := selfSigned(t, ecKey(t, elliptic.P256()), pkix.Name{CommonName: "a"})
	b := selfSigned(t, ecKey(t, elliptic.P256()), pkix.Name{CommonName: "b"})
	pa, pb := EncodeCert(a.Raw), EncodeCert(b.Raw)

	got, err := ParseCert(pa)
	if err != nil || !got.Equal(a) {
		t.Fatalf("ParseCert = %v", err)
	}
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"not PEM":          {[]byte("garbage"), "not a CERTIFICATE PEM block"},
		"a key":            {pemBlock("PRIVATE KEY", []byte{1}), "not a CERTIFICATE PEM block"},
		"two certificates": {append(append([]byte{}, pa...), pb...), "more than one PEM block"},
		"broken DER":       {pemBlock("CERTIFICATE", []byte{1, 2}), "parse certificate"},
	} {
		if c, err := ParseCert(tc.in); c != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParseCert(%s) = %v; want %q", name, err, tc.want)
		}
	}

	// The chain re-encodes each block canonically, whatever the input's line endings.
	crlf := strings.ReplaceAll(string(pa), "\n", "\r\n") + string(pb)
	certs, pems, err := ParseCertChain([]byte(crlf))
	if err != nil || len(certs) != 2 || !certs[0].Equal(a) || !certs[1].Equal(b) {
		t.Fatalf("ParseCertChain = %d, %v", len(certs), err)
	}
	if pems[0] != string(pa) || pems[1] != string(pb) {
		t.Error("chain PEMs are not canonical")
	}
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"empty":         {nil, "no CERTIFICATE PEM blocks found"},
		"a key inside":  {append(append([]byte{}, pa...), pemBlock("PRIVATE KEY", []byte{1})...), `unexpected PEM block "PRIVATE KEY"`},
		"broken inside": {append(append([]byte{}, pa...), pemBlock("CERTIFICATE", []byte{1})...), "parse certificate in chain"},
	} {
		if c, p, err := ParseCertChain(tc.in); c != nil || p != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParseCertChain(%s) = %v; want %q", name, err, tc.want)
		}
	}
}

func TestKeyIdentifiersAndDigests(t *testing.T) {
	k := ecKey(t, elliptic.P256())
	cert := selfSigned(t, k, pkix.Name{CommonName: "x"})

	if got := CertSHA256(cert); len(got) != 64 || got != strings.ToLower(got) {
		t.Errorf("CertSHA256 = %q", got)
	}
	h, err := PublicKeySHA256(&k.PublicKey)
	if err != nil || len(h) != 64 {
		t.Errorf("PublicKeySHA256 = %q, %v", h, err)
	}
	if _, err := PublicKeySHA256(struct{}{}); err == nil {
		t.Error("PublicKeySHA256 of an unknown key")
	}

	// RFC 5280 method 1: SHA-1 of the subjectPublicKey BIT STRING, which for EC
	// is the uncompressed point.
	ski, err := SubjectKeyID(&k.PublicKey)
	point, _ := k.PublicKey.Bytes()
	want := sha1.Sum(point)
	if err != nil || string(ski) != string(want[:]) {
		t.Errorf("SubjectKeyID = %x, %v; want %x", ski, err, want)
	}
	if _, err := SubjectKeyID(struct{}{}); err == nil || !strings.Contains(err.Error(), "marshal public key for SKI") {
		t.Errorf("SubjectKeyID of an unknown key = %v", err)
	}
}

func TestVerifyAnchorKeyPair(t *testing.T) {
	k := ecKey(t, elliptic.P384())
	cert := selfSigned(t, k, pkix.Name{CommonName: "anchor"})
	if err := VerifyAnchorKeyPair(cert, k); err != nil {
		t.Errorf("own key: %v", err)
	}
	if err := VerifyAnchorKeyPair(cert, ecKey(t, elliptic.P384())); err == nil || err.Error() != "key does not match certificate public key" {
		t.Errorf("foreign key: %v", err)
	}
	rsaCert := selfSigned(t, rsaKey(t, 2048), pkix.Name{CommonName: "rsa"})
	if err := VerifyAnchorKeyPair(rsaCert, k); err == nil || err.Error() != "anchor certificate public key is not EC" {
		t.Errorf("RSA certificate: %v", err)
	}
}

func TestVerifyKeyMatchesCert(t *testing.T) {
	ec := ecKey(t, elliptic.P256())
	rk := rsaKey(t, 2048)
	ecCert := selfSigned(t, ec, pkix.Name{CommonName: "ec"})
	rsaCert := selfSigned(t, rk, pkix.Name{CommonName: "rsa"})
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		name string
		cert *x509.Certificate
		key  crypto.Signer
		want string
	}{
		{"EC match", ecCert, ec, ""},
		{"RSA match", rsaCert, rk, ""},
		{"EC mismatch", ecCert, ecKey(t, elliptic.P256()), "EC key does not match certificate public key"},
		{"EC key, RSA cert", rsaCert, ec, "EC key does not match certificate public key"},
		{"RSA key, EC cert", ecCert, rk, "RSA key does not match certificate public key"},
		{"Ed25519 key", ecCert, ed, "unsupported private key type ed25519.PrivateKey"},
	}
	for _, tc := range cases {
		err := VerifyKeyMatchesCert(tc.cert, tc.key)
		if (tc.want == "" && err != nil) || (tc.want != "" && (err == nil || err.Error() != tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestSubjectAndIssuerFormatting(t *testing.T) {
	k := ecKey(t, elliptic.P256())
	cases := []struct {
		subject pkix.Name
		rfc1779 string
		rfc2253 string
	}{
		{pkix.Name{CommonName: "qits platform CA dev 2026-11", Organization: []string{"qits"}},
			"CN=qits platform CA dev 2026-11, O=qits", "CN=qits platform CA dev 2026-11,O=qits"},
		{pkix.Name{CommonName: "c", OrganizationalUnit: []string{"ou"}, Organization: []string{"o"}, Country: []string{"DE"}},
			"CN=c, OU=ou, O=o, C=DE", "CN=c,OU=ou,O=o,C=DE"},
		// Nothing of the four: fall back to Go's own rendering.
		{pkix.Name{Locality: []string{"Berlin"}}, "L=Berlin", "L=Berlin"},
	}
	for _, tc := range cases {
		cert := selfSigned(t, k, tc.subject)
		if got := FormatSubjectRFC1779(cert); got != tc.rfc1779 {
			t.Errorf("FormatSubjectRFC1779 = %q, want %q", got, tc.rfc1779)
		}
		if got := FormatIssuerRFC2253(cert); got != tc.rfc2253 {
			t.Errorf("FormatIssuerRFC2253 = %q, want %q", got, tc.rfc2253)
		}
	}
}

func TestCheckLeafKey(t *testing.T) {
	cases := []struct {
		name string
		pub  crypto.PublicKey
		want string
	}{
		{"P-256", &ecKey(t, elliptic.P256()).PublicKey, ""},
		{"RSA 2048", &rsaKey(t, 2048).PublicKey, ""},
		{"P-384", &ecKey(t, elliptic.P384()).PublicKey, "the key is EC on a curve other than P-256"},
		{"RSA 1024", &rsaKey(t, 1024).PublicKey, "the RSA key has 1024 bits, fewer than 2048"},
		{"RSA without modulus", &rsa.PublicKey{E: 65537}, "the RSA key is malformed"},
		{"RSA with negative modulus", &rsa.PublicKey{N: big.NewInt(-5), E: 65537}, "the RSA key is malformed"},
		{"Ed25519", ed25519.PublicKey(make([]byte, 32)), "the key is neither EC P-256 nor RSA"},
		{"ECDSA struct value", ecdsa.PublicKey{}, "the key is neither EC P-256 nor RSA"},
	}
	for _, tc := range cases {
		err := CheckLeafKey(tc.pub)
		if (tc.want == "" && err != nil) || (tc.want != "" && (err == nil || err.Error() != tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}
