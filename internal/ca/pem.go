package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

const keyCheckProbe = "qits-certificates key check"

// EncodeCert encodes a DER certificate as a PEM CERTIFICATE block ending with LF.
func EncodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// EncodePKCS8Key encodes a private key as PKCS#8 PEM ("PRIVATE KEY") ending with LF.
func EncodePKCS8Key(key crypto.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal pkcs8 key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseCert parses a single X.509 certificate from PEM bytes.
func ParseCert(data []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a CERTIFICATE PEM block")
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("more than one PEM block in certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

// ParseCertChain parses one or more X.509 certificates from PEM bytes, returning
// the parsed certificates and each block's canonical PEM encoding.
func ParseCertChain(data []byte) ([]*x509.Certificate, []string, error) {
	var certs []*x509.Certificate
	var pems []string
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("unexpected PEM block %q in certificate chain", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse certificate in chain: %w", err)
		}
		certs = append(certs, cert)
		pems = append(pems, string(EncodeCert(block.Bytes)))
		rest = next
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("no CERTIFICATE PEM blocks found")
	}
	return certs, pems, nil
}

// ParsePrivateKey parses a PKCS#8 ("PRIVATE KEY"), SEC1 ("EC PRIVATE KEY"), or
// PKCS#1 ("RSA PRIVATE KEY") PEM private key.
func ParsePrivateKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found for private key")
	}
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse pkcs8 private key: %w", err)
		}
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("unsupported private key type %T", k)
		}
		return signer, nil
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse ec private key: %w", err)
		}
		return k, nil
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse rsa private key: %w", err)
		}
		return k, nil
	default:
		return nil, fmt.Errorf("unsupported private key PEM block %q", block.Type)
	}
}

// ParseECPrivateKey parses an ECDSA private key from PKCS#8 or SEC1 PEM.
func ParseECPrivateKey(data []byte) (*ecdsa.PrivateKey, error) {
	signer, err := ParsePrivateKey(data)
	if err != nil {
		return nil, err
	}
	ec, ok := signer.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected EC private key, got %T", signer)
	}
	return ec, nil
}

// CertSHA256 returns the lower-case hex SHA-256 of a certificate's DER encoding.
func CertSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// PublicKeySHA256 returns the lower-case hex SHA-256 of a public key's SPKI DER encoding.
func PublicKeySHA256(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// SubjectKeyID computes the RFC 5280 method-1 SHA-1 key identifier of a public key
// (SHA-1 of the BIT STRING value inside SubjectPublicKeyInfo), matching BouncyCastle.
func SubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key for SKI: %w", err)
	}
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("unmarshal SPKI for SKI: %w", err)
	}
	sum := sha1.Sum(spki.PublicKey.Bytes)
	return sum[:], nil
}

// VerifyAnchorKeyPair verifies that key is the EC P-384 private key matching cert's
// public key by signing and verifying a fixed probe with SHA-384 + ECDSA.
func VerifyAnchorKeyPair(cert *x509.Certificate, key *ecdsa.PrivateKey) error {
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("anchor certificate public key is not EC")
	}
	if !key.PublicKey.Equal(pub) {
		return errors.New("key does not match certificate public key")
	}
	sum := sha512.Sum384([]byte(keyCheckProbe))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		return fmt.Errorf("key check sign failed: %w", err)
	}
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return errors.New("key check signature did not verify")
	}
	return nil
}

// VerifyKeyMatchesCert checks that key matches cert.PublicKey (ECDSA or RSA).
func VerifyKeyMatchesCert(cert *x509.Certificate, key crypto.Signer) error {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || !k.PublicKey.Equal(pub) {
			return errors.New("EC key does not match certificate public key")
		}
		return nil
	case *rsa.PrivateKey:
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok || !k.PublicKey.Equal(pub) {
			return errors.New("RSA key does not match certificate public key")
		}
		return nil
	default:
		return fmt.Errorf("unsupported private key type %T", key)
	}
}

// FormatSubjectRFC1779 formats an X.509 Name in Java X500Principal.RFC1779 style
// (e.g. "CN=qits platform CA dev 2026-11, O=qits" — space after comma).
func FormatSubjectRFC1779(cert *x509.Certificate) string {
	// Go's pkix.Name.String() outputs RFC 2253 (e.g., "CN=...,O=qits").
	// Java's RFC1779 puts ", " between RDNs.
	var parts []string
	if cert.Subject.CommonName != "" {
		parts = append(parts, "CN="+cert.Subject.CommonName)
	}
	for _, ou := range cert.Subject.OrganizationalUnit {
		parts = append(parts, "OU="+ou)
	}
	for _, o := range cert.Subject.Organization {
		parts = append(parts, "O="+o)
	}
	for _, c := range cert.Subject.Country {
		parts = append(parts, "C="+c)
	}
	if len(parts) > 0 {
		return strings.Join(parts, ", ")
	}
	return cert.Subject.String()
}

// FormatIssuerRFC2253 formats a certificate's Issuer in RFC 2253 style
// (e.g. "CN=qits platform CA dev 2026-11,O=qits" — no space after comma).
func FormatIssuerRFC2253(cert *x509.Certificate) string {
	return cert.Issuer.String()
}

// CheckLeafKey validates that pub is either EC P-256 or RSA >= 2048 bits,
// returning exact Java LeafPolicy error strings on refusal.
func CheckLeafKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return errors.New("the key is EC on a curve other than P-256")
		}
		return nil
	case *rsa.PublicKey:
		if k.N == nil || k.N.Sign() <= 0 {
			return errors.New("the RSA key is malformed")
		}
		bits := k.N.BitLen()
		if bits < 2048 {
			return fmt.Errorf("the RSA key has %d bits, fewer than 2048", bits)
		}
		return nil
	default:
		return errors.New("the key is neither EC P-256 nor RSA")
	}
}
