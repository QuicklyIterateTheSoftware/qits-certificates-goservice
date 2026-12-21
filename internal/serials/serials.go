package serials

import (
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// Format returns the canonical serial string: lower-case hex of the unsigned
// big-endian integer with no leading zero digits ("0" for zero). A negative
// serial is read as its minimal two's-complement bytes taken unsigned, as
// Java's new BigInteger(1, serial.toByteArray()) does (-1 is "ff").
func Format(n *big.Int) string {
	if n == nil || n.Sign() == 0 {
		return "0"
	}
	if n.Sign() < 0 {
		// The minimal two's-complement width holds the bits of ^n plus a sign bit.
		width := (new(big.Int).Not(n).BitLen() + 1 + 7) / 8 * 8
		u := new(big.Int).Add(n, new(big.Int).Lsh(big.NewInt(1), uint(width)))
		return strings.ToLower(u.Text(16))
	}
	return strings.ToLower(n.Text(16))
}

// Parse normalizes a serial string (stripping whitespace, colons, case, and
// leading zeros) into canonical lower-case hex.
func Parse(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ToLower(s)
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", false
		}
	}
	trimmed := strings.TrimLeft(s, "0")
	if trimmed == "" {
		return "0", true
	}
	return trimmed, true
}

// Same reports whether two serial strings represent the same serial number.
func Same(a, b string) bool {
	pa, okA := Parse(a)
	pb, okB := Parse(b)
	return okA && okB && pa == pb
}

// Random generates a positive 128-bit random serial number with bit 127 set
// (always 16 bytes / 32 hex chars), matching AnchorCrypto.serial.
func Random(rng io.Reader) (*big.Int, error) {
	if rng == nil {
		rng = rand.Reader
	}
	var b [16]byte
	if _, err := io.ReadFull(rng, b[:]); err != nil {
		return nil, fmt.Errorf("serials: reading entropy: %w", err)
	}
	b[0] |= 0x80
	return new(big.Int).SetBytes(b[:]), nil
}
