package serials

import (
	"bytes"
	"math/big"
	"strings"
	"testing"
)

func TestFormatAndParse(t *testing.T) {
	if got := Format(big.NewInt(0)); got != "0" {
		t.Fatalf("Format(0) = %q", got)
	}
	n, _ := new(big.Int).SetString("0000d62b29e2c36936029d1da2921bb6e5", 16)
	if got := Format(n); got != "d62b29e2c36936029d1da2921bb6e5" {
		t.Fatalf("Format = %q", got)
	}

	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"00:D6:2B:29", "d62b29", true},
		{"  000000  ", "0", true},
		{"", "", false},
		{"xyz", "", false},
		{"1234g", "", false},
	}
	for _, tc := range cases {
		got, ok := Parse(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("Parse(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
	if !Same("00:AB:CD", "abcd") {
		t.Error("Same should ignore colons, case, and leading zeros")
	}
}

func TestRandomHasBit127Set(t *testing.T) {
	for i := 0; i < 20; i++ {
		n, err := Random(nil)
		if err != nil {
			t.Fatal(err)
		}
		if n.BitLen() != 128 {
			t.Fatalf("BitLen = %d, want 128", n.BitLen())
		}
		if len(Format(n)) != 32 {
			t.Fatalf("len(Format) = %d, want 32", len(Format(n)))
		}
	}
}

// The live serial of 2026-12-06: 35 hex digits; openssl prints the DER bytes, 0623F14E...
const live = "623f14e625db4adbeb0b7f40cea856549e5"

func TestTheCanonicalFormIsLowerHexWithoutLeadingZeros(t *testing.T) {
	serial, _ := new(big.Int).SetString(live, 16)
	cases := []struct {
		name string
		in   *big.Int
		want string
	}{
		{"the live serial", serial, live},
		{"one", big.NewInt(1), "1"},
		{"minus one is its unsigned bytes", big.NewInt(-1), "ff"},
		{"minus 128 fits one byte", big.NewInt(-128), "80"},
		{"minus 129 needs two", big.NewInt(-129), "ff7f"},
		{"minus 255 needs two", big.NewInt(-255), "ff01"},
		{"minus 2^63", new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 63)), "8000000000000000"},
		{"nil", nil, "0"},
	}
	for _, tc := range cases {
		if got := Format(tc.in); got != tc.want {
			t.Errorf("%s: Format = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestAWrittenSerialIsReadWhateverItsCaseOrLeadingZeros(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"0" + strings.ToUpper(live), live, true},
		{"000" + live, live, true},
		{"00:06:23:F0", "623f0", true},
		{" \t" + live + "\n", live, true},
		{":::", "", false},
		{"not hex", "", false},
		{"", "", false},
		{"   ", "", false},
	}
	for _, tc := range cases {
		got, ok := Parse(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Parse(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
	if !Same("0"+strings.ToUpper(live), live) {
		t.Error("Same ignores case and leading zeros")
	}
	if Same(live, live+"0") {
		t.Error("a different serial is not the same")
	}
	if Same("not hex", "not hex") {
		t.Error("two unreadable serials are not the same")
	}
}

func TestRandomReadsSixteenBytesOfTheGivenEntropy(t *testing.T) {
	n, err := Random(bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if want := "80000000000000000000000000000000"; Format(n) != want {
		t.Errorf("Random(zeros) = %s, want %s: bit 127 is always set", Format(n), want)
	}
	if _, err := Random(bytes.NewReader(make([]byte, 15))); err == nil || !strings.Contains(err.Error(), "serials: reading entropy") {
		t.Errorf("Random(short) = %v", err)
	}
}
