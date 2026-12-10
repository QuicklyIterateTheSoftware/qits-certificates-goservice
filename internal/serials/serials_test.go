package serials

import (
	"math/big"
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
