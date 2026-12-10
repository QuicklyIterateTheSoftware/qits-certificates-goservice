package config

import (
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"30s", 30 * time.Second},
		{"24h", 24 * time.Hour},
		{"P1826D", 1826 * 24 * time.Hour},
		{"P30D", 30 * 24 * time.Hour},
		{"P7D", 7 * 24 * time.Hour},
		{"P1D", 24 * time.Hour},
		{"PT30S", 30 * time.Second},
		{"PT10M", 10 * time.Minute},
		{"P1DT12H", 36 * time.Hour},
	}
	for _, tc := range cases {
		got, err := ParseDuration(tc.in)
		if err != nil {
			t.Errorf("ParseDuration(%q) err: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseDuration(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
	if _, err := ParseDuration("bogus"); err == nil {
		t.Error("expected error for invalid duration")
	}
}

func TestLoadValidation(t *testing.T) {
	t.Setenv("QITS_CERTIFICATES_ACME_MODE", "")
	t.Setenv("QITS_DOMAIN", "wohlben.eu")
	if _, err := Load(); err == nil {
		t.Error("expected error when QITS_CERTIFICATES_ACME_MODE is unset")
	}

	t.Setenv("QITS_CERTIFICATES_ACME_MODE", "off")
	t.Setenv("QITS_CERTIFICATES_ACME_WRITER", "false")
	if _, err := Load(); err == nil {
		t.Error("expected error when QITS_CERTIFICATES_ACME_WRITER=false")
	}

	t.Setenv("QITS_CERTIFICATES_ACME_WRITER", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.ACMEMode != "off" || cfg.Domain != "wohlben.eu" || cfg.Environment != "dev" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}
