package config

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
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

func TestOwnSetSettings(t *testing.T) {
	t.Setenv("QITS_CERTIFICATES_ACME_MODE", "off")
	t.Setenv("QITS_DOMAIN", "wohlben.eu")
	t.Setenv("QITS_CERTIFICATES_OWN_REGISTRARS", "")
	t.Setenv("QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.OwnRegistrars) != 1 || cfg.OwnRegistrars[0] != "qits-deployments-goservice" || cfg.OwnOrdersPerWeek != 20 {
		t.Fatalf("defaults: registrars=%v perWeek=%d", cfg.OwnRegistrars, cfg.OwnOrdersPerWeek)
	}

	t.Setenv("QITS_CERTIFICATES_OWN_REGISTRARS", " qits-deployments , qits-orchestrator ,")
	t.Setenv("QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK", "5")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.OwnRegistrars) != 2 || cfg.OwnRegistrars[1] != "qits-orchestrator" || cfg.OwnOrdersPerWeek != 5 {
		t.Fatalf("overrides: registrars=%v perWeek=%d", cfg.OwnRegistrars, cfg.OwnOrdersPerWeek)
	}

	t.Setenv("QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK", "many")
	if _, err := Load(); err == nil {
		t.Fatal("expected an error for a non-numeric QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK")
	}
}

// allKeys are every variable Load reads; each test starts from all of them unset.
var allKeys = []string{
	"QITS_CERTIFICATES_ACME_WRITER", "QITS_CERTIFICATES_ACME_MODE", "QITS_DOMAIN", "QITS_ENVIRONMENT",
	"QITS_HTTP_ADDR", "QITS_TLS_ADDR", "QITS_CERTIFICATES_CA_DIR", "QITS_CERTIFICATES_ACME_PUBLIC_DIR",
	"QITS_CERTIFICATES_ANCHOR_VALIDITY", "QITS_CERTIFICATES_ANCHOR_OVERLAP", "QITS_CERTIFICATES_ANCHOR_RENEW_BEFORE",
	"QITS_CERTIFICATES_LEAF_VALIDITY", "QITS_CERTIFICATES_WORKLOAD_VALIDITY", "QITS_CERTIFICATES_LEAF_REQUESTERS",
	"QITS_CERTIFICATES_OWN_REGISTRARS", "QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK", "QITS_CERTIFICATES_ACME_EMAIL",
	"QITS_CERTIFICATES_ACME_ENVIRONMENTS", "QITS_CERTIFICATES_ACME_ADDITIONAL_NAMES", "QITS_CERTIFICATES_ACME_RENEW_BEFORE",
	"QITS_CERTIFICATES_ACME_RECONCILE_DEBOUNCE", "QITS_CERTIFICATES_ACME_RECONCILE_AT_START",
	"QITS_CERTIFICATES_ACME_HETZNER_API_URL", "QITS_CERTIFICATES_ACME_HETZNER_TOKEN_FILE",
	"QITS_CERTIFICATES_ACME_DNS_TIMEOUT", "QITS_CERTIFICATES_ACME_EXPORT_DIR", "QITS_CERTIFICATES_TEMPORARY_ENABLED",
	"QITS_CERTIFICATES_TEMPORARY_VALIDITY", "QITS_CERTIFICATES_TEMPORARY_AT_START", "QITS_EVENTSTREAM_ENABLED",
	"QITS_DB_RETRY_DEADLINE", "QITS_INGRESS_TLS_ENABLED", "QITS_INGRESS_CORS_ENABLED", "QITS_TLS_CERT_FILE",
	"QITS_TLS_KEY_FILE", "QITS_SERVED_HOSTS",
}

// deployer sets what the deployer sets for this service with tls: wildcard
// (NativeConfigResolutionTest.DEPLOYER), every other variable unset.
func deployer(t *testing.T, extra map[string]string) {
	t.Helper()
	for _, k := range allKeys {
		t.Setenv(k, "")
	}
	for k, v := range map[string]string{
		"QITS_TLS_CERT_FILE": "/run/secrets/qits-tls.crt",
		"QITS_TLS_KEY_FILE":  "/run/secrets/qits-tls.key",
		"QITS_SERVED_HOSTS":  "certificates.qits.wohlben.eu",
		"QITS_DOMAIN":        "wohlben.eu",
		"QITS_ENVIRONMENT":   "dev",
	} {
		t.Setenv(k, v)
	}
	for k, v := range extra {
		t.Setenv(k, v)
	}
}

// NativeConfigResolutionTest#theModeComesOnlyFromTheDeployerAndTheTemporaryCertificateKeepsItsDefaults,
// plus every other default Load fills in.
func TestLoadDefaults(t *testing.T) {
	deployer(t, map[string]string{"QITS_CERTIFICATES_ACME_MODE": "production"})
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	checks := []struct {
		name      string
		got, want any
	}{
		{"mode", cfg.ACMEMode, acme.ModeProduction},
		{"environment", cfg.Environment, "dev"},
		{"addr", cfg.Addr, ":8080"},
		{"tls addr", cfg.TLSAddr, ":443"},
		{"ca dir", cfg.CADir, "/work/ca"},
		{"public dir", cfg.PublicDir, "/work/ca/public"},
		{"anchor validity", cfg.AnchorValidity, 1826 * day},
		{"anchor overlap", cfg.AnchorOverlap, 30 * day},
		{"anchor renew before", cfg.AnchorRenewBefore, 365 * day},
		{"leaf validity", cfg.LeafValidity, 7 * day},
		{"workload validity", cfg.WorkloadValidity, day},
		{"leaf requesters", cfg.LeafRequesters, []string{"dev-qits-egress-goservice", "dev-nodes-control"}},
		{"acme email", cfg.ACMEEmail, "hostmaster@wohlben.eu"},
		{"acme environments", cfg.ACMEEnvironments, []string{"dev"}},
		{"acme additional names", cfg.ACMEAdditionalNames, []string(nil)},
		{"acme renew before", cfg.ACMERenewBefore, 30 * day},
		{"acme debounce", cfg.ACMEDebounce, 30 * time.Second},
		{"reconcile at start", cfg.ACMEReconcileAtStart, true},
		{"hetzner via egress", cfg.HetznerAPIURL, "http://dev-qits-egress-goservice:8081/hetzner/v1/"},
		{"hetzner token file", cfg.HetznerTokenFile, ""},
		{"dns timeout", cfg.ACMEDNSTimeout, 10 * time.Minute},
		{"export dir", cfg.ExportDir, ""},
		{"temporary enabled", cfg.TemporaryEnabled, true},
		{"temporary validity", cfg.TemporaryValidity, 14 * day},
		{"temporary at start", cfg.TemporaryAtStart, true},
		{"eventstream", cfg.EventstreamEnabled, true},
		{"db retry deadline", cfg.DBRetryDeadline, 20 * time.Second},
		{"ingress tls", cfg.Ingress.TLS, true},
		{"ingress cors", cfg.Ingress.CORS, true},
		{"cert file", cfg.Ingress.CertFile, "/run/secrets/qits-tls.crt"},
		{"key file", cfg.Ingress.KeyFile, "/run/secrets/qits-tls.key"},
		{"served hosts", cfg.Ingress.ServedHosts, []string{"certificates.qits.wohlben.eu"}},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.name, c.got, c.want)
		}
	}
}

// NativeConfigResolutionTest#theLiveSettingsTakeEffectInTheNativeImage and
// #theSettingTurnsItOff, plus every override Load reads.
func TestLoadOverrides(t *testing.T) {
	deployer(t, map[string]string{
		"QITS_CERTIFICATES_ACME_WRITER":             "true",
		"QITS_CERTIFICATES_ACME_MODE":               " Staging ",
		"QITS_CERTIFICATES_TEMPORARY_ENABLED":       "false",
		"QITS_INGRESS_TLS_ENABLED":                  "false",
		"QITS_INGRESS_CORS_ENABLED":                 "0",
		"QITS_ENVIRONMENT":                          "prod",
		"QITS_HTTP_ADDR":                            "127.0.0.1:9080",
		"QITS_TLS_ADDR":                             "127.0.0.1:9443",
		"QITS_CERTIFICATES_CA_DIR":                  "/data/ca",
		"QITS_CERTIFICATES_ANCHOR_VALIDITY":         "P365D",
		"QITS_CERTIFICATES_ANCHOR_OVERLAP":          "P7D",
		"QITS_CERTIFICATES_ANCHOR_RENEW_BEFORE":     "P90D",
		"QITS_CERTIFICATES_LEAF_VALIDITY":           "P2D",
		"QITS_CERTIFICATES_WORKLOAD_VALIDITY":       "PT12H",
		"QITS_CERTIFICATES_LEAF_REQUESTERS":         " prod-qits-egress , ,prod-qits-edge",
		"QITS_CERTIFICATES_ACME_EMAIL":              "ops@example.org",
		"QITS_CERTIFICATES_ACME_ENVIRONMENTS":       "prod, staging,",
		"QITS_CERTIFICATES_ACME_ADDITIONAL_NAMES":   "www, api.wohlben.eu",
		"QITS_CERTIFICATES_ACME_RENEW_BEFORE":       "20d",
		"QITS_CERTIFICATES_ACME_RECONCILE_DEBOUNCE": "5",
		"QITS_CERTIFICATES_ACME_RECONCILE_AT_START": "false",
		"QITS_CERTIFICATES_ACME_HETZNER_API_URL":    "http://hetzner.test/v1/",
		"QITS_CERTIFICATES_ACME_HETZNER_TOKEN_FILE": " /run/secrets/hetzner ",
		"QITS_CERTIFICATES_ACME_DNS_TIMEOUT":        "PT1M",
		"QITS_CERTIFICATES_ACME_EXPORT_DIR":         "/export",
		"QITS_CERTIFICATES_TEMPORARY_VALIDITY":      "P1W",
		"QITS_CERTIFICATES_TEMPORARY_AT_START":      "false",
		"QITS_EVENTSTREAM_ENABLED":                  "false",
		"QITS_DB_RETRY_DEADLINE":                    "PT0S",
		"QITS_SERVED_HOSTS":                         "a.example.org, ,b.example.org",
	})
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	checks := []struct {
		name      string
		got, want any
	}{
		{"mode", cfg.ACMEMode, acme.ModeStaging},
		{"environment", cfg.Environment, "prod"},
		{"addr", cfg.Addr, "127.0.0.1:9080"},
		{"tls addr", cfg.TLSAddr, "127.0.0.1:9443"},
		{"public dir follows the ca dir", cfg.PublicDir, "/data/ca/public"},
		{"anchor validity", cfg.AnchorValidity, 365 * day},
		{"anchor overlap", cfg.AnchorOverlap, 7 * day},
		{"anchor renew before", cfg.AnchorRenewBefore, 90 * day},
		{"leaf validity", cfg.LeafValidity, 2 * day},
		{"workload validity", cfg.WorkloadValidity, 12 * time.Hour},
		{"leaf requesters", cfg.LeafRequesters, []string{"prod-qits-egress", "prod-qits-edge"}},
		{"acme email", cfg.ACMEEmail, "ops@example.org"},
		{"acme environments", cfg.ACMEEnvironments, []string{"prod", "staging"}},
		{"acme additional names", cfg.ACMEAdditionalNames, []string{"www.wohlben.eu", "api.wohlben.eu"}},
		{"acme renew before (Quarkus days)", cfg.ACMERenewBefore, 20 * day},
		{"acme debounce (Quarkus seconds)", cfg.ACMEDebounce, 5 * time.Second},
		{"reconcile at start", cfg.ACMEReconcileAtStart, false},
		{"hetzner", cfg.HetznerAPIURL, "http://hetzner.test/v1/"},
		{"hetzner token file", cfg.HetznerTokenFile, "/run/secrets/hetzner"},
		{"dns timeout", cfg.ACMEDNSTimeout, time.Minute},
		{"export dir", cfg.ExportDir, "/export"},
		{"temporary enabled", cfg.TemporaryEnabled, false},
		{"temporary validity", cfg.TemporaryValidity, 7 * day},
		{"temporary at start", cfg.TemporaryAtStart, false},
		{"eventstream", cfg.EventstreamEnabled, false},
		{"db retry deadline", cfg.DBRetryDeadline, time.Duration(0)},
		{"ingress tls", cfg.Ingress.TLS, false},
		{"ingress cors", cfg.Ingress.CORS, false},
		{"served hosts", cfg.Ingress.ServedHosts, []string{"a.example.org", "b.example.org"}},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.name, c.got, c.want)
		}
	}

	// The public dir is its own setting when given.
	t.Setenv("QITS_CERTIFICATES_ACME_PUBLIC_DIR", "/elsewhere")
	if cfg, err = Load(); err != nil || cfg.PublicDir != "/elsewhere" {
		t.Fatalf("public dir = %q, %v", cfg.PublicDir, err)
	}
	// A flag that does not parse keeps its default.
	t.Setenv("QITS_CERTIFICATES_TEMPORARY_ENABLED", "maybe")
	if cfg, err = Load(); err != nil || !cfg.TemporaryEnabled {
		t.Fatalf("temporary enabled = %v, %v; want the default", cfg.TemporaryEnabled, err)
	}
}

func TestDefaultLeafRequestersFollowEnvironment(t *testing.T) {
	deployer(t, map[string]string{
		"QITS_CERTIFICATES_ACME_MODE": "off",
		"QITS_ENVIRONMENT":            "prod",
	})
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"prod-qits-egress-goservice", "prod-nodes-control"}
	if !reflect.DeepEqual(cfg.LeafRequesters, want) {
		t.Fatalf("LeafRequesters = %#v, want %#v", cfg.LeafRequesters, want)
	}
}

// NativeConfigResolutionTest#withoutTheModeTheStartIsRefused,
// #theLiveSettingsTakeEffectInTheNativeImage (writer=false) and every
// other value Load refuses, each naming the variable.
func TestLoadRefuses(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"no mode", map[string]string{}, "QITS_CERTIFICATES_ACME_MODE is required"},
		{"unknown mode", map[string]string{"QITS_CERTIFICATES_ACME_MODE": "prod"}, `invalid ACME mode "prod"`},
		{"follower mode", map[string]string{"QITS_CERTIFICATES_ACME_MODE": "production", "QITS_CERTIFICATES_ACME_WRITER": "FALSE"}, "follower mode, which is gone"},
		{"follower mode as 0", map[string]string{"QITS_CERTIFICATES_ACME_MODE": "production", "QITS_CERTIFICATES_ACME_WRITER": "0"}, "follower mode, which is gone"},
		{"no domain", map[string]string{"QITS_CERTIFICATES_ACME_MODE": "off", "QITS_DOMAIN": " "}, "QITS_DOMAIN is required"},
		{"negative own orders", map[string]string{"QITS_CERTIFICATES_ACME_MODE": "off", "QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK": "-1"}, "QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK"},
		{"wildcard additional name", map[string]string{"QITS_CERTIFICATES_ACME_MODE": "off", "QITS_CERTIFICATES_ACME_ADDITIONAL_NAMES": "*.foo"}, "must not contain wildcards"},
	}
	for _, key := range []string{
		"QITS_CERTIFICATES_ANCHOR_VALIDITY", "QITS_CERTIFICATES_ANCHOR_OVERLAP", "QITS_CERTIFICATES_ANCHOR_RENEW_BEFORE",
		"QITS_CERTIFICATES_LEAF_VALIDITY", "QITS_CERTIFICATES_WORKLOAD_VALIDITY", "QITS_CERTIFICATES_ACME_RENEW_BEFORE",
		"QITS_CERTIFICATES_ACME_RECONCILE_DEBOUNCE", "QITS_CERTIFICATES_ACME_DNS_TIMEOUT",
		"QITS_CERTIFICATES_TEMPORARY_VALIDITY", "QITS_DB_RETRY_DEADLINE",
	} {
		cases = append(cases, struct {
			name string
			env  map[string]string
			want string
		}{"bad " + key, map[string]string{"QITS_CERTIFICATES_ACME_MODE": "off", key: "soon"}, key + `: invalid duration "soon"`})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deployer(t, tc.env)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestParseDurationForms(t *testing.T) {
	ok := []struct {
		in   string
		want time.Duration
	}{
		{"0", 0},
		{"30", 30 * time.Second},
		{"14d", 14 * 24 * time.Hour},
		{"14D", 14 * 24 * time.Hour},
		{" 1h30m ", 90 * time.Minute},
		{"P2W", 14 * 24 * time.Hour},
		{"PT0S", 0},
		{"P0D", 0},
		{"pt0s", 0},
		{"P0DT0H", 0},
		{"pt30s", 30 * time.Second},
		{"PT1H30M15S", time.Hour + 30*time.Minute + 15*time.Second},
		{"P1DT1M", 24*time.Hour + time.Minute},
	}
	for _, tc := range ok {
		got, err := ParseDuration(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"", "P", "PT", "P1", "PD", "P1Y", "P1M", "PT1D", "P1DT", "1x", "Pxyz", "PT1.5S", "d", "P99999999999999999999D"} {
		if got, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) = %v, want an error", in, got)
		}
	}
}
