package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
)

// Config holds all runtime settings loaded from environment variables.
type Config struct {
	Domain      string
	Environment string

	Addr    string // plain HTTP (:8080)
	TLSAddr string // the one TLS port (:443), key API included (qits-3607)

	CADir     string
	PublicDir string

	AnchorValidity    time.Duration
	AnchorOverlap     time.Duration
	AnchorRenewBefore time.Duration
	LeafValidity      time.Duration
	WorkloadValidity  time.Duration
	LeafRequesters    []string

	// OwnRegistrars are the applications that may register and drop own
	// certificate sets (qits-3417); OwnOrdersPerWeek caps the Let's Encrypt
	// orders placed for own sets in any rolling 7 days.
	OwnRegistrars    []string
	OwnOrdersPerWeek int

	ACMEMode             acme.Mode
	ACMEEmail            string
	ACMEEnvironments     []string
	ACMEAdditionalNames  []string
	ACMERenewBefore      time.Duration
	ACMEDebounce         time.Duration
	ACMEReconcileAtStart bool
	HetznerAPIURL        string
	HetznerTokenFile     string
	ACMEDNSTimeout       time.Duration
	ExportDir            string

	TemporaryEnabled  bool
	TemporaryValidity time.Duration
	TemporaryAtStart  bool

	EventstreamEnabled bool
	DBRetryDeadline    time.Duration

	Ingress struct {
		TLS         bool
		CORS        bool
		CertFile    string
		KeyFile     string
		ServedHosts []string
	}
}

// Load reads and validates all configuration from the process environment.
// Fails fast on missing required values or invalid durations/modes.
func Load() (Config, error) {
	var cfg Config

	// Follower mode is gone (qits-3257): explicit false MUST fail startup.
	if rawWriter := strings.TrimSpace(os.Getenv("QITS_CERTIFICATES_ACME_WRITER")); rawWriter != "" {
		if strings.EqualFold(rawWriter, "false") || rawWriter == "0" {
			return cfg, errors.New("QITS_CERTIFICATES_ACME_WRITER=false selects follower mode, which is gone")
		}
	}

	rawMode := strings.TrimSpace(os.Getenv("QITS_CERTIFICATES_ACME_MODE"))
	if rawMode == "" {
		return cfg, errors.New("QITS_CERTIFICATES_ACME_MODE is required (off, staging, or production)")
	}
	mode, err := acme.ParseMode(rawMode)
	if err != nil {
		return cfg, err
	}
	cfg.ACMEMode = mode

	cfg.Domain = strings.TrimSpace(os.Getenv("QITS_DOMAIN"))
	if cfg.Domain == "" {
		return cfg, errors.New("QITS_DOMAIN is required")
	}
	cfg.Environment = envOr("QITS_ENVIRONMENT", "dev")

	cfg.Addr = envOr("QITS_HTTP_ADDR", ":8080")
	cfg.TLSAddr = envOr("QITS_TLS_ADDR", ":443")

	cfg.CADir = envOr("QITS_CERTIFICATES_CA_DIR", "/work/ca")
	cfg.PublicDir = envOr("QITS_CERTIFICATES_ACME_PUBLIC_DIR", cfg.CADir+"/public")

	if cfg.AnchorValidity, err = envDuration("QITS_CERTIFICATES_ANCHOR_VALIDITY", 1826*24*time.Hour); err != nil {
		return cfg, err
	}
	if cfg.AnchorOverlap, err = envDuration("QITS_CERTIFICATES_ANCHOR_OVERLAP", 30*24*time.Hour); err != nil {
		return cfg, err
	}
	if cfg.AnchorRenewBefore, err = envDuration("QITS_CERTIFICATES_ANCHOR_RENEW_BEFORE", 365*24*time.Hour); err != nil {
		return cfg, err
	}
	if cfg.LeafValidity, err = envDuration("QITS_CERTIFICATES_LEAF_VALIDITY", 7*24*time.Hour); err != nil {
		return cfg, err
	}
	if cfg.WorkloadValidity, err = envDuration("QITS_CERTIFICATES_WORKLOAD_VALIDITY", 24*time.Hour); err != nil {
		return cfg, err
	}

	reqRaw := envOr("QITS_CERTIFICATES_LEAF_REQUESTERS", cfg.Environment+"-qits-egress-goservice,"+cfg.Environment+"-nodes-control")
	for _, r := range strings.Split(reqRaw, ",") {
		if t := strings.TrimSpace(r); t != "" {
			cfg.LeafRequesters = append(cfg.LeafRequesters, t)
		}
	}

	for _, r := range strings.Split(envOr("QITS_CERTIFICATES_OWN_REGISTRARS", "qits-deployments-goservice"), ",") {
		if t := strings.TrimSpace(r); t != "" {
			cfg.OwnRegistrars = append(cfg.OwnRegistrars, t)
		}
	}
	cfg.OwnOrdersPerWeek = 20
	if raw := strings.TrimSpace(os.Getenv("QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return cfg, fmt.Errorf("QITS_CERTIFICATES_OWN_ORDERS_PER_WEEK: %q is not a count", raw)
		}
		cfg.OwnOrdersPerWeek = n
	}

	cfg.ACMEEmail = envOr("QITS_CERTIFICATES_ACME_EMAIL", "hostmaster@"+cfg.Domain)
	envRaw := envOr("QITS_CERTIFICATES_ACME_ENVIRONMENTS", cfg.Environment)
	for _, e := range strings.Split(envRaw, ",") {
		if t := strings.TrimSpace(e); t != "" {
			cfg.ACMEEnvironments = append(cfg.ACMEEnvironments, t)
		}
	}
	if addRaw := strings.TrimSpace(os.Getenv("QITS_CERTIFICATES_ACME_ADDITIONAL_NAMES")); addRaw != "" {
		cfg.ACMEAdditionalNames, err = acme.ParseAdditionalNames(addRaw, strings.ToLower(cfg.Domain))
		if err != nil {
			return cfg, err
		}
	}
	if cfg.ACMERenewBefore, err = envDuration("QITS_CERTIFICATES_ACME_RENEW_BEFORE", 30*24*time.Hour); err != nil {
		return cfg, err
	}
	if cfg.ACMEDebounce, err = envDuration("QITS_CERTIFICATES_ACME_RECONCILE_DEBOUNCE", 30*time.Second); err != nil {
		return cfg, err
	}
	cfg.ACMEReconcileAtStart = envBool("QITS_CERTIFICATES_ACME_RECONCILE_AT_START", true)
	cfg.HetznerAPIURL = envOr("QITS_CERTIFICATES_ACME_HETZNER_API_URL",
		fmt.Sprintf("http://%s-qits-egress-goservice:8081/hetzner/v1/", cfg.Environment))
	cfg.HetznerTokenFile = strings.TrimSpace(os.Getenv("QITS_CERTIFICATES_ACME_HETZNER_TOKEN_FILE"))
	if cfg.ACMEDNSTimeout, err = envDuration("QITS_CERTIFICATES_ACME_DNS_TIMEOUT", 10*time.Minute); err != nil {
		return cfg, err
	}
	cfg.ExportDir = strings.TrimSpace(os.Getenv("QITS_CERTIFICATES_ACME_EXPORT_DIR"))

	cfg.TemporaryEnabled = envBool("QITS_CERTIFICATES_TEMPORARY_ENABLED", true)
	if cfg.TemporaryValidity, err = envDuration("QITS_CERTIFICATES_TEMPORARY_VALIDITY", 14*24*time.Hour); err != nil {
		return cfg, err
	}
	cfg.TemporaryAtStart = envBool("QITS_CERTIFICATES_TEMPORARY_AT_START", true)

	cfg.EventstreamEnabled = envBool("QITS_EVENTSTREAM_ENABLED", true)
	if cfg.DBRetryDeadline, err = envDuration("QITS_DB_RETRY_DEADLINE", 20*time.Second); err != nil {
		return cfg, err
	}

	cfg.Ingress.TLS = envBool("QITS_INGRESS_TLS_ENABLED", true)
	cfg.Ingress.CORS = envBool("QITS_INGRESS_CORS_ENABLED", true)
	cfg.Ingress.CertFile = strings.TrimSpace(os.Getenv("QITS_TLS_CERT_FILE"))
	cfg.Ingress.KeyFile = strings.TrimSpace(os.Getenv("QITS_TLS_KEY_FILE"))
	if hostsRaw := strings.TrimSpace(os.Getenv("QITS_SERVED_HOSTS")); hostsRaw != "" {
		for _, h := range strings.Split(hostsRaw, ",") {
			if t := strings.TrimSpace(h); t != "" {
				cfg.Ingress.ServedHosts = append(cfg.Ingress.ServedHosts, t)
			}
		}
	}

	return cfg, nil
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	d, err := ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

// ParseDuration accepts Go durations (e.g. "30s", "24h"), ISO-8601 durations
// used by Java configs (e.g. "P1826D", "P30D", "PT30S", "PT10M", "P1DT12H"),
// and the two short forms Quarkus' duration converter took from the same
// variables: a bare number of seconds ("30") and a number of days ("14d").
func ParseDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	if days, ok := strings.CutSuffix(strings.ToLower(s), "d"); ok {
		if n, err := strconv.ParseInt(days, 10, 64); err == nil {
			return time.Duration(n) * 24 * time.Hour, nil
		}
	}
	upper := strings.ToUpper(s)
	if !strings.HasPrefix(upper, "P") {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	rest := upper[1:]
	var total time.Duration
	datePart, timePart, hasT := strings.Cut(rest, "T")
	if datePart != "" {
		d, err := parseISOUnit(datePart, map[byte]time.Duration{
			'D': 24 * time.Hour,
			'W': 7 * 24 * time.Hour,
		})
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
		}
		total += d
	}
	if hasT {
		if timePart == "" {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		d, err := parseISOUnit(timePart, map[byte]time.Duration{
			'H': time.Hour,
			'M': time.Minute,
			'S': time.Second,
		})
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
		}
		total += d
	}
	if datePart == "" && !hasT {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	return total, nil
}

func parseISOUnit(part string, units map[byte]time.Duration) (time.Duration, error) {
	var total time.Duration
	i := 0
	for i < len(part) {
		j := i
		for j < len(part) && part[j] >= '0' && part[j] <= '9' {
			j++
		}
		if j == i || j >= len(part) {
			return 0, fmt.Errorf("unexpected token in %q", part)
		}
		n, err := strconv.ParseInt(part[i:j], 10, 64)
		if err != nil {
			return 0, err
		}
		mult, ok := units[part[j]]
		if !ok {
			return 0, fmt.Errorf("unsupported unit %q", part[j])
		}
		total += time.Duration(n) * mult
		i = j + 1
	}
	return total, nil
}
