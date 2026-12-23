package acme

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// MaxSANs is Let's Encrypt's per-certificate SAN limit.
const MaxSANs = 100

var (
	dnsLabelRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	allDigitsRE = regexp.MustCompile(`^[0-9]+$`)
)

// ProjectEntry represents a present project in oldest-first order.
type ProjectEntry struct {
	Slug                 string
	SupportsEnvironments bool
}

// DroppedProject describes a project omitted due to the 100-SAN cap.
type DroppedProject struct {
	Slug  string
	Tiers []string
}

// CappedNames is the computed SAN list and any projects omitted to stay <= 100.
type CappedNames struct {
	Names   []string
	Dropped []DroppedProject
}

// ValidateDomain normalizes and validates the base platform domain (e.g. "wohlben.eu").
func ValidateDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if d == "" {
		return "", fmt.Errorf("domain must not be blank")
	}
	if !isValidDNSName(d) || !strings.Contains(d, ".") {
		return "", fmt.Errorf("domain %q is not a valid DNS name", raw)
	}
	return d, nil
}

// ParseAdditionalNames parses comma/whitespace-separated extra hostnames,
// qualifying single-label or relative names under domain.
func ParseAdditionalNames(raw, domain string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]bool)
	var out []string
	for _, f := range fields {
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f), "."))
		if n == "" {
			continue
		}
		if strings.Contains(n, "*") {
			return nil, fmt.Errorf("additional name %q must not contain wildcards", f)
		}
		if n != domain && !strings.HasSuffix(n, "."+domain) {
			n = n + "." + domain
		}
		if !isValidDNSName(n) {
			return nil, fmt.Errorf("additional name %q is not a valid DNS name", f)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// ComputeCapped computes the canonical SAN list for domain, projects (oldest-first),
// environments (in config order), and additionalNames (already normalized).
// Pinned projects (always ["qits"]) are kept ahead of all others. Once a project
// does not fit within MaxSANs, it and all later projects are dropped as a prefix.
func ComputeCapped(domain string, projects []ProjectEntry, environments, additionalNames []string) (CappedNames, error) {
	d, err := ValidateDomain(domain)
	if err != nil {
		return CappedNames{}, err
	}

	// Ensure "qits" is present (env-less fallback if not in DB yet).
	// Every project slug and environment becomes one label of a wildcard; a value
	// that is not a single DNS label would put a name of another shape on the
	// certificate, so it is refused by name rather than ordered.
	hasQits := false
	for _, p := range projects {
		if !IsValidSlug(p.Slug) {
			return CappedNames{}, fmt.Errorf("project %q is not a DNS label", p.Slug)
		}
		if p.Slug == "qits" {
			hasQits = true
		}
	}
	allProjects := make([]ProjectEntry, len(projects), len(projects)+1)
	copy(allProjects, projects)
	if !hasQits {
		allProjects = append(allProjects, ProjectEntry{Slug: "qits", SupportsEnvironments: false})
	}

	// Normalize environments (deduped, preserving order).
	var envs []string
	seenEnv := map[string]bool{}
	for _, e := range environments {
		e = strings.ToLower(strings.TrimSpace(e))
		if e != "" && !IsValidSlug(e) {
			return CappedNames{}, fmt.Errorf("environment %q is not a DNS label", e)
		}
		if e != "" && !seenEnv[e] {
			seenEnv[e] = true
			envs = append(envs, e)
		}
	}

	// Normalize additionalNames (deduped, preserving order, excluding base names).
	undroppable := map[string]bool{
		d:        true,
		"*." + d: true,
	}
	var extras []string
	for _, a := range additionalNames {
		a = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a), "."))
		if a == "" || undroppable[a] {
			continue
		}
		undroppable[a] = true
		extras = append(extras, a)
	}
	if len(undroppable) > MaxSANs {
		return CappedNames{}, fmt.Errorf("undroppable SANs (%d) exceed %d", len(undroppable), MaxSANs)
	}

	// Build keep order: pinned ("qits") first, then remaining in oldest-first order.
	var ordered []ProjectEntry
	for _, p := range allProjects {
		if p.Slug == "qits" {
			ordered = append(ordered, p)
		}
	}
	for _, p := range allProjects {
		if p.Slug != "qits" {
			ordered = append(ordered, p)
		}
	}

	used := len(undroppable)
	var kept []ProjectEntry
	var dropped []DroppedProject
	dropping := false

	for _, p := range ordered {
		tiers := projectTiers(p, d, envs)
		if !dropping && used+len(tiers) <= MaxSANs {
			used += len(tiers)
			kept = append(kept, p)
		} else {
			dropping = true
			dropped = append(dropped, DroppedProject{Slug: p.Slug, Tiers: tiers})
		}
	}

	// Emit in canonical order:
	// 1. <domain>
	// 2. *.<domain>
	// 3. Kept projects sorted alphabetically: *.<project>.<domain>
	// 4. Kept env-supporting projects sorted alphabetically x envs in config order: *.<env>.<project>.<domain>
	// 5. additionalNames in configured order
	sortedKept := make([]ProjectEntry, len(kept))
	copy(sortedKept, kept)
	sort.Slice(sortedKept, func(i, j int) bool {
		return sortedKept[i].Slug < sortedKept[j].Slug
	})

	var names []string
	names = append(names, d, "*."+d)
	for _, p := range sortedKept {
		names = append(names, fmt.Sprintf("*.%s.%s", p.Slug, d))
	}
	for _, p := range sortedKept {
		if !p.SupportsEnvironments {
			continue
		}
		for _, env := range envs {
			names = append(names, fmt.Sprintf("*.%s.%s.%s", env, p.Slug, d))
		}
	}
	names = append(names, extras...)

	return CappedNames{Names: names, Dropped: dropped}, nil
}

func projectTiers(p ProjectEntry, domain string, envs []string) []string {
	out := []string{fmt.Sprintf("*.%s.%s", p.Slug, domain)}
	if p.SupportsEnvironments {
		for _, env := range envs {
			out = append(out, fmt.Sprintf("*.%s.%s.%s", env, p.Slug, domain))
		}
	}
	return out
}

// CoversDesired reports whether every name in desired is present (case-insensitively)
// in held, and returns the missing names.
func CoversDesired(held, desired []string) (bool, []string) {
	set := make(map[string]bool, len(held))
	for _, h := range held {
		set[strings.ToLower(strings.TrimSpace(h))] = true
	}
	var missing []string
	for _, d := range desired {
		if !set[strings.ToLower(strings.TrimSpace(d))] {
			missing = append(missing, d)
		}
	}
	return len(missing) == 0, missing
}

// CoversHost reports whether any SAN in names matches host (exact case-insensitive
// match or single-label wildcard *.suffix).
func CoversHost(names []string, host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, raw := range names {
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if n == h {
			return true
		}
		if strings.HasPrefix(n, "*.") {
			suffix := n[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) {
				prefix := strings.TrimSuffix(h, suffix)
				if prefix != "" && !strings.Contains(prefix, ".") {
					return true
				}
			}
		}
	}
	return false
}

// IsValidSlug reports whether slug is a valid single DNS label.
func IsValidSlug(slug string) bool {
	return dnsLabelRE.MatchString(slug)
}

func isValidDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !dnsLabelRE.MatchString(l) {
			return false
		}
	}
	return !allDigitsRE.MatchString(labels[len(labels)-1])
}

// MaxOwnNames is the most names an own certificate set may register (qits-3417).
const MaxOwnNames = 10

// OwnNameError refuses an own set's name list. Name is the refused name, or ""
// when the list as a whole is refused (empty, or too long).
type OwnNameError struct {
	Name   string
	Reason string
}

func (e *OwnNameError) Error() string {
	if e.Name == "" {
		return e.Reason
	}
	return fmt.Sprintf("name refused: %s is %s", e.Name, e.Reason)
}

// ErrProjectsUnknown reports that a project wildcard could not be judged,
// because the platform's projects could not be read. The name is not accepted.
var ErrProjectsUnknown = errors.New("the platform's projects cannot be read")

// ProjectWildcard returns the project label of name when it has the one wildcard
// form an own set may name, *.<label>.<domain> (qits-5004). domain and name are
// normalised already.
func ProjectWildcard(domain, name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, "*.")
	if !ok {
		return "", false
	}
	label, ok := strings.CutSuffix(rest, "."+domain)
	if !ok || !IsValidSlug(label) {
		return "", false
	}
	return label, true
}

// ValidateOwnNames normalises an own set's names (lower case, no trailing dot,
// duplicates dropped, order kept) and refuses the list unless every name is
// either an exact, valid DNS name equal to domain or under it, or the wildcard
// *.<project>.<domain> of a project projectExists knows, and there are
// 1..MaxOwnNames of them. Any other wildcard is refused, and so is an exact name
// beside a wildcard that covers it: Let's Encrypt refuses such an order.
//
// projectExists is asked only for a project wildcard. When it is nil or fails,
// the list is refused with an error that wraps ErrProjectsUnknown.
func ValidateOwnNames(domain string, raw []string, projectExists func(slug string) (bool, error)) ([]string, error) {
	d, err := ValidateDomain(domain)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out, wildcards []string
	for _, r := range raw {
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r), "."))
		switch {
		case n == "":
			return nil, &OwnNameError{Name: r, Reason: "blank"}
		case strings.Contains(n, "*"):
			slug, ok := ProjectWildcard(d, n)
			if !ok {
				return nil, &OwnNameError{Name: r, Reason: "a wildcard; an own set names exact hosts or *.{project}." + d}
			}
			if projectExists == nil {
				return nil, ErrProjectsUnknown
			}
			known, err := projectExists(slug)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrProjectsUnknown, err)
			}
			if !known {
				return nil, &OwnNameError{Name: r, Reason: "a wildcard for an unknown project"}
			}
			if !seen[n] {
				wildcards = append(wildcards, n)
			}
		case !isValidDNSName(n):
			return nil, &OwnNameError{Name: r, Reason: "not a valid DNS name"}
		case n != d && !strings.HasSuffix(n, "."+d):
			return nil, &OwnNameError{Name: r, Reason: "not " + d + " or a name under it"}
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, &OwnNameError{Reason: "an own certificate set needs at least one name"}
	}
	for _, n := range out {
		if !strings.HasPrefix(n, "*.") && CoversHost(wildcards, n) {
			return nil, &OwnNameError{Name: n, Reason: "covered by a wildcard in the same list"}
		}
	}
	if len(out) > MaxOwnNames {
		return nil, &OwnNameError{Reason: fmt.Sprintf("an own certificate set names at most %d hosts, not %d", MaxOwnNames, len(out))}
	}
	return out, nil
}
