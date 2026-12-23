package acme

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestValidateOwnNamesNormalisesAndDedupes(t *testing.T) {
	got, err := ValidateOwnNames("Wohlben.EU", []string{"Public.QITS.wohlben.eu.", "public.qits.wohlben.eu", "public.dev.qits.wohlben.eu", "wohlben.eu"}, nil)
	if err != nil {
		t.Fatalf("ValidateOwnNames: %v", err)
	}
	want := []string{"public.qits.wohlben.eu", "public.dev.qits.wohlben.eu", "wohlben.eu"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("names = %v, want %v", got, want)
	}
}

func TestValidateOwnNamesRefusals(t *testing.T) {
	eleven := make([]string, 11)
	for i := range eleven {
		eleven[i] = fmt.Sprintf("h%d.qits.wohlben.eu", i)
	}
	cases := []struct {
		label    string
		names    []string
		wantName string // "" for a refusal of the list as a whole
	}{
		{"wildcard", []string{"public.qits.wohlben.eu", "*.wohlben.eu"}, "*.wohlben.eu"},
		{"outside the domain", []string{"public.example.org"}, "public.example.org"},
		{"suffix without a dot", []string{"evilwohlben.eu"}, "evilwohlben.eu"},
		{"invalid label", []string{"pub_lic.qits.wohlben.eu"}, "pub_lic.qits.wohlben.eu"},
		{"blank", []string{" "}, " "},
		{"empty", nil, ""},
		{"too many", eleven, ""},
	}
	for _, tc := range cases {
		_, err := ValidateOwnNames("wohlben.eu", tc.names, nil)
		var refused *OwnNameError
		if !errors.As(err, &refused) {
			t.Fatalf("%s: err = %v, want *OwnNameError", tc.label, err)
		}
		if refused.Name != tc.wantName {
			t.Errorf("%s: refused name = %q, want %q", tc.label, refused.Name, tc.wantName)
		}
	}
	// Ten distinct names are allowed; duplicates do not count twice.
	if _, err := ValidateOwnNames("wohlben.eu", append(eleven[:10:10], eleven[0]), nil); err != nil {
		t.Fatalf("ten names (one repeated): %v", err)
	}
}

// knows answers for the projects public and qits.
func knows(slug string) (bool, error) { return slug == "public" || slug == "qits", nil }

func TestValidateOwnNamesAllowsTheWildcardOfAKnownProject(t *testing.T) {
	got, err := ValidateOwnNames("Wohlben.EU",
		[]string{"*.Public.wohlben.eu.", "*.public.wohlben.eu", "public.wohlben.eu", "a.b.public.wohlben.eu", "public.qits.wohlben.eu"}, knows)
	if err != nil {
		t.Fatalf("ValidateOwnNames: %v", err)
	}
	want := []string{"*.public.wohlben.eu", "public.wohlben.eu", "a.b.public.wohlben.eu", "public.qits.wohlben.eu"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("names = %v, want %v", got, want)
	}
}

func TestValidateOwnNamesRefusesEveryOtherWildcard(t *testing.T) {
	anyProject := func(string) (bool, error) { return true, nil }
	for _, name := range []string{
		"*", "*.", "*.eu", "*.wohlben.eu", "*..wohlben.eu",
		"*.dev.public.wohlben.eu", "*.*.wohlben.eu", "*.*.public.wohlben.eu", "**.public.wohlben.eu",
		"a*.public.wohlben.eu", "*a.public.wohlben.eu", "a.*.public.wohlben.eu", "*.pub*.wohlben.eu", "*public.wohlben.eu",
		"*.pub_lic.wohlben.eu", "*.-public.wohlben.eu", "*. public.wohlben.eu",
		"*.public.example.org", "*.public.evilwohlben.eu", "*.public.wohlben.eu.example.org",
	} {
		_, err := ValidateOwnNames("wohlben.eu", []string{"public.wohlben.eu", name}, anyProject)
		var refused *OwnNameError
		if !errors.As(err, &refused) || refused.Name != name {
			t.Errorf("%q: err = %v, want it refused by name", name, err)
		}
	}
	_, err := ValidateOwnNames("wohlben.eu", []string{"*.gone.wohlben.eu"}, knows)
	var refused *OwnNameError
	if !errors.As(err, &refused) || refused.Name != "*.gone.wohlben.eu" || refused.Reason != "a wildcard for an unknown project" {
		t.Errorf("unknown project: err = %v", err)
	}
	// Let's Encrypt refuses an order that names a host beside a wildcard covering it, in either order.
	for _, names := range [][]string{
		{"*.public.wohlben.eu", "a.public.wohlben.eu"},
		{"a.public.wohlben.eu", "*.public.wohlben.eu"},
	} {
		_, err := ValidateOwnNames("wohlben.eu", names, knows)
		if !errors.As(err, &refused) || refused.Name != "a.public.wohlben.eu" {
			t.Errorf("%v: err = %v, want the covered name refused", names, err)
		}
	}
}

// Projects that cannot be read refuse a project wildcard, and are not asked for exact names.
func TestValidateOwnNamesFailsClosed(t *testing.T) {
	down := errors.New("database down")
	for label, exists := range map[string]func(string) (bool, error){
		"no lookup":          nil,
		"failing lookup":     func(string) (bool, error) { return false, down },
		"failing with a yes": func(string) (bool, error) { return true, down },
	} {
		got, err := ValidateOwnNames("wohlben.eu", []string{"*.public.wohlben.eu"}, exists)
		if got != nil || !errors.Is(err, ErrProjectsUnknown) || (exists != nil && !errors.Is(err, down)) {
			t.Errorf("%s: %v, %v", label, got, err)
		}
		if _, err := ValidateOwnNames("wohlben.eu", []string{"public.wohlben.eu"}, exists); err != nil {
			t.Errorf("%s: an exact name was refused: %v", label, err)
		}
	}
}
