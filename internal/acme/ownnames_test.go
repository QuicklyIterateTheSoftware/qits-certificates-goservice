package acme

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestValidateOwnNamesNormalisesAndDedupes(t *testing.T) {
	got, err := ValidateOwnNames("Wohlben.EU", []string{"Public.QITS.wohlben.eu.", "public.qits.wohlben.eu", "public.dev.qits.wohlben.eu", "wohlben.eu"})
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
		{"wildcard", []string{"public.qits.wohlben.eu", "*.qits.wohlben.eu"}, "*.qits.wohlben.eu"},
		{"outside the domain", []string{"public.example.org"}, "public.example.org"},
		{"suffix without a dot", []string{"evilwohlben.eu"}, "evilwohlben.eu"},
		{"invalid label", []string{"pub_lic.qits.wohlben.eu"}, "pub_lic.qits.wohlben.eu"},
		{"blank", []string{" "}, " "},
		{"empty", nil, ""},
		{"too many", eleven, ""},
	}
	for _, tc := range cases {
		_, err := ValidateOwnNames("wohlben.eu", tc.names)
		var refused *OwnNameError
		if !errors.As(err, &refused) {
			t.Fatalf("%s: err = %v, want *OwnNameError", tc.label, err)
		}
		if refused.Name != tc.wantName {
			t.Errorf("%s: refused name = %q, want %q", tc.label, refused.Name, tc.wantName)
		}
	}
	// Ten distinct names are allowed; duplicates do not count twice.
	if _, err := ValidateOwnNames("wohlben.eu", append(eleven[:10:10], eleven[0])); err != nil {
		t.Fatalf("ten names (one repeated): %v", err)
	}
}
