package acme

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// envless / withEnvironments build an oldest-first project list, mirroring the
// Java suite's helpers.
func envless(slugs ...string) []ProjectEntry          { return flagged(slugs, false) }
func withEnvironments(slugs ...string) []ProjectEntry { return flagged(slugs, true) }

func flagged(slugs []string, env bool) []ProjectEntry {
	out := make([]ProjectEntry, 0, len(slugs))
	for _, s := range slugs {
		out = append(out, ProjectEntry{Slug: s, SupportsEnvironments: env})
	}
	return out
}

// projectSlugs returns project-0..project-<count-1> in the sorted order a
// projection hands them over in.
func projectSlugs(count int) []string {
	out := make([]string, count)
	for i := range out {
		out[i] = fmt.Sprintf("project-%d", i)
	}
	sort.Strings(out)
	return out
}

func mustCapped(t *testing.T, envs []string, projects []ProjectEntry, extras []string) CappedNames {
	t.Helper()
	res, err := ComputeCapped("wohlben.eu", projects, envs, extras)
	if err != nil {
		t.Fatalf("ComputeCapped: %v", err)
	}
	return res
}

func droppedSlugs(c CappedNames) []string {
	var out []string
	for _, d := range c.Dropped {
		out = append(out, d.Slug)
	}
	return out
}

func TestComputeCappedWithoutProjectsIsApexWildcardAndThePinnedPlatform(t *testing.T) {
	// Java: withoutAnyProjectTheSetIsTheApexAndItsWildcard. The Go port always
	// carries the pinned `qits` project (env-less until the projection knows it),
	// and an environment alone is never a top-level tier.
	got := mustCapped(t, []string{"prod", "dev"}, nil, nil)
	want := []string{"wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu"}
	if !reflect.DeepEqual(got.Names, want) {
		t.Fatalf("Names = %v, want %v", got.Names, want)
	}
}

func TestComputeCappedRefusesLabelsThatEscapeTheCertificateShape(t *testing.T) {
	cases := []struct {
		label    string
		envs     []string
		projects []ProjectEntry
		offender string
	}{
		{"environment with a dot", []string{"project.dev"}, nil, "project.dev"},
		{"environment with an underscore", []string{"de_v"}, nil, "de_v"},
		{"project slug with a dot", []string{"prod"}, envless("acme.evil"), "acme.evil"},
		{"project slug upper case", []string{"prod"}, envless("Acme"), "Acme"},
		{"project slug after qits", []string{"prod"}, envless("qits", "acme.evil"), "acme.evil"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			_, err := ComputeCapped("wohlben.eu", tc.projects, tc.envs, nil)
			if err == nil || !strings.Contains(err.Error(), tc.offender) {
				t.Fatalf("err = %v, want a refusal naming %q", err, tc.offender)
			}
		})
	}
}

func TestComputeCappedRefusesAnInvalidDomain(t *testing.T) {
	for _, d := range []string{"", "  ", "localhost", "bad_domain.eu", "wohlben.123"} {
		if _, err := ComputeCapped(d, nil, nil, nil); err == nil {
			t.Errorf("domain %q: expected a refusal", d)
		}
	}
}

func TestComputeCappedAdditionalNames(t *testing.T) {
	// Java: carriesTheNamesNoWildcardCanReach, normalizesCaseWhitespaceAndBlanks...,
	// withoutAdditionalNamesTheDerivedSetIsUntouched.
	base := mustCapped(t, []string{"prod"}, nil, nil)
	if got := mustCapped(t, []string{"prod"}, nil, []string{}); !reflect.DeepEqual(got.Names, base.Names) {
		t.Fatalf("empty additional names changed the set: %v vs %v", got.Names, base.Names)
	}

	got := mustCapped(t, []string{"prod"}, nil,
		[]string{"  Status.ACME.wohlben.eu.  ", "", "status.acme.wohlben.eu", "wohlben.eu", "*.wohlben.eu", "status.gizmo.wohlben.eu"})
	want := []string{"wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu", "status.acme.wohlben.eu", "status.gizmo.wohlben.eu"}
	if !reflect.DeepEqual(got.Names, want) {
		t.Fatalf("Names = %v, want %v", got.Names, want)
	}
}

func TestParseAdditionalNames(t *testing.T) {
	cases := []struct {
		label string
		raw   string
		want  []string
	}{
		{"blank", "   ", nil},
		{"relative and whole spelling are one name", "status.acme, status.acme.wohlben.eu.", []string{"status.acme.wohlben.eu"}},
		{"one value holding several names", "status.acme, status.gizmo\tdocs\nwiki\r", []string{"status.acme.wohlben.eu", "status.gizmo.wohlben.eu", "docs.wohlben.eu", "wiki.wohlben.eu"}},
		{"case and whitespace", "  Status.ACME  ,, ", []string{"status.acme.wohlben.eu"}},
		{"apex kept as is", "wohlben.eu", []string{"wohlben.eu"}},
		{"names no wildcard can reach", "status.qits-qits,status.gizmo.wohlben.eu", []string{"status.qits-qits.wohlben.eu", "status.gizmo.wohlben.eu"}},
		{"lone dot is blank", ".", nil},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			got, err := ParseAdditionalNames(tc.raw, "wohlben.eu")
			if err != nil {
				t.Fatalf("ParseAdditionalNames: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseAdditionalNamesRefusals(t *testing.T) {
	for _, raw := range []string{"*.status.acme", "status_x", "a..b", strings.Repeat("a", 64)} {
		_, err := ParseAdditionalNames(raw, "wohlben.eu")
		if err == nil || !strings.Contains(err.Error(), raw) {
			t.Errorf("%q: err = %v, want a refusal naming it", raw, err)
		}
	}
}

func TestComputeCappedAKnownProjectIsCoveredAtItsOwnDepth(t *testing.T) {
	got := mustCapped(t, nil, envless("acme"), nil)
	if !slices.Contains(got.Names, "*.acme.wohlben.eu") {
		t.Fatalf("Names = %v, want *.acme.wohlben.eu", got.Names)
	}
}

func TestComputeCappedTierArithmetic(t *testing.T) {
	cases := []struct {
		label    string
		envs     []string
		projects []ProjectEntry
		want     []string
	}{
		{
			// anEnvLessEstateCostsTwoPlusOneNamePerProject (+1 for pinned qits)
			"env-less estate", []string{"prod", "dev", "ci"}, envless("acme", "gizmo"),
			[]string{"wohlben.eu", "*.wohlben.eu", "*.acme.wohlben.eu", "*.gizmo.wohlben.eu", "*.qits.wohlben.eu"},
		},
		{
			// anEnvSupportingProjectAlsoCostsOneNamePerEnvironment
			"env-supporting estate", []string{"prod", "dev"}, append(withEnvironments("acme", "gizmo"), envless("qits")...),
			[]string{
				"wohlben.eu", "*.wohlben.eu", "*.acme.wohlben.eu", "*.gizmo.wohlben.eu", "*.qits.wohlben.eu",
				"*.prod.acme.wohlben.eu", "*.dev.acme.wohlben.eu", "*.prod.gizmo.wohlben.eu", "*.dev.gizmo.wohlben.eu",
			},
		},
		{
			// theTwoKindsOfProjectSitOnOneCertificateTogether
			"mixed estate", []string{"dev"}, append(envless("qits"), withEnvironments("acme")...),
			[]string{"wohlben.eu", "*.wohlben.eu", "*.acme.wohlben.eu", "*.qits.wohlben.eu", "*.dev.acme.wohlben.eu"},
		},
		{
			// theProjectTiersAreEmittedSortedWhateverOrderTheyArriveIn
			"sorted whatever the arrival order", []string{"dev"}, append(withEnvironments("gizmo", "acme"), envless("qits")...),
			[]string{"wohlben.eu", "*.wohlben.eu", "*.acme.wohlben.eu", "*.gizmo.wohlben.eu", "*.qits.wohlben.eu", "*.dev.acme.wohlben.eu", "*.dev.gizmo.wohlben.eu"},
		},
		{
			// environments are normalised and deduplicated in config order
			"environments normalised", []string{" Dev ", "dev", "", "PROD"}, append(withEnvironments("acme"), envless("qits")...),
			[]string{"wohlben.eu", "*.wohlben.eu", "*.acme.wohlben.eu", "*.qits.wohlben.eu", "*.dev.acme.wohlben.eu", "*.prod.acme.wohlben.eu"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			got := mustCapped(t, tc.envs, tc.projects, nil)
			if !reflect.DeepEqual(got.Names, tc.want) {
				t.Fatalf("Names = %v, want %v", got.Names, tc.want)
			}
			if len(got.Dropped) != 0 {
				t.Fatalf("Dropped = %v, want none", got.Dropped)
			}
		})
	}
}

func TestComputeCappedTheTopLevelEnvironmentTierIsGone(t *testing.T) {
	got := mustCapped(t, []string{"prod", "dev"}, withEnvironments("acme"), nil)
	for _, n := range []string{"*.prod.wohlben.eu", "*.dev.wohlben.eu"} {
		if slices.Contains(got.Names, n) {
			t.Errorf("Names carries %s", n)
		}
	}
}

func TestComputeCappedTheOrderIsTheOneItWasBuiltIn(t *testing.T) {
	a := mustCapped(t, []string{"prod", "dev"}, withEnvironments("acme"), []string{"docs.legacy.wohlben.eu"})
	b := mustCapped(t, []string{"prod", "dev"}, withEnvironments("acme"), []string{"docs.legacy.wohlben.eu"})
	if !reflect.DeepEqual(a.Names, b.Names) {
		t.Fatalf("two runs differ: %v vs %v", a.Names, b.Names)
	}
}

func TestComputeCappedAnEnvLessEstateReachesTheCeiling(t *testing.T) {
	// 2 fixed + pinned qits leaves 97 for the other env-less projects.
	got := mustCapped(t, []string{"prod", "dev"}, envless(projectSlugs(120)...), nil)
	if len(got.Names) != MaxSANs {
		t.Fatalf("len(Names) = %d, want %d", len(got.Names), MaxSANs)
	}
	if !slices.Contains(got.Names, "wohlben.eu") || !slices.Contains(got.Names, "*.wohlben.eu") || !slices.Contains(got.Names, "*.qits.wohlben.eu") {
		t.Fatalf("fixed names missing: %v", got.Names[:3])
	}
	if len(got.Dropped) != 120-97 {
		t.Fatalf("dropped %d, want %d", len(got.Dropped), 120-97)
	}
	for _, d := range got.Dropped {
		if !reflect.DeepEqual(d.Tiers, []string{"*." + d.Slug + ".wohlben.eu"}) {
			t.Fatalf("dropped tiers = %v", d.Tiers)
		}
	}
}

func TestComputeCappedTooLargeDropsProjectsRatherThanTheOrder(t *testing.T) {
	// 40 env-supporting projects x 2 environments: each costs three names. With
	// apex, wildcard and pinned qits that leaves 97, so 32 fit (96) and 8 do not.
	got := mustCapped(t, []string{"prod", "dev"}, withEnvironments(projectSlugs(40)...), nil)
	if len(got.Names) != 99 {
		t.Fatalf("len(Names) = %d, want 99", len(got.Names))
	}
	if len(got.Dropped) != 8 {
		t.Fatalf("dropped %d, want 8", len(got.Dropped))
	}
	if want := []string{"*.project-9.wohlben.eu", "*.prod.project-9.wohlben.eu", "*.dev.project-9.wohlben.eu"}; !reflect.DeepEqual(got.Dropped[7].Tiers, want) {
		t.Fatalf("last dropped tiers = %v, want %v", got.Dropped[7].Tiers, want)
	}
}

func TestComputeCappedTheNewestProjectsAreDroppedAndTheOrderIsStillSorted(t *testing.T) {
	oldestFirst := projectSlugs(40)
	slices.Reverse(oldestFirst)

	got := mustCapped(t, []string{"prod", "dev"}, withEnvironments(oldestFirst...), nil)
	if !reflect.DeepEqual(droppedSlugs(got), oldestFirst[32:]) {
		t.Fatalf("dropped = %v, want %v", droppedSlugs(got), oldestFirst[32:])
	}
	if !slices.Contains(got.Names, "*."+oldestFirst[0]+".wohlben.eu") {
		t.Fatalf("oldest project missing")
	}
	if slices.Contains(got.Names, "*."+oldestFirst[39]+".wohlben.eu") {
		t.Fatalf("newest project kept")
	}
	var tier []string
	for _, n := range got.Names {
		if strings.HasPrefix(n, "*.project-") && strings.Count(n, ".") == 3 {
			tier = append(tier, n)
		}
	}
	if !sort.StringsAreSorted(tier) {
		t.Fatalf("project tier not sorted: %v", tier)
	}
}

func TestComputeCappedANewProjectNeverPushesOutAnOlderOneOrThePinnedPlatform(t *testing.T) {
	projects := withEnvironments(projectSlugs(33)...)
	projects = append(projects, ProjectEntry{Slug: "qits"}, ProjectEntry{Slug: "aaa-new", SupportsEnvironments: true})

	got := mustCapped(t, []string{"prod", "dev"}, projects, nil)
	for _, n := range []string{"wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu", "*.project-0.wohlben.eu"} {
		if !slices.Contains(got.Names, n) {
			t.Errorf("missing %s", n)
		}
	}
	if want := []string{"project-9", "aaa-new"}; !reflect.DeepEqual(droppedSlugs(got), want) {
		t.Fatalf("dropped = %v, want %v", droppedSlugs(got), want)
	}
	for _, n := range []string{"*.aaa-new.wohlben.eu", "*.dev.aaa-new.wohlben.eu"} {
		if slices.Contains(got.Names, n) {
			t.Errorf("carries %s", n)
		}
	}
	if len(got.Names) > MaxSANs {
		t.Fatalf("len(Names) = %d", len(got.Names))
	}
}

func TestComputeCappedACheapProjectBehindADroppedOneIsDroppedToo(t *testing.T) {
	projects := append(withEnvironments(projectSlugs(40)...), ProjectEntry{Slug: "zzz-tiny"})
	got := mustCapped(t, []string{"prod", "dev"}, projects, nil)
	if !slices.Contains(droppedSlugs(got), "zzz-tiny") {
		t.Fatalf("zzz-tiny not dropped: %v", droppedSlugs(got))
	}
	if slices.Contains(got.Names, "*.zzz-tiny.wohlben.eu") {
		t.Fatal("zzz-tiny on the certificate")
	}
}

func TestComputeCappedAProjectIsWhollyOnOrWhollyOff(t *testing.T) {
	slugs := projectSlugs(40)
	got := mustCapped(t, []string{"prod", "dev", "ci"}, withEnvironments(slugs...), nil)
	dropped := droppedSlugs(got)
	for _, p := range slugs {
		isDropped := slices.Contains(dropped, p)
		for _, tier := range []string{"*." + p + ".wohlben.eu", "*.prod." + p + ".wohlben.eu", "*.dev." + p + ".wohlben.eu", "*.ci." + p + ".wohlben.eu"} {
			if slices.Contains(got.Names, tier) == isDropped {
				t.Errorf("%s: on certificate = %v, dropped = %v", tier, !isDropped, isDropped)
			}
		}
	}
	if len(got.Names) > MaxSANs {
		t.Fatalf("len(Names) = %d", len(got.Names))
	}
}

func TestComputeCappedTheAdditionalNamesAreNeverDropped(t *testing.T) {
	got := mustCapped(t, []string{"prod", "dev", "ci"}, withEnvironments(projectSlugs(40)...),
		[]string{"docs.legacy.wohlben.eu", "status.wohlben.eu"})
	for _, n := range []string{"wohlben.eu", "*.wohlben.eu", "docs.legacy.wohlben.eu", "status.wohlben.eu"} {
		if !slices.Contains(got.Names, n) {
			t.Errorf("missing %s", n)
		}
	}
	if len(got.Dropped) == 0 {
		t.Fatal("expected dropped projects")
	}
}

func TestComputeCappedAnEdgeThatFillsTheCertificateBeforeAnyProjectIsARefusal(t *testing.T) {
	var extras []string
	for i := 0; i < 99; i++ {
		extras = append(extras, fmt.Sprintf("name-%d.wohlben.eu", i))
	}
	_, err := ComputeCapped("wohlben.eu", envless("acme"), []string{"prod"}, extras)
	if err == nil || !strings.Contains(err.Error(), "101") || !strings.Contains(err.Error(), fmt.Sprint(MaxSANs)) {
		t.Fatalf("err = %v, want a refusal naming 101 and %d", err, MaxSANs)
	}
}

func TestComputeCappedALongEnvironmentListNoLongerFillsTheCertificate(t *testing.T) {
	var envs []string
	for i := 0; i < 99; i++ {
		envs = append(envs, fmt.Sprintf("env-%d", i))
	}
	got := mustCapped(t, envs, envless("acme"), nil)
	want := []string{"wohlben.eu", "*.wohlben.eu", "*.acme.wohlben.eu", "*.qits.wohlben.eu"}
	if !reflect.DeepEqual(got.Names, want) {
		t.Fatalf("Names = %v, want %v", got.Names, want)
	}
}

func TestValidateDomain(t *testing.T) {
	got, err := ValidateDomain("  Wohlben.EU. ")
	if err != nil || got != "wohlben.eu" {
		t.Fatalf("ValidateDomain = %q, %v", got, err)
	}
	for _, raw := range []string{"", "eu", "-bad.eu", "a.123", strings.Repeat("a.", 127) + "eu"} {
		if _, err := ValidateDomain(raw); err == nil {
			t.Errorf("%q: expected refusal", raw)
		}
	}
}

func TestCoversDesired(t *testing.T) {
	ok, missing := CoversDesired([]string{"WOHLBEN.eu", " *.wohlben.eu "}, []string{"wohlben.eu", "*.wohlben.eu"})
	if !ok || missing != nil {
		t.Fatalf("ok=%v missing=%v", ok, missing)
	}
	ok, missing = CoversDesired([]string{"wohlben.eu"}, []string{"wohlben.eu", "*.qits.wohlben.eu", "x.wohlben.eu"})
	if ok || !reflect.DeepEqual(missing, []string{"*.qits.wohlben.eu", "x.wohlben.eu"}) {
		t.Fatalf("ok=%v missing=%v", ok, missing)
	}
}

func TestCoversHostTable(t *testing.T) {
	names := []string{"Wohlben.EU.", "*.qits.wohlben.eu", "status.wohlben.eu"}
	cases := []struct {
		host string
		want bool
	}{
		{"wohlben.eu", true},
		{"WOHLBEN.EU.", true},
		{"status.wohlben.eu", true},
		{"ci.qits.wohlben.eu", true},
		{"qits.wohlben.eu", false},     // wildcard needs a non-empty label
		{"a.b.qits.wohlben.eu", false}, // single label only
		{"other.wohlben.eu", false},
		{"   ", false},
	}
	for _, tc := range cases {
		if got := CoversHost(names, tc.host); got != tc.want {
			t.Errorf("CoversHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestIsValidSlug(t *testing.T) {
	for slug, want := range map[string]bool{
		"acme": true, "a": true, "a-b-1": true, "0day": true,
		"": false, "-a": false, "a-": false, "A": false, "a.b": false, "a_b": false, strings.Repeat("a", 64): false,
	} {
		if got := IsValidSlug(slug); got != want {
			t.Errorf("IsValidSlug(%q) = %v, want %v", slug, got, want)
		}
	}
}

func TestOwnNameErrorMessage(t *testing.T) {
	if got := (&OwnNameError{Name: "x", Reason: "blank"}).Error(); got != "name refused: x is blank" {
		t.Errorf("named = %q", got)
	}
	if got := (&OwnNameError{Reason: "too many"}).Error(); got != "too many" {
		t.Errorf("whole list = %q", got)
	}
	if _, err := ValidateOwnNames("not a domain", []string{"a.wohlben.eu"}, nil); err == nil {
		t.Error("invalid domain accepted")
	}
}
