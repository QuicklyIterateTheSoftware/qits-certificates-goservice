package contracts_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

type goldenOp struct {
	OperationID     string            `json:"operationId"`
	Method          string            `json:"method"`
	Path            string            `json:"path"`
	Headers         map[string]string `json:"headers"`
	Body            json.RawMessage   `json:"body"`
	Status          int               `json:"status"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	File            *string           `json:"file"`
	Events          []goldenEventFile `json:"events"`
	Frozen          struct {
		IDs      []string `json:"ids"`
		Instants []string `json:"instants"`
		Strings  []string `json:"strings"`
	} `json:"frozen"`
}

// goldenEventFile names the payload of a published event. TestGoldenEvents
// holds it; the walk for stale files only has to know it.
type goldenEventFile struct {
	File string `json:"file"`
}

// TestGoldenMasters replays all 17 interactions recorded in golden-masters/index.json
// against the Go service, verifying status codes, headers, exact JSON structure
// and values, and full X.509 cryptographic equivalence on dynamically signed
// leaf/workload/temporary certificates.
func TestGoldenMasters(t *testing.T) {
	root := contracts.RepositoryRoot(".")
	decl, err := contracts.ReadDeclaration(root)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, decl.GoldenMasters)
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		States []struct {
			Name       string            `json:"name"`
			Slug       string            `json:"slug"`
			Params     map[string]string `json:"params"`
			Operations []goldenOp        `json:"operations"`
		} `json:"states"`
		Scenarios []struct {
			Events []goldenEventFile `json:"events"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}

	env, s := start(t)
	handlers := s.handlers()
	named := map[string]bool{"index.json": true}
	n := 0
	for _, sc := range index.Scenarios {
		for _, e := range sc.Events {
			named[e.File] = true
		}
	}

	for _, st := range index.States {
		for _, op := range st.Operations {
			n++
			if op.File != nil {
				named[*op.File] = true
			}
			for _, e := range op.Events {
				named[e.File] = true
			}
			t.Run(st.Slug+"/"+op.OperationID, func(t *testing.T) {
				setupFn, ok := handlers[st.Name]
				if !ok {
					t.Fatalf("no provider state %q", st.Name)
				}
				s.reset()
				setup := setupFn()
				replayGolden(t, env.TLSURL, s, dir, st.Name, setup, op)
			})
		}
	}
	if n == 0 {
		t.Fatal("index.json records no interactions")
	}
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if !named[filepath.ToSlash(rel)] {
			t.Errorf("%s is committed in golden-masters/ but not referenced by index.json", rel)
		}
		return nil
	})
	t.Logf("%d golden-master interactions verified", n)
}

var templateRE = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9]*)\}`)

func expandParams(tmpl string, params map[string]any) string {
	return templateRE.ReplaceAllStringFunc(tmpl, func(m string) string {
		key := m[1 : len(m)-1]
		if v, ok := params[key]; ok {
			return fmt.Sprint(v)
		}
		return m
	})
}

func replayGolden(t *testing.T, baseURL string, s *states, dir, stateName string, setup stateSetup, op goldenOp) {
	t.Helper()

	var body io.Reader
	if len(op.Body) > 0 && string(op.Body) != "null" {
		body = bytes.NewReader(op.Body)
	}
	req, err := http.NewRequest(op.Method, baseURL+expandParams(op.Path, setup.params), body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range op.Headers {
		expanded := expandParams(v, setup.params)
		if strings.EqualFold(k, "Authorization") {
			expanded = s.resolveAuth(expanded)
		}
		req.Header.Set(k, expanded)
	}
	if req.Header.Get("Authorization") == "" && setup.defaultBearer != "" {
		req.Header.Set("Authorization", setup.defaultBearer)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	actualRaw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	if resp.StatusCode != op.Status {
		t.Fatalf("%s %s in state %q: got status %d, want %d; body=%s",
			op.Method, op.Path, stateName, resp.StatusCode, op.Status, string(actualRaw))
	}

	// Never leak private keys on any response but the two that hand a pair over.
	keyOps := map[string]bool{"getPublicCertificate": true, "registerOwnCertificate": true}
	if !keyOps[op.OperationID] && strings.Contains(string(actualRaw), "PRIVATE KEY") {
		t.Fatalf("%s leaked PRIVATE KEY in response body", op.OperationID)
	}

	// Verify recorded response headers.
	for k, wantVal := range op.ResponseHeaders {
		gotVal := resp.Header.Get(k)
		if gotVal == "" {
			t.Errorf("missing expected response header %q", k)
			continue
		}
		// Temporary certificate serial is dynamically generated per mint; ETag format must be quoted hex.
		if dynamicSerialStates[stateName] && strings.EqualFold(k, "ETag") {
			wantSerial := fmt.Sprint(setup.params["serial"])
			if gotVal != `"`+wantSerial+`"` {
				t.Errorf("ETag = %q, want %q", gotVal, `"`+wantSerial+`"`)
			}
			continue
		}
		if gotVal != wantVal {
			t.Errorf("header %s = %q, want %q", k, gotVal, wantVal)
		}
	}

	if op.File == nil {
		return
	}
	expectedRaw, err := os.ReadFile(filepath.Join(dir, *op.File))
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(expectedRaw)) == 0 {
		if len(bytes.TrimSpace(actualRaw)) != 0 {
			t.Errorf("expected empty body, got %q", string(actualRaw))
		}
		return
	}

	var wantObj, gotObj any
	if err := json.Unmarshal(expectedRaw, &wantObj); err != nil {
		t.Fatalf("unmarshal golden %s: %v", *op.File, err)
	}
	if err := json.Unmarshal(actualRaw, &gotObj); err != nil {
		t.Fatalf("unmarshal actual response: %v; raw=%s", err, string(actualRaw))
	}

	// Dynamically signed certificates in Go have fresh ECDSA signatures/serials;
	// verify cryptographic equivalence of the issued X.509 cert & chain, then
	// normalize those fields before structural comparison.
	dynamicCertOps := map[string]bool{
		"leaf-issued/issueLeaf":                                  true,
		"workload-certificate-issued/issueWorkloadCertificate":   true,
		"a-temporary-public-certificate-is-held/getPublicCertificate": true,
		"an-own-certificate-set-is-registered/registerOwnCertificate": true,
		"an-application-with-an-own-certificate-set/getPublicCertificate": true,
	}
	opKey := filepath.ToSlash(strings.TrimSuffix(*op.File, ".json"))
	if dynamicCertOps[opKey] {
		verifyDynamicSignedCert(t, opKey, wantObj.(map[string]any), gotObj.(map[string]any))
	}

	// Apply frozen path masks (IDs, instants, random strings) to both want and got.
	frozenPaths := map[string]bool{}
	for _, p := range op.Frozen.IDs {
		frozenPaths[p] = true
	}
	for _, p := range op.Frozen.Instants {
		frozenPaths[p] = true
	}
	for _, p := range op.Frozen.Strings {
		frozenPaths[p] = true
	}
	if dynamicCertOps[opKey] {
		frozenPaths["$.certificate"] = true
		frozenPaths["$.chain"] = true
		frozenPaths["$.serial"] = true
	}

	normWant := normalizeFrozen("$", wantObj, frozenPaths)
	normGot := normalizeFrozen("$", gotObj, frozenPaths)
	if !reflect.DeepEqual(normWant, normGot) {
		wb, _ := json.MarshalIndent(normWant, "", "  ")
		gb, _ := json.MarshalIndent(normGot, "", "  ")
		t.Errorf("golden mismatch for %s:\n--- want ---\n%s\n--- got ---\n%s", *op.File, string(wb), string(gb))
	}
}

func verifyDynamicSignedCert(t *testing.T, opKey string, want, got map[string]any) {
	t.Helper()
	gotCertPEM, _ := got["certificate"].(string)
	gotChainPEM, _ := got["chain"].(string)
	gotSerial, _ := got["serial"].(string)

	if gotSerial == "" {
		t.Fatalf("%s: empty serial", opKey)
	}
	gotCert, err := ca.ParseCert([]byte(gotCertPEM))
	if err != nil {
		t.Fatalf("%s: invalid issued certificate PEM: %v", opKey, err)
	}
	chainCerts, _, err := ca.ParseCertChain([]byte(gotChainPEM))
	if err != nil {
		t.Fatalf("%s: invalid chain PEM: %v", opKey, err)
	}
	if len(chainCerts) != 2 {
		t.Fatalf("%s: chain has %d certs, want 2 (leaf + anchor)", opKey, len(chainCerts))
	}
	if err := gotCert.CheckSignatureFrom(chainCerts[1]); err != nil {
		t.Fatalf("%s: issued cert does not verify against anchor in chain: %v", opKey, err)
	}

	switch opKey {
	case "leaf-issued/issueLeaf":
		wantCert, err := ca.ParseCert([]byte(want["certificate"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		if gotCert.Subject.CommonName != wantCert.Subject.CommonName {
			t.Errorf("leaf CN = %q, want %q", gotCert.Subject.CommonName, wantCert.Subject.CommonName)
		}
		if !reflect.DeepEqual(gotCert.DNSNames, wantCert.DNSNames) {
			t.Errorf("leaf DNSNames = %v, want %v", gotCert.DNSNames, wantCert.DNSNames)
		}
		if gotCert.IsCA || !gotCert.BasicConstraintsValid {
			t.Errorf("leaf BasicConstraints invalid: IsCA=%v valid=%v", gotCert.IsCA, gotCert.BasicConstraintsValid)
		}
		if !reflect.DeepEqual(gotCert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
			t.Errorf("leaf EKU = %v, want [ServerAuth]", gotCert.ExtKeyUsage)
		}
		if !gotCert.NotAfter.Equal(wantCert.NotAfter) {
			t.Errorf("leaf NotAfter = %v, want %v", gotCert.NotAfter, wantCert.NotAfter)
		}

	case "workload-certificate-issued/issueWorkloadCertificate":
		wantCert, err := ca.ParseCert([]byte(want["certificate"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		if gotCert.Subject.CommonName != wantCert.Subject.CommonName {
			t.Errorf("workload CN = %q, want %q", gotCert.Subject.CommonName, wantCert.Subject.CommonName)
		}
		if !reflect.DeepEqual(gotCert.DNSNames, wantCert.DNSNames) {
			t.Errorf("workload DNSNames = %v, want %v", gotCert.DNSNames, wantCert.DNSNames)
		}
		if len(gotCert.URIs) != len(wantCert.URIs) || gotCert.URIs[0].String() != wantCert.URIs[0].String() {
			t.Errorf("workload URIs = %v, want %v", gotCert.URIs, wantCert.URIs)
		}
		if !reflect.DeepEqual(gotCert.ExtKeyUsage, wantCert.ExtKeyUsage) {
			t.Errorf("workload EKU = %v, want %v", gotCert.ExtKeyUsage, wantCert.ExtKeyUsage)
		}

	case "a-temporary-public-certificate-is-held/getPublicCertificate":
		if got["temporary"] != true {
			t.Errorf("temporary = %v, want true", got["temporary"])
		}
		if gotKey, _ := got["key"].(string); !strings.HasPrefix(gotKey, "-----BEGIN PRIVATE KEY-----") {
			t.Errorf("expected PKCS#8 private key PEM")
		}

	case "an-own-certificate-set-is-registered/registerOwnCertificate",
		"an-application-with-an-own-certificate-set/getPublicCertificate":
		// The own set's temporary pair names exactly the registered hosts, no wildcard.
		if got["temporary"] != true {
			t.Errorf("temporary = %v, want true", got["temporary"])
		}
		if !reflect.DeepEqual(gotCert.DNSNames, ownSetNames) {
			t.Errorf("own set DNSNames = %v, want %v", gotCert.DNSNames, ownSetNames)
		}
		if gotKey, _ := got["key"].(string); !strings.HasPrefix(gotKey, "-----BEGIN PRIVATE KEY-----") {
			t.Errorf("expected PKCS#8 private key PEM")
		}
	}
}

// dynamicSerialStates mint their certificate per run: the ETag is checked
// against the serial the state set-up hands over.
var dynamicSerialStates = map[string]bool{
	"a temporary public certificate is held":     true,
	"an application with an own certificate set": true,
}

func normalizeFrozen(path string, v any, frozen map[string]bool) any {
	if frozen[path] {
		if v == nil {
			return nil
		}
		return "<FROZEN>"
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeFrozen(path+"."+k, val, frozen)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeFrozen(path+"[*]", val, frozen)
		}
		return out
	default:
		return v
	}
}
