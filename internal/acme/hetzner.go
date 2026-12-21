package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	hetznerOwnerLabelKey   = "qits-owner"
	hetznerOwnerLabelValue = "qits-certificates"
	hetznerRecordComment   = "QITS ACME validation"
	hetznerTXTTTL          = 300
)

// TokenProvider returns a bearer token for outbound requests.
type TokenProvider interface {
	Token(ctx context.Context) (string, error)
}

// DNSChallengeProvider presents and cleans up DNS-01 TXT records.
type DNSChallengeProvider interface {
	Present(ctx context.Context, fqdn, digest string) error
	Cleanup(ctx context.Context, fqdn, digest string) error
}

// HetznerDNS manages DNS-01 TXT RRsets via the Hetzner Cloud DNS v1 API
// (either relayed through qits-egress or directly during cold-boot).
type HetznerDNS struct {
	baseURL   string
	zone      string
	tokenFile string
	tokens    TokenProvider
	client    *http.Client
}

// NewHetznerDNS constructs a HetznerDNS provider for zone.
func NewHetznerDNS(baseURL, zone, tokenFile string, tokens TokenProvider, client *http.Client) *HetznerDNS {
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &HetznerDNS{
		baseURL:   baseURL,
		zone:      strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), ".")),
		tokenFile: strings.TrimSpace(tokenFile),
		tokens:    tokens,
		client:    client,
	}
}

type hetznerRRSet struct {
	Name    string          `json:"name"`
	Type    string          `json:"type"`
	Records []hetznerRecord `json:"records"`
}

type hetznerRecord struct {
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

type hetznerListResponse struct {
	RRSets []hetznerRRSet `json:"rrsets"`
}

// Present creates or appends a DNS-01 TXT record for fqdn in Hetzner DNS.
func (h *HetznerDNS) Present(ctx context.Context, fqdn, digest string) error {
	relName, err := h.relativeName(fqdn)
	if err != nil {
		return err
	}
	quoted := quoteTXT(digest)

	existing, err := h.lookupTXT(ctx, relName)
	if err != nil {
		return err
	}
	if existing != nil {
		for _, r := range existing.Records {
			if r.Value == quoted {
				return nil
			}
		}
		payload := map[string]any{
			"records": []hetznerRecord{{Value: quoted, Comment: hetznerRecordComment}},
		}
		path := fmt.Sprintf("zones/%s/rrsets/%s/TXT/actions/add_records",
			url.PathEscape(h.zone), url.PathEscape(existing.Name))
		return h.doJSON(ctx, http.MethodPost, path, payload, nil)
	}

	payload := map[string]any{
		"name": relName,
		"type": "TXT",
		"ttl":  hetznerTXTTTL,
		"labels": map[string]string{
			hetznerOwnerLabelKey: hetznerOwnerLabelValue,
		},
		"records": []hetznerRecord{{Value: quoted, Comment: hetznerRecordComment}},
	}
	path := fmt.Sprintf("zones/%s/rrsets", url.PathEscape(h.zone))
	return h.doJSON(ctx, http.MethodPost, path, payload, nil)
}

// Cleanup removes the DNS-01 TXT record value for fqdn (deleting the RRset if
// it was the last record).
func (h *HetznerDNS) Cleanup(ctx context.Context, fqdn, digest string) error {
	relName, err := h.relativeName(fqdn)
	if err != nil {
		return err
	}
	quoted := quoteTXT(digest)

	existing, err := h.lookupTXT(ctx, relName)
	if err != nil || existing == nil {
		return err
	}
	found := false
	for _, r := range existing.Records {
		if r.Value == quoted {
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	if len(existing.Records) <= 1 {
		path := fmt.Sprintf("zones/%s/rrsets/%s/TXT",
			url.PathEscape(h.zone), url.PathEscape(existing.Name))
		return h.doDeleteAllow404(ctx, path)
	}
	payload := map[string]any{
		"records": []map[string]string{{"value": quoted}},
	}
	path := fmt.Sprintf("zones/%s/rrsets/%s/TXT/actions/remove_records",
		url.PathEscape(h.zone), url.PathEscape(existing.Name))
	return h.doJSON(ctx, http.MethodPost, path, payload, nil)
}

func (h *HetznerDNS) relativeName(fqdn string) (string, error) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if n == h.zone {
		return "@", nil
	}
	suffix := "." + h.zone
	if !strings.HasSuffix(n, suffix) {
		return "", fmt.Errorf("hetzner dns: record %q is outside zone %q", fqdn, h.zone)
	}
	return strings.TrimSuffix(n, suffix), nil
}

func quoteTXT(v string) string {
	esc := strings.ReplaceAll(v, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `"`, `\"`)
	return `"` + esc + `"`
}

func (h *HetznerDNS) lookupTXT(ctx context.Context, relName string) (*hetznerRRSet, error) {
	q := url.Values{}
	q.Set("type", "TXT")
	q.Set("name", relName)
	path := fmt.Sprintf("zones/%s/rrsets?%s", url.PathEscape(h.zone), q.Encode())
	var resp hetznerListResponse
	if err := h.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	if len(resp.RRSets) == 0 {
		return nil, nil
	}
	return &resp.RRSets[0], nil
}

func (h *HetznerDNS) bearer(ctx context.Context) (string, error) {
	if h.tokenFile != "" {
		raw, err := os.ReadFile(h.tokenFile)
		if err != nil {
			return "", fmt.Errorf("hetzner dns: read token file: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", fmt.Errorf("hetzner dns: token file %s is empty", h.tokenFile)
		}
		return tok, nil
	}
	if h.tokens == nil {
		return "", fmt.Errorf("hetzner dns: no token source configured")
	}
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tok, err := h.tokens.Token(tctx)
	if err != nil {
		return "", fmt.Errorf("hetzner dns: obtain bearer: %w", err)
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", fmt.Errorf("hetzner dns: token source returned no bearer")
	}
	return tok, nil
}

func (h *HetznerDNS) doJSON(ctx context.Context, method, relPath string, body any, out any) error {
	status, respBody, err := h.do(ctx, method, relPath, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("hetzner dns: %s %s answered HTTP %d: %s", method, relPath, status, truncate(string(respBody), 512))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("hetzner dns: decode %s %s: %w", method, relPath, err)
		}
	}
	return nil
}

func (h *HetznerDNS) doDeleteAllow404(ctx context.Context, relPath string) error {
	status, respBody, err := h.do(ctx, http.MethodDelete, relPath, nil)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || (status >= 200 && status < 300) {
		return nil
	}
	return fmt.Errorf("hetzner dns: DELETE %s answered HTTP %d: %s", relPath, status, truncate(string(respBody), 512))
}

func (h *HetznerDNS) do(ctx context.Context, method, relPath string, body any) (int, []byte, error) {
	tok, err := h.bearer(ctx)
	if err != nil {
		return 0, nil, err
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.baseURL+relPath, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("hetzner dns: %s %s: %w", method, relPath, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
