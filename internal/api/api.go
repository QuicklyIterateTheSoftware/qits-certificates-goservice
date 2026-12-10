package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-certificates-goservice/docs"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
	"qits.wohlben.eu/qits-certificates-goservice/internal/tlsserver"
	"qits.wohlben.eu/qits-integrations-golib/apidocs"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

// Mux is the route registration interface (satisfied by *http.ServeMux and contracts.Mux).
type Mux interface {
	Handle(pattern string, handler http.Handler)
}

// Handler wires every HTTP route of qits-certificates-goservice.
type Handler struct {
	Anchors     *ca.Anchors
	Leaves      *ca.Leaves
	Workloads   *ca.WorkloadCertificates
	PublicCerts *publiccert.PublicCertificates
	Temporary   *publiccert.TemporaryCertificate
	Environment string
	Validator   *auth.Validator
	Probes      *health.Registry
	Log         *slog.Logger
	Audit       *slog.Logger
}

// New builds the complete HTTP handler wrapped with httpx.Middleware.
func New(h Handler) http.Handler {
	if h.Log == nil {
		h.Log = slog.Default()
	}
	if h.Audit == nil {
		h.Audit = h.Log
	}
	mux := http.NewServeMux()
	h.Register(mux)
	return httpx.Middleware(mux)
}

// Register mounts all OpenAPI routes, health probes, and OpenAPI docs.
func (h Handler) Register(mux Mux) {
	h.RegisterDocumented(mux)
	if h.Probes != nil {
		// Mount health under /certificates/q/health/*
		sub := http.NewServeMux()
		h.Probes.Register(sub)
		mux.Handle("/certificates/q/health/", http.StripPrefix("/certificates", sub))
		mux.Handle("/certificates/q/health", http.StripPrefix("/certificates", sub))
	}
	mux.Handle("GET /certificates/q/openapi", apidocs.Handler(docs.OpenAPI))
}

// RegisterDocumented mounts ONLY the routes described in docs/openapi.yml,
// used by contracts.CheckOpenAPI.
func (h Handler) RegisterDocumented(mux Mux) {
	mux.Handle("GET /certificates/api/anchors", http.HandlerFunc(h.getAnchors))
	mux.Handle("POST /certificates/api/anchors/rotate", h.requireRoles(http.HandlerFunc(h.rotateAnchors), auth.RoleAdmin))
	mux.Handle("POST /certificates/api/leaves", http.HandlerFunc(h.issueLeaf))
	mux.Handle("POST /certificates/api/workload-certificates", http.HandlerFunc(h.issueWorkloadCertificate))
	mux.Handle("GET /certificates/api/public-certificate", http.HandlerFunc(h.getPublicCertificate))
	mux.Handle("GET /certificates/api/public-certificate/status", http.HandlerFunc(h.getPublicCertificateStatus))
}

func (h Handler) requireRoles(next http.Handler, roles ...string) http.Handler {
	if h.Validator == nil {
		return next
	}
	return h.Validator.Middleware(roles...)(next)
}

func (h Handler) authenticateRequest(r *http.Request) (*auth.Claims, int, error) {
	if c := auth.ClaimsFrom(r.Context()); c != nil {
		return c, http.StatusOK, nil
	}
	if h.Validator == nil {
		return nil, http.StatusUnauthorized, errors.New("no validator")
	}
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(hdr), "bearer ") {
		return nil, http.StatusUnauthorized, errors.New("missing bearer")
	}
	tok := strings.TrimSpace(hdr[len("bearer "):])
	if tok == "" {
		return nil, http.StatusUnauthorized, errors.New("empty bearer")
	}
	c, err := h.Validator.Validate(r.Context(), tok)
	if err != nil {
		if errors.Is(err, auth.ErrUnauthenticated) {
			return nil, http.StatusUnauthorized, err
		}
		return nil, http.StatusServiceUnavailable, err
	}
	return c, http.StatusOK, nil
}

// --- GET /certificates/api/anchors -----------------------------------------------------------

func (h Handler) getAnchors(w http.ResponseWriter, r *http.Request) {
	mediaType, ok := negotiateAnchorsMediaType(r.Header.Get("Accept"))
	if !ok {
		w.WriteHeader(http.StatusNotAcceptable)
		return
	}
	w.Header().Set("Vary", "Accept")

	bundle := h.Anchors.Bundle()
	if len(bundle.Anchors) == 0 {
		if mediaType == "application/json" {
			writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Error: "no anchor is loaded"})
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("no anchor is loaded\n"))
		}
		return
	}

	etag := `"` + bundle.Version + `"`
	w.Header().Set("ETag", etag)

	if etagMatches(r.Header.Get("If-None-Match"), bundle.Version) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if mediaType == "application/json" {
		dtos := make([]AnchorDto, 0, len(bundle.Anchors))
		for _, a := range bundle.Anchors {
			dtos = append(dtos, toAnchorDto(a))
		}
		writeJSON(w, http.StatusOK, AnchorsDto{
			Version: bundle.Version,
			Anchors: dtos,
		})
		return
	}

	w.Header().Set("Content-Type", mediaType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(bundle.PEM))
}

func negotiateAnchorsMediaType(accept string) (string, bool) {
	accept = strings.TrimSpace(accept)
	if accept == "" {
		return "text/plain", true
	}
	type candidate struct {
		media string
		q     float64
		order int
	}
	var cands []candidate
	for idx, raw := range strings.Split(accept, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		segs := strings.Split(part, ";")
		mt := strings.ToLower(strings.TrimSpace(segs[0]))
		q := 1.0
		for _, p := range segs[1:] {
			k, v, hasEq := strings.Cut(strings.TrimSpace(p), "=")
			if hasEq && strings.EqualFold(strings.TrimSpace(k), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = parsed
				}
			}
		}
		if q <= 0 {
			continue
		}
		cands = append(cands, candidate{media: mt, q: q, order: idx})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].q != cands[j].q {
			return cands[i].q > cands[j].q
		}
		return cands[i].order < cands[j].order
	})
	for _, c := range cands {
		switch c.media {
		case "*/*":
			return "text/plain", true
		case "application/json":
			return "application/json", true
		case "application/x-pem-file", "application/*":
			return "application/x-pem-file", true
		case "text/plain", "text/*":
			return "text/plain", true
		}
	}
	return "", false
}

func etagMatches(header, version string) bool {
	if strings.TrimSpace(header) == "" {
		return false
	}
	for _, raw := range strings.Split(header, ",") {
		tag := strings.TrimSpace(raw)
		if tag == "*" {
			return true
		}
		tag = strings.TrimPrefix(tag, "W/")
		tag = strings.Trim(tag, `"`)
		if tag == version {
			return true
		}
	}
	return false
}

// --- POST /certificates/api/anchors/rotate ---------------------------------------------------

func (h Handler) rotateAnchors(w http.ResponseWriter, _ *http.Request) {
	created, err := h.Anchors.Rotate()
	if err != nil {
		var pending *ca.PendingAnchorExistsError
		if errors.As(err, &pending) {
			writeJSON(w, http.StatusConflict, ErrorBody{
				Error:    pending.Error(),
				AnchorID: pending.AnchorID,
			})
			return
		}
		h.Log.Error("rotate anchors failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, ErrorBody{Error: "the anchor store failed"})
		return
	}
	writeJSON(w, http.StatusCreated, toAnchorDto(created))
}

// --- POST /certificates/api/leaves -----------------------------------------------------------

func (h Handler) issueLeaf(w http.ResponseWriter, r *http.Request) {
	claims, status, err := h.authenticateRequest(r)
	if err != nil {
		if status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Error: "identity provider unavailable"})
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSON(w, http.StatusUnauthorized, ErrorBody{Error: "a bearer token is required"})
		return
	}
	sub := claims.Subject
	if !claims.HasRole(auth.RoleSystem) {
		h.Leaves.AuditRefused(sub, "not qits:system")
		writeJSON(w, http.StatusForbidden, ErrorBody{Error: "not a leaf requester"})
		return
	}

	var req LeafRequest
	if err := decodeJSONBody(r, &req); err != nil {
		h.Leaves.AuditRefused(sub, "the request carries no csr")
		writeJSON(w, http.StatusBadRequest, ErrorBody{Error: "the request carries no csr"})
		return
	}

	issued, err := h.Leaves.Issue(sub, req.CSR)
	if err != nil {
		var ref *ca.LeafRefusedError
		if errors.As(err, &ref) {
			switch ref.Kind {
			case ca.RefusalForbidden:
				writeJSON(w, http.StatusForbidden, ErrorBody{Error: ref.Reason})
			case ca.RefusalCSR:
				writeJSON(w, http.StatusBadRequest, ErrorBody{Error: ref.Reason})
			case ca.RefusalName:
				writeJSON(w, http.StatusBadRequest, NameRefused{Error: ref.Reason, Name: ref.Name})
			case ca.RefusalNoAnchor:
				writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Error: ref.Reason})
			default:
				writeJSON(w, http.StatusInternalServerError, ErrorBody{Error: "the anchor store failed"})
			}
			return
		}
		h.Log.Error("issue leaf failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, ErrorBody{Error: "the anchor store failed"})
		return
	}

	writeJSON(w, http.StatusCreated, LeafDto{
		Certificate: issued.Certificate,
		Chain:       issued.Chain,
		Serial:      issued.Serial,
		NotAfter:    issued.NotAfter.UTC().Format(time.RFC3339),
		AnchorID:    issued.AnchorID,
	})
}

// --- POST /certificates/api/workload-certificates --------------------------------------------

func (h Handler) issueWorkloadCertificate(w http.ResponseWriter, r *http.Request) {
	claims, status, err := h.authenticateRequest(r)
	if err != nil {
		if status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Error: "identity provider unavailable"})
			return
		}
		h.Workloads.AuditNoBearer()
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSON(w, http.StatusUnauthorized, ErrorBody{Error: "a bearer token is required"})
		return
	}

	var req WorkloadCertificateRequest
	_ = decodeJSONBody(r, &req) // empty/malformed body leaves req.CSR == "" -> handled by Workloads.Issue

	tc := extractTokenClaims(claims)
	issued, err := h.Workloads.Issue(tc, req.CSR)
	if err != nil {
		var ref *ca.LeafRefusedError
		if errors.As(err, &ref) {
			switch ref.Kind {
			case ca.RefusalForbidden:
				writeJSON(w, http.StatusForbidden, ErrorBody{Error: ref.Reason})
			case ca.RefusalCSR:
				writeJSON(w, http.StatusBadRequest, ErrorBody{Error: ref.Reason})
			case ca.RefusalNoAnchor:
				writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Error: ref.Reason})
			default:
				writeJSON(w, http.StatusInternalServerError, ErrorBody{Error: "the anchor store failed"})
			}
			return
		}
		h.Log.Error("issue workload certificate failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, ErrorBody{Error: "the anchor store failed"})
		return
	}

	writeJSON(w, http.StatusCreated, WorkloadCertificateDto{
		Certificate: issued.Certificate,
		Chain:       issued.Chain,
		Serial:      issued.Serial,
		NotAfter:    issued.NotAfter.UTC().Format(time.RFC3339),
		AnchorID:    issued.AnchorID,
		Principal:   issued.Principal,
	})
}

// --- GET /certificates/api/public-certificate ------------------------------------------------

func (h Handler) getPublicCertificate(w http.ResponseWriter, r *http.Request) {
	// Defense in depth: KeyListenerOnly already enforces 404 before auth on 8080/443.
	if !tlsserver.IsKeyListener(r.Context()) {
		writeJSON(w, http.StatusNotFound, ErrorBody{Error: "not found"})
		return
	}

	claims, status, err := h.authenticateRequest(r)
	if err != nil {
		if status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Error: "identity provider unavailable"})
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSON(w, http.StatusUnauthorized, ErrorBody{Error: "a bearer token is required"})
		return
	}

	w.Header().Set("Cache-Control", "no-store")

	if !claims.HasRole(auth.RoleSystem) {
		h.auditPublic("REFUSED", "-", "-", "the certificate with its key needs qits:system")
		writeJSON(w, http.StatusForbidden, ErrorBody{Error: "the certificate with its key needs qits:system"})
		return
	}
	tc := extractTokenClaims(claims)
	principal, refusal := ca.WorkloadIssuanceRefusal(tc, h.Environment)
	if refusal != "" {
		h.auditPublic("REFUSED", principal.String(), "-", refusal)
		writeJSON(w, http.StatusForbidden, ErrorBody{Error: refusal})
		return
	}
	if principal.Kind != "application" {
		reason := "only an application may hold the public certificate's key"
		h.auditPublic("REFUSED", principal.String(), "-", reason)
		writeJSON(w, http.StatusForbidden, ErrorBody{Error: reason})
		return
	}

	held := h.PublicCerts.Current()
	if held == nil && h.Temporary != nil {
		held = h.Temporary.EnsureSafely(r.Context())
	}
	if held == nil {
		h.auditPublic("REFUSED", principal.String(), "-", "no certificate yet")
		writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Error: "no certificate yet"})
		return
	}

	principalStr := principal.String()
	w.Header().Set("ETag", `"`+held.Serial+`"`)

	matchedCurrent, namedSerials := parseIfNoneMatchSerials(r.Header.Get("If-None-Match"), held.Serial, func(ser string) bool {
		return h.PublicCerts.SerialExists(r.Context(), ser)
	})

	if matchedCurrent {
		if len(namedSerials) == 1 && namedSerials[0] == held.Serial {
			if err := h.PublicCerts.RecordHolderAcknowledgement(r.Context(), principalStr, held.Serial); err != nil {
				h.Log.Warn("record holder acknowledgement failed", "holder", principalStr, "err", err)
			}
		} else {
			if err := h.PublicCerts.RecordHolderServed(r.Context(), principalStr, held.Serial); err != nil {
				h.Log.Warn("record holder served failed", "holder", principalStr, "err", err)
			}
			for _, s := range namedSerials {
				if s != held.Serial {
					_ = h.PublicCerts.RecordHolderServed(r.Context(), principalStr, s)
				}
			}
		}
		h.auditPublic("NOT_MODIFIED", principalStr, held.Serial, "")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if err := h.PublicCerts.RecordHolderServed(r.Context(), principalStr, held.Serial); err != nil {
		h.Log.Warn("record holder served failed", "holder", principalStr, "err", err)
	}
	for _, s := range namedSerials {
		if s != held.Serial {
			_ = h.PublicCerts.RecordHolderServed(r.Context(), principalStr, s)
		}
	}

	h.auditPublic("SERVED", principalStr, held.Serial, "")
	writeJSON(w, http.StatusOK, toPublicCertificateDto(held))
}

func parseIfNoneMatchSerials(header, currentSerial string, exists func(string) bool) (matchedCurrent bool, named []string) {
	if strings.TrimSpace(header) == "" {
		return false, nil
	}
	seen := map[string]bool{}
	for _, raw := range strings.Split(header, ",") {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		tag = strings.TrimPrefix(tag, "W/")
		tag = strings.Trim(tag, `"`)
		if serials.Same(tag, currentSerial) {
			matchedCurrent = true
		}
		if parsed, ok := serials.Parse(tag); ok && !seen[parsed] {
			if parsed == currentSerial || exists(parsed) {
				seen[parsed] = true
				named = append(named, parsed)
			}
		}
	}
	return matchedCurrent, named
}

func (h Handler) auditPublic(decision, principal, serial, reason string) {
	msg := fmt.Sprintf("certificates decision=%s kind=public principal=%s serial=%s",
		decision, ca.Printable(principal), serial)
	if reason != "" {
		msg += " reason=" + reason
	}
	h.Audit.Info(msg)
}

// --- GET /certificates/api/public-certificate/status -----------------------------------------

func (h Handler) getPublicCertificateStatus(w http.ResponseWriter, r *http.Request) {
	_, status, err := h.authenticateRequest(r)
	if err != nil {
		if status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusServiceUnavailable, ErrorBody{Error: "identity provider unavailable"})
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSON(w, http.StatusUnauthorized, ErrorBody{Error: "a bearer token is required"})
		return
	}

	holders, err := h.PublicCerts.ListHolders(r.Context())
	if err != nil {
		h.Log.Error("list certificate holders failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, ErrorBody{Error: "failed to read holders"})
		return
	}
	writeJSON(w, http.StatusOK, toPublicCertificateStatusDto(h.PublicCerts.Current(), holders))
}

func decodeJSONBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return io.EOF
	}
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"json encoding failed"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
