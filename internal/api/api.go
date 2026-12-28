package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"qits.wohlben.eu/qits-certificates-goservice/docs"
	"qits.wohlben.eu/qits-certificates-goservice/internal/acme"
	"qits.wohlben.eu/qits-certificates-goservice/internal/apigen"
	"qits.wohlben.eu/qits-certificates-goservice/internal/ca"
	"qits.wohlben.eu/qits-certificates-goservice/internal/publiccert"
	"qits.wohlben.eu/qits-certificates-goservice/internal/serials"
	"qits.wohlben.eu/qits-certificates-goservice/internal/tlsserver"
	"qits.wohlben.eu/qits-integrations-golib/apicall"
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
	// Domain is QITS_DOMAIN: every own set's name is it or under it.
	Domain string
	// OwnRegistrars are the applications that may register and drop own
	// certificate sets (QITS_CERTIFICATES_OWN_REGISTRARS).
	OwnRegistrars []string
	// ProjectExists answers whether the platform has a project of that slug: an
	// own set may name *.<project>.<Domain> of one that exists (qits-5004). While
	// it is nil or fails, such a name is refused.
	ProjectExists func(ctx context.Context, slug string) (bool, error)
	// OnOwnSetChanged is called when a PUT creates a set or changes its names,
	// to request a (debounced) reconcile that orders for it.
	OnOwnSetChanged func()
	Validator       *auth.Validator
	Probes          *health.Registry
	Log             *slog.Logger
	Audit           *slog.Logger
}

// RoleAdminAgent is an admin agent's, beside qits:agent. It may do what qits:admin may (qits-5558).
const RoleAdminAgent = "qits:admin-agent"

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

// Register mounts every route: the API, the health probes and the OpenAPI
// document. contracts.CheckOpenAPI holds docs/openapi.yml to them.
func (h Handler) Register(mux Mux) {
	apigen.RegisterAnchorsResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterLeavesResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterWorkloadCertificatesResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterPublicCertificateResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterOwnCertificatesResource(mux, h, h.gate, h.failed, wire)
	apigen.RegisterDefault(mux, document{apidocs.Handler(docs.OpenAPI)}, h.gate, h.failed, wire)
	if h.Probes != nil {
		// Mount health under /certificates/q/health/*
		sub := http.NewServeMux()
		h.Probes.Register(sub)
		mux.Handle("/certificates/q/health/", http.StripPrefix("/certificates", sub))
		mux.Handle("/certificates/q/health", http.StripPrefix("/certificates", sub))
	}
}

// wire is how callers know this service: an answer ends with its JSON, and text after a
// request's body is left unread.
var wire = apicall.Options{NoNewline: true, TextAfterBody: true}

// document serves docs/openapi.yml.
type document struct{ handler http.Handler }

// Openapi is this service's OpenAPI document.
func (d document) Openapi(w http.ResponseWriter, r *http.Request) { d.handler.ServeHTTP(w, r) }

// gate is what comes before an operation. Rotating takes a role; every other operation asks who
// calls (callerOf) and refuses it with a body and an audit line of its own.
func (h Handler) gate(op apicall.Operation, next http.Handler) http.Handler {
	switch op {
	case apigen.OpGetAnchors, apigen.OpOpenapi:
		return next // open, and behind the ingress gate
	case apigen.OpRotateAnchors:
		return h.requireRoles(next, auth.RoleAdmin, RoleAdminAgent)
	}
	tlsOnly := op == apigen.OpGetPublicCertificate || op == apigen.OpRegisterOwnCertificate || op == apigen.OpDeleteOwnCertificate
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Defense in depth: TLSOnly already enforces 404 before auth on plain 8080.
		if tlsOnly && !tlsserver.IsTLS(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		claims, status, err := h.authenticateRequest(r)
		if tlsOnly && err == nil {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{claims, status, err})))
	})
}

// caller is who calls, or why nobody can say: status is 401 or 503 then.
type caller struct {
	claims *auth.Claims
	status int
	err    error
}

type callerKey struct{}

func callerOf(ctx context.Context) caller {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return caller{nil, http.StatusUnauthorized, errors.New("the gate asked for no caller")}
	}
	return c
}

// unavailable reports whether the identity provider could not say who calls.
func (c caller) unavailable() bool { return c.err != nil && c.status == http.StatusServiceUnavailable }

var (
	noIdentity = apigen.ErrorBody{Error: "identity provider unavailable"}
	noBearer   = apigen.ErrorBody{Error: "a bearer token is required"}
	noTLS      = apigen.ErrorBody{Error: "not found"}
)

// failure is an error whose 500 says text; the log says message.
type failure struct {
	message, text string
	err           error
	args          []any
}

func (f *failure) Error() string { return f.message + ": " + f.err.Error() }

func (f *failure) Unwrap() error { return f.err }

// failed is the body of a 500.
func (h Handler) failed(r *http.Request, err error) any {
	var f *failure
	if !errors.As(err, &f) {
		f = &failure{message: "an answer could not be written", text: "json encoding failed", err: err}
	}
	h.logFailure(r.Context(), f.message, f.err, f.args...)
	return apigen.ErrorBody{Error: f.text}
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

// GetAnchors is raw: the PEM bundle, or JSON.
func (h Handler) GetAnchors(w http.ResponseWriter, r *http.Request) {
	mediaType, ok := negotiateAnchorsMediaType(r.Header.Get("Accept"))
	if !ok {
		w.WriteHeader(http.StatusNotAcceptable)
		return
	}
	w.Header().Set("Vary", "Accept")

	bundle := h.Anchors.Bundle()
	if len(bundle.Anchors) == 0 {
		if mediaType == "application/json" {
			writeJSON(w, http.StatusServiceUnavailable, apigen.ErrorBody{Error: "no anchor is loaded"})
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
		dtos := make([]apigen.AnchorDto, 0, len(bundle.Anchors))
		for _, a := range bundle.Anchors {
			dtos = append(dtos, toAnchorDto(a))
		}
		writeJSON(w, http.StatusOK, apigen.AnchorsDto{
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

// RotateAnchors starts a rotation. Nothing takes one back, so an audit line says who started it.
func (h Handler) RotateAnchors(ctx context.Context, _ apigen.RotateAnchorsCall) (none apigen.RotateAnchorsAnswer, _ error) {
	created, err := h.Anchors.Rotate()
	var pending *ca.PendingAnchorExistsError
	if errors.As(err, &pending) {
		return apigen.RotateAnchors409(apigen.ErrorBody{Error: pending.Error(), AnchorID: pending.AnchorID}), nil
	}
	if err != nil {
		return none, &failure{message: "rotate anchors failed", text: anchorStoreFailed, err: err}
	}
	who := ca.PrincipalFromClaims(extractTokenClaims(auth.ClaimsFrom(ctx)), h.Environment)
	h.Audit.Info(fmt.Sprintf("certificates decision=ROTATED kind=anchor principal=%s anchor=%s",
		ca.Printable(who.String()), created.State.ID))
	return apigen.RotateAnchors201(toAnchorDto(created)), nil
}

const anchorStoreFailed = "the anchor store failed"

// maxRequestBody bounds a request's JSON.
const maxRequestBody = 1 << 20

// --- POST /certificates/api/leaves -----------------------------------------------------------

// IssueLeaf signs a leaf certificate for a CSR.
func (h Handler) IssueLeaf(ctx context.Context, call apigen.IssueLeafCall) (none apigen.IssueLeafAnswer, _ error) {
	caller := callerOf(ctx)
	if caller.unavailable() {
		return apigen.IssueLeaf503(noIdentity).With("Retry-After", "5"), nil
	}
	if caller.err != nil {
		return apigen.IssueLeaf401(noBearer).With("WWW-Authenticate", "Bearer"), nil
	}
	sub := caller.claims.Subject
	if !caller.claims.HasRole(auth.RoleSystem) {
		h.Leaves.AuditRefused(sub, "not qits:system")
		return apigen.IssueLeaf403(apigen.ErrorBody{Error: "not a leaf requester"}), nil
	}

	req, err := call.Body(maxRequestBody)
	if err != nil {
		h.Leaves.AuditRefused(sub, "the request carries no csr")
		return apigen.IssueLeaf400AsErrorBody(apigen.ErrorBody{Error: "the request carries no csr"}), nil
	}

	issued, err := h.Leaves.Issue(sub, req.Csr)
	var ref *ca.LeafRefusedError
	if errors.As(err, &ref) {
		switch ref.Kind {
		case ca.RefusalForbidden:
			return apigen.IssueLeaf403(apigen.ErrorBody{Error: ref.Reason}), nil
		case ca.RefusalCSR:
			return apigen.IssueLeaf400AsErrorBody(apigen.ErrorBody{Error: ref.Reason}), nil
		case ca.RefusalName:
			return apigen.IssueLeaf400AsNameRefused(apigen.NameRefused{Error: ref.Reason, Name: ref.Name}), nil
		case ca.RefusalNoAnchor:
			return apigen.IssueLeaf503(apigen.ErrorBody{Error: ref.Reason}), nil
		}
	}
	if err != nil {
		return none, &failure{message: "issue leaf failed", text: anchorStoreFailed, err: err}
	}
	return apigen.IssueLeaf201(apigen.LeafDto{
		Certificate: issued.Certificate,
		Chain:       issued.Chain,
		Serial:      issued.Serial,
		NotAfter:    seconds(issued.NotAfter),
		AnchorID:    issued.AnchorID,
	}), nil
}

// --- POST /certificates/api/workload-certificates --------------------------------------------

// IssueWorkloadCertificate signs a client certificate for the caller's own principal.
func (h Handler) IssueWorkloadCertificate(ctx context.Context, call apigen.IssueWorkloadCertificateCall) (none apigen.IssueWorkloadCertificateAnswer, _ error) {
	caller := callerOf(ctx)
	if caller.unavailable() {
		return apigen.IssueWorkloadCertificate503(noIdentity).With("Retry-After", "5"), nil
	}
	if caller.err != nil {
		h.Workloads.AuditNoBearer()
		return apigen.IssueWorkloadCertificate401(noBearer).With("WWW-Authenticate", "Bearer"), nil
	}

	req, _ := call.Body(maxRequestBody) // empty/malformed body leaves req.Csr == "" -> handled by Workloads.Issue

	issued, err := h.Workloads.Issue(extractTokenClaims(caller.claims), req.Csr)
	var ref *ca.LeafRefusedError
	if errors.As(err, &ref) {
		switch ref.Kind {
		case ca.RefusalForbidden:
			return apigen.IssueWorkloadCertificate403(apigen.ErrorBody{Error: ref.Reason}), nil
		case ca.RefusalCSR:
			return apigen.IssueWorkloadCertificate400(apigen.ErrorBody{Error: ref.Reason}), nil
		case ca.RefusalNoAnchor:
			return apigen.IssueWorkloadCertificate503(apigen.ErrorBody{Error: ref.Reason}), nil
		}
	}
	if err != nil {
		return none, &failure{message: "issue workload certificate failed", text: anchorStoreFailed, err: err}
	}
	return apigen.IssueWorkloadCertificate201(apigen.WorkloadCertificateDto{
		Certificate: issued.Certificate,
		Chain:       issued.Chain,
		Serial:      issued.Serial,
		NotAfter:    seconds(issued.NotAfter),
		AnchorID:    issued.AnchorID,
		Principal:   issued.Principal,
	}), nil
}

// --- GET /certificates/api/public-certificate ------------------------------------------------

// GetPublicCertificate hands an application its certificate with the key.
func (h Handler) GetPublicCertificate(ctx context.Context, call apigen.GetPublicCertificateCall) (apigen.GetPublicCertificateAnswer, error) {
	if !tlsserver.IsTLS(ctx) {
		return apigen.GetPublicCertificate404(noTLS), nil
	}
	caller := callerOf(ctx)
	if caller.unavailable() {
		return apigen.GetPublicCertificate503(noIdentity).With("Retry-After", "5"), nil
	}
	if caller.err != nil {
		return apigen.GetPublicCertificate401(noBearer).With("WWW-Authenticate", "Bearer"), nil
	}
	refuse := func(principal, reason string) (apigen.GetPublicCertificateAnswer, error) {
		h.auditPublic("REFUSED", principal, "-", "-", reason)
		return apigen.GetPublicCertificate403(apigen.ErrorBody{Error: reason}), nil
	}
	if !caller.claims.HasRole(auth.RoleSystem) {
		return refuse("-", "the certificate with its key needs qits:system")
	}
	principal, refusal := ca.WorkloadIssuanceRefusal(extractTokenClaims(caller.claims), h.Environment)
	if refusal != "" {
		return refuse(principal.String(), refusal)
	}
	if principal.Kind != "application" {
		return refuse(principal.String(), "only an application may hold the public certificate's key")
	}

	// An application with an own set is served that set's pair, never the wildcard.
	set := h.PublicCerts.Wildcard()
	if own := h.PublicCerts.OwnSet(principal.Name); own != nil {
		set = own
	}
	held := set.Current()
	if held == nil && h.Temporary != nil {
		held = h.Temporary.EnsureSet(ctx, set)
	}
	if held == nil {
		h.auditPublic("REFUSED", principal.String(), set.Name(), "-", "no certificate yet")
		return apigen.GetPublicCertificate503(apigen.ErrorBody{Error: "no certificate yet"}), nil
	}

	principalStr := principal.String()
	etag := `"` + held.Serial + `"`

	matchedCurrent, namedSerials := parseIfNoneMatchSerials(call.IfNoneMatch(), held.Serial, func(ser string) bool {
		return h.PublicCerts.SerialExists(ctx, ser)
	})

	if matchedCurrent {
		if len(namedSerials) == 1 && namedSerials[0] == held.Serial {
			if err := h.PublicCerts.RecordHolderAcknowledgement(ctx, principalStr, held.Serial); err != nil {
				h.Log.Warn("record holder acknowledgement failed", "holder", principalStr, "err", err)
			}
		} else {
			if err := h.PublicCerts.RecordHolderServed(ctx, principalStr, held.Serial); err != nil {
				h.Log.Warn("record holder served failed", "holder", principalStr, "err", err)
			}
			for _, s := range namedSerials {
				if s != held.Serial {
					_ = h.PublicCerts.RecordHolderServed(ctx, principalStr, s)
				}
			}
		}
		h.auditPublic("NOT_MODIFIED", principalStr, set.Name(), held.Serial, "")
		return apigen.GetPublicCertificate304().With("ETag", etag), nil
	}

	if err := h.PublicCerts.RecordHolderServed(ctx, principalStr, held.Serial); err != nil {
		h.Log.Warn("record holder served failed", "holder", principalStr, "err", err)
	}
	for _, s := range namedSerials {
		if s != held.Serial {
			_ = h.PublicCerts.RecordHolderServed(ctx, principalStr, s)
		}
	}

	h.auditPublic("SERVED", principalStr, set.Name(), held.Serial, "")
	return apigen.GetPublicCertificate200(toPublicCertificateDto(held, set.Name())).With("ETag", etag), nil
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

func (h Handler) auditPublic(decision, principal, set, serial, reason string) {
	msg := fmt.Sprintf("certificates decision=%s kind=public principal=%s set=%s serial=%s",
		decision, ca.Printable(principal), ca.Printable(set), serial)
	if reason != "" {
		msg += " reason=" + reason
	}
	h.Audit.Info(msg)
}

// --- GET /certificates/api/public-certificate/status -----------------------------------------

// GetPublicCertificateStatus is every set's names, dates and holders, never a key.
func (h Handler) GetPublicCertificateStatus(ctx context.Context, _ apigen.GetPublicCertificateStatusCall) (none apigen.GetPublicCertificateStatusAnswer, _ error) {
	caller := callerOf(ctx)
	if caller.unavailable() {
		return apigen.GetPublicCertificateStatus503(noIdentity).With("Retry-After", "5"), nil
	}
	if caller.err != nil {
		return apigen.GetPublicCertificateStatus401(noBearer).With("WWW-Authenticate", "Bearer"), nil
	}

	// The top-level fields are the wildcard's, as they were before own sets.
	holders, err := h.PublicCerts.ListHoldersOfSet(ctx, publiccert.WildcardSet)
	if err != nil {
		return none, &failure{message: "list certificate holders failed", text: "failed to read holders", err: err}
	}
	ownSets := []apigen.OwnSetStatusDto{}
	for _, set := range h.PublicCerts.OwnSets() {
		setHolders, err := h.PublicCerts.ListHoldersOfSet(ctx, set.Name())
		if err != nil {
			return none, &failure{message: "list certificate holders failed", text: "failed to read holders", err: err, args: []any{"set", set.Name()}}
		}
		ownSets = append(ownSets, toOwnSetStatusDto(set, setHolders))
	}
	return apigen.GetPublicCertificateStatus200(toPublicCertificateStatusDto(h.PublicCerts.Current(), holders, ownSets)), nil
}

// --- PUT/DELETE /certificates/api/own-certificates/{application} -----------------------------

// ownRegistrar is the principal of a caller that may register own certificate sets: qits:system,
// and an application listed in OwnRegistrars; or why it may not.
func (h Handler) ownRegistrar(claims *auth.Claims, set string) (principal, refusal string) {
	refuse := func(principal, reason string) (string, string) {
		h.auditOwn("REFUSED", principal, set, "-", reason)
		return "", reason
	}
	if !claims.HasRole(auth.RoleSystem) {
		return refuse("-", "an own certificate set is registered with qits:system")
	}
	who, refusal := ca.WorkloadIssuanceRefusal(extractTokenClaims(claims), h.Environment)
	if refusal != "" {
		return refuse(who.String(), refusal)
	}
	if who.Kind != "application" || !slices.Contains(h.OwnRegistrars, who.Name) {
		return refuse(who.String(), "not an own certificate registrar")
	}
	return who.String(), ""
}

// ownSetNameRefusal says why application cannot name an own set, or "".
func ownSetNameRefusal(application string) string {
	switch {
	case application == publiccert.WildcardSet || !acme.IsValidSlug(application):
		return "not an application name"
	case application == "qits-certificates":
		return "qits-certificates stays on the wildcard certificate"
	}
	return ""
}

// RegisterOwnCertificate registers an application's own certificate set, and hands over its pair.
func (h Handler) RegisterOwnCertificate(ctx context.Context, call apigen.RegisterOwnCertificateCall) (none apigen.RegisterOwnCertificateAnswer, _ error) {
	application := call.Application()
	if !tlsserver.IsTLS(ctx) {
		return apigen.RegisterOwnCertificate404(noTLS), nil
	}
	caller := callerOf(ctx)
	if caller.unavailable() {
		return apigen.RegisterOwnCertificate503(noIdentity).With("Retry-After", "5"), nil
	}
	if caller.err != nil {
		return apigen.RegisterOwnCertificate401(noBearer).With("WWW-Authenticate", "Bearer"), nil
	}
	principal, refusal := h.ownRegistrar(caller.claims, application)
	if refusal != "" {
		return apigen.RegisterOwnCertificate403(apigen.ErrorBody{Error: refusal}), nil
	}
	if why := ownSetNameRefusal(application); why != "" {
		h.auditOwn("REFUSED", principal, application, "-", why)
		return apigen.RegisterOwnCertificate400AsErrorBody(apigen.ErrorBody{Error: why}), nil
	}
	req, err := call.Body(maxRequestBody)
	if err != nil {
		h.auditOwn("REFUSED", principal, application, "-", "the request carries no names")
		return apigen.RegisterOwnCertificate400AsErrorBody(apigen.ErrorBody{Error: "the request carries no names"}), nil
	}
	var projectExists func(string) (bool, error)
	if h.ProjectExists != nil {
		projectExists = func(slug string) (bool, error) { return h.ProjectExists(ctx, slug) }
	}
	names, err := acme.ValidateOwnNames(h.Domain, req.Names, projectExists)
	if errors.Is(err, acme.ErrProjectsUnknown) {
		// Unknown is not a yes: nothing is registered, and the deployer may ask again.
		why := acme.ErrProjectsUnknown.Error()
		h.logFailure(ctx, "own certificate set refused", err, "set", application)
		h.auditOwn("REFUSED", principal, application, "-", why)
		return apigen.RegisterOwnCertificate503(apigen.ErrorBody{Error: why}).With("Retry-After", "5"), nil
	}
	if err != nil {
		var refused *acme.OwnNameError
		if errors.As(err, &refused) && refused.Name != "" {
			h.auditOwn("REFUSED", principal, application, "-", "name refused: "+refused.Name+" is "+refused.Reason)
			return apigen.RegisterOwnCertificate400AsNameRefused(apigen.NameRefused{Error: "name refused: " + refused.Reason, Name: refused.Name}), nil
		}
		h.auditOwn("REFUSED", principal, application, "-", err.Error())
		return apigen.RegisterOwnCertificate400AsErrorBody(apigen.ErrorBody{Error: err.Error()}), nil
	}

	set, changed, err := h.PublicCerts.RegisterOwnSet(ctx, application, names)
	var taken *publiccert.WildcardTakenError
	if errors.As(err, &taken) {
		h.auditOwn("REFUSED", principal, application, "-", "name refused: "+taken.Error())
		return apigen.RegisterOwnCertificate409(apigen.NameRefused{Error: "name refused: " + taken.Error(), Name: taken.Name}), nil
	}
	if err != nil {
		return none, &failure{message: "register own certificate set failed", text: "the own certificate set could not be stored", err: err, args: []any{"set", application}}
	}
	if changed && h.OnOwnSetChanged != nil {
		h.OnOwnSetChanged()
	}

	held := set.Current()
	if held == nil && h.Temporary != nil {
		held = h.Temporary.EnsureSet(ctx, set)
	}
	if held == nil {
		h.auditOwn("REGISTERED", principal, application, "-", "no certificate yet")
		return apigen.RegisterOwnCertificate503(apigen.ErrorBody{Error: "no certificate yet"}), nil
	}
	// The deployer deploys this pair; recording it as the holder lets the
	// CertificateExpiring passes tell it when a temporary pair is replaced.
	if err := h.PublicCerts.RecordHolderAcknowledgement(ctx, "application:"+application, held.Serial); err != nil {
		h.Log.Warn("record own certificate holder failed", "set", application, "serial", held.Serial, "err", err)
	}
	h.auditOwn("REGISTERED", principal, application, held.Serial, "")
	return apigen.RegisterOwnCertificate200(toPublicCertificateDto(held, set.Name())).With("ETag", `"`+held.Serial+`"`), nil
}

// DeleteOwnCertificate drops an application's own certificate set.
func (h Handler) DeleteOwnCertificate(ctx context.Context, call apigen.DeleteOwnCertificateCall) (none apigen.DeleteOwnCertificateAnswer, _ error) {
	application := call.Application()
	if !tlsserver.IsTLS(ctx) {
		return apigen.DeleteOwnCertificate404(noTLS), nil
	}
	caller := callerOf(ctx)
	if caller.unavailable() {
		return apigen.DeleteOwnCertificate503(noIdentity).With("Retry-After", "5"), nil
	}
	if caller.err != nil {
		return apigen.DeleteOwnCertificate401(noBearer).With("WWW-Authenticate", "Bearer"), nil
	}
	principal, refusal := h.ownRegistrar(caller.claims, application)
	if refusal != "" {
		return apigen.DeleteOwnCertificate403(apigen.ErrorBody{Error: refusal}), nil
	}
	if why := ownSetNameRefusal(application); why != "" {
		h.auditOwn("REFUSED", principal, application, "-", why)
		return apigen.DeleteOwnCertificate400(apigen.ErrorBody{Error: why}), nil
	}
	existed, err := h.PublicCerts.DeleteOwnSet(ctx, application)
	if err != nil {
		return none, &failure{message: "delete own certificate set failed", text: "the own certificate set could not be dropped", err: err, args: []any{"set", application}}
	}
	reason := ""
	if !existed {
		reason = "no such set"
	}
	h.auditOwn("DROPPED", principal, application, "-", reason)
	return apigen.DeleteOwnCertificate204(), nil
}

// logFailure logs err, why a request failed: at debug when its own caller went away
// and err is that cancellation, else at error (qits-4800).
func (h Handler) logFailure(ctx context.Context, msg string, err error, args ...any) {
	level := slog.LevelError
	if httpx.CallerGone((&http.Request{}).WithContext(ctx), err) {
		level = slog.LevelDebug
	}
	h.Log.Log(ctx, level, msg, append(args, "err", err)...)
}

func (h Handler) auditOwn(decision, principal, set, serial, reason string) {
	msg := fmt.Sprintf("certificates decision=%s kind=own principal=%s set=%s serial=%s",
		decision, ca.Printable(principal), ca.Printable(set), serial)
	if reason != "" {
		msg += " reason=" + reason
	}
	h.Audit.Info(msg)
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
