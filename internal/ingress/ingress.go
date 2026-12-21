// Package ingress is the direct-ingress gate in front of every route
// (qits-3260/qits-3289), matching qits-certificates-service's qits-ingress-core.
//
// It is always on. There is no open mode.
package ingress

import (
	"bytes"
	"net/http"
	"strings"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/cors"
)

// HealthPrefix is anonymous: the deployer curls /certificates/q/health/ready
// on 8080 with no credential.
const HealthPrefix = "/certificates/q/health"

// AnchorsPath is anonymous: trust pollers read GET /certificates/api/anchors
// without credentials.
const AnchorsPath = "/certificates/api/anchors"

// SessionPaths are the documentation paths a live browser session cookie opens
// without a bearer token.
var SessionPaths = []string{
	"/certificates/q/swagger-ui",
	"/certificates/q/swagger-ui/*",
	"/certificates/q/openapi",
}

const (
	ambiguousPath   = "The path holds a dot segment or an escaped slash.\n"
	cookieNeedsPage = "A session cookie opens a WebSocket or a write only for a page under the platform domain.\n"
)

// Options configures the gate.
type Options struct {
	Gate     *auth.Normalizer
	Sessions *auth.SessionGate
	CORS     bool
	Domain   string
}

// Wrap puts the credential gate, session gate and CORS in front of h.
// Panics without a Gate/Validator or Sessions.
func Wrap(h http.Handler, o Options) http.Handler {
	if o.Gate == nil || o.Gate.Validator == nil || o.Sessions == nil {
		panic("ingress: the gate needs a Normalizer with a Validator and a SessionGate; there is no open mode")
	}
	// Health is anonymous below its prefix; the anchors only on the exact
	// path: anything under it (rotate) is the admin's and needs a credential.
	o.Gate.AnonymousPaths = []string{HealthPrefix}
	o.Gate.HealthPaths = []string{AnchorsPath}
	o.Sessions.Paths = nil
	g := &gate{
		checked: o.Gate.Middleware(h),
	}
	g.session = o.Sessions.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(*probe).admitted = r
	}))
	var out http.Handler = g
	if o.CORS {
		out = cors.Middleware(o.Domain)(out)
	}
	return out
}

type gate struct {
	checked http.Handler
	session http.Handler
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if Ambiguous(r.URL.EscapedPath()) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(ambiguousPath))
		return
	}
	if carriesCredential(r) ||
		matches(r, []string{HealthPrefix, HealthPrefix + "/*", AnchorsPath}) {
		g.checked.ServeHTTP(w, r)
		return
	}
	onSessionPath := matches(r, SessionPaths)
	_, cookieErr := r.Cookie(auth.DefaultSessionCookie)
	if onSessionPath && cookieErr == nil {
		p := &probe{header: http.Header{}}
		g.session.ServeHTTP(p, r)
		switch {
		case p.admitted != nil:
			g.checked.ServeHTTP(w, p.admitted)
		case p.status == http.StatusForbidden:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(cookieNeedsPage))
		case isBrowser(r):
			p.replay(w)
		default:
			g.checked.ServeHTTP(w, r)
		}
		return
	}
	if isBrowser(r) {
		p := &probe{header: http.Header{}}
		g.session.ServeHTTP(p, withoutCookie(r))
		p.replay(w)
		return
	}
	g.checked.ServeHTTP(w, r)
}

type probe struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	admitted *http.Request
}

func (p *probe) Header() http.Header { return p.header }
func (p *probe) WriteHeader(code int) {
	if p.status == 0 {
		p.status = code
	}
}
func (p *probe) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	return p.body.Write(b)
}
func (p *probe) replay(w http.ResponseWriter) {
	for name, values := range p.header {
		if name == "Www-Authenticate" {
			continue
		}
		w.Header()[name] = values
	}
	w.WriteHeader(p.status)
	_, _ = w.Write(p.body.Bytes())
}

func withoutCookie(r *http.Request) *http.Request {
	c := r.Clone(r.Context())
	c.Header.Del("Cookie")
	return c
}

func carriesCredential(r *http.Request) bool {
	l := strings.ToLower(r.Header.Get("Authorization"))
	return strings.HasPrefix(l, "bearer ") || strings.HasPrefix(l, "basic ")
}

func isBrowser(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Mode") != "" {
		return true
	}
	return r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

func matches(r *http.Request, entries []string) bool {
	p := r.URL.EscapedPath()
	if !canonical(p) {
		return false
	}
	for _, e := range entries {
		if base, ok := strings.CutSuffix(e, "/*"); ok {
			if p == base || strings.HasPrefix(p, base+"/") {
				return true
			}
		} else if p == e {
			return true
		}
	}
	return false
}

func canonical(raw string) bool {
	if !strings.HasPrefix(raw, "/") || strings.Contains(raw, "//") || strings.Contains(raw, `\`) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			continue
		}
		if i+2 >= len(raw) {
			return false
		}
		hi, lo := unhex(raw[i+1]), unhex(raw[i+2])
		if hi < 0 || lo < 0 {
			return false
		}
		c := byte(hi*16 + lo)
		if unreserved(c) || c == '/' || c == '\\' {
			return false
		}
		i += 2
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func unreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// Ambiguous reports whether an escaped path contains dot segments, backslashes,
// or escaped slashes.
func Ambiguous(raw string) bool {
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%5c") || strings.Contains(raw, `\`) || strings.Contains(lower, "%2f") {
		return true
	}
	for _, seg := range strings.Split(lower, "/") {
		dots := strings.ReplaceAll(seg, "%2e", ".")
		if dots == "." || dots == ".." {
			return true
		}
	}
	return false
}
