package acme

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DefaultHetznerNameservers are Hetzner's three authoritative DNS servers.
var DefaultHetznerNameservers = []string{
	"hydrogen.ns.hetzner.com:53",
	"oxygen.ns.hetzner.com:53",
	"helium.ns.hetzner.de:53",
}

// PropagationChecker waits until a TXT record value is visible on authoritative DNS.
type PropagationChecker interface {
	Wait(ctx context.Context, fqdn, expectedValue string) error
}

// AuthoritativeDNS queries each authoritative nameserver directly over UDP/53
// with RD=0 (non-recursive) until every server answers with expectedValue.
type AuthoritativeDNS struct {
	Servers      []string
	PollInterval time.Duration
	QueryTimeout time.Duration
	Timeout      time.Duration

	// exchange sends one packed query to server and returns the packed reply;
	// nil means exchangeUDP. Tests replace it to force an order of events.
	exchange exchangeFunc
}

type exchangeFunc func(ctx context.Context, server string, wire []byte, timeout time.Duration) ([]byte, error)

// NewAuthoritativeDNS constructs an AuthoritativeDNS checker for Hetzner's nameservers.
func NewAuthoritativeDNS(timeout time.Duration) *AuthoritativeDNS {
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	return &AuthoritativeDNS{
		Servers:      DefaultHetznerNameservers,
		PollInterval: 5 * time.Second,
		QueryTimeout: 3 * time.Second,
		Timeout:      timeout,
	}
}

// Wait polls all configured authoritative nameservers until every one returns
// expectedValue in a TXT record for fqdn, or ctx/Timeout expires. The error then
// says for each server that held it up what that server last answered; queries
// without an answer are added to that and never replace it.
func (a *AuthoritativeDNS) Wait(ctx context.Context, fqdn, expectedValue string) error {
	deadlineCtx, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()

	qname := strings.TrimSuffix(strings.TrimSpace(fqdn), ".") + "."
	poll := a.PollInterval
	if poll <= 0 {
		poll = 5 * time.Second
	}

	seen := make([]serverState, len(a.Servers))
	for {
		allOK := true
		for i, srv := range a.Servers {
			vals, err := a.queryTXTRecords(deadlineCtx, srv, qname)
			if err == nil && !containsString(vals, expectedValue) {
				err = fmt.Errorf("TXT %s not yet visible", qname)
			}
			seen[i].record(err, expired(deadlineCtx))
			if err != nil {
				allOK = false
				break
			}
		}
		if allOK {
			return nil
		}
		select {
		case <-deadlineCtx.Done():
			var details []string
			for i, srv := range a.Servers {
				if d := seen[i].describe(qname); d != "" {
					details = append(details, srv+": "+d)
				}
			}
			return fmt.Errorf("dns propagation timed out for %s: %w (%s)", fqdn, deadlineCtx.Err(), strings.Join(details, "; "))
		case <-time.After(poll):
		}
	}
}

// expired reports whether ctx is over. It also looks at the clock: a dial fails
// with "i/o timeout" as soon as the deadline has passed, which can be a moment
// before the context's own timer fires.
func expired(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// noReplyError is a query that got no reply packet: a timeout, a refused port,
// a name server whose own name does not resolve.
type noReplyError struct{ err error }

func (e *noReplyError) Error() string { return e.err.Error() }
func (e *noReplyError) Unwrap() error { return e.err }

// serverState is what one name server has shown so far.
type serverState struct {
	visible    bool  // the last reply held the expected value
	problem    error // what was wrong with the last reply
	unanswered int   // queries without a reply since the last reply
	noReply    error // the last of those
	cutOff     error // a query that was still open when the total time ran out
}

// record adds the outcome of one query; err is nil when the value was visible.
func (s *serverState) record(err error, expired bool) {
	var noReply *noReplyError
	switch {
	case !errors.As(err, &noReply):
		*s = serverState{visible: err == nil, problem: err}
	case expired:
		// The total time ran out, so this is no sure sign of a silent server.
		s.cutOff = err
	default:
		s.unanswered++
		s.noReply = err
	}
}

// describe says why the server held up the wait, or "" when it did not.
func (s *serverState) describe(qname string) string {
	last := ""
	switch {
	case s.problem != nil:
		last = s.problem.Error()
	case s.visible && s.unanswered > 0:
		last = fmt.Sprintf("TXT %s was visible", qname)
	}
	if s.unanswered > 0 {
		if last != "" {
			last += ", then "
		}
		noun := "queries"
		if s.unanswered == 1 {
			noun = "query"
		}
		return fmt.Sprintf("%sno answer to %d %s: %v", last, s.unanswered, noun, s.noReply)
	}
	if last == "" && !s.visible && s.cutOff != nil {
		return fmt.Sprintf("query cut off before an answer: %v", s.cutOff)
	}
	return last
}

func (a *AuthoritativeDNS) queryTXTRecords(ctx context.Context, server, qname string) ([]string, error) {
	timeout := a.QueryTimeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	exchange := a.exchange
	if exchange == nil {
		exchange = exchangeUDP
	}
	name, err := dnsmessage.NewName(qname)
	if err != nil {
		return nil, fmt.Errorf("invalid dns name %q: %w", qname, err)
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               id,
			RecursionDesired: false,
		},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  dnsmessage.TypeTXT,
			Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	reply, err := exchange(ctx, server, wire, timeout)
	if err != nil {
		return nil, &noReplyError{err}
	}

	var resp dnsmessage.Message
	if err := resp.Unpack(reply); err != nil {
		return nil, fmt.Errorf("malformed dns answer: %w", err)
	}
	if resp.Header.ID != id {
		return nil, fmt.Errorf("mismatched dns transaction id")
	}
	if resp.Header.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("dns rcode %v", resp.Header.RCode)
	}

	var out []string
	for _, ans := range resp.Answers {
		if ans.Header.Type != dnsmessage.TypeTXT {
			continue
		}
		txt, ok := ans.Body.(*dnsmessage.TXTResource)
		if !ok {
			continue
		}
		out = append(out, strings.Join(txt.TXT, ""))
	}
	return out, nil
}

// exchangeUDP sends wire to server over UDP and returns the first packet back.
func exchangeUDP(ctx context.Context, server string, wire []byte, timeout time.Duration) ([]byte, error) {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}
