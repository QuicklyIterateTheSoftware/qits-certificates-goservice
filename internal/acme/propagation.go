package acme

import (
	"context"
	"crypto/rand"
	"encoding/binary"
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
}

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
// expectedValue in a TXT record for fqdn, or ctx/Timeout expires.
func (a *AuthoritativeDNS) Wait(ctx context.Context, fqdn, expectedValue string) error {
	deadlineCtx, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()

	qname := strings.TrimSuffix(strings.TrimSpace(fqdn), ".") + "."
	poll := a.PollInterval
	if poll <= 0 {
		poll = 5 * time.Second
	}

	var lastErr error
	for {
		allOK := true
		for _, srv := range a.Servers {
			vals, err := queryTXTRecords(deadlineCtx, srv, qname, a.QueryTimeout)
			if err != nil {
				allOK = false
				lastErr = fmt.Errorf("%s: %w", srv, err)
				break
			}
			if !containsString(vals, expectedValue) {
				allOK = false
				lastErr = fmt.Errorf("%s: TXT %s not yet visible", srv, qname)
				break
			}
		}
		if allOK {
			return nil
		}
		select {
		case <-deadlineCtx.Done():
			if lastErr != nil {
				return fmt.Errorf("dns propagation timed out for %s: %w (%v)", fqdn, deadlineCtx.Err(), lastErr)
			}
			return fmt.Errorf("dns propagation timed out for %s: %w", fqdn, deadlineCtx.Err())
		case <-time.After(poll):
		}
	}
}

func queryTXTRecords(ctx context.Context, server, qname string, timeout time.Duration) ([]string, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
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

	var resp dnsmessage.Message
	if err := resp.Unpack(buf[:n]); err != nil {
		return nil, err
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

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}
