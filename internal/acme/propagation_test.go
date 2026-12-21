package acme

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeNameserver answers UDP DNS queries on localhost with whatever respond
// returns; a nil answer drops the query.
func fakeNameserver(t *testing.T, respond func(q dnsmessage.Message) []byte) (addr string, queries *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	queries = &atomic.Int32{}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if err := q.Unpack(buf[:n]); err != nil || len(q.Questions) == 0 {
				continue
			}
			queries.Add(1)
			if wire := respond(q); wire != nil {
				_, _ = pc.WriteTo(wire, from)
			}
		}
	}()
	return pc.LocalAddr().String(), queries
}

// txtAnswer packs an authoritative answer to q, tweaked by mutate.
func txtAnswer(t *testing.T, q dnsmessage.Message, mutate func(*dnsmessage.Message), values ...string) []byte {
	t.Helper()
	resp := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: q.Header.ID, Response: true, Authoritative: true},
		Questions: q.Questions,
	}
	for _, v := range values {
		resp.Answers = append(resp.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.TXTResource{TXT: []string{v}},
		})
	}
	if mutate != nil {
		mutate(&resp)
	}
	wire, err := resp.Pack()
	if err != nil {
		t.Error(err)
		return nil
	}
	return wire
}

func checker(servers ...string) *AuthoritativeDNS {
	return &AuthoritativeDNS{
		Servers:      servers,
		PollInterval: 10 * time.Millisecond,
		QueryTimeout: 200 * time.Millisecond,
		Timeout:      time.Second,
	}
}

func TestNewAuthoritativeDNSDefaults(t *testing.T) {
	a := NewAuthoritativeDNS(0)
	if a.Timeout != 10*time.Minute || a.PollInterval != 5*time.Second || a.QueryTimeout != 3*time.Second {
		t.Fatalf("defaults = %+v", a)
	}
	if len(a.Servers) != 3 || a.Servers[0] != "hydrogen.ns.hetzner.com:53" {
		t.Fatalf("servers = %v", a.Servers)
	}
	if NewAuthoritativeDNS(time.Minute).Timeout != time.Minute {
		t.Fatal("explicit timeout ignored")
	}
}

func TestAuthoritativeDNSWaitsUntilEveryServerAnswers(t *testing.T) {
	var asked atomic.Int32
	// The first server answers right away (next to a stale value); the second
	// shows the value only from its third query on, as one TXT record split into
	// two strings and next to a record of another type that must be skipped.
	first, _ := fakeNameserver(t, func(q dnsmessage.Message) []byte {
		return txtAnswer(t, q, nil, "stale", "digest")
	})
	second, _ := fakeNameserver(t, func(q dnsmessage.Message) []byte {
		if q.Header.RecursionDesired {
			t.Error("query asked for recursion")
		}
		if got := q.Questions[0].Name.String(); got != "_acme-challenge.wohlben.eu." {
			t.Errorf("qname = %s", got)
		}
		if asked.Add(1) < 3 {
			return txtAnswer(t, q, nil, "stale")
		}
		return txtAnswer(t, q, func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				},
				{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.TXTResource{TXT: []string{"dige", "st"}},
				},
			}
		})
	})

	if err := checker(first, second).Wait(context.Background(), " _acme-challenge.wohlben.eu. ", "digest"); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if asked.Load() < 3 {
		t.Fatalf("second server asked %d times, want it polled until visible", asked.Load())
	}
}

func TestAuthoritativeDNSDefaultsForUnsetIntervals(t *testing.T) {
	srv, _ := fakeNameserver(t, func(q dnsmessage.Message) []byte { return txtAnswer(t, q, nil, "digest") })
	a := &AuthoritativeDNS{Servers: []string{srv}, Timeout: time.Second}
	if err := a.Wait(context.Background(), "_acme-challenge.wohlben.eu", "digest"); err != nil {
		t.Fatalf("Wait with zero PollInterval/QueryTimeout: %v", err)
	}
}

func TestAuthoritativeDNSTimesOut(t *testing.T) {
	cases := []struct {
		label   string
		respond func(t *testing.T, q dnsmessage.Message) []byte
		want    string
	}{
		{"value never visible", func(t *testing.T, q dnsmessage.Message) []byte { return txtAnswer(t, q, nil, "other") }, "not yet visible"},
		{"NXDOMAIN", func(t *testing.T, q dnsmessage.Message) []byte {
			return txtAnswer(t, q, func(m *dnsmessage.Message) { m.Header.RCode = dnsmessage.RCodeNameError })
		}, "dns rcode"},
		{"mismatched transaction id", func(t *testing.T, q dnsmessage.Message) []byte {
			return txtAnswer(t, q, func(m *dnsmessage.Message) { m.Header.ID++ }, "digest")
		}, "mismatched dns transaction id"},
		{"malformed answer", func(*testing.T, dnsmessage.Message) []byte { return []byte{0x01, 0x02, 0x03} }, "dns propagation timed out"},
		{"no answer at all", func(*testing.T, dnsmessage.Message) []byte { return nil }, "timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			srv, queries := fakeNameserver(t, func(q dnsmessage.Message) []byte { return tc.respond(t, q) })
			c := checker(srv)
			c.Timeout = 300 * time.Millisecond
			c.QueryTimeout = 50 * time.Millisecond
			start := time.Now()
			err := c.Wait(context.Background(), "_acme-challenge.wohlben.eu", "digest")
			if err == nil {
				t.Fatal("Wait succeeded")
			}
			for _, want := range []string{"dns propagation timed out for _acme-challenge.wohlben.eu", tc.want, srv} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want %q", err, want)
				}
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err does not wrap the deadline: %v", err)
			}
			if time.Since(start) > 5*time.Second {
				t.Errorf("Wait overran its timeout")
			}
			if queries.Load() < 2 {
				t.Errorf("server queried %d times, want polling", queries.Load())
			}
		})
	}
}

func TestAuthoritativeDNSStopsOnTheFirstFailingServer(t *testing.T) {
	var secondAsked atomic.Int32
	first, _ := fakeNameserver(t, func(q dnsmessage.Message) []byte { return txtAnswer(t, q, nil, "other") })
	second, _ := fakeNameserver(t, func(q dnsmessage.Message) []byte {
		secondAsked.Add(1)
		return txtAnswer(t, q, nil, "digest")
	})
	c := checker(first, second)
	c.Timeout = 100 * time.Millisecond
	if err := c.Wait(context.Background(), "_acme-challenge.wohlben.eu", "digest"); err == nil || !strings.Contains(err.Error(), first) {
		t.Fatalf("err = %v", err)
	}
	if secondAsked.Load() != 0 {
		t.Fatalf("second server asked %d times while the first lagged", secondAsked.Load())
	}
}

func TestAuthoritativeDNSQueryErrors(t *testing.T) {
	cases := []struct {
		label  string
		server string
		fqdn   string
		want   string
	}{
		{"address without a port", "127.0.0.1", "_acme-challenge.wohlben.eu", "missing port"},
		{"name too long", "127.0.0.1:53", strings.Repeat("a.", 130) + "eu", "invalid dns name"},
		{"label too long", "127.0.0.1:53", strings.Repeat("a", 64) + ".wohlben.eu", "dns propagation timed out"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			c := checker(tc.server)
			c.Timeout = 50 * time.Millisecond
			err := c.Wait(context.Background(), tc.fqdn, "digest")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestAuthoritativeDNSHonoursTheCallersContext(t *testing.T) {
	srv, _ := fakeNameserver(t, func(q dnsmessage.Message) []byte { return txtAnswer(t, q, nil, "other") })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := checker(srv)
	c.Timeout = time.Minute
	err := c.Wait(ctx, "_acme-challenge.wohlben.eu", "digest")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
