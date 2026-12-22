package acme

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// step is how a scripted name server treats one query.
type step func(t *testing.T, ctx context.Context, q dnsmessage.Message, timeout time.Duration) ([]byte, error)

// answers replies at once with an authoritative answer holding values.
func answers(mutate func(*dnsmessage.Message), values ...string) step {
	return func(t *testing.T, _ context.Context, q dnsmessage.Message, _ time.Duration) ([]byte, error) {
		return txtAnswer(t, q, mutate, values...), nil
	}
}

// silent lets the query run into its own timeout.
func silent(_ *testing.T, _ context.Context, _ dnsmessage.Message, timeout time.Duration) ([]byte, error) {
	time.Sleep(timeout)
	return nil, os.ErrDeadlineExceeded
}

// cutOff keeps the query open until the total deadline, and then fails it with
// the same "i/o timeout" a real socket reports.
func cutOff(_ *testing.T, ctx context.Context, _ dnsmessage.Message, _ time.Duration) ([]byte, error) {
	<-ctx.Done()
	return nil, os.ErrDeadlineExceeded
}

// scripted is a checker whose name servers follow scripts instead of a network;
// the last step of a script repeats. Run it in a synctest bubble, where the
// intervals pass in virtual time. asked counts the queries per server.
func scripted(t *testing.T, scripts map[string][]step, servers ...string) (c *AuthoritativeDNS, asked map[string]int) {
	t.Helper()
	asked = map[string]int{}
	return &AuthoritativeDNS{
		Servers:      servers,
		PollInterval: 5 * time.Second,
		QueryTimeout: 3 * time.Second,
		// Off the poll grid, so the deadline never coincides with a poll.
		Timeout: 61 * time.Second,
		exchange: func(ctx context.Context, server string, wire []byte, timeout time.Duration) ([]byte, error) {
			var q dnsmessage.Message
			if err := q.Unpack(wire); err != nil {
				t.Errorf("query does not unpack: %v", err)
				return nil, err
			}
			if q.Header.RecursionDesired {
				t.Error("query asked for recursion")
			}
			if got := q.Questions[0].Name.String(); got != "_acme-challenge.wohlben.eu." {
				t.Errorf("qname = %s", got)
			}
			script := scripts[server]
			n := asked[server]
			asked[server]++
			return script[min(n, len(script)-1)](t, ctx, q, timeout)
		},
	}, asked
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
	synctest.Test(t, func(t *testing.T) {
		// The first server answers right away (next to a stale value); the second
		// shows the value only from its third query on, as one TXT record split into
		// two strings and next to a record of another type that must be skipped.
		split := func(m *dnsmessage.Message) {
			name := m.Questions[0].Name
			m.Answers = []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				},
				{
					Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.TXTResource{TXT: []string{"dige", "st"}},
				},
			}
		}
		c, asked := scripted(t, map[string][]step{
			"ns1:53": {answers(nil, "stale", "digest")},
			"ns2:53": {answers(nil, "stale"), answers(nil, "stale"), answers(split)},
		}, "ns1:53", "ns2:53")
		if err := c.Wait(context.Background(), " _acme-challenge.wohlben.eu. ", "digest"); err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if asked["ns2:53"] != 3 {
			t.Fatalf("second server asked %d times, want it polled until visible on the third", asked["ns2:53"])
		}
	})
}

func TestAuthoritativeDNSDefaultsForUnsetIntervals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := scripted(t, map[string][]step{"ns1:53": {silent, answers(nil, "digest")}}, "ns1:53")
		c.PollInterval, c.QueryTimeout = 0, 0
		start := time.Now()
		if err := c.Wait(context.Background(), "_acme-challenge.wohlben.eu", "digest"); err != nil {
			t.Fatalf("Wait with zero PollInterval/QueryTimeout: %v", err)
		}
		if got := time.Since(start); got != 8*time.Second {
			t.Fatalf("one silent query and one poll took %v, want 3s + 5s", got)
		}
	})
}

func TestAuthoritativeDNSTimesOut(t *testing.T) {
	const (
		prefix  = "dns propagation timed out for _acme-challenge.wohlben.eu: context deadline exceeded "
		stale   = "TXT _acme-challenge.wohlben.eu. not yet visible"
		visible = "TXT _acme-challenge.wohlben.eu. was visible"
	)
	other := answers(nil, "other")
	digest := answers(nil, "digest")
	nxdomain := answers(func(m *dnsmessage.Message) { m.Header.RCode = dnsmessage.RCodeNameError })
	wrongID := answers(func(m *dnsmessage.Message) { m.Header.ID++ }, "digest")
	malformed := func(*testing.T, context.Context, dnsmessage.Message, time.Duration) ([]byte, error) {
		return []byte{0x01, 0x02, 0x03}, nil
	}
	unpackErr := new(dnsmessage.Message).Unpack([]byte{0x01, 0x02, 0x03})
	refused := func(*testing.T, context.Context, dnsmessage.Message, time.Duration) ([]byte, error) {
		return nil, errors.New("connection refused")
	}

	cases := []struct {
		label    string
		ns1, ns2 []step // ns2 is configured only when it has steps
		want     string
	}{
		{"value never visible", []step{other}, nil, "(ns1:53: " + stale + ")"},
		{"NXDOMAIN", []step{nxdomain}, nil, "(ns1:53: dns rcode RCodeNameError)"},
		{"mismatched transaction id", []step{wrongID}, nil, "(ns1:53: mismatched dns transaction id)"},
		{"malformed answer", []step{malformed}, nil, "(ns1:53: malformed dns answer: " + unpackErr.Error() + ")"},
		// 61s hold 8 rounds of 3s query + 5s poll; the last poll is cut short.
		{"no answer at all", []step{silent}, nil, "(ns1:53: no answer to 8 queries: i/o timeout)"},

		{"value never visible, last query cut off", []step{other, other, cutOff}, nil, "(ns1:53: " + stale + ")"},
		{"NXDOMAIN, last query cut off", []step{nxdomain, nxdomain, cutOff}, nil, "(ns1:53: dns rcode RCodeNameError)"},
		{"mismatched transaction id, last query cut off", []step{wrongID, wrongID, cutOff}, nil, "(ns1:53: mismatched dns transaction id)"},
		{"malformed answer, last query cut off", []step{malformed, malformed, cutOff}, nil, "(ns1:53: malformed dns answer: " + unpackErr.Error() + ")"},
		{"no answer at all, last query cut off", []step{silent, silent, cutOff}, nil, "(ns1:53: no answer to 2 queries: i/o timeout)"},
		{"the only query cut off", []step{cutOff}, nil, "(ns1:53: query cut off before an answer: i/o timeout)"},

		{"silent after an answer", []step{other, silent, silent, cutOff}, nil, "(ns1:53: " + stale + ", then no answer to 2 queries: i/o timeout)"},
		{"refused after an answer", []step{wrongID, refused, cutOff}, nil, "(ns1:53: mismatched dns transaction id, then no answer to 1 query: connection refused)"},
		{"a newer answer replaces the older and the silence between", []step{wrongID, silent, other, cutOff}, nil, "(ns1:53: " + stale + ")"},

		{"cut off at a server that had the value", []step{digest, digest, cutOff}, []step{other}, "(ns2:53: " + stale + ")"},
		{"second server cut off", []step{digest}, []step{nxdomain, cutOff}, "(ns2:53: dns rcode RCodeNameError)"},
		{"second server never answers", []step{digest}, []step{silent, silent, cutOff}, "(ns2:53: no answer to 2 queries: i/o timeout)"},
		{"both servers held it up", []step{digest, silent, cutOff}, []step{wrongID}, "(ns1:53: " + visible + ", then no answer to 1 query: i/o timeout; ns2:53: mismatched dns transaction id)"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				servers := []string{"ns1:53"}
				if tc.ns2 != nil {
					servers = append(servers, "ns2:53")
				}
				c, _ := scripted(t, map[string][]step{"ns1:53": tc.ns1, "ns2:53": tc.ns2}, servers...)
				start := time.Now()
				err := c.Wait(context.Background(), "_acme-challenge.wohlben.eu", "digest")
				if err == nil {
					t.Fatal("Wait succeeded")
				}
				if got, want := err.Error(), prefix+tc.want; got != want {
					t.Errorf("err  = %s\nwant = %s", got, want)
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("err does not wrap the deadline: %v", err)
				}
				if got := time.Since(start); got != c.Timeout {
					t.Errorf("Wait took %v, want its timeout %v", got, c.Timeout)
				}
			})
		})
	}
}

// pastDeadline is a context whose deadline has passed while its timer has not
// fired yet, the moment in which a dial already fails with "i/o timeout".
type pastDeadline struct{ context.Context }

func (pastDeadline) Deadline() (time.Time, bool) { return time.Now().Add(-time.Nanosecond), true }

func TestExpiredLooksAtTheClock(t *testing.T) {
	if !expired(pastDeadline{context.Background()}) {
		t.Error("a passed deadline is not seen before the context's timer fires")
	}
	if expired(context.Background()) {
		t.Error("a context without a deadline is expired")
	}
}

func TestAuthoritativeDNSStopsOnTheFirstFailingServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, asked := scripted(t, map[string][]step{
			"ns1:53": {answers(nil, "other")},
			"ns2:53": {answers(nil, "digest")},
		}, "ns1:53", "ns2:53")
		if err := c.Wait(context.Background(), "_acme-challenge.wohlben.eu", "digest"); err == nil || !strings.Contains(err.Error(), "ns1:53") {
			t.Fatalf("err = %v", err)
		}
		if asked["ns1:53"] < 2 || asked["ns2:53"] != 0 {
			t.Fatalf("asked = %v, want the first polled and the second left alone", asked)
		}
	})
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
			// The real exchange, but every case fails before a packet is sent.
			synctest.Test(t, func(t *testing.T) {
				c := NewAuthoritativeDNS(12 * time.Second)
				c.Servers = []string{tc.server}
				err := c.Wait(context.Background(), tc.fqdn, "digest")
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want %q", err, tc.want)
				}
			})
		})
	}
}

func TestAuthoritativeDNSHonoursTheCallersContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := scripted(t, map[string][]step{"ns1:53": {answers(nil, "other")}}, "ns1:53")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := c.Wait(ctx, "_acme-challenge.wohlben.eu", "digest")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
}

// The one test of the real socket's timeout: nobody ever answers, so the result
// is the same however slow the machine is.
func TestExchangeUDPTimesOutOnASilentServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, err = exchangeUDP(context.Background(), pc.LocalAddr().String(), []byte("query"), 10*time.Millisecond)
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("err = %v, want a timeout", err)
	}
}
