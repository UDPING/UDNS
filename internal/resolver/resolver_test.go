package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func serveUDP(tb testing.TB, handler dns.HandlerFunc) string {
	tb.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: conn, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	tb.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

func ask(name string) *dns.Msg {
	return new(dns.Msg).SetQuestion(name, dns.TypeA)
}

func answer(query *dns.Msg) *dns.Msg {
	msg := new(dns.Msg).SetReply(query)
	msg.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
	return msg
}

func TestExchangeCoalescesAndIsolatesReplies(t *testing.T) {
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var unblock sync.Once
	unblockServer := func() { unblock.Do(func() { close(release) }) }
	upstream := serveUDP(t, func(w dns.ResponseWriter, q *dns.Msg) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		_ = w.WriteMsg(answer(q))
	})
	defer unblockServer()
	resolver, err := New([]string{upstream}, 32)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	canceled := make(chan error, 1)
	go func() {
		_, _, err := resolver.Exchange(ctx, ask("example.test."))
		canceled <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream never received query")
	}
	cancel()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatalf("first query returned %v", err)
	}
	var callers sync.WaitGroup
	for index := range 24 {
		callers.Go(func() {
			q := ask("EXAMPLE.test.")
			q.Id = uint16(index)
			msg, _, err := resolver.Exchange(t.Context(), q)
			if err != nil || msg.Id != q.Id || msg.Question[0] != q.Question[0] || msg.Answer[0].Header().Ttl != 60 {
				t.Errorf("unexpected reply for query %d: %v (%v)", index, msg, err)
				return
			}
			msg.Answer[0].Header().Ttl = 0
		})
	}
	unblockServer()
	callers.Wait()
	if calls.Load() != 1 {
		t.Fatalf("wanted one upstream request, got %d", calls.Load())
	}
	if _, cached, err := resolver.Exchange(t.Context(), ask("example.test.")); err != nil || !cached {
		t.Fatalf("expected cache hit, got cached=%t err=%v", cached, err)
	}
}

func TestExchangeFailsOver(t *testing.T) {
	for _, mode := range []string{"servfail", "wrong question"} {
		t.Run(mode, func(t *testing.T) {
			var failures, successes atomic.Int32
			bad := serveUDP(t, func(w dns.ResponseWriter, q *dns.Msg) {
				failures.Add(1)
				msg := new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
				if mode == "wrong question" {
					msg = answer(q)
					msg.Question[0].Name = "different.test."
				}
				_ = w.WriteMsg(msg)
			})
			good := serveUDP(t, func(w dns.ResponseWriter, q *dns.Msg) {
				successes.Add(1)
				_ = w.WriteMsg(answer(q))
			})
			resolver, err := New([]string{bad, good}, 4)
			if err != nil {
				t.Fatal(err)
			}
			msg, cached, err := resolver.Exchange(t.Context(), ask("example.test."))
			if err != nil || cached || msg.Rcode != dns.RcodeSuccess || failures.Load() != 1 || successes.Load() != 1 {
				t.Fatalf("failover result: %v (%v), attempts %d/%d", msg, err, failures.Load(), successes.Load())
			}
		})
	}
}

func TestUpstreamCooldownAndRecovery(t *testing.T) {
	var attempts atomic.Int32
	var healthy atomic.Bool
	primary := serveUDP(t, func(w dns.ResponseWriter, q *dns.Msg) {
		attempts.Add(1)
		msg := answer(q)
		if !healthy.Load() {
			msg.Question[0].Name = "unexpected.test."
		}
		_ = w.WriteMsg(msg)
	})
	fallback := serveUDP(t, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q)) })
	resolver, err := New([]string{primary, fallback}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first.test.", "second.test."} {
		if _, _, err := resolver.Exchange(t.Context(), ask(name)); err != nil {
			t.Fatal(err)
		}
	}
	if attempts.Load() != 1 {
		t.Fatalf("recently failed primary was retried too soon: %d attempts", attempts.Load())
	}
	healthy.Store(true)
	resolver.ups[0].last.Store(time.Now().Add(-time.Minute).UnixNano())
	if _, _, err := resolver.Exchange(t.Context(), ask("third.test.")); err != nil || attempts.Load() != 2 || resolver.ups[0].fails.Load() != 0 {
		t.Fatalf("primary did not recover after cooldown: %v, %d attempts", err, attempts.Load())
	}
}

func TestExchangeRetriesTruncatedUDPOverTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	packet, err := net.ListenPacket("udp4", addr)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	var udpCalls, tcpCalls atomic.Int32
	for _, server := range []*dns.Server{
		{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			udpCalls.Add(1)
			msg := new(dns.Msg).SetReply(q)
			msg.Truncated = true
			_ = w.WriteMsg(msg)
		})},
		{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			tcpCalls.Add(1)
			_ = w.WriteMsg(answer(q))
		})},
	} {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = server.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	resolver, err := New([]string{addr}, 2)
	if err != nil {
		t.Fatal(err)
	}
	msg, _, err := resolver.Exchange(t.Context(), ask("example.test."))
	if err != nil || msg.Truncated || len(msg.Answer) != 1 || udpCalls.Load() != 1 || tcpCalls.Load() != 1 {
		t.Fatalf("UDP-to-TCP result: %v (%v), attempts %d/%d", msg, err, udpCalls.Load(), tcpCalls.Load())
	}
}

func TestCacheCapacityAndTTLs(t *testing.T) {
	cache := NewCache(2)
	for index := range 10 {
		q := ask(fmt.Sprintf("%d.example.test.", index))
		cache.Put(cacheKey(q, nil), answer(q))
		if cache.Len() > 2 {
			t.Fatal("cache grew beyond its capacity")
		}
	}
	if cache.lookup(cacheKey(ask("0.example.test."), nil)) != nil || cache.lookup(cacheKey(ask("9.example.test."), nil)) == nil {
		t.Fatal("FIFO did not evict the oldest entry")
	}
	cache.Flush()
	q := ask("missing.example.test.")
	key := cacheKey(q, nil)
	negative := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
	cache.Put(key, negative)
	if cache.Len() != 0 {
		t.Fatal("cached a negative reply without an SOA")
	}
	negative.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Minttl: 30}}
	cache.Put(key, negative)
	if got := cache.lookup(key); got == nil || got.Ns[0].Header().Ttl != 30 {
		t.Fatalf("expected SOA TTL to be capped by MINIMUM: %v", got)
	}
	cache.m[key].stored = time.Now().Add(-5 * time.Second)
	if got := cache.lookup(key).Ns[0].Header().Ttl; got != 25 {
		t.Fatalf("cached TTL = %d, want 25", got)
	}
	cache.m[key].expire = time.Now().Add(-time.Second)
	if cache.lookup(key) != nil {
		t.Fatal("returned an expired reply")
	}
}

func TestQueryOptionsAndDNSSECIsolation(t *testing.T) {
	var requests atomic.Int32
	resolver, err := New([]string{serveUDP(t, func(w dns.ResponseWriter, q *dns.Msg) {
		requests.Add(1)
		msg := answer(q)
		msg.CheckingDisabled = q.CheckingDisabled
		msg.AuthenticatedData = q.AuthenticatedData
		msg.SetEdns0(1232, q.IsEdns0().Do())
		_ = w.WriteMsg(msg)
	})}, 8)
	if err != nil {
		t.Fatal(err)
	}
	plain := ask("example.test.")
	dnssec := plain.Copy().SetEdns0(1232, true)
	cd := plain.Copy()
	cd.CheckingDisabled = true
	ad := plain.Copy()
	ad.AuthenticatedData = true
	custom := plain.Copy().SetEdns0(1232, false)
	custom.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_NSID{Code: dns.EDNS0NSID}}
	for index, q := range []*dns.Msg{plain, dnssec, cd, ad, custom, custom, plain} {
		msg, cached, err := resolver.Exchange(t.Context(), q)
		if err != nil || cached != (index == 6) || msg.CheckingDisabled != q.CheckingDisabled ||
			msg.AuthenticatedData != q.AuthenticatedData || (msg.IsEdns0() != nil) != (q.IsEdns0() != nil) {
			t.Fatalf("query %d returned %v (cached=%t, err=%v)", index, msg, cached, err)
		}
	}
	if requests.Load() != 6 {
		t.Fatalf("got %d upstream requests, want 6", requests.Load())
	}
}

func BenchmarkWarmExchange(bench *testing.B) {
	resolver, err := New([]string{serveUDP(bench, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q)) })}, 1000)
	if err != nil {
		bench.Fatal(err)
	}
	q := ask("example.test.")
	if _, _, err := resolver.Exchange(bench.Context(), q); err != nil {
		bench.Fatal(err)
	}
	bench.ReportAllocs()
	bench.ResetTimer()
	bench.RunParallel(func(runner *testing.PB) {
		for runner.Next() {
			if _, hit, err := resolver.Exchange(bench.Context(), q); !hit || err != nil {
				bench.Error("unexpected cache miss")
			}
		}
	})
}

func BenchmarkColdBurstWithSilentPrimary(bench *testing.B) {
	var primaryCalls atomic.Int32
	primary := serveUDP(bench, func(dns.ResponseWriter, *dns.Msg) { primaryCalls.Add(1) })
	fallback := serveUDP(bench, func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q)) })
	queries := []*dns.Msg{ask("login.test."), ask("lobby.test."), ask("match.test."), ask("voice.test.")}
	bench.ResetTimer()
	for range bench.N {
		resolver, err := New([]string{primary, fallback}, 0)
		if err != nil {
			bench.Fatal(err)
		}
		for _, q := range queries {
			msg, _, err := resolver.Exchange(bench.Context(), q)
			if err != nil || len(msg.Answer) != 1 {
				bench.Fatalf("lookup failed: %v, %v", msg, err)
			}
		}
	}
	bench.ReportMetric(float64(primaryCalls.Load())/float64(bench.N), "primary-attempts/burst")
}
