package dnssrv

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
)

type testMapper func(context.Context, int64, int64, netip.Addr, netip.Addr, string) error

func (f testMapper) MapL4(ctx context.Context, node, group int64, pool, client netip.Addr, name string) error {
	return f(ctx, node, group, pool, client, name)
}

func testGamePolicy() *Policy {
	policy := NewPolicy()
	policy.Matcher = match.Build([]match.Group{{ID: 1, Domains: []string{"game.test", "lobby.test"}}}, nil)
	policy.Groups[1] = &GroupRule{ID: 1, Name: "Game", Layer: logs.L4, NodeID: 1, Pool: netip.MustParseAddr("192.0.2.2")}
	policy.Targets[1] = &Target{NodeID: 1}
	return policy
}

func TestLayer4ConcurrentLookup(t *testing.T) {
	var calls atomic.Int32
	start := make(chan struct{})
	release := make(chan struct{})
	var unblock sync.Once
	unblockMapper := func() { unblock.Do(func() { close(release) }) }
	defer unblockMapper()
	mapper := testMapper(func(ctx context.Context, _, _ int64, _, _ netip.Addr, name string) error {
		if calls.Add(1) == 1 {
			close(start)
		}
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		if name != "game.test" && name != "lobby.test" {
			t.Errorf("unexpected mapping name %q", name)
		}
		return nil
	})
	server := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, mapper, nil)
	server.SetPolicy(testGamePolicy())
	client := netip.MustParseAddr("192.0.2.1")
	query := func(name string) {
		t.Helper()
		msg := server.Answer(t.Context(), new(dns.Msg).SetQuestion(name, dns.TypeA), client, "udp")
		if msg.Rcode != dns.RcodeSuccess || len(msg.Answer) != 1 || msg.Answer[0].Header().Ttl != 30 {
			t.Errorf("unexpected Layer 4 answer: %v", msg)
		}
	}
	var callers sync.WaitGroup
	for index := range 20 {
		callers.Go(func() {
			if index%2 == 0 {
				query("game.test.")
			} else {
				query("GAME.test.")
			}
		})
	}
	select {
	case <-start:
	case <-time.After(2 * time.Second):
		t.Fatal("no install attempted")
	}
	unblockMapper()
	callers.Wait()
	if calls.Load() != 1 {
		t.Fatalf("duplicate lookup caused %d installs", calls.Load())
	}
	query("lobby.test.")
	query("game.test.")
	server.SetPolicy(testGamePolicy())
	query("game.test.")
	if calls.Load() != 4 {
		t.Fatalf("expected name and policy changes to reinstall mappings, got %d calls", calls.Load())
	}
}

func TestLayer4DoesNotAdvertiseUnusablePool(t *testing.T) {
	server := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	server.SetPolicy(testGamePolicy())
	query := new(dns.Msg).SetQuestion("game.test.", dns.TypeA)
	msg := server.Answer(t.Context(), query, netip.MustParseAddr("192.0.2.1"), "udp")
	if msg.Rcode != dns.RcodeServerFailure || len(msg.Answer) != 0 {
		t.Fatalf("advertised a pool without a mapping: %v", msg)
	}
}

func TestDoHOnlyService(t *testing.T) {
	server := New(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil)
	if err := server.Start(config.DNS{Listeners: []config.Listener{{Proto: "doh", Enabled: true}}}); err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg).SetQuestion("game.test.", dns.TypeA)
	query.Opcode = dns.OpcodeUpdate
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	request := func() *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		server.ServeDoH(response, httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(packet)), netip.MustParseAddr("192.0.2.1"))
		return response
	}
	response := request()
	msg := new(dns.Msg)
	if err := msg.Unpack(response.Body.Bytes()); response.Code != http.StatusOK || err != nil || msg.Rcode != dns.RcodeNotImplemented {
		t.Fatalf("DoH-only service returned HTTP %d, DNS %v (%v)", response.Code, msg, err)
	}
	server.Stop()
	if got := request().Code; got != http.StatusServiceUnavailable {
		t.Fatalf("stopped service returned HTTP %d", got)
	}
}
