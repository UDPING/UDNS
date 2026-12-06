package engine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func testL4Config() Config {
	return Config{L4: true, Pool: []string{"192.0.2.50"}, Groups: []GroupConf{{
		ID: 1, Layer: "L4", Pool: "192.0.2.50", Ports: []store.Port{{Proto: "udp", From: 17000, To: 18000}},
	}}}
}

func TestL4PreservesRulesAndDestinations(t *testing.T) {
	var writes []string
	var reject bool
	layer := &nftL4{
		prepare: func(Config) error { return nil },
		run: func(ctx context.Context, script string) error {
			writes = append(writes, script)
			if reject {
				return errors.New("test: rejected transaction")
			}
			return ctx.Err()
		},
	}
	client := netip.MustParseAddr("192.0.2.10")
	first := netip.MustParseAddr("198.51.100.1")
	second := netip.MustParseAddr("198.51.100.2")
	allowAll := func(netip.Addr, int64) bool { return true }
	denyAll := func(netip.Addr, int64) bool { return false }
	cfg := testL4Config()
	if err := layer.apply(cfg, allowAll); err != nil {
		t.Fatal(err)
	}
	if got, err := layer.mapClient(t.Context(), 1, client, []netip.Addr{first, second}); err != nil || got != first {
		t.Fatalf("initial map = %v, %v", got, err)
	}
	for cycle := range 20 {
		cfg.Version++
		if err := layer.apply(cfg, allowAll); err != nil {
			t.Fatal(err)
		}
		candidates := []netip.Addr{second, first}
		if cycle%2 != 0 {
			candidates = []netip.Addr{first, second}
		}
		if got, err := layer.mapClient(t.Context(), 1, client, candidates); err != nil || got != first {
			t.Fatalf("reordered DNS answer changed mapping: %v, %v", got, err)
		}
	}
	if len(writes) != 2 {
		t.Fatalf("no-op refreshes and reordered answers should write nothing, got %d transactions", len(writes))
	}
	if got, err := layer.mapClient(t.Context(), 1, client, []netip.Addr{second}); err != nil || got != second || len(writes) != 3 {
		t.Fatalf("removed destination must be replaced: %v, %v, %d writes", got, err, len(writes))
	}
	reject = true
	if err := layer.apply(cfg, denyAll); err == nil || layer.mappings() != 1 {
		t.Fatalf("failed transaction must not discard live state: %v", err)
	}
	reject = false
	if err := layer.apply(cfg, denyAll); err != nil || layer.mappings() != 0 || strings.Contains(writes[len(writes)-1], client.String()) {
		t.Fatalf("revoked mapping must not be carried over: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	before := len(writes)
	if _, err := layer.mapClient(ctx, 1, client, []netip.Addr{first}); !errors.Is(err, context.Canceled) || len(writes) != before {
		t.Fatalf("canceled mapping wrote to kernel: %v", err)
	}
}

func TestL4AccountingHasOneMarkGuard(t *testing.T) {
	cfg := testL4Config()
	cfg.Throttle = []Throttle{{CIDR: "192.0.2.0/24", Bps: 125000}}
	script, _ := ruleset(cfg)
	_, forward, found := strings.Cut(script, "chain l4_count {")
	if !found || strings.Count(forward, "ct mark") != 1 || !strings.Contains(forward, "!= 0x0d5e0000 return") {
		t.Fatalf("expected one early mark guard: %s", forward)
	}
	if strings.Count(forward, "limit rate") != 2 || !strings.Contains(forward, "update @acct_up") || !strings.Contains(forward, "update @acct_down") {
		t.Fatalf("expected throttling and accounting in both directions: %s", forward)
	}
}
