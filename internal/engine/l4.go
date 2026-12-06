package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

// Layer 4 runs in nftables, table "ip dns-ui":
//
//	map g<ID>  client IP -> real IP, one per Layer 4 group, entries time out after 30 min idle
//	chain l4_pre   pool IP + group ports -> mark the flow and DNAT to the client's entry in g<ID>
//	chain l4_post  marked flows are masqueraded out of this server
//	chain l4_count speed limits of clients over their data limit (dropping above the rate),
//	               then byte counters in total and per client (sets acct_up / acct_down)
//
// The panel adds a map entry each time a client looks up a name of the group.

const (
	nftTable   = "dns-ui"
	markBase   = 0x0d5e0000
	markMask   = 0xffff0000
	mapTTL     = 30 * time.Minute
	nftTimeout = 3 * time.Second
)

type mapping struct {
	real    netip.Addr
	expires time.Time
}

type nftL4 struct {
	run     func(context.Context, string) error
	prepare func(Config) error
	mu      sync.Mutex
	active  bool
	dirty   bool
	epoch   uint64
	script  string
	pool    []string
	groups  map[int64]bool
	maps    map[int64]map[netip.Addr]mapping
	last    map[string][2]int64 // counters at the previous read: "up"/"down" and per client
	lastAcc map[string]int64
}

func newL4(log *slog.Logger) *nftL4 {
	return &nftL4{run: nft, prepare: func(cfg Config) error {
		if _, err := exec.LookPath("nft"); err != nil {
			return fmt.Errorf("the nft command is missing (apt install nftables)")
		}
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
			current, readErr := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
			if readErr != nil || strings.TrimSpace(string(current)) != "1" {
				return fmt.Errorf("enable IPv4 forwarding: %w", err)
			}
		}
		ensurePool(cfg, log)
		return nil
	}, maps: map[int64]map[netip.Addr]mapping{}}
}

func nft(ctx context.Context, script string) error {
	ctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("nft: %w", ctx.Err())
		}
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nft: %s", msg)
	}
	return nil
}

// ruleset builds the nftables script for the Layer 4 groups of cfg.
func ruleset(cfg Config) (string, map[int64]bool) {
	groups := map[int64]bool{}
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s\ndelete table ip %s\ntable ip %s {\n", nftTable, nftTable, nftTable)
	b.WriteString("\tcounter up {}\n\tcounter down {}\n")
	b.WriteString("\tset acct_up { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; }\n")
	b.WriteString("\tset acct_down { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; }\n")
	var rules []string
	for _, g := range cfg.Groups {
		if g.Layer != "L4" || g.Pool == "" || len(g.Ports) == 0 {
			continue
		}
		pool, err := netip.ParseAddr(g.Pool)
		if err != nil || !pool.Is4() {
			continue
		}
		groups[g.ID] = true
		fmt.Fprintf(&b, "\tmap g%d { type ipv4_addr : ipv4_addr; size 262144; flags timeout; timeout %dm; }\n", g.ID, int(mapTTL.Minutes()))
		byProto := map[string][]string{}
		for _, p := range g.Ports {
			r := fmt.Sprint(p.From)
			if p.To > p.From {
				r = fmt.Sprintf("%d-%d", p.From, p.To)
			}
			for _, proto := range []string{"tcp", "udp"} {
				if p.Proto == proto || p.Proto == "both" {
					byProto[proto] = append(byProto[proto], r)
				}
			}
		}
		for _, proto := range []string{"tcp", "udp"} {
			if len(byProto[proto]) == 0 {
				continue
			}
			rules = append(rules, fmt.Sprintf("\t\tip daddr %s %s dport { %s } ct mark set 0x%08x dnat ip to ip saddr map @g%d",
				pool, proto, strings.Join(byProto[proto], ", "), markBase|(g.ID&0xffff), g.ID))
		}
	}
	b.WriteString("\tchain l4_pre {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, r := range rules {
		b.WriteString(r + "\n")
	}
	b.WriteString("\t}\n")
	fmt.Fprintf(&b, "\tchain l4_post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tct mark & 0x%08x == 0x%08x masquerade\n\t}\n", markMask, markBase)
	fmt.Fprintf(&b, "\tchain l4_count {\n\t\ttype filter hook forward priority filter; policy accept;\n\t\tct mark & 0x%08x != 0x%08x return\n", markMask, markBase)
	for _, t := range cfg.Throttle {
		p, err := netip.ParsePrefix(t.CIDR)
		if err != nil {
			a, err2 := netip.ParseAddr(t.CIDR)
			if err2 != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.Addr().Is4() || t.Bps <= 0 {
			continue
		}
		for _, d := range [][2]string{{"original", "saddr"}, {"reply", "daddr"}} {
			fmt.Fprintf(&b, "\t\tct direction %s ip %s %s limit rate over %d bytes/second burst %d bytes drop\n",
				d[0], d[1], p.Masked(), t.Bps, t.Bps)
		}
	}
	b.WriteString("\t\tct direction original counter name up update @acct_up { ip saddr counter } accept\n")
	b.WriteString("\t\tct direction reply counter name down update @acct_down { ip daddr counter } accept\n")
	b.WriteString("\t}\n}\n")
	return b.String(), groups
}

func (l *nftL4) apply(cfg Config, allowed func(client netip.Addr, gid int64) bool) error {
	var script string
	var groups map[int64]bool
	if cfg.L4 {
		script, groups = ruleset(cfg)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(groups) == 0 {
		return l.disable()
	}
	now := time.Now()
	if l.active && !l.dirty && l.script == script && slices.Equal(l.pool, cfg.Pool) && l.mappingsAllowed(now, allowed) {
		return nil
	}
	if !l.active || !slices.Equal(l.pool, cfg.Pool) {
		if err := l.prepare(cfg); err != nil {
			return err
		}
	}
	var keep strings.Builder
	retained := make(map[int64]map[netip.Addr]mapping, len(l.maps))
	for gid, clients := range l.maps {
		if !groups[gid] {
			continue
		}
		for client, mp := range clients {
			left := mp.expires.Sub(now)
			if left <= 0 || !allowed(client, gid) {
				continue
			}
			if retained[gid] == nil {
				retained[gid] = make(map[netip.Addr]mapping)
			}
			seconds := max(1, int(left/time.Second))
			mp.expires = now.Add(time.Duration(seconds) * time.Second)
			retained[gid][client] = mp
			fmt.Fprintf(&keep, "add element ip %s g%d { %s timeout %ds : %s }\n", nftTable, gid, client, seconds, mp.real)
		}
	}
	if err := l.run(context.Background(), script+keep.String()); err != nil {
		return err
	}
	l.active = true
	l.dirty = false
	l.epoch++
	l.script = script
	l.pool = slices.Clone(cfg.Pool)
	l.groups = groups
	l.maps = retained
	l.last = map[string][2]int64{}
	l.lastAcc = map[string]int64{}
	return nil
}

func (l *nftL4) mappingsAllowed(now time.Time, allowed func(netip.Addr, int64) bool) bool {
	for gid, clients := range l.maps {
		for client, entry := range clients {
			if !now.Before(entry.expires) {
				delete(clients, client)
			} else if !allowed(client, gid) {
				return false
			}
		}
	}
	return true
}

func (l *nftL4) mapClient(ctx context.Context, gid int64, client netip.Addr, candidates []netip.Addr) (netip.Addr, error) {
	if !client.Is4() || len(candidates) == 0 {
		return netip.Addr{}, fmt.Errorf("Layer 4 needs IPv4 (client %s)", client)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	if !l.active || !l.groups[gid] {
		return netip.Addr{}, fmt.Errorf("group %d has no Layer 4 rules on this server", gid)
	}
	cur, ok := l.maps[gid][client]
	real := candidates[0]
	if ok && slices.Contains(candidates, cur.real) {
		real = cur.real
		if time.Until(cur.expires) > mapTTL-2*time.Minute {
			return real, nil
		}
	}
	add := fmt.Sprintf("add element ip %s g%d { %s timeout %ds : %s }\n", nftTable, gid, client, int(mapTTL.Seconds()), real)
	del := fmt.Sprintf("delete element ip %s g%d { %s }\n", nftTable, gid, client)
	var err error
	if ok {
		if err = l.run(ctx, del+add); err != nil {
			err = l.run(ctx, add)
		}
	} else if err = l.run(ctx, add); err != nil {
		err = l.run(ctx, del+add)
	}
	if err != nil {
		if ctx.Err() == nil {
			l.dirty = true
		}
		return netip.Addr{}, err
	}
	if l.maps[gid] == nil {
		l.maps[gid] = map[netip.Addr]mapping{}
	}
	l.maps[gid][client] = mapping{real: real, expires: time.Now().Add(mapTTL)}
	return real, nil
}

func (l *nftL4) mappings() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	now := time.Now()
	for _, m := range l.maps {
		for c, mp := range m {
			if mp.expires.Before(now) {
				delete(m, c)
				continue
			}
			n++
		}
	}
	return n
}

type nftJSON struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

// counters returns the bytes moved since the previous call, and new flows (0: not tracked).
func (l *nftL4) counters() (up, down, conns int64) {
	l.mu.Lock()
	active := l.active
	epoch := l.epoch
	l.mu.Unlock()
	if !active {
		return 0, 0, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "-j", "list", "counters", "table", "ip", nftTable).Output()
	if err != nil {
		return 0, 0, 0
	}
	var doc nftJSON
	if json.Unmarshal(out, &doc) != nil {
		return 0, 0, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.epoch != epoch {
		return 0, 0, 0
	}
	for _, obj := range doc.Nftables {
		raw, ok := obj["counter"]
		if !ok {
			continue
		}
		var c struct {
			Name    string `json:"name"`
			Bytes   int64  `json:"bytes"`
			Packets int64  `json:"packets"`
		}
		json.Unmarshal(raw, &c)
		prev := l.last[c.Name]
		d := c.Bytes - prev[0]
		if d < 0 {
			d = c.Bytes
		}
		l.last[c.Name] = [2]int64{c.Bytes, c.Packets}
		switch c.Name {
		case "up":
			up = d
		case "down":
			down = d
		}
	}
	return up, down, 0
}

// usage returns bytes per client since the previous call (from the acct sets).
func (l *nftL4) usage() map[string]int64 {
	out := map[string]int64{}
	l.mu.Lock()
	active := l.active
	epoch := l.epoch
	l.mu.Unlock()
	if !active {
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	for _, set := range []string{"acct_up", "acct_down"} {
		raw, err := exec.CommandContext(ctx, "nft", "-j", "list", "set", "ip", nftTable, set).Output()
		if err != nil {
			continue
		}
		var doc nftJSON
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		for _, obj := range doc.Nftables {
			sraw, ok := obj["set"]
			if !ok {
				continue
			}
			var s struct {
				Elem []struct {
					Elem struct {
						Val     string `json:"val"`
						Counter struct {
							Bytes int64 `json:"bytes"`
						} `json:"counter"`
					} `json:"elem"`
				} `json:"elem"`
			}
			json.Unmarshal(sraw, &s)
			l.mu.Lock()
			if l.epoch != epoch {
				l.mu.Unlock()
				return out
			}
			for _, e := range s.Elem {
				key := set + "|" + e.Elem.Val
				prev := l.lastAcc[key]
				d := e.Elem.Counter.Bytes - prev
				if d < 0 {
					d = e.Elem.Counter.Bytes
				}
				l.lastAcc[key] = e.Elem.Counter.Bytes
				if d > 0 {
					out[e.Elem.Val] += d
				}
			}
			l.mu.Unlock()
		}
	}
	return out
}

func (l *nftL4) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.disable()
}

func (l *nftL4) disable() error {
	if !l.active {
		return nil
	}
	if err := l.run(context.Background(), fmt.Sprintf("table ip %s\ndelete table ip %s\n", nftTable, nftTable)); err != nil {
		return err
	}
	l.active = false
	l.dirty = false
	l.epoch++
	l.script = ""
	l.pool = nil
	l.groups = nil
	clear(l.maps)
	return nil
}

// ensurePool adds pool IPs that are missing from this server to the interface of the default
// route, so the server answers for them.
func ensurePool(cfg Config, log *slog.Logger) {
	have := map[netip.Addr]bool{}
	for _, a := range LocalAddrs() {
		have[a] = true
	}
	dev := defaultDev()
	for _, s := range cfg.Pool {
		a, err := netip.ParseAddr(s)
		if err != nil || have[a] || dev == "" {
			continue
		}
		if out, err := exec.Command("ip", "addr", "add", a.String()+"/32", "dev", dev).CombinedOutput(); err != nil {
			log.Warn("could not add pool IP", "ip", a, "dev", dev, "err", strings.TrimSpace(string(out)))
		} else {
			log.Info("pool IP added to interface", "ip", a, "dev", dev)
		}
	}
}

func defaultDev() string {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return ""
}
