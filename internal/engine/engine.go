// Package engine is the forwarding side of DNS-UI. The panel server runs one for itself and every
// node runs one: Layer 7 forwards HTTPS and HTTP by name (ports 443 and 80), Layer 4 forwards
// TCP and UDP ports from pool IPs to the real address a client looked up (nftables DNAT).
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// GroupConf is a DNS group forwarded through this engine.
type GroupConf struct {
	ID      int64        `json:"id"`
	Name    string       `json:"name"`
	Layer   string       `json:"layer"`
	Domains []string     `json:"domains"`
	Geosite []string     `json:"geosite"`
	Pool    string       `json:"pool,omitempty"`
	Ports   []store.Port `json:"ports,omitempty"`
}

// ClientConf is a whitelist client as the engine sees it.
type ClientConf struct {
	ID      int64    `json:"id"`
	IPs     []string `json:"ips"`
	All     bool     `json:"all"`
	Groups  []int64  `json:"groups"`
	Blocked bool     `json:"blocked"`
}

// Throttle limits the speed of an address or range (bytes per second, both directions).
type Throttle struct {
	CIDR string `json:"cidr"`
	Bps  int64  `json:"bps"`
}

// Config is what the panel sends to a node (and to its own engine).
type Config struct {
	Version   int64        `json:"version"`
	NodeID    int64        `json:"node_id"`
	L7        bool         `json:"l7"`
	L4        bool         `json:"l4"`
	Pool      []string     `json:"pool"`
	Groups    []GroupConf  `json:"groups"`
	Whitelist bool         `json:"whitelist"`
	Clients   []ClientConf `json:"clients"`
	Throttle  []Throttle   `json:"throttle"`
	Upstreams []string     `json:"upstreams"`
	Reserved  []store.Port `json:"reserved,omitempty"`
	Trusted   []string     `json:"trusted,omitempty"` // the panel: may reach any name (Telegram through a node)
	Geo       string       `json:"geo,omitempty"`     // the panel's geo files version: an older node updates its own
}

// Stats is a snapshot of counters since the last call (deltas) plus gauges.
type Stats struct {
	Minute  int64            `json:"minute"`
	L7Up    int64            `json:"l7_up"`
	L7Down  int64            `json:"l7_down"`
	L7Conns int64            `json:"l7_conns"`
	L4Up    int64            `json:"l4_up"`
	L4Down  int64            `json:"l4_down"`
	L4Conns int64            `json:"l4_conns"`
	Open    int64            `json:"open"`
	Usage   map[string]int64 `json:"usage"` // client IP -> bytes
	L4Maps  int              `json:"l4_maps"`
}

// Engine runs the proxies for one Config.
type Engine struct {
	log    *slog.Logger
	geo    *geo.Store
	events func(logs.Conn)
	acme   func(host, path string) ([]byte, bool) // answers HTTP-01 challenges on port 80 (panel only)

	applyMu  sync.Mutex // one Apply at a time, so an older config never lands after a newer one
	cfg      atomic.Pointer[compiled]
	res      atomic.Pointer[resolver.Resolver]
	l4       *nftL4
	mu       sync.Mutex
	l7ln     []net.Listener
	selfIPs  map[netip.Addr]bool
	usageMu  sync.Mutex
	usage    map[string]int64
	buckets  sync.Map // client ip -> *bucket
	counters struct {
		l7up, l7down, l7conns atomic.Int64
		open                  atomic.Int64
	}
	l7Ports [2]int
}

type compiled struct {
	cfg      Config
	matcher  *match.Matcher
	groups   map[int64]*GroupConf
	clients  map[netip.Addr]*ClientConf
	prefixes []struct {
		p netip.Prefix
		c *ClientConf
	}
	throttle []struct {
		p   netip.Prefix
		bps int64
	}
	trusted map[netip.Addr]bool
}

// Options for New.
type Options struct {
	Log    *slog.Logger
	Geo    *geo.Store
	Events func(logs.Conn)
	ACME   func(host, path string) ([]byte, bool)
	// L7Ports overrides 443 and 80 (tests).
	HTTPSPort, HTTPPort int
}

// New creates an engine with nothing running.
func New(o Options) *Engine {
	e := &Engine{log: o.Log, geo: o.Geo, events: o.Events, acme: o.ACME, usage: map[string]int64{}}
	e.l7Ports = [2]int{443, 80}
	if o.HTTPSPort > 0 {
		e.l7Ports[0] = o.HTTPSPort
	}
	if o.HTTPPort > 0 {
		e.l7Ports[1] = o.HTTPPort
	}
	e.cfg.Store(&compiled{groups: map[int64]*GroupConf{}, clients: map[netip.Addr]*ClientConf{}})
	r, _ := resolver.New(nil, 20000)
	e.res.Store(r)
	e.l4 = newL4(o.Log)
	if o.Geo != nil {
		o.Geo.OnChange(func(*geo.Files) {
			e.applyMu.Lock()
			defer e.applyMu.Unlock()
			if c := e.cfg.Load(); c != nil {
				e.apply(c.cfg)
			}
		})
	}
	return e
}

// Config returns the config in use.
func (e *Engine) Config() Config { return e.cfg.Load().cfg }

// Apply switches to a new config: rebuilds the name matcher, starts or stops the Layer 7
// listeners and rewrites the Layer 4 rules.
func (e *Engine) Apply(cfg Config) error {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	return e.apply(cfg)
}

func (e *Engine) apply(cfg Config) error {
	c := &compiled{cfg: cfg, groups: map[int64]*GroupConf{}, clients: map[netip.Addr]*ClientConf{}, trusted: map[netip.Addr]bool{}}
	for _, t := range cfg.Trusted {
		if a, err := netip.ParseAddr(t); err == nil {
			c.trusted[a.Unmap()] = true
		}
	}
	var mg []match.Group
	for i := range cfg.Groups {
		g := &cfg.Groups[i]
		c.groups[g.ID] = g
		if g.Layer == "L7" {
			mg = append(mg, match.Group{ID: g.ID, Domains: g.Domains, Geosite: g.Geosite})
		}
	}
	var site *geo.Site
	if e.geo != nil {
		site = e.geo.Get().Site
	}
	c.matcher = match.Build(mg, site)
	for i := range cfg.Clients {
		cl := &cfg.Clients[i]
		for _, s := range cl.IPs {
			if p, err := netip.ParsePrefix(s); err == nil {
				if p.IsSingleIP() {
					c.clients[p.Addr().Unmap()] = cl
				} else {
					c.prefixes = append(c.prefixes, struct {
						p netip.Prefix
						c *ClientConf
					}{p.Masked(), cl})
				}
			} else if a, err := netip.ParseAddr(s); err == nil {
				c.clients[a.Unmap()] = cl
			}
		}
	}
	for _, t := range cfg.Throttle {
		p, err := netip.ParsePrefix(t.CIDR)
		if err != nil {
			a, err2 := netip.ParseAddr(t.CIDR)
			if err2 != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		c.throttle = append(c.throttle, struct {
			p   netip.Prefix
			bps int64
		}{p.Masked(), t.Bps})
	}
	if !e.res.Load().MatchesConfig(cfg.Upstreams, 20000) {
		if r, err := resolver.New(cfg.Upstreams, 20000); err == nil {
			e.res.Store(r)
		}
	}
	e.cfg.Store(c)
	e.buckets.Clear()

	var errs []error
	if err := e.setL7(cfg.L7); err != nil {
		errs = append(errs, err)
	}
	// mappings of clients that were blocked or removed are not carried over
	allowed := func(a netip.Addr, gid int64) bool {
		cl, ok := c.client(a)
		return ok && cl.allows(gid)
	}
	if err := e.l4.apply(cfg, allowed); err != nil {
		errs = append(errs, fmt.Errorf("layer 4: %w", err))
	}
	e.refreshSelf(cfg.Pool) // after Layer 4 added the pool IPs to the interface
	return errors.Join(errs...)
}

// MapL4 points a client's traffic to a group's pool IP at the real address of name.
func (e *Engine) MapL4(ctx context.Context, groupID int64, client netip.Addr, name string) (netip.Addr, error) {
	c := e.cfg.Load()
	g := c.groups[groupID]
	if g == nil || g.Layer != "L4" {
		return netip.Addr{}, fmt.Errorf("group %d is not a Layer 4 group on this server", groupID)
	}
	ips, err := e.res.Load().LookupIP(ctx, name, false)
	if err != nil {
		return netip.Addr{}, err
	}
	candidates := ips[:0]
	for _, ip := range ips {
		if e.allowedDest(ip) {
			candidates = append(candidates, ip)
		}
	}
	if len(candidates) == 0 {
		return netip.Addr{}, fmt.Errorf("%s has no public address", name)
	}
	return e.l4.mapClient(ctx, groupID, client, candidates)
}

// Stats returns counters since the previous call.
func (e *Engine) Stats() Stats {
	s := Stats{
		Minute:  time.Now().Unix() / 60 * 60,
		L7Up:    e.counters.l7up.Swap(0),
		L7Down:  e.counters.l7down.Swap(0),
		L7Conns: e.counters.l7conns.Swap(0),
		Open:    e.counters.open.Load(),
	}
	s.L4Up, s.L4Down, s.L4Conns = e.l4.counters()
	s.L4Maps = e.l4.mappings()
	e.usageMu.Lock()
	s.Usage = e.usage
	e.usage = map[string]int64{}
	e.usageMu.Unlock()
	for ip, b := range e.l4.usage() {
		s.Usage[ip] += b
	}
	return s
}

// Close stops everything and removes the Layer 4 rules.
func (e *Engine) Close() {
	e.setL7(false)
	e.l4.close()
}

func (e *Engine) addUsage(ip string, n int64) {
	e.usageMu.Lock()
	e.usage[ip] += n
	e.usageMu.Unlock()
}

// client returns the whitelist entry of an address; ok=false when it may not use the proxy.
func (c *compiled) client(a netip.Addr) (*ClientConf, bool) {
	if !c.cfg.Whitelist {
		return nil, true
	}
	if cl, ok := c.clients[a]; ok {
		return cl, !cl.Blocked
	}
	for _, p := range c.prefixes {
		if p.p.Contains(a) {
			return p.c, !p.c.Blocked
		}
	}
	return nil, false
}

func (cl *ClientConf) allows(gid int64) bool {
	if cl == nil || cl.All {
		return true
	}
	for _, g := range cl.Groups {
		if g == gid {
			return true
		}
	}
	return false
}

func (c *compiled) rate(a netip.Addr) int64 {
	for _, t := range c.throttle {
		if t.p.Contains(a) {
			return t.bps
		}
	}
	return 0
}

// refreshSelf records this server's own addresses: the proxies never connect to them.
func (e *Engine) refreshSelf(pool []string) {
	self := map[netip.Addr]bool{}
	for _, a := range LocalAddrs() {
		self[a] = true
	}
	for _, s := range pool {
		if a, err := netip.ParseAddr(s); err == nil {
			self[a.Unmap()] = true
		}
	}
	e.mu.Lock()
	e.selfIPs = self
	e.mu.Unlock()
}

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
}

// allowedDest keeps the proxies from reaching private networks or this server itself.
func (e *Engine) allowedDest(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	// "this network", carrier NAT, benchmarks and the reserved class E are not public either
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	e.mu.Lock()
	self := e.selfIPs[a]
	e.mu.Unlock()
	return !self
}

// LocalAddrs lists the addresses on this server's interfaces (no loopback or link-local).
func LocalAddrs() []netip.Addr {
	var out []netip.Addr
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				ip, ok := netip.AddrFromSlice(n.IP)
				if !ok {
					continue
				}
				ip = ip.Unmap()
				if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
					continue
				}
				out = append(out, ip)
			}
		}
	}
	return out
}
