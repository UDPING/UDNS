package panel

import (
	"net/netip"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// snapshot is everything read from the database for one rebuild.
type snapshot struct {
	groups  []*store.Group
	nodes   []*store.Node
	clients []*store.Client
	gen     config.General
	dns     config.DNS
}

func (p *Panel) snapshot() (*snapshot, error) {
	s := &snapshot{gen: config.LoadGeneral(p.DB), dns: config.LoadDNS(p.DB)}
	var err error
	if s.groups, err = p.DB.Groups(); err != nil {
		return nil, err
	}
	if s.nodes, err = p.DB.Nodes(); err != nil {
		return nil, err
	}
	if s.clients, err = p.DB.Clients(); err != nil {
		return nil, err
	}
	return s, nil
}

// clientBlocked reports whether a client may not use the service now.
func clientBlocked(c *store.Client) bool {
	if !c.Enabled {
		return true
	}
	if c.Expires != "" {
		if t, err := time.ParseInLocation("2006-01-02", c.Expires, time.Local); err == nil && time.Now().After(t.Add(24*time.Hour)) {
			return true
		}
	}
	// over the limit with no speed left: stopped
	if c.LimitGB > 0 && c.SpeedMbps <= 0 && float64(c.UsedBytes) >= c.LimitGB*1e9 {
		return true
	}
	return false
}

// Rebuild reads the database and pushes the result to the DNS server, the local engine and
// every node. It is called after every change.
func (p *Panel) Rebuild() {
	p.buildMu.Lock()
	defer p.buildMu.Unlock()
	s, err := p.snapshot()
	if err != nil {
		p.Log.Error("rebuild failed", "err", err)
		return
	}
	ver := time.Now().UnixNano()
	p.cfgVer.Store(ver)

	// DNS policy
	pol := dnssrv.NewPolicy()
	pol.Whitelist = s.gen.Whitelist
	if s.dns.TTL > 0 {
		pol.TTL = uint32(s.dns.TTL)
	}
	nodeByID := map[int64]*store.Node{}
	for _, n := range s.nodes {
		nodeByID[n.ID] = n
		if !n.Enabled {
			continue
		}
		t := &dnssrv.Target{NodeID: n.ID, Name: n.Name}
		t.Addr4, _ = netip.ParseAddr(n.Addr)
		t.Addr6, _ = netip.ParseAddr(n.Addr6)
		pol.Targets[n.ID] = t
	}
	var mg []match.Group
	for _, g := range s.groups {
		n := nodeByID[g.NodeID]
		if !g.Enabled || n == nil || !n.Enabled {
			continue
		}
		r := &dnssrv.GroupRule{ID: g.ID, Name: g.Name, Layer: logs.L7, NodeID: g.NodeID}
		if g.Layer == "L4" {
			r.Layer = logs.L4
			r.Pool, _ = netip.ParseAddr(g.PoolIP)
			if !r.Pool.IsValid() {
				continue
			}
		}
		pol.Groups[g.ID] = r
		mg = append(mg, match.Group{ID: g.ID, Domains: g.Domains, Geosite: g.Geosite})
	}
	pol.Matcher = match.Build(mg, p.Geo.Get().Site)
	if len(pol.Matcher.Missing) > 0 {
		p.Log.Warn("geosite categories not found", "comp", "dns", "names", pol.Matcher.Missing)
	}
	var ccs []engine.ClientConf
	for _, c := range s.clients {
		cr := &dnssrv.ClientRule{ID: c.ID, Name: c.Name, All: c.AllGroups, Groups: map[int64]bool{}, Blocked: clientBlocked(c)}
		for _, g := range c.Groups {
			cr.Groups[g] = true
		}
		pol.AddClient(cr, c.IPs)
		ccs = append(ccs, engine.ClientConf{ID: c.ID, IPs: c.IPs, All: c.AllGroups, Groups: c.Groups, Blocked: cr.Blocked})
	}
	p.DNS.SetPolicy(pol)
	cache := 0
	if s.dns.Cache {
		cache = 50000
	}
	if !p.DNS.Resolver().MatchesConfig(s.dns.Upstreams, cache) {
		if r, err := resolver.New(s.dns.Upstreams, cache); err == nil {
			p.DNS.SetResolver(r)
		} else {
			p.Log.Error("bad upstream", "comp", "dns", "err", err)
		}
	}
	p.Log.Info("rules loaded", "comp", "dns", "groups", len(pol.Groups), "rules", pol.Matcher.Rules)

	// engine configs, one per node
	throttle := p.usage.throttles(s)
	var trusted []string
	for _, n := range s.nodes {
		if n.Local {
			for _, a := range []string{n.Addr, n.Addr6} {
				if a != "" {
					trusted = append(trusted, a)
				}
			}
		}
	}
	for _, n := range s.nodes {
		cfg := engine.Config{Version: ver, NodeID: n.ID, L7: n.Enabled && n.L7, L4: n.Enabled && n.L4, Pool: n.Pool,
			Whitelist: s.gen.Whitelist, Clients: ccs, Throttle: throttle, Upstreams: s.dns.Upstreams, Geo: p.Geo.Get().Version}
		if !n.Local {
			cfg.Trusted = trusted
		}
		for _, g := range s.groups {
			if g.NodeID != n.ID || !g.Enabled {
				continue
			}
			cfg.Groups = append(cfg.Groups, engine.GroupConf{ID: g.ID, Name: g.Name, Layer: g.Layer, Domains: g.Domains, Geosite: g.Geosite, Pool: g.PoolIP, Ports: g.Ports})
		}
		if n.Local {
			if err := p.Engine.Apply(cfg); err != nil {
				p.Log.Error("local engine", "comp", "engine", "err", err)
			}
			continue
		}
		p.nodes.setConfig(n, cfg)
	}
	p.nodes.sync(s.nodes)
}
