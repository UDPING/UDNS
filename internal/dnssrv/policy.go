package dnssrv

import (
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/Sir-MmD/dns-ui/internal/match"
)

// Target is where a group forwards to: the address clients get for L7.
type Target struct {
	NodeID int64
	Name   string
	Addr4  netip.Addr
	Addr6  netip.Addr
	Up     bool
}

// GroupRule is a compiled DNS group.
type GroupRule struct {
	ID     int64
	Name   string
	Layer  int // logs.L7 or logs.L4
	NodeID int64
	Pool   netip.Addr
}

// ClientRule is a compiled whitelist client.
type ClientRule struct {
	ID      int64
	Name    string
	All     bool
	Groups  map[int64]bool
	Blocked bool // disabled or expired
}

type prefixRule struct {
	p netip.Prefix
	c *ClientRule
}

// Policy is everything the DNS server needs to answer, rebuilt on every change.
type Policy struct {
	Matcher   *match.Matcher
	Groups    map[int64]*GroupRule
	Targets   map[int64]*Target
	Whitelist bool
	TTL       uint32
	exact     map[netip.Addr]*ClientRule
	prefixes  []prefixRule
	recent    sync.Map
	stored    atomic.Uint64
}

// NewPolicy returns an empty policy (public mode, no groups).
func NewPolicy() *Policy {
	return &Policy{Groups: map[int64]*GroupRule{}, Targets: map[int64]*Target{}, exact: map[netip.Addr]*ClientRule{}, TTL: 60}
}

// AddClient registers a client for its IPs and ranges.
func (p *Policy) AddClient(c *ClientRule, ips []string) {
	for _, s := range ips {
		if pf, err := netip.ParsePrefix(s); err == nil {
			if pf.IsSingleIP() {
				p.exact[pf.Addr().Unmap()] = c
			} else {
				p.prefixes = append(p.prefixes, prefixRule{pf.Masked(), c})
			}
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			p.exact[a.Unmap()] = c
		}
	}
	// longest prefix first
	sort.Slice(p.prefixes, func(i, j int) bool { return p.prefixes[i].p.Bits() > p.prefixes[j].p.Bits() })
}

// Client finds the client of an address. In public mode everyone is an anonymous client.
func (p *Policy) Client(a netip.Addr) (*ClientRule, bool) {
	if !p.Whitelist {
		return nil, true
	}
	a = a.Unmap()
	if c, ok := p.exact[a]; ok {
		return c, !c.Blocked
	}
	for _, r := range p.prefixes {
		if r.p.Contains(a) {
			return r.c, !r.c.Blocked
		}
	}
	return nil, false
}

// Allows reports whether a client may use a group.
func (c *ClientRule) Allows(gid int64) bool {
	return c == nil || c.All || c.Groups[gid]
}
