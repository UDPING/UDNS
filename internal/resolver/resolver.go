// Package resolver sends DNS queries to upstream servers (plain, TLS or HTTPS) with failover
// and an answer cache. The DNS server uses it for names outside DNS groups, and the proxies use
// it to find the real address of a destination.
package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultUpstream = "1.1.1.1"
	queryBudget     = 6 * time.Second
	upstreamUDPSize = 1232
	maxPending      = 4096
	maxCachedSize   = 4096
)

// Upstream is one parsed upstream server.
type Upstream struct {
	Raw   string
	kind  string // udp, tcp, tls, https
	addr  string // host:port for udp/tcp/tls
	url   string // for https
	fails atomic.Int32
	last  atomic.Int64 // unix nanoseconds of the last failure
}

func (u *Upstream) down() bool {
	var cooldown time.Duration
	switch u.fails.Load() {
	case 0:
		return false
	case 1:
		cooldown = time.Second
	case 2:
		cooldown = 5 * time.Second
	default:
		cooldown = 30 * time.Second
	}
	return time.Since(time.Unix(0, u.last.Load())) < cooldown
}

// ParseUpstream accepts 9.9.9.9, 9.9.9.9:53, udp://, tcp://, tls://host[:853], https://host/path.
func ParseUpstream(s string) (*Upstream, error) {
	s = strings.TrimSpace(s)
	u := &Upstream{Raw: s}
	switch {
	case strings.HasPrefix(s, "https://"):
		parsed, err := url.Parse(s)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
			return nil, fmt.Errorf("bad HTTPS upstream %q", s)
		}
		u.kind, u.url = "https", s
		return u, nil
	case strings.HasPrefix(s, "tls://"):
		u.kind, u.addr = "tls", withPort(strings.TrimPrefix(s, "tls://"), "853")
	case strings.HasPrefix(s, "tcp://"):
		u.kind, u.addr = "tcp", withPort(strings.TrimPrefix(s, "tcp://"), "53")
	case strings.HasPrefix(s, "udp://"):
		u.kind, u.addr = "udp", withPort(strings.TrimPrefix(s, "udp://"), "53")
	default:
		u.kind, u.addr = "udp", withPort(s, "53")
	}
	host, port, err := net.SplitHostPort(u.addr)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || portNumber == 0 || strings.ContainsAny(host, "/?#@ \t\r\n") {
		return nil, fmt.Errorf("bad upstream %q", s)
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, fmt.Errorf("bad upstream %q", s)
		}
	}
	return u, nil
}

func withPort(h, port string) string {
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return net.JoinHostPort(h, port)
}

// Resolver queries upstreams in order, moving past ones that fail.
type Resolver struct {
	ups       []*Upstream
	cache     *Cache
	http      *http.Client
	dialer    *net.Dialer
	mu        sync.Mutex
	active    map[answerKey]*exchange
	coalesced atomic.Uint64
}

type exchange struct {
	done chan struct{}
	msg  *dns.Msg
	err  error
}

// New builds a resolver. cacheSize 0 disables the cache.
func New(upstreams []string, cacheSize int) (*Resolver, error) {
	r := &Resolver{dialer: &net.Dialer{Timeout: 3 * time.Second}}
	for _, s := range upstreams {
		if strings.TrimSpace(s) == "" {
			continue
		}
		u, err := ParseUpstream(s)
		if err != nil {
			return nil, err
		}
		r.ups = append(r.ups, u)
	}
	if len(r.ups) == 0 {
		u, _ := ParseUpstream(defaultUpstream)
		r.ups = append(r.ups, u)
	}
	if cacheSize > 0 {
		r.cache = NewCache(cacheSize)
		r.active = make(map[answerKey]*exchange)
	}
	r.http = &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 3 * time.Second,
			DialContext:         r.dialer.DialContext,
		},
	}
	return r, nil
}

// MatchesConfig reports whether a settings refresh can keep this resolver and its warm cache.
func (r *Resolver) MatchesConfig(upstreams []string, cacheSize int) bool {
	if (r.cache == nil && cacheSize > 0) || (r.cache != nil && r.cache.max != cacheSize) {
		return false
	}
	index := 0
	for _, raw := range upstreams {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		if index >= len(r.ups) || r.ups[index].Raw != raw {
			return false
		}
		index++
	}
	if index == 0 {
		return len(r.ups) == 1 && r.ups[0].Raw == defaultUpstream
	}
	return index == len(r.ups)
}

// Upstreams returns the configured upstreams.
func (r *Resolver) Upstreams() []string {
	out := make([]string, len(r.ups))
	for i, u := range r.ups {
		out[i] = u.Raw
	}
	return out
}

// CacheLen is the number of cached answers.
func (r *Resolver) CacheLen() int {
	if r.cache == nil {
		return 0
	}
	return r.cache.Len()
}

// CacheStats reports lookup outcomes since this resolver was configured.
func (r *Resolver) CacheStats() (hits, misses int64, coalesced uint64) {
	if r.cache != nil {
		hits, misses = r.cache.HitRate()
	}
	return hits, misses, r.coalesced.Load()
}

// Exchange answers q from the cache or the upstreams. cached reports a cache hit.
func (r *Resolver) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	if q == nil || len(q.Question) != 1 {
		return nil, false, errors.New("one question expected")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	opt := q.IsEdns0()
	if r.cache == nil || q.Opcode != dns.OpcodeQuery || len(q.Answer)+len(q.Ns) != 0 || len(q.Extra) > 1 ||
		(len(q.Extra) != 0 && (opt == nil || len(opt.Option) != 0 || opt.Version() != 0)) {
		m, err := r.resolve(ctx, q.Copy())
		return replyTo(m, q), false, err
	}
	key := cacheKey(q, opt)
	if m := r.cache.lookup(key); m != nil {
		r.cache.hits.Add(1)
		return replyTo(m, q), true, nil
	}

	r.mu.Lock()
	pending := r.active[key]
	if pending == nil {
		if m := r.cache.lookup(key); m != nil {
			r.mu.Unlock()
			r.cache.hits.Add(1)
			return replyTo(m, q), true, nil
		}
		if len(r.active) >= maxPending {
			r.mu.Unlock()
			r.cache.miss.Add(1)
			return nil, false, errors.New("too many pending DNS lookups")
		}
		pending = &exchange{done: make(chan struct{})}
		r.active[key] = pending
		go r.fill(context.WithoutCancel(ctx), key, pending, q.Copy())
	} else {
		r.coalesced.Add(1)
	}
	r.mu.Unlock()
	r.cache.miss.Add(1)
	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case <-pending.done:
		if pending.msg == nil {
			return nil, false, pending.err
		}
		return replyTo(pending.msg.Copy(), q), false, pending.err
	}
}

func replyTo(m, q *dns.Msg) *dns.Msg {
	if m != nil {
		m.Id = q.Id
		m.Question[0] = q.Question[0]
		m.RecursionDesired = q.RecursionDesired
		if q.IsEdns0() == nil {
			if m.Rcode > 15 {
				return new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
			}
			m.Extra = slices.DeleteFunc(m.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })
		}
	}
	return m
}

func (r *Resolver) fill(ctx context.Context, key answerKey, pending *exchange, q *dns.Msg) {
	pending.msg, pending.err = r.resolve(ctx, q)
	r.mu.Lock()
	if pending.msg != nil {
		r.cache.Put(key, pending.msg)
	}
	delete(r.active, key)
	close(pending.done)
	r.mu.Unlock()
}

func (r *Resolver) resolve(ctx context.Context, out *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, queryBudget)
	defer cancel()
	out.Id = dns.Id()
	out.RecursionDesired = true
	if opt := out.IsEdns0(); opt == nil {
		out.SetEdns0(upstreamUDPSize, false)
	} else {
		opt.SetUDPSize(upstreamUDPSize)
	}
	var last error
	var failure *dns.Msg
	var backup *Upstream
	for _, u := range r.ups {
		if u.down() {
			if backup == nil || u.last.Load() < backup.last.Load() {
				backup = u
			}
			continue
		}
		m, err := r.attempt(ctx, u, out)
		if err != nil {
			last = err
			continue
		}
		if m.Rcode != dns.RcodeServerFailure {
			return m, nil
		}
		failure = m
	}
	if backup != nil && ctx.Err() == nil {
		m, err := r.attempt(ctx, backup, out)
		if err == nil {
			return m, nil
		}
		last = err
	}
	if failure != nil {
		return failure, nil
	}
	if last == nil {
		last = errors.New("no upstream")
	}
	return nil, last
}

func (r *Resolver) attempt(ctx context.Context, u *Upstream, q *dns.Msg) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := r.one(ctx, u, q)
	if err == nil && !matchingReply(m, q) {
		err = errors.New("upstream answer does not match query")
	}
	if err == nil {
		u.fails.Store(0)
	} else if ctx.Err() == nil {
		u.last.Store(time.Now().UnixNano())
		if u.fails.Add(1) > 50 {
			u.fails.Store(3)
		}
	}
	return m, err
}

func matchingReply(m, q *dns.Msg) bool {
	if m == nil || !m.Response || m.Id != q.Id || m.Opcode != q.Opcode || len(m.Question) != 1 {
		return false
	}
	want, got := q.Question[0], m.Question[0]
	return got.Qtype == want.Qtype && got.Qclass == want.Qclass && strings.EqualFold(got.Name, want.Name)
}

func (r *Resolver) one(ctx context.Context, u *Upstream, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	switch u.kind {
	case "https":
		b, err := q.Pack()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := r.http.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s: %s", u.url, resp.Status)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
		if err != nil {
			return nil, err
		}
		if len(body) > dns.MaxMsgSize {
			return nil, errors.New("oversized DNS response")
		}
		m := new(dns.Msg)
		if err := m.Unpack(body); err != nil {
			return nil, err
		}
		return m, nil
	case "tls":
		host, _, _ := net.SplitHostPort(u.addr)
		c := &dns.Client{Net: "tcp-tls", Timeout: 3 * time.Second, TLSConfig: &tls.Config{ServerName: host}}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		return m, err
	case "tcp":
		c := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		return m, err
	default:
		c := &dns.Client{Net: "udp", Timeout: 2 * time.Second, UDPSize: upstreamUDPSize}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		if err == nil && matchingReply(m, q) && m.Truncated {
			c = &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
			m, _, err = c.ExchangeContext(ctx, q, u.addr)
		}
		return m, err
	}
}

// LookupIP returns the addresses of a name (A for v4, AAAA for v6).
func (r *Resolver) LookupIP(ctx context.Context, name string, v6 bool) ([]netip.Addr, error) {
	t := dns.TypeA
	if v6 {
		t = dns.TypeAAAA
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), t)
	m, _, err := r.Exchange(ctx, q)
	if err != nil {
		return nil, err
	}
	if m.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("%s: %s", name, dns.RcodeToString[m.Rcode])
	}
	var out []netip.Addr
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok && !v6 {
				out = append(out, ip)
			}
		case *dns.AAAA:
			if ip, ok := netip.AddrFromSlice(a.AAAA); ok && v6 && !ip.Is4In6() {
				out = append(out, ip)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no address", name)
	}
	return out, nil
}

// ---- cache ----

type entry struct {
	msg    *dns.Msg
	stored time.Time
	expire time.Time
}

type answerKey struct {
	name                    string
	typ, class, flags       uint16
	edns                    bool
	wantAD, disableChecking bool
}

// Cache is a size-capped answer cache with TTL countdown.
type Cache struct {
	mu   sync.RWMutex
	max  int
	m    map[answerKey]*entry
	fifo []answerKey
	next int
	hits atomic.Int64
	miss atomic.Int64
}

func NewCache(max int) *Cache { return &Cache{max: max, m: make(map[answerKey]*entry)} }

func cacheKey(q *dns.Msg, opt *dns.OPT) answerKey {
	qq := q.Question[0]
	var flags uint16
	if opt != nil {
		flags = uint16(opt.Hdr.Ttl)
	}
	return answerKey{strings.ToLower(qq.Name), qq.Qtype, qq.Qclass, flags, opt != nil, q.AuthenticatedData, q.CheckingDisabled}
}

func minTTL(m *dns.Msg, key answerKey) (uint32, bool) {
	if m.Truncated || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) {
		return 0, false
	}
	if opt := m.IsEdns0(); opt != nil && len(opt.Option) != 0 {
		return 0, false
	}
	hasType := slices.ContainsFunc(m.Answer, func(rr dns.RR) bool { return rr.Header().Rrtype == key.typ })
	negative := m.Rcode == dns.RcodeNameError || len(m.Answer) == 0
	if !hasType && key.typ != dns.TypeANY && key.typ != dns.TypeCNAME {
		negative = negative || slices.ContainsFunc(m.Ns, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeSOA })
	}
	ttl := uint32(3600)
	hasSOA := false
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			header := rr.Header()
			switch header.Rrtype {
			case dns.TypeOPT:
				continue
			case dns.TypeTSIG:
				return 0, false
			}
			ttl = min(ttl, header.Ttl)
		}
	}
	if negative {
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				hasSOA = true
				ttl = min(ttl, soa.Minttl)
			}
		}
		if !hasSOA {
			return 0, false
		}
	}
	return ttl, negative
}

func (c *Cache) Put(key answerKey, m *dns.Msg) {
	ttl, negative := minTTL(m, key)
	if ttl == 0 || c.max <= 0 || m.Len() > maxCachedSize {
		return
	}
	now := time.Now()
	copy := m.Copy()
	if negative {
		for _, rr := range copy.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				soa.Hdr.Ttl = min(soa.Hdr.Ttl, soa.Minttl)
			}
		}
	}
	c.mu.Lock()
	if _, exists := c.m[key]; !exists {
		if len(c.fifo) < c.max {
			c.fifo = append(c.fifo, key)
		} else {
			delete(c.m, c.fifo[c.next])
			c.fifo[c.next] = key
			c.next++
			if c.next == c.max {
				c.next = 0
			}
		}
	}
	c.m[key] = &entry{msg: copy, stored: now, expire: now.Add(time.Duration(ttl) * time.Second)}
	c.mu.Unlock()
}

func (c *Cache) lookup(key answerKey) *dns.Msg {
	c.mu.RLock()
	e := c.m[key]
	c.mu.RUnlock()
	if e == nil {
		return nil
	}
	now := time.Now()
	if !now.Before(e.expire) {
		return nil
	}
	m := e.msg.Copy()
	age := uint32(now.Sub(e.stored).Seconds())
	if age == 0 {
		return m
	}
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > age {
				h.Ttl -= age
			} else {
				h.Ttl = 0
			}
		}
	}
	return m
}

func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.m)
}

// HitRate returns hits and misses since start.
func (c *Cache) HitRate() (int64, int64) { return c.hits.Load(), c.miss.Load() }

// Flush empties the cache.
func (c *Cache) Flush() {
	c.mu.Lock()
	clear(c.m)
	clear(c.fifo)
	c.fifo = c.fifo[:0]
	c.next = 0
	c.mu.Unlock()
}
