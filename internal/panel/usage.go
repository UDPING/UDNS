package panel

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/engine"
	"github.com/UDPING/UDNS/internal/store"
)

// usageTracker adds up traffic per client (whitelist) or per IP (public mode) and decides who
// is slowed down after their limit.
type usageTracker struct {
	p       *Panel
	mu      sync.Mutex
	pending map[string]int64
	last    string // the throttle set of the last rebuild, to rebuild only on changes
}

func newUsageTracker(p *Panel) *usageTracker {
	return &usageTracker{p: p, pending: map[string]int64{}}
}

func (u *usageTracker) add(m map[string]int64) {
	if len(m) == 0 {
		return
	}
	u.mu.Lock()
	for ip, b := range m {
		u.pending[ip] += b
	}
	u.mu.Unlock()
}

func period(t time.Time) string { return t.Format("2006-01") }

// flush writes pending usage and rebuilds when somebody crossed a limit.
func (u *usageTracker) flush() {
	u.mu.Lock()
	pending := u.pending
	u.pending = map[string]int64{}
	u.mu.Unlock()
	gen := config.LoadGeneral(u.p.DB)
	if len(pending) > 0 {
		if gen.Whitelist {
			pol := u.p.DNS.Policy()
			byClient := map[int64]int64{}
			for ip, b := range pending {
				a, err := netip.ParseAddr(ip)
				if err != nil {
					continue
				}
				if c, _ := pol.Client(a); c != nil {
					byClient[c.ID] += b
				}
			}
			u.p.DB.AddClientUsage(byClient)
		} else {
			per := period(time.Now())
			tx, err := u.p.DB.W.Begin()
			if err == nil {
				for ip, b := range pending {
					tx.Exec(`INSERT INTO public_usage(ip,period,bytes) VALUES(?,?,?) ON CONFLICT DO UPDATE SET bytes=bytes+excluded.bytes`, ip, per, b)
				}
				tx.Commit()
			}
		}
	}
	u.resets()
	s, err := u.p.snapshot()
	if err != nil {
		return
	}
	key := throttleKey(u.compute(s), s.clients)
	u.mu.Lock()
	changed := key != u.last
	u.mu.Unlock()
	if changed {
		u.p.Rebuild()
	}
}

func throttleKey(t []engine.Throttle, clients []*store.Client) string {
	var b strings.Builder
	for _, x := range t {
		b.WriteString(x.CIDR)
		b.WriteByte(',')
	}
	b.WriteByte('|')
	for _, c := range clients {
		if clientBlocked(c) {
			fmt.Fprintf(&b, "%d,", c.ID)
		}
	}
	return b.String()
}

// resets starts new usage periods for clients whose reset time passed.
func (u *usageTracker) resets() {
	clients, err := u.p.DB.Clients()
	if err != nil {
		return
	}
	now := time.Now()
	for _, c := range clients {
		start := time.Unix(c.PeriodStart, 0)
		var next time.Time
		switch c.Reset {
		case "day":
			next = start.AddDate(0, 0, 1)
		case "week":
			next = start.AddDate(0, 0, 7)
		case "month":
			next = start.AddDate(0, 1, 0)
		default:
			continue
		}
		if now.After(next) {
			u.p.DB.ResetClientUsage(c.ID)
			u.p.Log.Info("usage period reset", "comp", "clients", "client", c.Name)
		}
	}
	u.p.DB.W.Exec(`DELETE FROM public_usage WHERE period<?`, period(now.AddDate(0, -2, 0)))
}

// throttles lists the addresses slowed down after their limit and remembers the list, so
// flush rebuilds only when it changes. Rebuild calls it.
func (u *usageTracker) throttles(s *snapshot) []engine.Throttle {
	out := u.compute(s)
	u.mu.Lock()
	u.last = throttleKey(out, s.clients)
	u.mu.Unlock()
	return out
}

// compute works the list out without remembering it.
func (u *usageTracker) compute(s *snapshot) []engine.Throttle {
	var out []engine.Throttle
	if s.gen.Whitelist {
		for _, c := range s.clients {
			if !c.Enabled || c.LimitGB <= 0 || c.SpeedMbps <= 0 || float64(c.UsedBytes) < c.LimitGB*1e9 {
				continue
			}
			for _, ip := range c.IPs {
				out = append(out, engine.Throttle{CIDR: ip, Bps: int64(c.SpeedMbps * 125000)})
			}
		}
	} else if s.gen.PublicLimitGB > 0 && s.gen.PublicSpeedMbps > 0 {
		rows, err := u.p.DB.R.Query(`SELECT ip FROM public_usage WHERE period=? AND bytes>=?`, period(time.Now()), int64(s.gen.PublicLimitGB*1e9))
		if err == nil {
			for rows.Next() {
				var ip string
				rows.Scan(&ip)
				out = append(out, engine.Throttle{CIDR: ip, Bps: int64(s.gen.PublicSpeedMbps * 125000)})
			}
			rows.Close()
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CIDR < out[j].CIDR })
	return out
}
