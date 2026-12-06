package panel

import (
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/miekg/dns"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/logs"
)

type kpi struct {
	By    map[int64]float64   `json:"by"`
	Spark map[int64][]float64 `json:"spark"`
}

// proxiedShare is the percentage of proxied answers among the recent queries.
func (p *Panel) proxiedShare(window time.Duration) float64 {
	qs := p.Logs.LastQueries(5000)
	cut := time.Now().Add(-window).UnixMilli()
	n, px := 0, 0
	for _, q := range qs {
		if q.TS < cut {
			break
		}
		n++
		if q.Layer != logs.Direct {
			px++
		}
	}
	if n == 0 {
		return 0
	}
	return float64(px) * 100 / float64(n)
}

func (w *webServer) overview(rw http.ResponseWriter, r *http.Request) {
	p := w.p
	nodes, _ := p.DB.Nodes()
	tr := w.traffic24h()
	local, _ := p.DB.LocalNode()
	type server struct {
		ID     int64   `json:"id"`
		Name   string  `json:"name"`
		CC     string  `json:"cc"`
		Local  bool    `json:"local"`
		Status string  `json:"status"`
		Late   int64   `json:"late"`
		Lat    float64 `json:"latency_ms"`
		Tr     int64   `json:"traffic_24h"`
		Spark  []int64 `json:"spark"`
	}
	var servers []server
	k := map[string]*kpi{"dns": {By: map[int64]float64{}, Spark: map[int64][]float64{}}, "px": {By: map[int64]float64{}, Spark: map[int64][]float64{}},
		"l7": {By: map[int64]float64{}, Spark: map[int64][]float64{}}, "l4": {By: map[int64]float64{}, Spark: map[int64][]float64{}},
		"tp": {By: map[int64]float64{}, Spark: map[int64][]float64{}}}
	p.m.mu.Lock()
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		lv := p.nodes.live(n)
		s := server{ID: n.ID, Name: n.Name, Local: n.Local, Status: lv.Status, Lat: lv.Latency, Tr: tr[n.ID], Spark: lv.Spark}
		if a, err := netip.ParseAddr(n.Addr); err == nil {
			s.CC = p.Country(a)
		}
		if lv.Status != "ok" && lv.LastSeen > 0 {
			s.Late = time.Now().Unix() - lv.LastSeen
		}
		servers = append(servers, s)
		if ns := p.m.nodes[n.ID]; ns != nil {
			if n.L7 {
				k["l7"].By[n.ID], k["l7"].Spark[n.ID] = ns.l7.last(), ns.l7.get()
			}
			if n.L4 {
				k["l4"].By[n.ID], k["l4"].Spark[n.ID] = ns.l4.last(), ns.l4.get()
			}
			k["tp"].By[n.ID], k["tp"].Spark[n.ID] = ns.tp.last(), ns.tp.get()
		}
	}
	if local != nil {
		k["dns"].By[local.ID], k["dns"].Spark[local.ID] = p.m.dns.last(), p.m.dns.get()
		k["px"].By[local.ID], k["px"].Spark[local.ID] = p.m.px.last(), p.m.px.get()
	}
	cpu, netBps := p.m.cpuPct, p.m.netBps
	p.m.mu.Unlock()

	// throttled clients or addresses
	th := 0
	if s, err := p.snapshot(); err == nil {
		seen := map[string]bool{}
		for _, t := range p.usage.throttles(s) {
			seen[t.CIDR] = true
		}
		if s.gen.Whitelist {
			for _, c := range s.clients {
				for _, ip := range c.IPs {
					if seen[ip] {
						th++
						break
					}
				}
			}
		} else {
			th = len(seen)
		}
	}

	// answers per second (last 60 s), mix and upstream speed from recent queries
	qs := p.Logs.LastQueries(50000)
	now := time.Now()
	hist := make([][3]int, 60)
	cut := now.Add(-5 * time.Minute).UnixMilli()
	var mix [3]int
	var nx, total int
	var up []int
	for _, q := range qs {
		if q.TS < cut {
			break
		}
		total++
		mix[q.Layer]++
		if q.Rcode == dns.RcodeNameError {
			nx++
		}
		if q.Layer == logs.Direct && !q.Cache && q.Rcode != dns.RcodeRefused && len(up) < 5000 {
			up = append(up, q.MS)
		}
		age := int(now.Sub(time.UnixMilli(q.TS)).Seconds())
		if age >= 0 && age < 60 { // a node whose clock runs ahead sends times from the future
			hist[59-age][q.Layer]++
		}
	}
	sort.Ints(up)
	pct := func(f float64) int {
		if len(up) == 0 {
			return 0
		}
		return up[int(float64(len(up)-1)*f)]
	}

	running, since, ls := p.DNS.Running()
	dcfg := config.LoadDNS(p.DB)
	gen := config.LoadGeneral(p.DB)
	type lsn struct {
		Proto   string `json:"proto"`
		IP      string `json:"ip"`
		Port    int    `json:"port"`
		Path    string `json:"path,omitempty"`
		Enabled bool   `json:"enabled"`
		Up      bool   `json:"up"`
		Error   string `json:"error,omitempty"`
	}
	var listeners []lsn
	for _, l := range dcfg.Listeners {
		x := lsn{Proto: l.Proto, IP: l.IP, Port: l.Port, Path: l.Path, Enabled: l.Enabled}
		if l.Proto == "doh" {
			if x.Port == 0 {
				x.Port = gen.Port
			}
			x.Up = running && l.Enabled
		}
		for _, s := range ls {
			if s.Proto == l.Proto {
				x.Up, x.Error = s.Up, s.Error
			}
		}
		listeners = append(listeners, x)
	}

	used, totalMem := memInfo()
	free, disk := diskFree(p.Dir)
	host, _ := os.Hostname()

	top, _ := p.Logs.Values("conn", "dest", logs.Filter{F: []logs.Cond{{K: "layer", Vals: []string{"L7"}}}, From: now.Add(-time.Hour).UnixMilli()}, 20000)
	if len(top) > 6 {
		top = top[:6]
	}

	writeJSON(rw, map[string]any{
		"servers":   servers,
		"kpi":       k,
		"throttled": th,
		"hist":      hist,
		"mix":       map[string]any{"l7": mix[logs.L7], "l4": mix[logs.L4], "direct": mix[logs.Direct], "total": total, "nx": nx, "p50": pct(.5), "p95": pct(.95)},
		"dns":       map[string]any{"running": running, "since": since.Unix(), "listeners": listeners},
		"host":      map[string]any{"name": host, "os": osName(), "arch": runtime.GOARCH, "cpu": cpu, "cpus": runtime.NumCPU(), "ram_used": used, "ram_total": totalMem, "disk_used": disk - free, "disk_total": disk, "net_bps": netBps},
		"top_sni":   top,
		"local":     local.ID,
	})
}
