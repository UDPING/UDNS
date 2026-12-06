package panel

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/UDPING/UDNS/internal/engine"
)

// metrics keeps short live series for the Overview (one sample every 3 s, 30 samples).
type metrics struct {
	mu      sync.Mutex
	nodes   map[int64]*nodeSeries
	dns     series
	px      series
	lastQ   int64
	lastQAt time.Time
	cpu     struct{ idle, total uint64 }
	cpuPct  float64
	net     struct {
		bytes uint64
		at    time.Time
	}
	netBps float64
}

type series struct{ v []float64 }

func (s *series) add(x float64) {
	s.v = append(s.v, x)
	if len(s.v) > 30 {
		s.v = s.v[len(s.v)-30:]
	}
}

func (s *series) last() float64 {
	if len(s.v) == 0 {
		return 0
	}
	return s.v[len(s.v)-1]
}

func (s *series) get() []float64 { return append([]float64{}, s.v...) }

type nodeSeries struct {
	at         time.Time
	l7, l4, tp series
}

func newMetrics() *metrics { return &metrics{nodes: map[int64]*nodeSeries{}} }

// node records one stats delta of a node.
func (m *metrics) node(id int64, st engine.Stats) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ns := m.nodes[id]
	if ns == nil {
		ns = &nodeSeries{}
		m.nodes[id] = ns
	}
	now := time.Now()
	secs := 3.0
	if !ns.at.IsZero() {
		secs = now.Sub(ns.at).Seconds()
		if secs < 0.5 {
			secs = 0.5
		}
	}
	ns.at = now
	ns.l7.add(float64(st.Open))
	ns.l4.add(float64(st.L4Maps))
	ns.tp.add(float64(st.L7Up+st.L7Down+st.L4Up+st.L4Down) * 8 / secs / 1e6)
}

// sample records the DNS rate and the host numbers.
func (m *metrics) sample(total int64, proxiedPct float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if !m.lastQAt.IsZero() {
		secs := now.Sub(m.lastQAt).Seconds()
		if secs > 0 {
			m.dns.add(float64(total-m.lastQ) / secs)
		}
	}
	m.lastQ, m.lastQAt = total, now
	m.px.add(proxiedPct)
	// CPU
	if f, err := os.Open("/proc/stat"); err == nil {
		sc := bufio.NewScanner(f)
		if sc.Scan() {
			fs := strings.Fields(sc.Text())
			var tot, idle uint64
			for i, x := range fs[1:] {
				v, _ := strconv.ParseUint(x, 10, 64)
				tot += v
				if i == 3 || i == 4 {
					idle += v
				}
			}
			if m.cpu.total > 0 && tot > m.cpu.total {
				m.cpuPct = 100 * (1 - float64(idle-m.cpu.idle)/float64(tot-m.cpu.total))
			}
			m.cpu.idle, m.cpu.total = idle, tot
		}
		f.Close()
	}
	// network: every interface but loopback
	if f, err := os.Open("/proc/net/dev"); err == nil {
		sc := bufio.NewScanner(f)
		var sum uint64
		for sc.Scan() {
			line := sc.Text()
			name, rest, ok := strings.Cut(line, ":")
			if !ok || strings.TrimSpace(name) == "lo" {
				continue
			}
			fs := strings.Fields(rest)
			if len(fs) >= 9 {
				rx, _ := strconv.ParseUint(fs[0], 10, 64)
				tx, _ := strconv.ParseUint(fs[8], 10, 64)
				sum += rx + tx
			}
		}
		f.Close()
		if !m.net.at.IsZero() && sum >= m.net.bytes {
			m.netBps = float64(sum-m.net.bytes) / now.Sub(m.net.at).Seconds()
		}
		m.net.bytes, m.net.at = sum, now
	}
}

// memInfo returns used and total RAM in bytes.
func memInfo() (used, total uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	vals := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 {
			v, _ := strconv.ParseUint(fs[1], 10, 64)
			vals[strings.TrimSuffix(fs[0], ":")] = v * 1024
		}
	}
	total = vals["MemTotal"]
	return total - vals["MemAvailable"], total
}

func osName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "PRETTY_NAME=") {
			s := strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
			s = strings.Replace(s, "GNU/Linux ", "", 1)
			if i := strings.Index(s, " ("); i > 0 {
				s = s[:i]
			}
			return s
		}
	}
	return "Linux"
}
