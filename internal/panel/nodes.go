package panel

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/UDPING/UDNS/internal/engine"
	"github.com/UDPING/UDNS/internal/logs"
	"github.com/UDPING/UDNS/internal/node"
	"github.com/UDPING/UDNS/internal/store"
)

// Live is what the panel knows about a node right now (not stored).
type Live struct {
	Status   string   `json:"status"` // ok, warn, down, pending (not joined), off
	LastSeen int64    `json:"last_seen"`
	Latency  float64  `json:"latency_ms"`
	Error    string   `json:"error,omitempty"`
	Version  string   `json:"version,omitempty"`
	Started  int64    `json:"started,omitempty"`
	Addrs    []string `json:"addrs,omitempty"`
	Open     int64    `json:"open"`
	L4Maps   int      `json:"l4_maps"`
	Spark    []int64  `json:"spark"` // bytes per 30 s, oldest first
	Synced   bool     `json:"synced"`
	Updating bool     `json:"updating,omitempty"`     // moving to the panel's version right now
	UpdErr   string   `json:"update_error,omitempty"` // the last update attempt failed with this
}

type remoteNode struct {
	mu       sync.Mutex
	id       int64
	name     string
	host     string
	port     int
	client   *node.Client
	cfg      engine.Config
	pushed   int64
	seq      int64
	lastSeen time.Time
	since    time.Time // when the panel started watching it: a node down from the start counts from here
	latency  time.Duration
	hello    node.Hello
	err      string
	busy     bool
	open     int64
	maps     int
	spark    sparkline
	wasDown  bool
	renewTry time.Time // last certificate renewal attempt
	updTry   time.Time // last update to the panel's version (see nodeupdate.go)
	updating bool
	updErr   string
}

type sparkline struct {
	vals  []int64
	cur   int64
	start time.Time
}

func (s *sparkline) add(n int64) {
	if s.start.IsZero() {
		s.start = time.Now()
	}
	for time.Since(s.start) >= 30*time.Second {
		s.vals = append(s.vals, s.cur)
		if len(s.vals) > 40 {
			s.vals = s.vals[len(s.vals)-40:]
		}
		s.cur = 0
		s.start = s.start.Add(30 * time.Second)
		if time.Since(s.start) > 30*time.Minute {
			s.start = time.Now()
		}
	}
	s.cur += n
}

func (s *sparkline) get() []int64 {
	out := append([]int64{}, s.vals...)
	return append(out, s.cur)
}

type nodeManager struct {
	p      *Panel
	mu     sync.Mutex
	remote map[int64]*remoteNode
	// one node update at a time (nodeupdate.go)
	updMu      sync.Mutex
	updRunning bool
	updLast    time.Time
	local      struct {
		sync.Mutex
		spark sparkline
		open  int64
		maps  int
	}
}

func newNodeManager(p *Panel) *nodeManager {
	return &nodeManager{p: p, remote: map[int64]*remoteNode{}}
}

// sync creates or drops connections to match the node list.
func (m *nodeManager) sync(nodes []*store.Node) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[int64]bool{}
	for _, n := range nodes {
		if n.Local || !n.Joined || !n.Enabled {
			continue
		}
		seen[n.ID] = true
		r := m.remote[n.ID]
		if r == nil {
			r = &remoteNode{since: time.Now(), id: n.ID}
			m.remote[n.ID] = r
		}
		r.mu.Lock()
		r.name = n.Name
		if r.client == nil || r.host != n.Addr || r.port != n.APIPort {
			r.host, r.port = n.Addr, n.APIPort
			id := n.ID
			r.client = node.NewClient(n.ID, n.Addr, n.APIPort, m.p.CA, func(serial string) bool { return m.p.nodeCertOK(id, serial) })
			r.pushed = 0
		}
		r.mu.Unlock()
	}
	for id := range m.remote {
		if !seen[id] {
			delete(m.remote, id)
		}
	}
}

func (m *nodeManager) setConfig(n *store.Node, cfg engine.Config) {
	m.mu.Lock()
	r := m.remote[n.ID]
	if r == nil {
		r = &remoteNode{since: time.Now(), id: n.ID}
		m.remote[n.ID] = r
	}
	m.mu.Unlock()
	r.mu.Lock()
	r.cfg = cfg
	r.mu.Unlock()
}

func (m *nodeManager) get(id int64) *remoteNode {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.remote[id]
}

func (m *nodeManager) run(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.collectLocal()
		m.p.m.sample(m.p.DNS.Total(), m.p.proxiedShare(30*time.Second))
		m.mu.Lock()
		list := make([]*remoteNode, 0, len(m.remote))
		for _, r := range m.remote {
			list = append(list, r)
		}
		m.mu.Unlock()
		for _, r := range list {
			r.mu.Lock()
			if r.busy || r.client == nil {
				r.mu.Unlock()
				continue
			}
			r.busy = true
			r.mu.Unlock()
			go m.tick(ctx, r)
		}
	}
}

func (m *nodeManager) collectLocal() {
	local, err := m.p.DB.LocalNode()
	if err != nil {
		return
	}
	st := m.p.Engine.Stats()
	m.local.Lock()
	m.local.spark.add(st.L7Up + st.L7Down + st.L4Up + st.L4Down)
	m.local.open = st.Open
	m.local.maps = st.L4Maps
	m.local.Unlock()
	m.p.ingestStats(local.ID, st)
}

func (m *nodeManager) tick(ctx context.Context, r *remoteNode) {
	defer func() {
		r.mu.Lock()
		r.busy = false
		r.mu.Unlock()
	}()
	r.mu.Lock()
	c, cfg, pushed, seq := r.client, r.cfg, r.pushed, r.seq
	r.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	fail := func(err error) {
		r.mu.Lock()
		r.err = err.Error()
		ref := r.lastSeen
		if ref.IsZero() {
			ref = r.since
		}
		down := time.Since(ref) > 60*time.Second && !r.wasDown
		if down {
			r.wasDown = true
		}
		name := r.name
		r.mu.Unlock()
		if down {
			m.p.Log.Warn("node down", "comp", "node:"+name, "err", err)
			m.p.notify("node_down", "Node "+name+" is not answering: "+err.Error())
		}
	}
	if cfg.Version != 0 && pushed != cfg.Version {
		if err := c.PutConfig(cctx, cfg); err != nil {
			fail(err)
			if !isConnErr(err) {
				// the node took the config but reported problems applying it
				r.mu.Lock()
				r.pushed = cfg.Version
				r.mu.Unlock()
			}
			return
		}
		r.mu.Lock()
		r.pushed = cfg.Version
		r.mu.Unlock()
		m.p.Log.Info("config applied", "comp", "node:"+r.name, "version", cfg.Version)
	}
	start := time.Now()
	poll, err := c.Poll(cctx, seq)
	if err != nil {
		fail(err)
		return
	}
	lat := time.Since(start)
	r.mu.Lock()
	back := r.wasDown
	r.wasDown = false
	r.seq = poll.Seq
	r.lastSeen = time.Now()
	r.latency = lat
	r.hello = poll.Hello
	r.err = poll.Hello.Errors
	r.open = poll.Stats.Open
	r.maps = poll.Stats.L4Maps
	r.spark.add(poll.Stats.L7Up + poll.Stats.L7Down + poll.Stats.L4Up + poll.Stats.L4Down)
	name := r.name
	r.mu.Unlock()
	if back {
		m.p.Log.Info("node back online", "comp", "node:"+name)
		m.p.notify("node_down", "Node "+name+" is back online")
	}
	m.p.ingestStats(r.id, poll.Stats)
	m.renewCert(cctx, r, c)
	m.syncVersion(r, poll.Hello.Version, poll.Hello.Arch)
	for _, e := range poll.Events {
		if a, err := netip.ParseAddr(e.Client); err == nil {
			e.CC = m.p.Country(a)
		}
		e.NodeID = r.id
		m.p.Logs.AddConn(e)
	}
	// keep the stored info fresh for restarts of the panel
	if n, err := m.p.DB.Node(r.id); err == nil && time.Now().Unix()-n.Info.LastSeen > 60 {
		n.Info.Version, n.Info.Arch, n.Info.Addrs, n.Info.Started = poll.Hello.Version, poll.Hello.Arch, poll.Hello.Addrs, poll.Hello.Started
		n.Info.LastSeen = time.Now().Unix()
		n.Info.Error = poll.Hello.Errors
		m.p.DB.SetNodeInfo(r.id, n.Info)
	}
}

func isConnErr(err error) bool {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) {
		return true
	}
	s := err.Error()
	for _, k := range []string{"connection refused", "no route", "i/o timeout", "tls:", "x509", "EOF", "connection reset", "dial tcp", "certificate"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

func (m *nodeManager) mapL4(ctx context.Context, nodeID, groupID int64, client netip.Addr, name string) error {
	r := m.get(nodeID)
	if r == nil {
		return errors.New("node is not connected")
	}
	r.mu.Lock()
	c := r.client
	r.mu.Unlock()
	if c == nil {
		return errors.New("node is not connected")
	}
	return c.Map(ctx, node.MapRequest{Group: groupID, Client: client.String(), Name: name})
}

// live returns the live view of a node.
func (m *nodeManager) live(n *store.Node) Live {
	if n.Local {
		m.local.Lock()
		defer m.local.Unlock()
		addrs := []string{}
		for _, a := range engine.LocalAddrs() {
			addrs = append(addrs, a.String())
		}
		return Live{Status: "ok", LastSeen: time.Now().Unix(), Version: versionString(), Started: m.p.Started.Unix(), Addrs: addrs,
			Open: m.local.open, L4Maps: m.local.maps, Spark: m.local.spark.get(), Synced: true}
	}
	if !n.Enabled {
		return Live{Status: "off", Spark: []int64{}}
	}
	if !n.Joined {
		return Live{Status: "pending", Spark: []int64{}}
	}
	r := m.get(n.ID)
	if r == nil {
		return Live{Status: "down", Spark: []int64{}, Addrs: n.Info.Addrs, Version: n.Info.Version, LastSeen: n.Info.LastSeen}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	l := Live{Version: r.hello.Version, Started: r.hello.Started, Addrs: r.hello.Addrs, Error: r.err, Open: r.open, L4Maps: r.maps,
		Spark: r.spark.get(), Synced: r.pushed == r.cfg.Version, Latency: float64(r.latency.Microseconds()) / 1000,
		Updating: r.updating, UpdErr: r.updErr}
	if l.Version == "" {
		l.Version, l.Addrs = n.Info.Version, n.Info.Addrs
	}
	if !r.lastSeen.IsZero() {
		l.LastSeen = r.lastSeen.Unix()
	} else {
		l.LastSeen = n.Info.LastSeen
	}
	since := time.Since(time.Unix(l.LastSeen, 0))
	switch {
	case l.LastSeen > 0 && since < 12*time.Second:
		l.Status = "ok"
	case l.LastSeen > 0 && since < 60*time.Second:
		l.Status = "warn"
	default:
		l.Status = "down"
	}
	return l
}

func (m *nodeManager) restart(ctx context.Context, id int64) error {
	r := m.get(id)
	if r == nil {
		return errors.New("node is not connected")
	}
	r.mu.Lock()
	c := r.client
	r.mu.Unlock()
	return c.Restart(ctx)
}

// ingestStats stores a node's counters: traffic rollups and client usage.
func (p *Panel) ingestStats(nodeID int64, st engine.Stats) {
	if st.L7Up+st.L7Down+st.L7Conns > 0 {
		p.Logs.AddTraffic(logs.Traffic{Minute: st.Minute, NodeID: nodeID, Layer: logs.L7, Up: st.L7Up, Down: st.L7Down, Conns: st.L7Conns})
	}
	if st.L4Up+st.L4Down+st.L4Conns > 0 {
		p.Logs.AddTraffic(logs.Traffic{Minute: st.Minute, NodeID: nodeID, Layer: logs.L4, Up: st.L4Up, Down: st.L4Down, Conns: st.L4Conns})
	}
	p.usage.add(st.Usage)
	p.m.node(nodeID, st)
}
