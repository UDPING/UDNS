package panel

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/match"
	"github.com/UDPING/UDNS/internal/store"
)

type groupOut struct {
	*store.Group
	Queries int64 `json:"queries_24h"`
}

func (w *webServer) listGroups(rw http.ResponseWriter, r *http.Request) {
	gs, err := w.p.DB.Groups()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	counts := map[int64]int64{}
	rows, err := w.p.DB.R.Query(`SELECT group_id, SUM(n) FROM roll_dns WHERE minute>=? AND group_id<>0 GROUP BY group_id`, time.Now().Add(-24*time.Hour).Unix())
	if err == nil {
		for rows.Next() {
			var id, n int64
			rows.Scan(&id, &n)
			counts[id] = n
		}
		rows.Close()
	}
	out := make([]groupOut, 0, len(gs))
	for _, g := range gs {
		out = append(out, groupOut{g, counts[g.ID]})
	}
	writeJSON(rw, out)
}

// Clash is one Layer 4 port that another group (or this server) already uses on a pool IP.
type Clash struct {
	Row    int        `json:"row"`
	Mine   store.Port `json:"mine"`
	Theirs store.Port `json:"theirs"`
	Group  string     `json:"group"`
	Pool   string     `json:"pool"`
}

// PoolState is one pool IP of the target with what would collide on it.
type PoolState struct {
	IP      string  `json:"ip"`
	Groups  int     `json:"groups"`
	Clashes []Clash `json:"clashes"`
}

// GroupCheck is the answer of the collision check.
type GroupCheck struct {
	OK      bool              `json:"ok"`
	Error   string            `json:"error,omitempty"`
	Pool    string            `json:"pool,omitempty"` // the pool IP that would be used
	Pools   []PoolState       `json:"pools"`
	Alt     map[string]string `json:"alt"` // other node id -> a free pool IP there
	Invalid []int             `json:"invalid,omitempty"`
}

// reserved lists the ports this server itself uses on its main address.
func (p *Panel) reserved(n *store.Node) []store.Port {
	out := []store.Port{{Proto: "tcp", From: 22}}
	if n.L7 {
		out = append(out, store.Port{Proto: "tcp", From: 80}, store.Port{Proto: "tcp", From: 443})
	}
	if n.Local {
		gen := config.LoadGeneral(p.DB)
		out = append(out, store.Port{Proto: "tcp", From: gen.Port})
		for _, l := range config.LoadDNS(p.DB).Listeners {
			if !l.Enabled {
				continue
			}
			switch l.Proto {
			case "udp", "doq":
				out = append(out, store.Port{Proto: "udp", From: l.Port})
			case "tcp", "dot":
				out = append(out, store.Port{Proto: "tcp", From: l.Port})
			case "doh":
				if l.Port != 0 {
					out = append(out, store.Port{Proto: "tcp", From: l.Port})
				}
			}
		}
	} else if n.APIPort > 0 {
		out = append(out, store.Port{Proto: "tcp", From: n.APIPort})
	}
	return out
}

func portValid(p store.Port) bool {
	return (p.Proto == "tcp" || p.Proto == "udp" || p.Proto == "both") && p.From >= 1 && p.From <= 65535 && (p.To == 0 || (p.To >= p.From && p.To <= 65535))
}

// check runs the Layer 4 collision check for g (g.ID is excluded from the others).
func (p *Panel) check(g *store.Group) (*GroupCheck, error) {
	out := &GroupCheck{Alt: map[string]string{}, Pools: []PoolState{}}
	all, err := p.DB.Groups()
	if err != nil {
		return nil, err
	}
	nodes, err := p.DB.Nodes()
	if err != nil {
		return nil, err
	}
	var target *store.Node
	for _, n := range nodes {
		if n.ID == g.NodeID {
			target = n
		}
	}
	if target == nil {
		return nil, errors.New("choose where to forward to")
	}
	var valid []store.Port
	for i, pt := range g.Ports {
		if portValid(pt) {
			valid = append(valid, pt)
		} else {
			out.Invalid = append(out.Invalid, i)
		}
	}
	clashesOn := func(n *store.Node, ip string) []Clash {
		var cs []Clash
		for _, o := range all {
			if o.ID == g.ID || o.Layer != "L4" || o.NodeID != n.ID || o.PoolIP != ip {
				continue
			}
			for _, theirs := range o.Ports {
				for i, mine := range g.Ports {
					if portValid(mine) && mine.Overlaps(theirs) {
						cs = append(cs, Clash{Row: i, Mine: mine, Theirs: theirs, Group: o.Name, Pool: ip})
					}
				}
			}
		}
		if ip == n.Addr {
			for _, theirs := range p.reserved(n) {
				for i, mine := range g.Ports {
					if portValid(mine) && mine.Overlaps(theirs) {
						cs = append(cs, Clash{Row: i, Mine: mine, Theirs: theirs, Group: "this server", Pool: ip})
					}
				}
			}
		}
		return cs
	}
	used := func(n *store.Node, ip string) int {
		c := 0
		for _, o := range all {
			if o.ID != g.ID && o.Layer == "L4" && o.NodeID == n.ID && o.PoolIP == ip {
				c++
			}
		}
		return c
	}
	free := func(n *store.Node) []PoolState {
		var fs []PoolState
		for _, ip := range n.Pool {
			fs = append(fs, PoolState{IP: ip, Groups: used(n, ip), Clashes: clashesOn(n, ip)})
		}
		return fs
	}
	out.Pools = free(target)
	for _, n := range nodes {
		if n.ID == target.ID || !n.Enabled || !n.L4 {
			continue
		}
		for _, ps := range free(n) {
			if len(ps.Clashes) == 0 {
				out.Alt[fmt.Sprint(n.ID)] = ps.IP
				break
			}
		}
	}
	if len(valid) == 0 {
		if len(g.Ports) == 0 {
			out.Error = "Add at least one port."
		} else {
			out.Error = "Enter a port between 1 and 65535."
		}
		return out, nil
	}
	if len(out.Invalid) > 0 {
		out.Error = "Each port must be between 1 and 65535, and \"to\" must not be lower than the port."
		return out, nil
	}
	if !target.L4 {
		out.Error = target.Name + " does not forward Layer 4."
		return out, nil
	}
	if len(target.Pool) == 0 {
		out.Error = target.Name + " has no pool IPs. Add one on the Nodes page."
		return out, nil
	}
	if !g.PoolAuto && g.PoolIP != "" {
		for _, ps := range out.Pools {
			if ps.IP == g.PoolIP {
				out.Pool = ps.IP
				out.OK = len(ps.Clashes) == 0
				if !out.OK {
					out.Error = "Port collision on " + ps.IP + "."
				}
				return out, nil
			}
		}
		out.Error = g.PoolIP + " is not a pool IP of " + target.Name + "."
		return out, nil
	}
	// auto: keep the current IP while it is free, else the free IP with the fewest groups
	cands := []PoolState{}
	for _, ps := range out.Pools {
		if len(ps.Clashes) == 0 {
			cands = append(cands, ps)
		}
	}
	if len(cands) == 0 {
		out.Error = "Port collision: every pool IP of " + target.Name + " already has one of these ports."
		return out, nil
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].Groups < cands[j].Groups })
	out.Pool = cands[0].IP
	if g.ID != 0 {
		if cur, err := p.DB.Group(g.ID); err == nil && cur.NodeID == g.NodeID {
			for _, c := range cands {
				if c.IP == cur.PoolIP {
					out.Pool = c.IP
				}
			}
		}
	}
	out.OK = true
	return out, nil
}

func (w *webServer) checkGroupAPI(rw http.ResponseWriter, r *http.Request) {
	var g store.Group
	if err := readJSON(r, &g); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	c, err := w.p.check(&g)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	writeJSON(rw, c)
}

// validateGroup cleans a group from the editor and fills in its pool IP.
func (p *Panel) validateGroup(g *store.Group) error {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" {
		return errors.New("enter a name")
	}
	seen := map[string]bool{}
	var doms []string
	for _, d := range g.Domains {
		d = strings.TrimSpace(d)
		if !strings.HasPrefix(d, "regexp:") {
			d = strings.ToLower(d)
		}
		if d == "" || seen[d] {
			continue
		}
		if strings.HasPrefix(d, "geosite:") {
			g.Geosite = append(g.Geosite, strings.TrimPrefix(d, "geosite:"))
			continue
		}
		if ok, why := match.Valid(d); !ok {
			return fmt.Errorf("%s: %s", d, why)
		}
		seen[d] = true
		doms = append(doms, d)
	}
	g.Domains = doms
	if g.Domains == nil {
		g.Domains = []string{}
	}
	site := p.Geo.Get().Site
	var geo []string
	gseen := map[string]bool{}
	for _, c := range g.Geosite {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" || gseen[c] {
			continue
		}
		if !site.Has(c) {
			return fmt.Errorf("geosite:%s is not in geosite.dat", c)
		}
		gseen[c] = true
		geo = append(geo, c)
	}
	g.Geosite = geo
	if g.Geosite == nil {
		g.Geosite = []string{}
	}
	if len(g.Domains) == 0 && len(g.Geosite) == 0 {
		return errors.New("add at least one domain or geo category")
	}
	n, err := p.DB.Node(g.NodeID)
	if err != nil {
		return errors.New("choose where to forward to")
	}
	switch g.Layer {
	case "L7":
		if !n.L7 {
			return fmt.Errorf("%s does not forward Layer 7", n.Name)
		}
		g.Ports, g.PoolIP = []store.Port{}, ""
	case "L4":
		c, err := p.check(g)
		if err != nil {
			return err
		}
		if !c.OK {
			return errors.New(c.Error)
		}
		g.PoolIP = c.Pool
		for i := range g.Ports {
			if g.Ports[i].To == g.Ports[i].From {
				g.Ports[i].To = 0
			}
		}
	default:
		return errors.New("choose Layer 7 or Layer 4")
	}
	return nil
}

func (w *webServer) getGroup(rw http.ResponseWriter, r *http.Request) {
	g, err := w.p.DB.Group(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such group")
		return
	}
	var n int64
	w.p.DB.R.QueryRow(`SELECT COALESCE(SUM(n),0) FROM roll_dns WHERE minute>=? AND group_id=?`, time.Now().Add(-24*time.Hour).Unix(), g.ID).Scan(&n)
	writeJSON(rw, groupOut{g, n})
}

func (w *webServer) saveGroup(rw http.ResponseWriter, r *http.Request) {
	var g store.Group
	if err := readJSON(r, &g); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	id := pathID(r)
	g.ID = id
	var before *store.Group
	if id != 0 {
		var err error
		if before, err = w.p.DB.Group(id); err != nil {
			writeErr(rw, 404, "no such group")
			return
		}
		g.Position, g.Created = before.Position, before.Created
	}
	if err := w.p.validateGroup(&g); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if err := w.p.DB.SaveGroup(&g); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.p.Rebuild()
	if before == nil {
		w.audit(r, "change", "DNS group added", g.Name+", "+g.Layer, "saved")
	} else {
		w.audit(r, "change", "DNS group changed", groupDiff(before, &g), "saved")
	}
	writeJSON(rw, g)
}

// groupDiff describes what changed, for the audit log.
func groupDiff(a, b *store.Group) string {
	var parts []string
	setDiff := func(label string, x, y []string) {
		in := map[string]bool{}
		for _, v := range x {
			in[v] = true
		}
		out := map[string]bool{}
		for _, v := range y {
			out[v] = true
		}
		var add, rm []string
		for _, v := range y {
			if !in[v] {
				add = append(add, label+v)
			}
		}
		for _, v := range x {
			if !out[v] {
				rm = append(rm, label+v)
			}
		}
		if len(add) > 0 {
			parts = append(parts, "added "+strings.Join(add, " "))
		}
		if len(rm) > 0 {
			parts = append(parts, "removed "+strings.Join(rm, " "))
		}
	}
	setDiff("", a.Domains, b.Domains)
	setDiff("geosite:", a.Geosite, b.Geosite)
	if a.Name != b.Name {
		parts = append(parts, "renamed from "+a.Name)
	}
	if a.Layer != b.Layer {
		parts = append(parts, "layer "+a.Layer+" to "+b.Layer)
	}
	if a.NodeID != b.NodeID {
		parts = append(parts, "new forward target")
	}
	if a.PoolIP != b.PoolIP && b.PoolIP != "" {
		parts = append(parts, "pool IP "+b.PoolIP)
	}
	if a.Enabled != b.Enabled {
		if b.Enabled {
			parts = append(parts, "enabled")
		} else {
			parts = append(parts, "disabled")
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "saved")
	}
	return b.Name + ": " + strings.Join(parts, ", ")
}

func (w *webServer) toggleGroup(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	g, err := w.p.DB.Group(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such group")
		return
	}
	if in.Enabled {
		n, err := w.p.DB.Node(g.NodeID)
		if err != nil {
			writeErr(rw, 400, "the server this group forwards to is gone: edit the group first")
			return
		}
		if (g.Layer == "L7" && !n.L7) || (g.Layer == "L4" && !n.L4) {
			writeErr(rw, 400, n.Name+" does not serve "+g.Layer+" any more: edit the group first")
			return
		}
	}
	g.Enabled = in.Enabled
	if err := w.p.DB.SaveGroup(g); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.p.Rebuild()
	state := "disabled"
	if in.Enabled {
		state = "enabled"
	}
	w.audit(r, "change", "DNS group changed", g.Name+": "+state, "saved")
	writeJSON(rw, g)
}

func (w *webServer) deleteGroup(rw http.ResponseWriter, r *http.Request) {
	g, err := w.p.DB.Group(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such group")
		return
	}
	if err := w.p.DB.DeleteGroup(g.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	// clients that listed this group no longer need it
	if cs, err := w.p.DB.Clients(); err == nil {
		for _, c := range cs {
			keep := c.Groups[:0]
			for _, id := range c.Groups {
				if id != g.ID {
					keep = append(keep, id)
				}
			}
			if len(keep) != len(c.Groups) {
				c.Groups = keep
				w.p.DB.SaveClient(c)
			}
		}
	}
	w.p.Rebuild()
	w.audit(r, "change", "DNS group deleted", g.Name, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) orderGroups(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	for i, id := range in.IDs {
		w.p.DB.W.Exec(`UPDATE groups SET position=? WHERE id=?`, i+1, id)
	}
	w.p.Rebuild()
	writeJSON(rw, map[string]bool{"ok": true})
}

// geoSites lists every geosite.dat category for the group editor search.
func (w *webServer) geoSites(rw http.ResponseWriter, r *http.Request) {
	f := w.p.Geo.Get()
	writeJSON(rw, map[string]any{"version": f.Version, "sites": f.Site.Categories()})
}

// parse helpers shared by the node and client editors
func validIPOrPrefix(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String(), true
	}
	return s, false
}
