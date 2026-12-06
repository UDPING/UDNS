package panel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/UDPING/UDNS/internal/node"
	"github.com/UDPING/UDNS/internal/store"
)

type poolUse struct {
	Group string       `json:"group"`
	Ports []store.Port `json:"ports"`
}

type nodeOut struct {
	*store.Node
	CC       string               `json:"cc"`
	Live     Live                 `json:"live"`
	Traffic  int64                `json:"traffic_24h"`
	PoolUse  map[string][]poolUse `json:"pool_use"`
	Detected []string             `json:"detected"`
	Install  string               `json:"install,omitempty"`
}

func (w *webServer) nodeView(n *store.Node, groups []*store.Group, traffic map[int64]int64) nodeOut {
	o := nodeOut{Node: n, Live: w.p.nodes.live(n), Traffic: traffic[n.ID], PoolUse: map[string][]poolUse{}}
	if a, err := netip.ParseAddr(n.Addr); err == nil {
		o.CC = w.p.Country(a)
	}
	for _, g := range groups {
		if g.Layer == "L4" && g.NodeID == n.ID && g.PoolIP != "" {
			o.PoolUse[g.PoolIP] = append(o.PoolUse[g.PoolIP], poolUse{g.Name, g.Ports})
		}
	}
	// addresses found on the server, IPv4 only (pools are IPv4)
	seen := map[string]bool{}
	for _, a := range o.Live.Addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() && !ip.IsPrivate() && !seen[a] {
			seen[a] = true
			o.Detected = append(o.Detected, a)
		}
	}
	if o.Detected == nil {
		o.Detected = []string{}
	}
	return o
}

func (w *webServer) traffic24h() map[int64]int64 {
	out := map[int64]int64{}
	rows, err := w.p.DB.R.Query(`SELECT node_id, SUM(up+down) FROM roll_traffic WHERE minute>=? GROUP BY node_id`, time.Now().Add(-24*time.Hour).Unix())
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, b int64
		rows.Scan(&id, &b)
		out[id] = b
	}
	return out
}

func (w *webServer) listNodes(rw http.ResponseWriter, r *http.Request) {
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	groups, _ := w.p.DB.Groups()
	tr := w.traffic24h()
	out := make([]nodeOut, 0, len(nodes))
	for _, n := range nodes {
		o := w.nodeView(n, groups, tr)
		if !n.Joined && !n.Local && n.JoinExpires > time.Now().Unix() {
			o.Install = "" // shown only right after creating a token
		}
		out = append(out, o)
	}
	writeJSON(rw, out)
}

// joinToken creates a fresh install token for a node (valid 30 minutes).
func (w *webServer) joinToken(r *http.Request, n *store.Node) (string, error) {
	secret := store.RandomAlnum(24)
	n.JoinHash = store.Hash(secret)
	n.JoinExpires = time.Now().Add(30 * time.Minute).Unix()
	if err := w.p.DB.SaveNode(n); err != nil {
		return "", err
	}
	base := w.baseURL(r)
	t := node.JoinToken{Panel: base, Secret: secret, CA: w.p.CA.Fingerprint(), NodeID: n.ID, Port: n.APIPort}
	// the panel may have no trusted certificate yet, so the command checks node.sh by its
	// SHA-256 (and node.sh checks the binary) instead of trusting the connection
	sh, err := w.renderNodeSh(base)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(sh))
	return fmt.Sprintf("f=$(mktemp) && curl -fsSLk -o \"$f\" '%snode.sh' && echo \"%x  $f\" | sha256sum -c --quiet && bash \"$f\" --join %s; rm -f \"$f\"",
		base, sum, t.Encode()), nil
}

func (w *webServer) getNode(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	groups, _ := w.p.DB.Groups()
	writeJSON(rw, w.nodeView(n, groups, w.traffic24h()))
}

func (w *webServer) saveNode(rw http.ResponseWriter, r *http.Request) {
	var in store.Node
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	id := pathID(r)
	var n *store.Node
	if id != 0 {
		var err error
		if n, err = w.p.DB.Node(id); err != nil {
			writeErr(rw, 404, "no such node")
			return
		}
	} else {
		n = &store.Node{Enabled: true, APIPort: 2097}
	}
	if !n.Local {
		n.Name = strings.TrimSpace(in.Name)
		if n.Name == "" {
			writeErr(rw, 400, "enter a name")
			return
		}
		a, err := netip.ParseAddr(strings.TrimSpace(in.Addr))
		if err != nil || !a.Is4() {
			writeErr(rw, 400, "enter the node's public IPv4 address")
			return
		}
		n.Addr = a.String()
		if in.APIPort > 0 && in.APIPort < 65536 {
			n.APIPort = in.APIPort
		}
	}
	if in.Addr6 != "" {
		if a, err := netip.ParseAddr(in.Addr6); err == nil && a.Is6() {
			n.Addr6 = a.String()
		}
	} else if !n.Local {
		n.Addr6 = ""
	}
	n.Enabled = in.Enabled || n.Local
	n.L7, n.L4 = in.L7, in.L4
	if !n.L7 && !n.L4 {
		writeErr(rw, 400, "choose Layer 7, Layer 4 or both")
		return
	}
	// pool IPs: IPv4 only; keep the ones groups use
	groups, _ := w.p.DB.Groups()
	var pool []string
	seen := map[string]bool{}
	for _, s := range in.Pool {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !a.Is4() {
			writeErr(rw, 400, s+" is not an IPv4 address")
			return
		}
		if !seen[a.String()] {
			seen[a.String()] = true
			pool = append(pool, a.String())
		}
	}
	if !n.L4 {
		pool = nil
	}
	for _, g := range groups {
		if g.Layer == "L4" && g.NodeID == n.ID && g.PoolIP != "" && !seen[g.PoolIP] {
			writeErr(rw, 400, g.PoolIP+" is used by "+g.Name+": move or delete that group first")
			return
		}
		if g.NodeID == n.ID && g.Enabled && ((g.Layer == "L7" && !n.L7) || (g.Layer == "L4" && !n.L4)) {
			writeErr(rw, 400, g.Name+" forwards "+g.Layer+" here: change that group first")
			return
		}
	}
	if pool == nil {
		pool = []string{}
	}
	n.Pool = pool
	isNew := n.ID == 0
	if err := w.p.DB.SaveNode(n); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	out := w.nodeView(n, groups, w.traffic24h())
	if isNew {
		cmd, err := w.joinToken(r, n)
		if err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
		out.Install = cmd
		out.JoinExpires = n.JoinExpires
		w.audit(r, "node", "Node added", n.Name+" ("+layers(n)+")", "saved")
	} else {
		w.audit(r, "node", "Node changed", n.Name+" ("+layers(n)+")", "saved")
	}
	w.p.Rebuild()
	writeJSON(rw, out)
}

func layers(n *store.Node) string {
	var l []string
	if n.L7 {
		l = append(l, "L7")
	}
	if n.L4 {
		l = append(l, "L4")
	}
	return strings.Join(l, "+")
}

func (w *webServer) toggleNode(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	n, err := w.p.DB.Node(pathID(r))
	if err != nil || n.Local {
		writeErr(rw, 404, "no such node")
		return
	}
	n.Enabled = in.Enabled
	w.p.DB.SaveNode(n)
	w.p.Rebuild()
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) deleteNode(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil || n.Local {
		writeErr(rw, 404, "no such node")
		return
	}
	w.p.forgetPendingCerts(n.ID)
	if err := w.p.DB.DeleteNode(n.ID); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	w.p.Rebuild()
	w.audit(r, "node", "Node deleted", n.Name, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) restartNode(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	if n.Local {
		// the local engine: re-apply its config (listeners and rules start again)
		w.p.Engine.Close()
		w.p.Rebuild()
		writeJSON(rw, map[string]bool{"ok": true})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := w.p.nodes.restart(ctx, n.ID); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	w.audit(r, "node", "Node restarted", n.Name, "ok")
	writeJSON(rw, map[string]bool{"ok": true})
}

// updateNodeNow moves a node to the panel's version now. It answers once the update has
// started; the node list shows it as updating, then with the new version.
func (w *webServer) updateNodeNow(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such node")
		return
	}
	if n.Local {
		writeErr(rw, 400, "this server runs the panel's version already")
		return
	}
	rn := w.p.nodes.get(n.ID)
	live := w.p.nodes.live(n)
	switch {
	case rn == nil || live.Status != "ok":
		writeErr(rw, 409, n.Name+" is not online")
		return
	case live.Updating:
		writeErr(rw, 409, n.Name+" is updating already")
		return
	case live.Version == versionString():
		writeErr(rw, 409, n.Name+" runs "+versionString()+" already")
		return
	case !w.p.nodes.updateSlot(true):
		writeErr(rw, 409, "another node is updating: try again in a minute")
		return
	}
	w.audit(r, "node", "Node update started", n.Name+", "+live.Version+" to "+versionString(), "ok")
	go w.p.nodes.updateNode(rn, n.Info.Arch, live.Version)
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) nodeToken(rw http.ResponseWriter, r *http.Request) {
	n, err := w.p.DB.Node(pathID(r))
	if err != nil || n.Local {
		writeErr(rw, 404, "no such node")
		return
	}
	cmd, err := w.joinToken(r, n)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, map[string]any{"install": cmd, "expires": n.JoinExpires})
}

// nodeJoin is called by a new node with its install token (no session).
func (w *webServer) nodeJoin(rw http.ResponseWriter, r *http.Request) {
	var in node.JoinRequest
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	ip := clientIP(r)
	key := "join|" + tryKey(ip)
	attempt, allowed := w.try(key)
	if !allowed {
		writeErr(rw, 429, "too many failed attempts")
		return
	}
	n, err := w.p.DB.Node(in.NodeID)
	if err != nil || n.Local || n.JoinHash == "" || n.JoinExpires < time.Now().Unix() ||
		!hmac.Equal([]byte(in.Proof), []byte(in.RequestProof([]byte(n.JoinHash)))) {
		w.tryFailed(key, attempt)
		w.audit(r, "node", "Node join refused", "invalid or expired token", "failed")
		writeErr(rw, 403, "the token is invalid or expired: create a new install command in the panel")
		return
	}
	w.tryOK(key)
	joinKey := []byte(n.JoinHash)
	addrs := append([]string{n.Addr}, in.Addrs...)
	cert, exp, serial, err := w.p.CA.SignNode([]byte(in.CSR), n.ID, addrs)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	n.JoinHash, n.JoinExpires = "", 0
	n.Joined = true
	w.p.forgetPendingCerts(n.ID)
	n.CertSerial, n.CertExpires = serial, exp.Unix()
	if in.Port > 0 {
		n.APIPort = in.Port
	}
	n.Info.Version, n.Info.Arch, n.Info.Addrs = in.Version, in.Arch, in.Addrs
	err = w.p.DB.SaveNode(n)
	if err == nil {
		err = w.p.DB.SetNodeCert(n.ID, serial, exp.Unix())
	}
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.audit(r, "node", "Node joined", n.Name+" ("+layers(n)+"), mTLS certificate issued, valid 2 years", "ok")
	w.p.Log.Info("node joined", "comp", "node:"+n.Name, "from", ip)
	go func() { time.Sleep(2 * time.Second); w.p.Rebuild() }()
	resp := node.JoinResponse{Cert: string(cert), CA: string(w.p.CA.PEM), Name: n.Name}
	resp.Proof = resp.ResponseProof(joinKey)
	writeJSON(rw, resp)
}
