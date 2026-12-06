package panel

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/UDPING/UDNS/internal/node"
	"github.com/UDPING/UDNS/internal/store"
)

// Node certificates are valid for 2 years. The panel renews one over the node's mTLS
// connection when less than renewBefore is left; a node that missed that (offline, or the
// panel was off) is still let in with its expired certificate and renewed then.
const renewBefore = 180 * 24 * time.Hour

// keyCertPending stores, per node, certificates sent in a renewal that the node has not yet
// been seen using: if its answer got lost, the node may already show one of them.
const keyCertPending = "node_cert_pending"

var pendingMu sync.Mutex

func (p *Panel) pendingCerts() map[string]map[string]int64 {
	m := map[string]map[string]int64{}
	p.DB.GetJSON(keyCertPending, &m)
	return m
}

func (p *Panel) changePending(id int64, change func(map[string]int64) map[string]int64) {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	all := p.pendingCerts()
	k := strconv.FormatInt(id, 10)
	if v := change(all[k]); len(v) == 0 {
		delete(all, k)
	} else {
		all[k] = v
	}
	p.DB.PutJSON(keyCertPending, all)
}

// forgetPendingCerts drops a node's unconfirmed certificates (it joined again, or is gone).
func (p *Panel) forgetPendingCerts(id int64) {
	p.changePending(id, func(map[string]int64) map[string]int64 { return nil })
}

// nodeCertOK says whether a certificate serial belongs to a node: the one issued last, or one
// sent in a renewal not yet confirmed. Certificates from before the node joined again fail.
func (p *Panel) nodeCertOK(id int64, serial string) bool {
	n, err := p.DB.Node(id)
	if err != nil || !n.Joined {
		return false
	}
	if n.CertSerial == "" || serial == n.CertSerial {
		return true
	}
	pendingMu.Lock()
	defer pendingMu.Unlock()
	_, ok := p.pendingCerts()[strconv.FormatInt(id, 10)][serial]
	return ok
}

// renewCert renews a node's certificate when it is due, and confirms one the node shows that
// was sent before without an answer.
func (m *nodeManager) renewCert(ctx context.Context, r *remoteNode, c *node.Client) {
	n, err := m.p.DB.Node(r.id)
	if err != nil {
		return
	}
	shown := c.Serial()
	if shown != "" && shown != n.CertSerial {
		pendingMu.Lock()
		exp, ok := m.p.pendingCerts()[strconv.FormatInt(n.ID, 10)][shown]
		pendingMu.Unlock()
		if ok {
			m.certRenewed(n, shown, exp)
			return
		}
	}
	r.mu.Lock()
	due := time.Until(time.Unix(n.CertExpires, 0)) < renewBefore && time.Since(r.renewTry) > time.Hour
	if due {
		r.renewTry = time.Now()
	}
	r.mu.Unlock()
	if !due {
		return
	}
	fail := func(err error) {
		m.p.Log.Warn("node certificate renewal failed, trying again in an hour", "comp", "node:"+n.Name, "err", err)
	}
	csr, addrs, err := c.NewCSR(ctx)
	if err != nil {
		fail(err)
		return
	}
	cert, exp, serial, err := m.p.CA.SignNode([]byte(csr), n.ID, append([]string{n.Addr}, addrs...))
	if err != nil {
		fail(err)
		return
	}
	// noted before the node gets it, so the panel still knows it if the answer never comes
	m.p.changePending(n.ID, func(v map[string]int64) map[string]int64 {
		if v == nil {
			v = map[string]int64{}
		}
		v[serial] = exp.Unix()
		return v
	})
	if err := c.PutCert(ctx, string(cert)); err != nil {
		fail(err)
		return
	}
	m.certRenewed(n, serial, exp.Unix())
}

func (m *nodeManager) certRenewed(n *store.Node, serial string, exp int64) {
	if err := m.p.DB.SetNodeCert(n.ID, serial, exp); err != nil {
		m.p.Log.Warn("node certificate renewed but not saved", "comp", "node:"+n.Name, "err", err)
		return
	}
	m.p.forgetPendingCerts(n.ID)
	until := time.Unix(exp, 0).UTC().Format(time.DateOnly)
	m.p.Log.Info("node certificate renewed", "comp", "node:"+n.Name, "until", until)
	m.p.DB.Audit(store.AuditEntry{Kind: "node", Event: "Node certificate renewed", Details: n.Name + ", valid until " + until, Result: "ok"})
}
