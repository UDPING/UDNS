package panel

import (
	"context"
	"errors"
	"runtime"
	"time"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/store"
)

// Nodes follow the panel's version. With "Update nodes too" on, a node that answers with
// another version than the panel's is moved to the panel's version after a poll, however the
// panel itself was updated (from Settings, by install.sh, by hand). A node that was offline
// catches up when it is back. The panel's own binary serves nodes of its CPU type; other ones
// get the release from GitHub, checked against its sha256sums.txt.
const (
	updateSettle = 30 * time.Second // the panel runs this long first, so a broken release stays put
	updateGap    = 20 * time.Second // between two node updates: one node at a time
	updateRetry  = time.Hour        // after a failed attempt, or one the node did not take
)

// syncVersion starts an update of r when it runs another version than the panel.
func (m *nodeManager) syncVersion(r *remoteNode, ver, arch string) {
	if ver == versionString() {
		r.mu.Lock()
		r.updErr = ""
		r.mu.Unlock()
		return
	}
	if ver == "" || time.Since(m.p.Started) < updateSettle || !config.LoadUpdate(m.p.DB).NodesToo {
		return
	}
	r.mu.Lock()
	wait := r.updating || time.Since(r.updTry) < updateRetry
	r.mu.Unlock()
	if wait || !m.updateSlot(false) {
		return
	}
	go m.updateNode(r, arch, ver)
}

// updateSlot reserves the one node update that may run. A manual update (now) does not wait
// for the gap after the previous one.
func (m *nodeManager) updateSlot(now bool) bool {
	m.updMu.Lock()
	defer m.updMu.Unlock()
	if m.updRunning || (!now && time.Since(m.updLast) < updateGap) {
		return false
	}
	m.updRunning, m.updLast = true, time.Now()
	return true
}

// updateNode tells the node to fetch the panel's version, check its SHA-256 and restart. It
// holds the slot from updateSlot and frees it when done.
func (m *nodeManager) updateNode(r *remoteNode, arch, from string) error {
	r.mu.Lock()
	r.updating, r.updTry = true, time.Now()
	c, name := r.client, r.name
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.updating = false
		r.mu.Unlock()
		m.updMu.Lock()
		m.updRunning, m.updLast = false, time.Now()
		m.updMu.Unlock()
	}()
	if arch == "" {
		arch = runtime.GOARCH
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	err := errors.New("node is not connected")
	if c != nil {
		var sum string
		if sum, err = binarySum(ctx, arch); err == nil {
			err = c.Update(ctx, m.p.web.baseURL(nil)+"dl/udns-linux-"+arch, sum)
		}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	r.mu.Lock()
	r.updErr = msg
	r.mu.Unlock()
	details := name + ", " + from + " to " + versionString()
	if err != nil {
		m.p.Log.Warn("node update failed", "comp", "node:"+name, "err", err)
		m.p.DB.Audit(store.AuditEntry{Kind: "node", Event: "Node update failed", Details: details + ": " + msg, Result: "failed"})
		return err
	}
	m.p.Log.Info("node updated", "comp", "node:"+name, "version", versionString())
	m.p.DB.Audit(store.AuditEntry{Kind: "node", Event: "Node updated", Details: details})
	return nil
}
