// Package panel is the panel role: it owns the database, the DNS server, the local forwarding
// engine, the connections to nodes and the web panel with its API.
package panel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/engine"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/pki"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

// Panel is the running panel.
type Panel struct {
	Dir     string
	DB      *store.DB
	Log     *slog.Logger
	Geo     *geo.Store
	Logs    *logs.Logs
	CA      *pki.CA
	DNS     *dnssrv.Server
	Engine  *engine.Engine
	Started time.Time

	nodes    *nodeManager
	web      *webServer
	cfgVer   atomic.Int64
	buildMu  sync.Mutex
	certMu   sync.RWMutex
	cert     *tls.Certificate
	selfCert *tls.Certificate
	ctx      context.Context
	sys      *sysHandler
	usage    *usageTracker
	acme     *acmeState
	restart  chan struct{}
	m        *metrics
}

// Open prepares the panel from dir (database, geo files, CA). It does not start listeners.
func Open(dir string) (*Panel, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := store.Open(filepath.Join(dir, "dns-ui.db"))
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	p := &Panel{Dir: dir, DB: db, Started: time.Now(), restart: make(chan struct{}, 1), m: newMetrics()}
	p.sys = newSysHandler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}), db)
	p.Log = slog.New(p.sys)
	return p, nil
}

// Run starts every part and blocks until ctx ends.
func (p *Panel) Run(ctx context.Context) error {
	p.ctx = ctx
	go p.sys.run(ctx)
	var err error
	if p.Geo, err = geo.Open(filepath.Join(p.Dir, "geo"), true); err != nil {
		return err
	}
	if p.CA, err = pki.LoadOrCreateCA(filepath.Join(p.Dir, "pki")); err != nil {
		return fmt.Errorf("pki: %w", err)
	}
	if err := p.ensureLocalNode(); err != nil {
		return err
	}
	p.Logs = logs.New(p.DB, 50000, p.Log.With("comp", "logs"))
	go p.Logs.Run(ctx)
	p.usage = newUsageTracker(p)
	p.acme = newACME(p)
	p.loadCert()

	local, _ := p.DB.LocalNode()
	p.Engine = engine.New(engine.Options{
		Log: p.Log.With("comp", "engine"),
		Geo: p.Geo,
		Events: func(c logs.Conn) {
			if a, err := netip.ParseAddr(c.Client); err == nil {
				c.CC = p.Country(a)
			}
			c.NodeID = local.ID
			p.Logs.AddConn(c)
		},
		ACME: p.acme.challenge,
	})
	defer p.Engine.Close()
	p.DNS = dnssrv.New(p.Log.With("comp", "dns"), p.Logs, p.Country, mapper{p}, p.Cert)
	p.nodes = newNodeManager(p)
	p.Geo.OnChange(func(f *geo.Files) {
		p.Log.Info("geo files loaded", "comp", "geo", "version", f.Version)
		p.Rebuild()
	})

	p.Rebuild()
	dcfg := config.LoadDNS(p.DB)
	if !dcfg.Stopped {
		if err := p.DNS.Start(dcfg); err != nil {
			p.Log.Error("dns listeners", "comp", "dns", "err", err)
		} else {
			p.Log.Info("dns server started", "comp", "dns")
		}
	}
	defer p.DNS.Stop()

	p.web = newWebServer(p)
	if err := p.web.start(); err != nil {
		return err
	}
	defer p.web.stop()
	// after p.web is set: a certificate renewal restarts the web server, and a node update
	// gives the node the panel's download address
	go p.nodes.run(ctx)
	go p.jobs(ctx)
	p.DB.W.Exec(`DELETE FROM settings WHERE key='pending_node_update'`) // the old one-shot node update
	p.Log.Info("panel started", "comp", "panel", "port", config.LoadGeneral(p.DB).Port)
	<-ctx.Done()
	return nil
}

// Close closes the database.
func (p *Panel) Close() { p.DB.Close() }

// Country returns the country code of an address from geoip.dat.
func (p *Panel) Country(a netip.Addr) string {
	if p.Geo == nil {
		return ""
	}
	f := p.Geo.Get()
	if f.IP == nil {
		return ""
	}
	return f.IP.Country(a)
}

// PublicAddrs finds this server's outgoing IPv4 and IPv6 addresses.
func PublicAddrs() (v4, v6 string) {
	if c, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
		v4 = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	if c, err := net.Dial("udp6", "[2606:4700:4700::1111]:53"); err == nil {
		ip := c.LocalAddr().(*net.UDPAddr).IP
		if a, ok := netip.AddrFromSlice(ip); ok && a.IsGlobalUnicast() && !a.IsPrivate() {
			v6 = a.String()
		}
		c.Close()
	}
	return
}

// ensureLocalNode creates the node row for this server on first start.
func (p *Panel) ensureLocalNode() error {
	n, err := p.DB.LocalNode()
	if err == nil {
		if n.Addr == "" {
			n.Addr, n.Addr6 = PublicAddrs()
			p.DB.SaveNode(n)
		}
		return nil
	}
	v4, v6 := PublicAddrs()
	n = &store.Node{Name: "This server", Local: true, Enabled: true, Addr: v4, Addr6: v6, L7: true, L4: true, Joined: true, Pool: []string{}}
	return p.DB.SaveNode(n)
}

// Cert returns the panel certificate (nil when the panel has none yet).
func (p *Panel) Cert() *tls.Certificate {
	p.certMu.RLock()
	defer p.certMu.RUnlock()
	return p.cert
}

// loadCert reads the certificate files of Settings > SSL.
func (p *Panel) loadCert() error {
	s := config.LoadSSL(p.DB)
	if s.Method == "none" || s.Method == "" {
		p.certMu.Lock()
		p.cert = nil
		p.certMu.Unlock()
		return nil
	}
	c, err := tls.LoadX509KeyPair(s.CertPath, s.KeyPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && (s.Method == "http" || s.Method == "cf") {
			p.Log.Info("no certificate yet, Let's Encrypt is asked shortly", "comp", "acme")
		} else {
			p.Log.Warn("certificate not loaded", "comp", "acme", "err", err)
		}
		return err
	}
	p.certMu.Lock()
	p.cert = &c
	p.certMu.Unlock()
	return nil
}

type mapper struct{ p *Panel }

func (m mapper) MapL4(ctx context.Context, nodeID, groupID int64, pool, client netip.Addr, name string) error {
	if nodeID != 0 && m.p.Engine.Config().NodeID == nodeID {
		_, err := m.p.Engine.MapL4(ctx, groupID, client, name)
		return err
	}
	return m.p.nodes.mapL4(ctx, nodeID, groupID, client, name)
}

// requestRestart asks main to restart the process (after a restore or an update).
func (p *Panel) requestRestart() {
	select {
	case p.restart <- struct{}{}:
	default:
	}
}

// RestartRequested is signalled when the panel should exit so systemd starts it again.
func (p *Panel) RestartRequested() <-chan struct{} { return p.restart }
