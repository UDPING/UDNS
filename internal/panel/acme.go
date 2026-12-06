package panel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/store"
)

// acmeState gets and renews the panel certificate from Let's Encrypt (HTTP-01 on port 80, or
// DNS-01 through a Cloudflare token). The panel address can be a domain or an IP address; an IP
// gets a short-lived certificate (Let's Encrypt's "shortlived" profile, about 6 days).
type acmeState struct {
	p        *Panel
	mu       sync.Mutex
	http     map[string][]byte // challenge path -> response
	busy     bool
	lastWarn time.Time // last failed renewal reported, so hourly retries do not flood Telegram
}

// acmeDirectory is Let's Encrypt, or the ACME server in UDNS_ACME_DIRECTORY (its staging
// server, or a test CA such as Pebble).
func acmeDirectory() string {
	if u := os.Getenv("UDNS_ACME_DIRECTORY"); u != "" {
		return u
	}
	return acme.LetsEncryptURL
}

func newACME(p *Panel) *acmeState { return &acmeState{p: p, http: map[string][]byte{}} }

// challenge answers HTTP-01 requests that arrive on port 80 (through the Layer 7 listener).
func (a *acmeState) challenge(host, path string) ([]byte, bool) {
	if !strings.HasPrefix(path, "/.well-known/acme-challenge/") {
		return nil, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, ok := a.http[path]
	return b, ok
}

// CertInfo describes the certificate in use.
type CertInfo struct {
	Domain  string `json:"domain"` // the domain or IP address it is for
	Issuer  string `json:"issuer"`
	Expires int64  `json:"expires"`
	Days    int    `json:"days"`
	Valid   bool   `json:"valid"`
	Short   bool   `json:"short"` // lives less than 30 days, like an IP address certificate
	Error   string `json:"error,omitempty"`
}

func (p *Panel) certInfo() CertInfo {
	c := p.Cert()
	if c == nil || len(c.Certificate) == 0 {
		return CertInfo{}
	}
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return CertInfo{Error: err.Error()}
	}
	name := x.Subject.CommonName
	if len(x.DNSNames) > 0 {
		name = x.DNSNames[0]
	} else if len(x.IPAddresses) > 0 {
		name = x.IPAddresses[0].String()
	}
	issuer := x.Issuer.Organization
	is := x.Issuer.CommonName
	if len(issuer) > 0 {
		is = issuer[0]
	}
	days := int(time.Until(x.NotAfter).Hours() / 24)
	return CertInfo{Domain: name, Issuer: is, Expires: x.NotAfter.Unix(), Days: days, Valid: time.Now().Before(x.NotAfter),
		Short: x.NotAfter.Sub(x.NotBefore) < 30*24*time.Hour}
}

// leaf is the parsed first certificate of c, or nil.
func leaf(c *tls.Certificate) *x509.Certificate {
	if c == nil || len(c.Certificate) == 0 {
		return nil
	}
	if c.Leaf != nil {
		return c.Leaf
	}
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return nil
	}
	return x
}

// renewDue reports whether a certificate should be renewed: in the last third of its life,
// and at most 30 days before it ends (Let's Encrypt's advice for 90 day certificates).
func renewDue(notBefore, notAfter, now time.Time) bool {
	before := notAfter.Sub(notBefore) / 3
	if before > 30*24*time.Hour {
		before = 30 * 24 * time.Hour
	}
	return !now.Before(notAfter.Add(-before))
}

// obtain gets a new certificate for the panel domain and loads it.
func (a *acmeState) obtain(ctx context.Context) error {
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return errors.New("a certificate request is already running")
	}
	a.busy = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.busy = false
		a.mu.Unlock()
	}()
	gen := config.LoadGeneral(a.p.DB)
	s := config.LoadSSL(a.p.DB)
	host := strings.TrimSpace(gen.Domain)
	if host == "" {
		return errors.New("enter the panel's domain or IP address in Settings > SSL first")
	}
	ip, ipErr := netip.ParseAddr(host)
	isIP := ipErr == nil
	if s.Method != "http" && s.Method != "cf" {
		return errors.New("choose Let's Encrypt (HTTP) or Let's Encrypt (Cloudflare token)")
	}
	if s.Method == "cf" && isIP {
		return errors.New("a Cloudflare token can only prove a domain: use Let's Encrypt (HTTP) for an IP address")
	}
	if s.Method == "cf" && s.CFToken == "" {
		return errors.New("enter the Cloudflare API token")
	}
	dir := filepath.Join(a.p.Dir, "ssl")
	os.MkdirAll(dir, 0o700)
	key, err := accountKey(filepath.Join(dir, "account.key"))
	if err != nil {
		return err
	}
	cl := &acme.Client{Key: key, DirectoryURL: acmeDirectory()}
	acct := &acme.Account{}
	if s.Email != "" {
		acct.Contact = []string{"mailto:" + s.Email}
	}
	if _, err := cl.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("Let's Encrypt account: %w", err)
	}
	ids, opts := acme.DomainIDs(host), []acme.OrderOption(nil)
	if isIP {
		// Let's Encrypt issues IP address certificates only with this profile
		ids, opts = acme.IPIDs(ip.String()), []acme.OrderOption{acme.WithOrderIssuanceProfile("shortlived")}
	}
	order, err := cl.AuthorizeOrder(ctx, ids, opts...)
	if err != nil {
		return err
	}
	var cleanup []func()
	defer func() {
		for _, f := range cleanup {
			f()
		}
	}()
	for _, u := range order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		want := "http-01"
		if s.Method == "cf" {
			want = "dns-01"
		}
		var ch *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == want {
				ch = c
			}
		}
		if ch == nil {
			return fmt.Errorf("Let's Encrypt offered no %s challenge", want)
		}
		if want == "http-01" {
			body, err := cl.HTTP01ChallengeResponse(ch.Token)
			if err != nil {
				return err
			}
			path := cl.HTTP01ChallengePath(ch.Token)
			a.mu.Lock()
			a.http[path] = []byte(body)
			a.mu.Unlock()
			cleanup = append(cleanup, func() { a.mu.Lock(); delete(a.http, path); a.mu.Unlock() })
			if stop := a.tempHTTP(s.HTTPPort); stop != nil {
				cleanup = append(cleanup, stop)
			}
		} else {
			val, err := cl.DNS01ChallengeRecord(ch.Token)
			if err != nil {
				return err
			}
			del, err := cloudflareTXT(ctx, s.CFToken, "_acme-challenge."+z.Identifier.Value, val)
			if err != nil {
				return fmt.Errorf("Cloudflare: %w", err)
			}
			cleanup = append(cleanup, del)
			time.Sleep(15 * time.Second) // let the record reach Cloudflare's edge
		}
		if _, err := cl.Accept(ctx, ch); err != nil {
			return err
		}
		if _, err := cl.WaitAuthorization(ctx, z.URI); err != nil {
			return fmt.Errorf("Let's Encrypt could not verify %s: %w", host, err)
		}
	}
	uri := order.URI
	order, err = cl.WaitOrder(ctx, uri)
	if err != nil {
		return err
	}
	if order.URI == "" {
		order.URI = uri
	}
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.CertificateRequest{DNSNames: []string{host}}
	if isIP {
		tpl = &x509.CertificateRequest{IPAddresses: []net.IP{ip.AsSlice()}}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, tpl, ck)
	if err != nil {
		return err
	}
	// CreateCertFromOrder polls the order URL we know; CreateOrderCert would need a Location
	// header on the finalize answer, which not every CA sends
	ders, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return err
	}
	var chain bytes.Buffer
	for _, d := range ders {
		pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: d})
	}
	kd, _ := x509.MarshalECPrivateKey(ck)
	certPath, keyPath := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(certPath, chain.Bytes(), 0o644); err != nil {
		return err
	}
	s.CertPath, s.KeyPath = certPath, keyPath
	a.p.DB.PutJSON(config.KeySSL, s)
	if err := a.p.loadCert(); err != nil {
		return err
	}
	how := map[string]string{"http": "HTTP-01", "cf": "DNS-01 via Cloudflare"}[s.Method]
	if isIP {
		how += ", short-lived"
	}
	a.p.DB.Audit(store.AuditEntry{Kind: "system", Event: "Certificate issued", Details: host + ", " + how})
	a.p.Log.Info("certificate issued", "comp", "acme", "domain", host)
	return nil
}

// tempHTTP serves challenges on port when nothing else listens there; it returns a stop func.
func (a *acmeState) tempHTTP(port int) func() {
	if port == 0 {
		port = 80
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil // the Layer 7 listener has the port and answers challenges itself
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b, ok := a.challenge(r.Host, r.URL.Path); ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	})}
	go srv.Serve(ln)
	return func() { srv.Close() }
}

func accountKey(path string) (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			return x509.ParseECPrivateKey(blk.Bytes)
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	d, _ := x509.MarshalECPrivateKey(k)
	return k, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: d}), 0o600)
}

// cloudflareTXT creates a TXT record and returns a func that deletes it.
func cloudflareTXT(ctx context.Context, token, name, value string) (func(), error) {
	call := func(method, path string, body any, out any) error {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, "https://api.cloudflare.com/client/v4"+path, rd)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var env struct {
			Success bool                       `json:"success"`
			Errors  []struct{ Message string } `json:"errors"`
			Result  json.RawMessage            `json:"result"`
		}
		json.NewDecoder(resp.Body).Decode(&env)
		if !env.Success {
			msg := resp.Status
			if len(env.Errors) > 0 {
				msg = env.Errors[0].Message
			}
			return errors.New(msg)
		}
		if out != nil {
			return json.Unmarshal(env.Result, out)
		}
		return nil
	}
	// find the zone: try example.com for _acme-challenge.panel.example.com, and so on
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	var zoneID string
	for i := 1; i < len(labels)-1; i++ {
		var zones []struct {
			ID string `json:"id"`
		}
		if err := call("GET", "/zones?name="+strings.Join(labels[i:], "."), nil, &zones); err != nil {
			return nil, err
		}
		if len(zones) > 0 {
			zoneID = zones[0].ID
			break
		}
	}
	if zoneID == "" {
		return nil, errors.New("no zone for " + name + " in this Cloudflare account")
	}
	var rec struct {
		ID string `json:"id"`
	}
	if err := call("POST", "/zones/"+zoneID+"/dns_records", map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 60}, &rec); err != nil {
		return nil, err
	}
	return func() {
		c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ctx = c
		call("DELETE", "/zones/"+zoneID+"/dns_records/"+rec.ID, nil, nil)
	}, nil
}

// renew gets a certificate when there is none, when it is for another address than the panel's,
// or in the last third of its life (see renewDue). It runs every hour. Certificates that are
// not renewed here (your own, or auto-renew off) get a warning in their last 14 days.
func (a *acmeState) renew(ctx context.Context) {
	s := config.LoadSSL(a.p.DB)
	info := a.p.certInfo()
	if (s.Method != "http" && s.Method != "cf") || !s.AutoRenew {
		if info.Domain != "" && info.Days < 14 && !info.Short {
			a.p.notify("cert_expiry", fmt.Sprintf("The panel certificate for %s expires in %d days", info.Domain, info.Days))
		}
		return
	}
	host := strings.TrimSpace(config.LoadGeneral(a.p.DB).Domain)
	if host == "" {
		return // nothing to ask for until the panel has an address
	}
	c := a.p.Cert()
	if x := leaf(c); x != nil && info.Domain == host && !renewDue(x.NotBefore, x.NotAfter, time.Now()) {
		return
	}
	err := a.obtain(ctx)
	a.mu.Lock()
	warn := err != nil && time.Since(a.lastWarn) > 12*time.Hour
	if warn {
		a.lastWarn = time.Now()
	} else if err == nil {
		a.lastWarn = time.Time{}
	}
	a.mu.Unlock()
	if err != nil {
		a.p.Log.Warn("certificate renewal failed", "comp", "acme", "err", err)
		if warn {
			a.p.notify("cert_expiry", "Certificate renewal failed: "+err.Error())
		}
		return
	}
	had := c != nil
	if !had && a.p.web != nil {
		a.p.web.restart() // the panel ran on plain HTTP: move it to HTTPS
	}
}
