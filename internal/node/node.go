// Package node is the node role: it joins a panel once, then serves an mTLS API on which the
// panel pushes its config, asks for Layer 4 mappings and collects stats and connection logs.
package node

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UDPING/UDNS/internal/engine"
	"github.com/UDPING/UDNS/internal/geo"
	"github.com/UDPING/UDNS/internal/logs"
	"github.com/UDPING/UDNS/internal/pki"
	"github.com/UDPING/UDNS/internal/version"
)

// JoinToken is what the panel puts (base64 JSON) in the install command.
type JoinToken struct {
	Panel  string `json:"u"` // panel base URL, ends with the web path
	Secret string `json:"t"`
	CA     string `json:"f"` // CA fingerprint
	NodeID int64  `json:"n"`
	Port   int    `json:"p"`
}

// Encode returns the token as it appears in the command.
func (t JoinToken) Encode() string {
	b, _ := json.Marshal(t)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeJoinToken reads a token from the command line.
func DecodeJoinToken(s string) (JoinToken, error) {
	var t JoinToken
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return t, errors.New("the join token is not valid")
	}
	if err := json.Unmarshal(b, &t); err != nil || t.Panel == "" || t.Secret == "" {
		return t, errors.New("the join token is not valid")
	}
	return t, nil
}

// JoinRequest is sent by a node to the panel.
type JoinRequest struct {
	Proof   string   `json:"proof"` // RequestProof: the token's secret itself never leaves the node
	NodeID  int64    `json:"node_id"`
	CSR     string   `json:"csr"`
	Addrs   []string `json:"addrs"`
	Version string   `json:"version"`
	Arch    string   `json:"arch"`
	Port    int      `json:"port"`
}

// JoinResponse carries the signed certificate and the CA.
type JoinResponse struct {
	Cert  string `json:"cert"`
	CA    string `json:"ca"`
	Name  string `json:"name"`
	Proof string `json:"proof"` // ResponseProof: only the real panel knows the key
}

// JoinKey is the key both sides use to prove they hold the token: the SHA-256 of its secret,
// which is also all the panel stores. Someone in between learns nothing from the proofs, and
// cannot change the request or the answer without them failing.
func JoinKey(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return []byte(hex.EncodeToString(h[:]))
}

func joinMAC(key []byte, parts ...string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(m.Sum(nil))
}

// RequestProof signs everything the node asks for, its certificate request included.
func (r *JoinRequest) RequestProof(key []byte) string {
	return joinMAC(key, "udns join request", strconv.FormatInt(r.NodeID, 10), r.CSR,
		strings.Join(r.Addrs, ","), r.Version, r.Arch, strconv.Itoa(r.Port))
}

// ResponseProof signs the panel's answer.
func (r *JoinResponse) ResponseProof(key []byte) string {
	return joinMAC(key, "udns join response", r.Cert, r.CA, r.Name)
}

// State is stored in dir/node.json once joined.
type State struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Panel string `json:"panel"`
	Port  int    `json:"port"`
}

// Hello is a node's description of itself.
type Hello struct {
	Version string   `json:"version"`
	Arch    string   `json:"arch"`
	Addrs   []string `json:"addrs"`
	Started int64    `json:"started"`
	Config  int64    `json:"config"` // version of the config in use
	Errors  string   `json:"errors,omitempty"`
}

// Poll is the panel's periodic pull.
type Poll struct {
	Hello  Hello        `json:"hello"`
	Stats  engine.Stats `json:"stats"`
	Events []logs.Conn  `json:"events"`
	Seq    int64        `json:"seq"`
}

// MapRequest asks for a Layer 4 mapping.
type MapRequest struct {
	Group  int64  `json:"group"`
	Client string `json:"client"`
	Name   string `json:"name"`
}

// IsJoined reports whether dir holds a node identity.
func IsJoined(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "node", "node.json"))
	return err == nil
}

func addrStrings() []string {
	var out []string
	for _, a := range engine.LocalAddrs() {
		out = append(out, a.String())
	}
	return out
}

// Join exchanges the token for a certificate and writes the node identity into dir/node.
func Join(dir, token string, port int, insecure bool) (*State, error) {
	t, err := DecodeJoinToken(token)
	if err != nil {
		return nil, err
	}
	if port == 0 {
		port = t.Port
	}
	if port == 0 {
		port = 2097
	}
	keyPEM, csrPEM, err := pki.NewNodeKey()
	if err != nil {
		return nil, err
	}
	key := JoinKey(t.Secret)
	req := JoinRequest{NodeID: t.NodeID, CSR: string(csrPEM), Addrs: addrStrings(), Version: version.Version, Arch: runtime.GOARCH, Port: port}
	req.Proof = req.RequestProof(key)
	body, _ := json.Marshal(req)
	// the panel may use plain HTTP or a self-signed certificate: the proofs, made with a key
	// from the token, are what show both sides they talk to each other
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := hc.Post(strings.TrimSuffix(t.Panel, "/")+"/api/v1/node/join", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("cannot reach the panel: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(rb, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return nil, fmt.Errorf("the panel refused: %s", e.Error)
	}
	var jr JoinResponse
	if err := json.Unmarshal(rb, &jr); err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(jr.Proof), []byte(jr.ResponseProof(key))) {
		return nil, errors.New("the answer did not come from the panel that made this token")
	}
	fp, err := pki.FingerprintPEM([]byte(jr.CA))
	if err != nil || (fp != t.CA && !insecure) {
		return nil, errors.New("the panel's certificate authority does not match the token")
	}
	nd := filepath.Join(dir, "node")
	if err := os.MkdirAll(nd, 0o700); err != nil {
		return nil, err
	}
	st := &State{ID: t.NodeID, Name: jr.Name, Panel: t.Panel, Port: port}
	sb, _ := json.MarshalIndent(st, "", "  ")
	for name, data := range map[string][]byte{"node.key": keyPEM, "node.crt": []byte(jr.Cert), "ca.crt": []byte(jr.CA), "node.json": sb} {
		if err := os.WriteFile(filepath.Join(nd, name), data, 0o600); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// Server is a running node.
type Server struct {
	dir     string
	state   State
	log     *slog.Logger
	cert    atomic.Pointer[tls.Certificate] // served to the panel; swapped when renewed
	caPool  *x509.CertPool
	eng     *engine.Engine
	geo     *geo.Store
	geoBusy atomic.Bool
	started time.Time

	mu     sync.Mutex
	events []logs.Conn
	seq    int64
	cfgErr string
}

// Run starts the node: engine with the last saved config, then the mTLS API.
func Run(ctx context.Context, dir string, log *slog.Logger) error {
	nd := filepath.Join(dir, "node")
	sb, err := os.ReadFile(filepath.Join(nd, "node.json"))
	if err != nil {
		return err
	}
	s := &Server{dir: nd, log: log, started: time.Now()}
	if err := json.Unmarshal(sb, &s.state); err != nil {
		return err
	}
	gs, err := geo.Open(filepath.Join(dir, "geo"), false)
	if err != nil {
		log.Warn("geo files unavailable", "err", err)
	}
	s.geo = gs
	s.eng = engine.New(engine.Options{Log: log, Geo: gs, Events: s.addEvent})
	if b, err := os.ReadFile(filepath.Join(nd, "config.json")); err == nil {
		var cfg engine.Config
		if json.Unmarshal(b, &cfg) == nil {
			if err := s.eng.Apply(cfg); err != nil {
				s.cfgErr = err.Error()
				log.Warn("saved config applied with errors", "err", err)
			}
		}
	}
	defer s.eng.Close()
	if gs != nil {
		go geoLoop(ctx, gs, log)
	}

	cert, err := loadNodeCert(nd)
	if err != nil {
		return err
	}
	s.cert.Store(cert)
	caPEM, err := os.ReadFile(filepath.Join(nd, "ca.crt"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	s.caPool = pool
	tc := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.cert.Load(), nil },
		ClientCAs:      pool,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		MinVersion:     tls.VersionTLS13,
		VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
			if len(chains) == 0 || chains[0][0].Subject.CommonName != pki.PanelName {
				return errors.New("not the panel")
			}
			return nil
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.hello()) })
	mux.HandleFunc("PUT /v1/config", s.putConfig)
	mux.HandleFunc("POST /v1/map", s.mapL4)
	mux.HandleFunc("GET /v1/poll", s.poll)
	mux.HandleFunc("POST /v1/restart", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); os.Exit(3) }() // systemd starts it again
	})
	mux.HandleFunc("POST /v1/update", s.update)
	mux.HandleFunc("POST /v1/csr", s.newCSR)
	mux.HandleFunc("PUT /v1/cert", s.putCert)
	srv := &http.Server{Addr: fmt.Sprintf(":%d", s.state.Port), Handler: mux, TLSConfig: tc, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	log.Info("node API listening", "port", s.state.Port, "node", s.state.Name)
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	err = srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// loadNodeCert loads node.crt and node.key, and finishes a renewal that stopped half way:
// putCert renames the new key into place first, then the new certificate.
func loadNodeCert(nd string) (*tls.Certificate, error) {
	crt, key := filepath.Join(nd, "node.crt"), filepath.Join(nd, "node.key")
	c, err := tls.LoadX509KeyPair(crt, key)
	if err == nil {
		return &c, nil
	}
	if c2, err2 := tls.LoadX509KeyPair(crt+".new", key); err2 == nil {
		os.Rename(crt+".new", crt)
		return &c2, nil
	}
	return nil, err
}

// newCSR makes a new key to renew the node certificate and returns its certificate request.
// The key waits in node.key.new until putCert gets the certificate.
func (s *Server) newCSR(w http.ResponseWriter, r *http.Request) {
	keyPEM, csrPEM, err := pki.NewNodeKey()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := writeFileSync(filepath.Join(s.dir, "node.key.new"), keyPEM); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, map[string]any{"csr": string(csrPEM), "addrs": addrStrings()})
}

// putCert installs a renewed certificate for the key from newCSR and serves it at once.
func (s *Server) putCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cert string `json:"cert"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.Cert == "" {
		http.Error(w, "cert needed", 400)
		return
	}
	keyPath, crtPath := filepath.Join(s.dir, "node.key"), filepath.Join(s.dir, "node.crt")
	keyPEM, err := os.ReadFile(keyPath + ".new")
	if err != nil {
		http.Error(w, "no renewal was started", 409)
		return
	}
	pair, err := tls.X509KeyPair([]byte(req.Cert), keyPEM)
	if err != nil {
		http.Error(w, "the certificate is not for the new key: "+err.Error(), 400)
		return
	}
	if pair.Leaf == nil {
		if pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
	}
	if err := pki.VerifyNodeCert(s.caPool, pair.Leaf, s.state.ID, false); err != nil {
		http.Error(w, "the certificate is not valid for this node: "+err.Error(), 400)
		return
	}
	if err := writeFileSync(crtPath+".new", []byte(req.Cert)); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := os.Rename(keyPath+".new", keyPath); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := os.Rename(crtPath+".new", crtPath); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.cert.Store(&pair)
	s.log.Info("node certificate renewed", "until", pair.Leaf.NotAfter.Format(time.DateOnly))
	writeJSON(w, map[string]bool{"ok": true})
}

// writeFileSync writes a private file and flushes it to disk before it is renamed into place.
func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// catchUpGeo updates the geo files at once when the panel has newer ones, so names of a new
// geosite category the panel already answers are not refused here.
func (s *Server) catchUpGeo(panel string) {
	if s.geo == nil || panel == "" || panel <= s.geo.Get().Version || !s.geoBusy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.geoBusy.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if v, changed, err := s.geo.Update(ctx, false); err != nil {
			s.log.Warn("geo update failed", "err", err)
		} else if changed {
			s.log.Info("geo files updated to match the panel", "version", v)
		}
	}()
}

func geoLoop(ctx context.Context, gs *geo.Store, log *slog.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if v, changed, err := gs.Update(ctx, false); err != nil {
				log.Warn("geo update failed", "err", err)
			} else if changed {
				log.Info("geo files updated", "version", v)
			}
		}
	}
}

func (s *Server) hello() Hello {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Hello{Version: version.Version, Arch: runtime.GOARCH, Addrs: addrStrings(), Started: s.started.Unix(), Config: s.eng.Config().Version, Errors: s.cfgErr}
}

func (s *Server) addEvent(c logs.Conn) {
	s.mu.Lock()
	s.seq++
	s.events = append(s.events, c)
	if len(s.events) > 20000 {
		s.events = s.events[len(s.events)-20000:]
	}
	s.mu.Unlock()
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	var cfg engine.Config
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	err := s.eng.Apply(cfg)
	s.catchUpGeo(cfg.Geo)
	s.mu.Lock()
	s.cfgErr = ""
	if err != nil {
		s.cfgErr = err.Error()
	}
	s.mu.Unlock()
	if b, e := json.Marshal(cfg); e == nil {
		os.WriteFile(filepath.Join(s.dir, "config.json"), b, 0o600)
	}
	out := map[string]any{"ok": err == nil}
	if err != nil {
		out["error"] = err.Error()
	}
	writeJSON(w, out)
}

func (s *Server) mapL4(w http.ResponseWriter, r *http.Request) {
	var m MapRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&m); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	c, err := netip.ParseAddr(m.Client)
	if err != nil {
		http.Error(w, "bad client", 400)
		return
	}
	real, err := s.eng.MapL4(r.Context(), m.Group, c, m.Name)
	if err != nil {
		w.WriteHeader(502)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"real": real.String()})
}

// poll returns stats since the last poll and the connection events after seq.
func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	var after int64
	fmt.Sscan(r.URL.Query().Get("after"), &after)
	p := Poll{Hello: s.hello(), Stats: s.eng.Stats()}
	s.mu.Lock()
	// events up to "after" reached the panel: drop them, then send the next ones
	first := s.seq - int64(len(s.events)) + 1
	if after >= first {
		n := after - first + 1
		if n > int64(len(s.events)) {
			n = int64(len(s.events))
		}
		s.events = s.events[n:]
		first += n
	}
	cnt := len(s.events)
	if cnt > 5000 {
		cnt = 5000
	}
	p.Events = append([]logs.Conn(nil), s.events[:cnt]...)
	if cnt > 0 {
		p.Seq = first + int64(cnt) - 1
	} else {
		p.Seq = s.seq
	}
	s.mu.Unlock()
	writeJSON(w, p)
}

// update downloads a new binary from the URL the panel gives, checks it against the SHA-256
// the panel sends over mTLS, swaps it and restarts.
func (s *Server) update(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.URL == "" {
		http.Error(w, "url needed", 400)
		return
	}
	want, err := hex.DecodeString(req.SHA256)
	if err != nil || len(want) != sha256.Size {
		http.Error(w, "sha256 needed", 400)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// the panel may have no trusted certificate; the SHA-256 is what proves the binary
	hc := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: strings.HasPrefix(req.URL, s.state.Panel)}}}
	resp, err := hc.Get(req.URL)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		http.Error(w, resp.Status, 502)
		return
	}
	tmp := exe + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		f.Close()
		os.Remove(tmp)
		http.Error(w, err.Error(), 502)
		return
	}
	f.Close()
	if !hmac.Equal(h.Sum(nil), want) {
		os.Remove(tmp)
		http.Error(w, "the download does not match the SHA-256 the panel sent", 502)
		return
	}
	if out, err := exec.Command(tmp, "version").CombinedOutput(); err != nil {
		os.Remove(tmp)
		http.Error(w, "the new binary does not run: "+strings.TrimSpace(string(out)), 502)
		return
	}
	if err := os.Rename(tmp, exe); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
	go func() { time.Sleep(300 * time.Millisecond); os.Exit(3) }()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// Client is the panel's connection to one node.
type Client struct {
	ID     int64
	Addr   string // host:port
	hc     *http.Client
	serial atomic.Pointer[string] // serial of the node certificate in the last handshake
}

// NewClient prepares an mTLS client for a node. accept says whether a certificate serial is
// one the panel issued to this node and still trusts: a node joined again, or one whose key
// was lost, has an older certificate that must fail.
func NewClient(id int64, host string, port int, ca *pki.CA, accept func(serial string) bool) *Client {
	c := &Client{ID: id, Addr: net.JoinHostPort(host, fmt.Sprint(port))}
	pool := ca.Pool()
	tc := &tls.Config{
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return ca.ClientCertificate() },
		ServerName:           pki.NodeName(id),
		MinVersion:           tls.VersionTLS13,
		// checked in VerifyConnection instead, which still lets an expired certificate in so
		// that it can be renewed
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the node sent no certificate")
			}
			leaf := cs.PeerCertificates[0]
			if err := pki.VerifyNodeCert(pool, leaf, id, true); err != nil {
				return fmt.Errorf("node certificate: %w", err)
			}
			sn := leaf.SerialNumber.Text(16)
			if accept != nil && !accept(sn) {
				return errors.New("the node certificate was replaced or revoked: join the node again")
			}
			c.serial.Store(&sn)
			return nil
		},
	}
	c.hc = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig:     tc,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     5 * time.Minute,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}}
	return c
}

// Serial is the serial of the certificate the node showed in the last handshake.
func (c *Client) Serial() string {
	if p := c.serial.Load(); p != nil {
		return *p
	}
	return ""
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	return c.doWith(c.hc, ctx, method, path, in, out)
}

func (c *Client) doWith(hc *http.Client, ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.Addr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(rb, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(rb))
		}
		return fmt.Errorf("%s", e.Error)
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}

func (c *Client) Hello(ctx context.Context) (Hello, error) {
	var h Hello
	err := c.do(ctx, "GET", "/v1/hello", nil, &h)
	return h, err
}

func (c *Client) PutConfig(ctx context.Context, cfg engine.Config) error {
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := c.do(ctx, "PUT", "/v1/config", cfg, &out); err != nil {
		return err
	}
	if !out.OK {
		return errors.New(out.Error)
	}
	return nil
}

func (c *Client) Map(ctx context.Context, m MapRequest) error {
	return c.do(ctx, "POST", "/v1/map", m, nil)
}

func (c *Client) Poll(ctx context.Context, after int64) (Poll, error) {
	var p Poll
	err := c.do(ctx, "GET", fmt.Sprintf("/v1/poll?after=%d", after), nil, &p)
	return p, err
}

func (c *Client) Restart(ctx context.Context) error {
	return c.do(ctx, "POST", "/v1/restart", nil, nil)
}

func (c *Client) Update(ctx context.Context, url, sum string) error {
	long := *c.hc
	long.Timeout = 6 * time.Minute // the node downloads the whole binary before it answers
	return c.doWith(&long, ctx, "POST", "/v1/update", map[string]string{"url": url, "sha256": sum}, nil)
}

// NewCSR has the node make a new key for renewing its certificate. It returns the key's
// certificate request and the node's addresses.
func (c *Client) NewCSR(ctx context.Context) (csr string, addrs []string, err error) {
	var out struct {
		CSR   string   `json:"csr"`
		Addrs []string `json:"addrs"`
	}
	err = c.do(ctx, "POST", "/v1/csr", nil, &out)
	return out.CSR, out.Addrs, err
}

// PutCert gives the node its renewed certificate, for the key from NewCSR.
func (c *Client) PutCert(ctx context.Context, cert string) error {
	return c.do(ctx, "PUT", "/v1/cert", map[string]string{"cert": cert}, nil)
}
