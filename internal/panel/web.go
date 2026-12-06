package panel

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
	"github.com/Sir-MmD/dns-ui/internal/webui"
)

const sessionCookie = "dns-ui-session"

type webServer struct {
	p      *Panel
	mu     sync.Mutex
	srvs   []*http.Server
	lns    []net.Listener
	base   string
	tls    bool
	fails  sync.Map // tryKey -> *failCount
	swept  time.Time
	totp   sync.Map // admin id -> last two-factor time step used, so a code works once
	static fs.FS
}

type failCount struct {
	mu    sync.Mutex
	n     int
	until time.Time
	first time.Time
}

func newWebServer(p *Panel) *webServer { return &webServer{p: p, static: webui.FS()} }

// start listens on the panel port (and a separate DoH port when one is set).
func (w *webServer) start() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	gen := config.LoadGeneral(w.p.DB)
	dns := config.LoadDNS(w.p.DB)
	w.base = gen.Path
	if !strings.HasPrefix(w.base, "/") {
		w.base = "/" + w.base
	}
	if !strings.HasSuffix(w.base, "/") {
		w.base += "/"
	}
	var doh *config.Listener
	for i := range dns.Listeners {
		if l := dns.Listeners[i]; l.Proto == "doh" && l.Enabled {
			doh = &dns.Listeners[i]
		}
	}
	cert := w.p.Cert()
	w.tls = cert != nil
	tc := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := w.p.Cert(); c != nil {
			return c, nil
		}
		return nil, errors.New("no certificate")
	}}

	main := http.NewServeMux()
	if err := handle(main, w.base, http.StripPrefix(strings.TrimSuffix(w.base, "/"), w.app())); err != nil {
		return fmt.Errorf("panel path %q: %w", w.base, err)
	}
	if w.base != "/" {
		handle(main, "/", http.NotFoundHandler())
	}
	if doh != nil && (doh.Port == 0 || doh.Port == gen.Port) {
		if err := handle(main, dohPath(doh), http.HandlerFunc(w.doh)); err != nil {
			w.p.Log.Error("DoH path cannot be served, DoH is off", "comp", "dns", "err", err)
		}
	}
	addr := net.JoinHostPort(gen.ListenIP, strconv.Itoa(gen.Port))
	if err := w.serve(addr, main, tc); err != nil {
		return fmt.Errorf("panel port %d: %w", gen.Port, err)
	}
	if doh != nil && doh.Port != 0 && doh.Port != gen.Port {
		mux := http.NewServeMux()
		if err := handle(mux, dohPath(doh), http.HandlerFunc(w.doh)); err != nil {
			w.p.Log.Error("DoH path cannot be served, DoH is off", "comp", "dns", "err", err)
		} else if err := w.serve(net.JoinHostPort(doh.IP, strconv.Itoa(doh.Port)), mux, tc); err != nil {
			w.p.Log.Error("DoH listener", "comp", "dns", "err", err)
		}
	}
	return nil
}

// handle registers a pattern, turning the mux's panic on a bad or clashing one into an error.
func handle(m *http.ServeMux, pattern string, h http.Handler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	m.Handle(pattern, h)
	return nil
}

func dohPath(l *config.Listener) string {
	p := l.Path
	if p == "" {
		p = "/dns-query"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func (w *webServer) serve(addr string, h http.Handler, tc *tls.Config) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: securityHeaders(h), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: nil}
	w.srvs = append(w.srvs, srv)
	w.lns = append(w.lns, ln)
	if w.tls {
		// ServeTLS (not a tls.NewListener) so HTTP/2 is offered: DNS-over-HTTPS clients need it
		srv.TLSConfig = tc
		go srv.ServeTLS(ln, "", "")
		return nil
	}
	go srv.Serve(ln)
	return nil
}

func (w *webServer) stop() {
	for _, s := range w.detach() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		s.Shutdown(ctx)
		cancel()
	}
}

// detach closes the listeners at once, so the ports are free again, and returns the servers,
// which may still be answering requests.
func (w *webServer) detach() []*http.Server {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ln := range w.lns {
		ln.Close()
	}
	old := w.srvs
	w.srvs, w.lns = nil, nil
	return old
}

// restart applies new port, path or certificate settings after the current reply is sent.
// restart opens the listeners again with the current settings. The new ones are up a moment
// after the old ones close; requests already running finish on the old servers.
func (w *webServer) restart() {
	go func() {
		time.Sleep(500 * time.Millisecond)
		old := w.detach()
		if err := w.start(); err != nil {
			w.p.Log.Error("panel restart failed", "comp", "panel", "err", err)
		}
		for _, s := range old {
			go func(s *http.Server) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				s.Shutdown(ctx)
			}(s)
		}
	}()
}

// baseURL is the panel address nodes and links use.
func (w *webServer) baseURL(r *http.Request) string {
	gen := config.LoadGeneral(w.p.DB)
	scheme := "http"
	if w.tls {
		scheme = "https"
	}
	host := gen.Domain
	if host == "" {
		if r != nil {
			host, _, _ = net.SplitHostPort(r.Host)
			if host == "" {
				host = r.Host
			}
		}
		if host == "" {
			host, _ = PublicAddrs()
		}
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(gen.Port)), w.base)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hd := rw.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(rw, r)
	})
}

func clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

func (w *webServer) doh(rw http.ResponseWriter, r *http.Request) {
	w.p.DNS.ServeDoH(rw, r, clientIP(r))
}

var pages = map[string]string{"/": "index.html", "/dns": "dns.html", "/nodes": "nodes.html", "/clients": "clients.html", "/settings": "settings.html", "/logs": "logs.html", "/api-docs": "api.html"}

// app serves everything under the panel path.
func (w *webServer) app() http.Handler {
	api := w.api()
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "" {
			http.Redirect(rw, r, w.base, http.StatusFound)
			return
		}
		switch {
		case strings.HasPrefix(p, "/api/"):
			api.ServeHTTP(rw, r)
		case strings.HasPrefix(p, "/assets/"):
			w.asset(rw, r, strings.TrimPrefix(p, "/"))
		case p == "/login":
			if _, ok := w.session(r); ok {
				http.Redirect(rw, r, w.base, http.StatusFound)
				return
			}
			w.page(rw, r, "login.html")
		case p == "/node.sh":
			w.nodeScript(rw, r)
		case strings.HasPrefix(p, "/dl/dns-ui-linux-"):
			w.binary(rw, r, strings.TrimPrefix(p, "/dl/dns-ui-linux-"))
		default:
			file, ok := pages[p]
			if !ok {
				http.NotFound(rw, r)
				return
			}
			if _, ok := w.session(r); !ok {
				http.Redirect(rw, r, w.base+"login", http.StatusFound)
				return
			}
			w.page(rw, r, file)
		}
	})
}

func (w *webServer) asset(rw http.ResponseWriter, r *http.Request, name string) {
	b, err := fs.ReadFile(w.static, name)
	if err != nil {
		http.NotFound(rw, r)
		return
	}
	switch path.Ext(name) {
	case ".css":
		rw.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".js":
		rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case ".svg":
		rw.Header().Set("Content-Type", "image/svg+xml")
	case ".woff2":
		rw.Header().Set("Content-Type", "font/woff2")
	}
	rw.Header().Set("Cache-Control", "no-cache")
	rw.Write(b)
}

func (w *webServer) page(rw http.ResponseWriter, r *http.Request, name string) {
	b, err := fs.ReadFile(w.static, name)
	if err != nil {
		http.Error(rw, "the web panel was not built into this binary (run build.sh)", 500)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
	rw.Write(b)
}

// nodeScript is the installer a new node runs. The install command from joinToken checks its
// SHA-256 before running it, and it checks the binary the same way.
func (w *webServer) nodeScript(rw http.ResponseWriter, r *http.Request) {
	sh, err := w.renderNodeSh(w.baseURL(r))
	if err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	rw.Header().Set("Content-Type", "text/x-shellscript")
	io.WriteString(rw, sh)
}

// renderNodeSh is node.sh for a panel URL. It must give the same bytes every time, since the
// install command carries its SHA-256.
func (w *webServer) renderNodeSh(base string) (string, error) {
	sum, err := exeSum()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(nodeSh, base, versionString(), runtime.GOARCH, sum, releaseDownloads), nil
}

var (
	exeSumOnce sync.Once
	exeSumVal  string
	exeSumErr  error
)

// exeSum is the SHA-256 of this program's file, which /dl/ serves to nodes.
func exeSum() (string, error) {
	exeSumOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			exeSumErr = err
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			exeSumErr = err
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			exeSumErr = err
			return
		}
		exeSumVal = hex.EncodeToString(h.Sum(nil))
	})
	return exeSumVal, exeSumErr
}

const releaseDownloads = "https://github.com/" + version.ReleaseRepo + "/releases/download/"

const nodeSh = `#!/usr/bin/env bash
# DNS-UI node installer. Run the install command from the panel's Nodes page: it checks this
# file's SHA-256 and passes the join token (bash node.sh --join TOKEN [--port 2097]).
set -euo pipefail
PANEL=%q
VERSION=%q
PANEL_ARCH=%q
PANEL_SUM=%q
RELEASE_DOWNLOADS=%q
TOKEN=""; PORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --join) TOKEN="${2:-}"; shift 2 || shift;;
    --port) PORT="${2:-}"; shift 2 || shift;;
    *) shift;;
  esac
done
[ -n "$TOKEN" ] || { echo "Run the install command from the panel's Nodes page."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
[ -d /run/systemd/system ] || { echo "DNS-UI needs systemd."; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64;;
  aarch64|arm64) ARCH=arm64;;
  *) echo "Unsupported CPU: $(uname -m)"; exit 1;;
esac
if ! command -v nft >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq nftables >/dev/null;
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q nftables;
  elif command -v yum >/dev/null 2>&1; then yum install -y -q nftables; fi
fi
# the panel's own binary is checked against its SHA-256; another CPU type comes straight from
# GitHub with its certificate checked
if [ "$ARCH" = "$PANEL_ARCH" ]; then
  URL="${PANEL}dl/dns-ui-linux-${ARCH}"; SUM=$PANEL_SUM; INSECURE=-k
else
  URL="${RELEASE_DOWNLOADS}${VERSION}/dns-ui-linux-${ARCH}"; SUM=""; INSECURE=""
fi
NEW=/usr/local/bin/dns-ui.new
echo "Downloading DNS-UI $VERSION ($ARCH)..."
mkdir -p /usr/local/bin
curl -fsSL $INSECURE -o "$NEW" "$URL"
if [ -n "$SUM" ] && ! echo "$SUM  $NEW" | sha256sum -c --quiet >/dev/null 2>&1; then
  rm -f "$NEW"; echo "The download does not match the panel's binary, stopping."; exit 1
fi
chmod +x "$NEW"
mv -f "$NEW" /usr/local/bin/dns-ui
mkdir -p /etc/dns-ui && chmod 700 /etc/dns-ui
DNS_UI_JOIN="$TOKEN" /usr/local/bin/dns-ui node join ${PORT:+--port "$PORT"}
cat > /etc/systemd/system/dns-ui.service <<'UNIT'
[Unit]
Description=DNS-UI
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/dns-ui run
Restart=always
RestartSec=2
SuccessExitStatus=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now dns-ui >/dev/null 2>&1
systemctl restart dns-ui
echo "Node joined. The panel shows it online in a few seconds."
`

// binary serves this program to new nodes (another CPU type is fetched from GitHub releases).
func (w *webServer) binary(rw http.ResponseWriter, r *http.Request, arch string) {
	if arch != runtime.GOARCH {
		http.Redirect(rw, r, releaseDownloads+versionString()+"/dns-ui-linux-"+arch, http.StatusFound)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	f, err := os.Open(exe)
	if err != nil {
		http.Error(rw, err.Error(), 500)
		return
	}
	defer f.Close()
	rw.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(rw, f)
}

// ---- auth ----

type ctxKey int

const adminKey ctxKey = 1

// session returns the admin id of a valid session cookie.
func (w *webServer) session(r *http.Request) (int64, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return 0, false
	}
	id, err := w.p.DB.Session(c.Value)
	return id, err == nil
}

// authed wraps API handlers: a session cookie (with the CSRF header on changes) or a token.
func (w *webServer) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			if !config.LoadAPI(w.p.DB).Enabled {
				writeErr(rw, 403, "the API is turned off in Settings > API")
				return
			}
			if !w.p.DB.CheckToken(strings.TrimPrefix(auth, "Bearer ")) {
				writeErr(rw, 401, "invalid token")
				return
			}
			a, err := w.p.DB.FirstAdmin()
			if err != nil {
				writeErr(rw, 500, "no admin")
				return
			}
			h(rw, r.WithContext(context.WithValue(r.Context(), adminKey, a.ID)))
			return
		}
		id, ok := w.session(r)
		if !ok {
			writeErr(rw, 401, "sign in first")
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-DNS-UI") != "1" {
			writeErr(rw, 403, "missing request header")
			return
		}
		h(rw, r.WithContext(context.WithValue(r.Context(), adminKey, id)))
	}
}

func adminID(r *http.Request) int64 {
	id, _ := r.Context().Value(adminKey).(int64)
	return id
}

const (
	maxTries = 5                // sign-in attempts from one address
	trySpan  = 15 * time.Minute // in this time, and then the address waits as long
)

// tryKey groups addresses for the attempt limit: one IPv4 address, or a whole IPv6 /64 (one
// customer's network, where new addresses cost nothing).
func tryKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// try counts one attempt before the password or token is checked, so requests sent in
// parallel cannot get past the limit. ok=false: the address is blocked for now.
func (w *webServer) try(key string) (attempt int, ok bool) {
	now := time.Now()
	w.sweepTries(now)
	v, _ := w.fails.LoadOrStore(key, &failCount{first: now})
	f := v.(*failCount)
	f.mu.Lock()
	defer f.mu.Unlock()
	if now.Before(f.until) {
		return 0, false
	}
	if now.Sub(f.first) > trySpan {
		f.n, f.first = 0, now
	}
	f.n++
	if f.n > maxTries {
		f.n, f.until = 0, now.Add(trySpan)
		return 0, false
	}
	return f.n, true
}

// tryFailed reports whether this failed attempt used up the address's tries, and blocks it.
func (w *webServer) tryFailed(key string, attempt int) bool {
	if attempt < maxTries {
		return false
	}
	if v, ok := w.fails.Load(key); ok {
		f := v.(*failCount)
		f.mu.Lock()
		f.n, f.until = 0, time.Now().Add(trySpan)
		f.mu.Unlock()
	}
	return true
}

// tryOK forgets the attempts of an address after a success.
func (w *webServer) tryOK(key string) { w.fails.Delete(key) }

// sweepTries drops old entries now and then, so the map cannot grow without end.
func (w *webServer) sweepTries(now time.Time) {
	w.mu.Lock()
	due := now.Sub(w.swept) > time.Minute
	if due {
		w.swept = now
	}
	w.mu.Unlock()
	if !due {
		return
	}
	w.fails.Range(func(k, v any) bool {
		f := v.(*failCount)
		f.mu.Lock()
		old := now.After(f.until) && now.Sub(f.first) > trySpan
		f.mu.Unlock()
		if old {
			w.fails.Delete(k)
		}
		return true
	})
}

func (w *webServer) setSession(rw http.ResponseWriter, r *http.Request, adminID int64) error {
	tok, err := w.p.DB.NewSession(adminID, clientIP(r).String(), 7*24*3600)
	if err != nil {
		return err
	}
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: tok, Path: w.base, HttpOnly: true, Secure: w.tls, SameSite: http.SameSiteStrictMode, MaxAge: 7 * 24 * 3600})
	return nil
}

// ---- JSON helpers ----

func writeJSON(rw http.ResponseWriter, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(rw).Encode(v)
}

func writeErr(rw http.ResponseWriter, code int, msg string) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(code)
	json.NewEncoder(rw).Encode(map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad request: %w", err)
	}
	return nil
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

func (w *webServer) audit(r *http.Request, kind, event, details, result string) {
	ip := clientIP(r)
	from := ip.String()
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		details = strings.TrimSpace(details + " (API)")
	}
	w.p.DB.Audit(store.AuditEntry{Kind: kind, Event: event, Details: details, IP: from, CC: w.p.Country(ip), Result: result})
}
