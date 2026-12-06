package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/totp"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

const secretMask = "********"

func mask(s string) string {
	if s == "" {
		return ""
	}
	return secretMask
}

func keep(in, old string) string {
	if in == secretMask {
		return old
	}
	return strings.TrimSpace(in)
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func (w *webServer) getSettings(rw http.ResponseWriter, r *http.Request) {
	ssl := config.LoadSSL(w.p.DB)
	ssl.CFToken = mask(ssl.CFToken)
	tg := config.LoadTelegram(w.p.DB)
	tg.Token = mask(tg.Token)
	tg.BackupPassword = mask(tg.BackupPassword)
	a, _ := w.p.DB.Admin(adminID(r))
	acct := map[string]any{}
	if a != nil {
		acct["username"] = a.Username
		acct["totp"] = a.TOTPSecret != ""
	}
	writeJSON(rw, map[string]any{
		"general":   config.LoadGeneral(w.p.DB),
		"ssl":       ssl,
		"cert":      w.p.certInfo(),
		"dns":       config.LoadDNS(w.p.DB),
		"geo":       config.LoadGeo(w.p.DB),
		"telegram":  tg,
		"api":       config.LoadAPI(w.p.DB),
		"update":    config.LoadUpdate(w.p.DB),
		"account":   acct,
		"base_url":  w.baseURL(r),
		"server_ip": w.serverIP(),
		"version":   version.Version,
		"built":     version.Built,
	})
}

// serverIP is this server's public IPv4 address, as the Nodes page shows it for "This server".
func (w *webServer) serverIP() string {
	if n, err := w.p.DB.LocalNode(); err == nil && n.Addr != "" {
		return n.Addr
	}
	v4, _ := PublicAddrs()
	return v4
}

// dohListener is the DNS over HTTPS listener of a DNS config, or a zero one.
func dohListener(d config.DNS) config.Listener {
	for _, l := range d.Listeners {
		if l.Proto == "doh" {
			return l
		}
	}
	return config.Listener{}
}

func (w *webServer) putSettings(rw http.ResponseWriter, r *http.Request) {
	sec := r.PathValue("section")
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	fail := func(msg string) { writeErr(rw, 400, msg) }
	out := map[string]any{"ok": true}
	switch sec {
	case config.KeyGeneral:
		old := config.LoadGeneral(w.p.DB)
		v := old
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		v.ListenIP = strings.TrimSpace(v.ListenIP)
		if v.ListenIP != "" && net.ParseIP(v.ListenIP) == nil {
			fail("the listen IP is not an IP address")
			return
		}
		if v.Port < 1 || v.Port > 65535 {
			fail("the port must be between 1 and 65535")
			return
		}
		v.Path = strings.TrimSpace(v.Path)
		if !strings.HasSuffix(v.Path, "/") || !config.ValidPath(v.Path) {
			fail("the URI path must start and end with / and have only letters, digits and . _ ~ - /")
			return
		}
		for _, l := range config.LoadDNS(w.p.DB).Listeners {
			if l.Proto == "doh" && l.Enabled && (l.Port == 0 || l.Port == v.Port) && dohPath(&l) == v.Path {
				fail("DNS over HTTPS uses this path on this port")
				return
			}
		}
		v.Domain = strings.ToLower(strings.TrimSpace(v.Domain))
		if v.Domain != "" && !config.ValidHost(v.Domain) {
			fail("the address must be a domain like panel.example.com or an IP address")
			return
		}
		if v.Domain != old.Domain && config.IsIP(v.Domain) && config.LoadSSL(w.p.DB).Method == "cf" {
			fail("a Cloudflare token can only prove a domain: switch SSL to Let's Encrypt (HTTP) for an IP address")
			return
		}
		if v.PublicLimitGB < 0 || v.PublicSpeedMbps < 0 {
			fail("limits cannot be negative")
			return
		}
		if v.Port != old.Port || v.ListenIP != old.ListenIP {
			if ln, err := net.Listen("tcp", net.JoinHostPort(v.ListenIP, strconv.Itoa(v.Port))); err != nil {
				fail(fmt.Sprintf("port %d is not free: %v", v.Port, err))
				return
			} else {
				ln.Close()
			}
		}
		w.p.DB.PutJSON(config.KeyGeneral, v)
		w.audit(r, "change", "Settings changed", "General"+changed(old, v), "saved")
		if v.Whitelist != old.Whitelist || v.PublicLimitGB != old.PublicLimitGB || v.PublicSpeedMbps != old.PublicSpeedMbps {
			w.p.Rebuild()
		}
		if v.Port != old.Port || v.Path != old.Path || v.ListenIP != old.ListenIP {
			w.restart()
			scheme := "http"
			if w.tls {
				scheme = "https"
			}
			host := r.Host
			if h, _, err := net.SplitHostPort(r.Host); err == nil {
				host = h
			}
			out["redirect"] = fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(v.Port)), v.Path)
		}
	case config.KeySSL:
		old := config.LoadSSL(w.p.DB)
		v := old
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		v.CFToken = keep(v.CFToken, old.CFToken)
		switch v.Method {
		case "none", "http", "cf", "custom":
		default:
			fail("unknown method")
			return
		}
		if v.Method == "cf" && config.IsIP(config.LoadGeneral(w.p.DB).Domain) {
			fail("a Cloudflare token can only prove a domain: use Let's Encrypt (HTTP) for an IP address")
			return
		}
		w.p.DB.PutJSON(config.KeySSL, v)
		if v.Method == "custom" || v.Method == "none" {
			if err := w.p.loadCert(); err != nil {
				fail("the certificate did not load: " + err.Error())
				return
			}
		} else if _, err := os.Stat(v.CertPath); err == nil {
			// back to Let's Encrypt with a certificate from before: use it until the next renewal
			w.p.loadCert()
		}
		w.audit(r, "change", "Settings changed", "SSL: "+v.Method, "saved")
		if (w.p.Cert() != nil) != w.tls {
			w.restart()
			out["reload"] = true
		}
	case config.KeyDNS:
		old := config.LoadDNS(w.p.DB)
		v := old
		v.Listeners = slices.Clone(old.Listeners)
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		for i, l := range v.Listeners {
			if l.IP != "" && net.ParseIP(l.IP) == nil {
				fail(l.Proto + ": the listen IP is not an IP address")
				return
			}
			if l.Port < 0 || l.Port > 65535 || (l.Port == 0 && l.Proto != "doh") {
				fail(strings.ToUpper(l.Proto) + ": enter a port between 1 and 65535")
				return
			}
			if l.Proto == "doh" {
				if l.Path == "" {
					v.Listeners[i].Path = "/dns-query"
				}
				p := dohPath(&v.Listeners[i])
				gen := config.LoadGeneral(w.p.DB)
				if !config.ValidPath(p) || p == "/" || ((l.Port == 0 || l.Port == gen.Port) && p == gen.Path) {
					fail("DoH: use a path like /dns-query (letters, digits and . _ ~ - /), not / or the panel path")
					return
				}
			}
		}
		var ups []string
		for _, u := range v.Upstreams {
			if u = strings.TrimSpace(u); u == "" {
				continue
			}
			if _, err := resolver.ParseUpstream(u); err != nil {
				fail(err.Error())
				return
			}
			ups = append(ups, u)
		}
		if len(ups) == 0 {
			fail("enter at least one upstream server")
			return
		}
		v.Upstreams = ups
		if v.TTL < 1 || v.TTL > 86400 {
			v.TTL = 60
		}
		v.Stopped = old.Stopped
		w.p.DB.PutJSON(config.KeyDNS, v)
		w.p.Rebuild()
		if !v.Stopped && !slices.Equal(old.Listeners, v.Listeners) {
			out["listeners_restarted"] = true
			if err := w.p.DNS.Start(v); err != nil {
				out["warning"] = err.Error()
			}
		}
		if dohListener(old) != dohListener(v) {
			w.restart() // DoH lives on the web server
		}
		w.audit(r, "change", "Settings changed", "DNS server", "saved")
	case config.KeyGeo:
		v := config.LoadGeo(w.p.DB)
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		w.p.DB.PutJSON(config.KeyGeo, v)
		w.audit(r, "change", "Settings changed", fmt.Sprintf("Geo files: update every %d h", v.IntervalH), "saved")
	case config.KeyTelegram:
		old := config.LoadTelegram(w.p.DB)
		v := old
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		v.Token = keep(v.Token, old.Token)
		v.BackupPassword = keep(v.BackupPassword, old.BackupPassword)
		v.ChatID = strings.TrimSpace(v.ChatID)
		v.LastBackup = old.LastBackup
		w.p.DB.PutJSON(config.KeyTelegram, v)
		w.audit(r, "change", "Settings changed", "Telegram", "saved")
	case config.KeyAPI:
		v := config.LoadAPI(w.p.DB)
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		w.p.DB.PutJSON(config.KeyAPI, v)
		w.audit(r, "change", "Settings changed", fmt.Sprintf("API enabled: %v", v.Enabled), "saved")
	case config.KeyUpdate:
		old := config.LoadUpdate(w.p.DB)
		var v struct {
			NodesToo   bool `json:"nodes_too"`
			CheckDaily bool `json:"check_daily"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			fail(err.Error())
			return
		}
		old.NodesToo, old.CheckDaily = v.NodesToo, v.CheckDaily
		w.p.DB.PutJSON(config.KeyUpdate, old)
	default:
		writeErr(rw, 404, "no such settings section")
		return
	}
	writeJSON(rw, out)
}

// changed names the fields that differ (for the audit log).
func changed(a, b any) string {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	var ma, mb map[string]any
	json.Unmarshal(ja, &ma)
	json.Unmarshal(jb, &mb)
	var keys []string
	for k, v := range mb {
		if fmt.Sprint(ma[k]) != fmt.Sprint(v) {
			keys = append(keys, strings.ReplaceAll(k, "_", " ")+" "+fmt.Sprint(v))
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	return ": " + strings.Join(keys, ", ")
}

func (w *webServer) dnsStatus(rw http.ResponseWriter, r *http.Request) {
	running, since, ls := w.p.DNS.Running()
	cfg := config.LoadDNS(w.p.DB)
	gen := config.LoadGeneral(w.p.DB)
	type lsn struct {
		config.Listener
		Up    bool   `json:"up"`
		Error string `json:"error,omitempty"`
	}
	var out []lsn
	for _, l := range cfg.Listeners {
		x := lsn{Listener: l}
		if l.Proto == "doh" {
			if l.Port == 0 {
				x.Port = gen.Port
			}
			x.Up = running && l.Enabled
		}
		for _, s := range ls {
			if s.Proto == l.Proto {
				x.Up, x.Error = s.Up, s.Error
			}
		}
		out = append(out, x)
	}
	res := w.p.DNS.Resolver()
	hits, misses, coalesced := res.CacheStats()
	writeJSON(rw, map[string]any{"running": running, "since": since.Unix(), "stopped": cfg.Stopped, "listeners": out,
		"queries": w.p.DNS.Total(), "cache": res.CacheLen(), "cache_hits": hits, "cache_misses": misses, "coalesced": coalesced})
}

func (w *webServer) dnsAction(rw http.ResponseWriter, r *http.Request) {
	cfg := config.LoadDNS(w.p.DB)
	var err error
	switch r.PathValue("action") {
	case "stop":
		w.p.DNS.Stop()
		cfg.Stopped = true
		w.audit(r, "change", "DNS server stopped", "", "ok")
		w.p.Log.Warn("dns server stopped from the panel", "comp", "dns")
	case "start", "restart":
		err = w.p.DNS.Start(cfg)
		cfg.Stopped = false
		w.audit(r, "change", "DNS server "+r.PathValue("action")+"ed", "", "ok")
		w.p.Log.Info("dns server "+r.PathValue("action")+"ed from the panel", "comp", "dns")
	default:
		writeErr(rw, 404, "unknown action")
		return
	}
	w.p.DB.PutJSON(config.KeyDNS, cfg)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.dnsStatus(rw, r)
}

func (w *webServer) sslObtain(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	s := config.LoadSSL(w.p.DB)
	if s.Method == "custom" {
		if err := w.p.loadCert(); err != nil {
			writeErr(rw, 400, "the certificate did not load: "+err.Error())
			return
		}
	} else if err := w.p.acme.obtain(ctx); err != nil {
		w.audit(r, "system", "Certificate request failed", err.Error(), "failed")
		writeErr(rw, 400, err.Error())
		return
	}
	if !w.tls {
		w.restart()
	}
	writeJSON(rw, map[string]any{"ok": true, "cert": w.p.certInfo(), "reload": !w.tls})
}

func (w *webServer) geoInfo(rw http.ResponseWriter, r *http.Request) {
	f := w.p.Geo.Get()
	ips := 0
	if f.IP != nil {
		ips = f.IP.Codes()
	}
	writeJSON(rw, map[string]any{"version": f.Version, "bundled": geo.BundledVersion(), "from_disk": f.FromDisk,
		"sites": len(f.Site.Categories()), "site_size": f.SiteSize, "ip_codes": ips, "ip_size": f.IPSize, "settings": config.LoadGeo(w.p.DB)})
}

func (w *webServer) geoUpdate(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	g := config.LoadGeo(w.p.DB)
	g.LastCheck = time.Now().Unix()
	w.p.DB.PutJSON(config.KeyGeo, g)
	ver, changed, err := w.p.updateGeo(ctx, false)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	writeJSON(rw, map[string]any{"version": ver, "changed": changed})
}

func (w *webServer) backup(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/zstd")
	rw.Header().Set("Content-Disposition", `attachment; filename="`+BackupName(false)+`"`)
	w.audit(r, "backup", "Backup", "manual download", "ok")
	if err := w.p.WriteBackup(rw, ""); err != nil {
		w.p.Log.Error("backup failed", "comp", "panel", "err", err)
	}
}

// restore takes one file, or every .partN of a backup sent in parts (joined in order).
func (w *webServer) restore(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(rw, 400, "choose a backup file")
		return
	}
	sort.Slice(files, func(i, j int) bool { return partNo(files[i].Filename) < partNo(files[j].Filename) })
	var readers []io.Reader
	for _, fh := range files {
		f, err := fh.Open()
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		defer f.Close()
		readers = append(readers, f)
	}
	if err := w.p.Restore(io.MultiReader(readers...), r.FormValue("password")); err != nil {
		w.audit(r, "backup", "Restore failed", err.Error(), "failed")
		writeErr(rw, 400, err.Error())
		return
	}
	w.audit(r, "backup", "Restore", fmt.Sprintf("%d file(s)", len(files)), "ok")
	writeJSON(rw, map[string]bool{"ok": true})
}

func partNo(name string) int {
	i := strings.LastIndex(name, ".part")
	if i < 0 {
		return 0
	}
	n, _ := strconv.Atoi(name[i+5:])
	return n
}

func (w *webServer) telegramTest(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	t := config.LoadTelegram(w.p.DB)
	if err := w.p.tgSend(ctx, t, "DNS-UI: test message. A backup follows."); err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	if t.Backup {
		if err := w.p.sendBackup(ctx, "test"); err != nil {
			writeErr(rw, 502, err.Error())
			return
		}
	}
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) listTokens(rw http.ResponseWriter, r *http.Request) {
	ts, err := w.p.DB.Tokens()
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, ts)
}

func (w *webServer) newToken(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		writeErr(rw, 400, "enter a name")
		return
	}
	var exp int64
	if in.Days > 0 {
		exp = time.Now().AddDate(0, 0, in.Days).Unix()
	}
	t, secret, err := w.p.DB.NewToken(in.Name, exp)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.audit(r, "change", "API token created", in.Name, "saved")
	writeJSON(rw, map[string]any{"token": t, "secret": secret})
}

func (w *webServer) deleteToken(rw http.ResponseWriter, r *http.Request) {
	w.p.DB.DeleteToken(pathID(r))
	w.audit(r, "change", "API token revoked", "", "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) updateInfo(rw http.ResponseWriter, r *http.Request) {
	u := config.LoadUpdate(w.p.DB)
	_, avail := w.p.UpdateAvailable()
	writeJSON(rw, map[string]any{"current": version.Version, "built": version.Built, "settings": u, "available": avail})
}

func (w *webServer) updateCheck(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	u, err := w.p.checkUpdate(ctx)
	_, avail := w.p.UpdateAvailable()
	out := map[string]any{"current": version.Version, "settings": u, "available": avail}
	if err != nil {
		out["error"] = err.Error()
	}
	writeJSON(rw, out)
}

func (w *webServer) updateApply(rw http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var steps []string
	err := w.p.applyUpdate(ctx, func(s string) { steps = append(steps, s) })
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	writeJSON(rw, map[string]any{"ok": true, "steps": steps})
}

func (w *webServer) putAccount(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Current  string `json:"current"`
		Password string `json:"password"`
		TOTP     *bool  `json:"totp"`
		Secret   string `json:"secret"`
		Code     string `json:"code"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	key := "account|" + tryKey(clientIP(r))
	attempt, allowed := w.try(key)
	if !allowed {
		writeErr(rw, 429, "too many wrong passwords, try again in 15 minutes")
		return
	}
	if !store.CheckPassword(a.PassHash, in.Current) {
		w.tryFailed(key, attempt)
		writeErr(rw, 400, "the current password is wrong")
		return
	}
	w.tryOK(key)
	var what []string
	if u := strings.TrimSpace(in.Username); u != "" && u != a.Username {
		a.Username = u
		what = append(what, "username")
	}
	if in.Password != "" {
		if err := store.PasswordOK(in.Password); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		h, err := store.HashPassword(in.Password)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		a.PassHash = h
		what = append(what, "password")
	}
	if in.TOTP != nil {
		if *in.TOTP && a.TOTPSecret == "" {
			if in.Secret == "" || !totp.Check(in.Secret, in.Code) {
				writeErr(rw, 400, "the two-factor code is wrong")
				return
			}
			a.TOTPSecret = in.Secret
			what = append(what, "two-factor on")
		} else if !*in.TOTP && a.TOTPSecret != "" {
			a.TOTPSecret = ""
			what = append(what, "two-factor off")
		}
	}
	if err := w.p.DB.UpdateAdmin(a); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if len(what) > 0 {
		// a stolen session must not outlive a new password or two-factor setting
		keep := ""
		if c, err := r.Cookie(sessionCookie); err == nil {
			keep = c.Value
		}
		w.p.DB.DeleteOtherSessions(a.ID, keep)
	}
	w.audit(r, "change", "Account changed", strings.Join(what, ", "), "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) totpSetup(rw http.ResponseWriter, r *http.Request) {
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	s := totp.NewSecret()
	writeJSON(rw, map[string]string{"secret": s, "url": totp.URL(s, a.Username)})
}

// diskFree returns free and total bytes of the filesystem holding path.
func diskFree(path string) (free, total uint64) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, 0
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize)
}

func fileSize(path string) int64 {
	var n int64
	for _, s := range []string{"", "-wal"} {
		if st, err := os.Stat(path + s); err == nil {
			n += st.Size()
		}
	}
	return n
}
