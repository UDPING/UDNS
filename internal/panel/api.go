package panel

import (
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/store"
	"github.com/UDPING/UDNS/internal/totp"
	"github.com/UDPING/UDNS/internal/version"
)

// ---- sign in ----

var (
	dummyOnce sync.Once
	dummy     string
)

// dummyHash is a bcrypt hash to check a password against when the username does not exist.
func dummyHash() string {
	dummyOnce.Do(func() { dummy, _ = store.HashPassword(store.RandomAlnum(16)) })
	return dummy
}

// useCode checks a two-factor code and refuses one that was already used.
func (w *webServer) useCode(adminID int64, secret, code string) bool {
	step, ok := totp.Step(secret, code)
	if !ok {
		return false
	}
	for {
		v, loaded := w.totp.LoadOrStore(adminID, step)
		if !loaded {
			return true
		}
		last := v.(uint64)
		if step <= last {
			return false
		}
		if w.totp.CompareAndSwap(adminID, last, step) {
			return true
		}
	}
}

func (w *webServer) login(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	ip := clientIP(r)
	ips := ip.String()
	key := tryKey(ip)
	attempt, allowed := w.try(key)
	if !allowed {
		writeErr(rw, 429, "too many failed attempts, try again in 15 minutes")
		return
	}
	a, err := w.p.DB.AdminByName(strings.TrimSpace(in.Username))
	passOK := false
	if err == nil {
		passOK = store.CheckPassword(a.PassHash, in.Password)
	} else {
		store.CheckPassword(dummyHash(), in.Password) // as slow as a real user, so names do not show
	}
	ok := passOK
	if ok && a.TOTPSecret != "" {
		if in.Code == "" {
			writeJSON(rw, map[string]bool{"need_code": true})
			return
		}
		ok = w.useCode(a.ID, a.TOTPSecret, in.Code)
	}
	if !ok {
		blocked := w.tryFailed(key, attempt)
		why := "wrong username or password"
		if passOK {
			why = "wrong two-factor code"
		}
		details := why + ", attempt " + itoa(attempt)
		result := "failed"
		if blocked {
			details = why + ", IP blocked 15 min"
			result = "blocked"
		}
		w.audit(r, "login", "Sign in failed", details, result)
		w.p.notify("failed_login", "Failed sign-in from "+ips+" "+w.p.Country(ip)+" ("+why+")")
		writeErr(rw, 401, why)
		return
	}
	w.tryOK(key)
	if err := w.setSession(rw, r, a.ID); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	how := "password"
	if a.TOTPSecret != "" {
		how = "password and 2FA"
	}
	w.audit(r, "login", "Sign in", a.Username+", "+how, "ok")
	w.p.Log.Info("admin signed in", "comp", "panel", "from", ips)
	w.p.notify("login", "Sign-in by "+a.Username+" from "+ips+" "+w.p.Country(ip))
	writeJSON(rw, map[string]bool{"ok": true})
}

func itoa(n int) string { return strconv.Itoa(n) }

func (w *webServer) logout(rw http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		w.p.DB.DeleteSession(c.Value)
	}
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: "", Path: w.base, MaxAge: -1, HttpOnly: true})
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) me(rw http.ResponseWriter, r *http.Request) {
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	writeJSON(rw, map[string]any{"username": a.Username, "totp": a.TOTPSecret != "", "theme": rawJSON(a.Theme)})
}

type rawJSON string

func (r rawJSON) MarshalJSON() ([]byte, error) {
	if r == "" {
		return []byte("null"), nil
	}
	return []byte(r), nil
}

func (w *webServer) putTheme(rw http.ResponseWriter, r *http.Request) {
	var v map[string]any
	if err := readJSON(r, &v); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	a, err := w.p.DB.Admin(adminID(r))
	if err != nil {
		writeErr(rw, 401, "sign in first")
		return
	}
	b, _ := jsonMarshal(v)
	a.Theme = string(b)
	if err := w.p.DB.UpdateAdmin(a); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, map[string]bool{"ok": true})
}

// status feeds the top bar: version, update, whitelist mode and node health.
func (w *webServer) status(rw http.ResponseWriter, r *http.Request) {
	gen := config.LoadGeneral(w.p.DB)
	latest, avail := w.p.UpdateAvailable()
	nodes, _ := w.p.DB.Nodes()
	var total, ok, warn, down int
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		total++
		switch w.p.nodes.live(n).Status {
		case "ok":
			ok++
		case "warn":
			warn++
		default:
			down++
		}
	}
	running, since, _ := w.p.DNS.Running()
	host, _ := os.Hostname()
	writeJSON(rw, map[string]any{
		"version": version.Version, "latest": latest, "update": avail,
		"whitelist": gen.Whitelist, "host": host, "arch": runtime.GOARCH,
		"nodes": map[string]int{"total": total, "ok": ok, "warn": warn, "down": down},
		"dns":   map[string]any{"running": running, "since": since.Unix()},
		"time":  time.Now().Unix(),
	})
}
