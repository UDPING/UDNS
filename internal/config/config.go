// Package config holds the settings sections stored in the database and their defaults.
package config

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/UDPING/UDNS/internal/store"
)

// General is Settings > General.
type General struct {
	ListenIP        string  `json:"listen_ip"`
	Port            int     `json:"port"`
	Path            string  `json:"path"`   // starts and ends with /
	Domain          string  `json:"domain"` // a host name or an IP address
	Whitelist       bool    `json:"whitelist"`
	PublicLimitGB   float64 `json:"public_limit_gb"`
	PublicSpeedMbps float64 `json:"public_speed_mbps"`
	Retention       bool    `json:"retention"` // delete logs older than 1 month
}

// SSL is Settings > SSL.
type SSL struct {
	Method    string `json:"method"` // none, http, cf, custom
	Email     string `json:"email"`
	HTTPPort  int    `json:"http_port"`
	CFToken   string `json:"cf_token"`
	CertPath  string `json:"cert_path"`
	KeyPath   string `json:"key_path"`
	AutoRenew bool   `json:"auto_renew"`
}

// Listener is one DNS listener.
type Listener struct {
	Proto   string `json:"proto"` // udp, tcp, dot, doh, doq
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Path    string `json:"path,omitempty"`
	Enabled bool   `json:"enabled"`
}

// DNS is Settings > DNS Server.
type DNS struct {
	Listeners []Listener `json:"listeners"`
	Upstreams []string   `json:"upstreams"`
	Cache     bool       `json:"cache"`
	Stopped   bool       `json:"stopped"` // stopped from the panel, stays stopped across restarts
	TTL       int        `json:"ttl"`     // TTL of proxied answers, seconds
}

// Geo is Settings > Geo files.
type Geo struct {
	IntervalH int   `json:"interval_h"` // 0 = never
	LastCheck int64 `json:"last_check"`
}

// Notify switches for Telegram.
type Notify struct {
	Login       bool `json:"login"`
	FailedLogin bool `json:"failed_login"`
	NodeDown    bool `json:"node_down"`
	CertExpiry  bool `json:"cert_expiry"`
}

// Telegram is Settings > Telegram.
type Telegram struct {
	Enabled         bool   `json:"enabled"`
	Token           string `json:"token"`
	ChatID          string `json:"chat_id"`
	Via             int64  `json:"via"` // 0 direct, else a node id whose L7 proxy is used
	Notify          Notify `json:"notify"`
	Backup          bool   `json:"backup"`
	BackupIntervalH int    `json:"backup_interval_h"`
	BackupPassword  string `json:"backup_password"`
	LastBackup      int64  `json:"last_backup"`
}

// API is Settings > API.
type API struct {
	Enabled bool `json:"enabled"`
}

// Update is Settings > Update.
type Update struct {
	NodesToo   bool     `json:"nodes_too"`
	CheckDaily bool     `json:"check_daily"`
	LastCheck  int64    `json:"last_check"`
	Latest     string   `json:"latest"`
	LatestDate string   `json:"latest_date"`
	Notes      []string `json:"notes"`
}

func DefaultGeneral() General {
	return General{Port: 2053, Path: "/", PublicLimitGB: 0, PublicSpeedMbps: 1, Retention: true}
}

func DefaultSSL() SSL {
	return SSL{Method: "none", HTTPPort: 80, CertPath: "/etc/udns/ssl/fullchain.pem", KeyPath: "/etc/udns/ssl/privkey.pem", AutoRenew: true}
}

func DefaultDNS() DNS {
	return DNS{
		Listeners: []Listener{
			{Proto: "udp", IP: "0.0.0.0", Port: 53, Enabled: true},
			{Proto: "tcp", IP: "0.0.0.0", Port: 53, Enabled: true},
			{Proto: "dot", IP: "0.0.0.0", Port: 853, Enabled: false},
			{Proto: "doh", IP: "0.0.0.0", Port: 0, Path: "/dns-query", Enabled: false},
			{Proto: "doq", IP: "0.0.0.0", Port: 853, Enabled: false},
		},
		Upstreams: []string{"https://1.1.1.1/dns-query", "tls://8.8.8.8", "9.9.9.9"},
		Cache:     true,
		TTL:       60,
	}
}

func DefaultGeo() Geo { return Geo{IntervalH: 24} }

func DefaultTelegram() Telegram {
	return Telegram{Notify: Notify{Login: true, FailedLogin: true, NodeDown: true, CertExpiry: true}, Backup: true, BackupIntervalH: 24}
}

func DefaultAPI() API { return API{Enabled: true} }

func DefaultUpdate() Update { return Update{NodesToo: true, CheckDaily: true} }

// Keys of the sections in the settings table.
const (
	KeyGeneral  = "general"
	KeySSL      = "ssl"
	KeyDNS      = "dns"
	KeyGeo      = "geo"
	KeyTelegram = "telegram"
	KeyAPI      = "api"
	KeyUpdate   = "update"
)

// Load reads a section with its defaults filled in.
func LoadGeneral(db *store.DB) General {
	v := DefaultGeneral()
	db.GetJSON(KeyGeneral, &v)
	if v.Path == "" {
		v.Path = "/"
	}
	return v
}

func LoadSSL(db *store.DB) SSL {
	v := DefaultSSL()
	db.GetJSON(KeySSL, &v)
	return v
}

func LoadDNS(db *store.DB) DNS {
	v := DefaultDNS()
	db.GetJSON(KeyDNS, &v)
	return v
}

func LoadGeo(db *store.DB) Geo {
	v := DefaultGeo()
	db.GetJSON(KeyGeo, &v)
	return v
}

func LoadTelegram(db *store.DB) Telegram {
	v := DefaultTelegram()
	db.GetJSON(KeyTelegram, &v)
	return v
}

func LoadAPI(db *store.DB) API {
	v := DefaultAPI()
	db.GetJSON(KeyAPI, &v)
	return v
}

func LoadUpdate(db *store.DB) Update {
	v := DefaultUpdate()
	db.GetJSON(KeyUpdate, &v)
	return v
}

var pathRe = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)

// ValidPath reports whether a web path (the panel path, the DoH path) is safe to serve: it
// starts with / and has only letters, digits and . _ ~ - /.
func ValidPath(p string) bool { return pathRe.MatchString(p) }

var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHost reports whether h can be the panel's address: a host name with at least one dot,
// like panel.example.com, or an IP address.
func ValidHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return !strings.Contains(h, "%") // no IPv6 zone
	}
	return len(h) <= 253 && hostRe.MatchString(h)
}

// IsIP reports whether the panel address h is an IP address rather than a host name.
func IsIP(h string) bool {
	_, err := netip.ParseAddr(h)
	return err == nil
}
