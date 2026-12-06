package panel

import (
	"net/http"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

// route is one API call. The API is registered from the routes list and the API page in the
// panel (GET /api/v1/docs) is made from the same list, so the two always match.
type route struct {
	Method  string  `json:"method"`
	Path    string  `json:"path"` // after /api/v1
	Group   string  `json:"group"`
	Title   string  `json:"title"`
	Desc    string  `json:"desc,omitempty"`
	Auth    string  `json:"auth"`              // admin (session or token), public, node
	Params  []param `json:"params,omitempty"`  // path, query, body and form fields
	Body    string  `json:"body,omitempty"`    // example JSON body
	Returns string  `json:"returns,omitempty"` // example JSON answer
	File    string  `json:"file,omitempty"`    // the answer is a file of this type
	Upload  bool    `json:"upload,omitempty"`  // the body is multipart/form-data

	h http.HandlerFunc
}

type param struct {
	Name string `json:"name"`
	In   string `json:"in"` // path, query, body, form
	Type string `json:"type"`
	Req  bool   `json:"required,omitempty"`
	Desc string `json:"desc"`
}

func p(name, in, typ string, req bool, desc string) param {
	return param{Name: name, In: in, Type: typ, Req: req, Desc: desc}
}

var idParam = p("id", "path", "integer", true, "the id from the list")

// withPath serves a fixed path with the handler of a {name} pattern.
func withPath(name, value string, h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		r.SetPathValue(name, value)
		h(rw, r)
	}
}

const (
	okJSON    = `{"ok": true}`
	groupJSON = `{
  "id": 3, "name": "Streaming", "enabled": true, "position": 3,
  "domains": ["netflix.com", "*.nflxvideo.net", "domain:spotify.com"],
  "geosite": ["disney"], "layer": "L7", "node_id": 2,
  "pool_ip": "", "pool_auto": false, "ports": [],
  "created": 1796500000, "updated": 1796500000, "queries_24h": 12873
}`
	groupL4JSON = `{
  "name": "Games", "enabled": true, "layer": "L4", "node_id": 2,
  "domains": ["play.example.com"], "geosite": [],
  "pool_auto": true, "pool_ip": "",
  "ports": [{"proto": "udp", "from": 27000, "to": 27100}, {"proto": "tcp", "from": 443}]
}`
	nodeJSON = `{
  "id": 2, "name": "node-nl", "local": false, "enabled": true,
  "addr": "203.0.113.11", "addr6": "", "api_port": 2097,
  "l7": true, "l4": true, "pool": ["203.0.113.21", "203.0.113.22"],
  "cert_expires": 1859714868, "join_expires": 0, "joined": true,
  "info": {"version": "v0.2.0", "arch": "amd64", "addrs": ["203.0.113.11"], "last_seen": 1796556477},
  "created": 1796500000, "cc": "NL",
  "live": {"status": "ok", "last_seen": 1796556477, "latency_ms": 41.5, "version": "v0.2.0", "open": 12, "l4_maps": 3, "spark": [0, 5321], "synced": true},
  "traffic_24h": 7340032, "pool_use": {"203.0.113.21": [{"group": "Games", "ports": [{"proto": "udp", "from": 27000, "to": 27100}]}]},
  "detected": ["203.0.113.11", "203.0.113.21", "203.0.113.22"]
}`
	clientJSON = `{
  "id": 4, "name": "Office", "enabled": true,
  "ips": ["198.51.100.7", "198.51.100.64/28"],
  "all_groups": false, "groups": [3, 5],
  "limit_gb": 50, "speed_mbps": 2, "reset": "month", "expires": "2027-03-01",
  "used_bytes": 1932735283, "period_start": 1796300000, "created": 1796000000,
  "ccs": ["IR", "IR"], "blocked": false, "throttled": false
}`
	filterDesc = `the same filter the Logs page builds: {"f": [conditions], "text": "free text", "from": unix seconds, "to": unix seconds}. A condition is {"k": field, "vals": [values], "not": false}, {"k": field, "text": "contains"}, or for response time {"k": "ms", "op": ">" or "<", "n": milliseconds}. Fields of dns: cc, client, qname, group, mode (L7, L4, DIRECT), node, type, rcode, cache (hit, miss), proto, ms. Fields of conn: cc, client, dest, layer (L7, L4), node, group, result, proto.`
)

func (w *webServer) routes() []route {
	const (
		admin  = "admin"
		public = "public"
	)
	kind := p("kind", "path", "string", true, "dns (DNS queries) or conn (Layer 7 and Layer 4 connections)")
	filter := p("filter", "body", "object", false, filterDesc)
	section := func(sec, title, desc string, params []param, body string) route {
		return route{Method: "PUT", Path: "/settings/" + sec, Group: "Settings", Title: title, Auth: admin,
			Desc: desc + " Send only the fields to change; the others keep their value.", Params: params, Body: body,
			Returns: okJSON, h: withPath("section", sec, w.putSettings)}
	}
	dnsAction := func(action, title, desc string) route {
		return route{Method: "POST", Path: "/dns/" + action, Group: "DNS server", Title: title, Desc: desc, Auth: admin,
			Returns: `{"running": true, "since": 1796556000, "stopped": false, "listeners": [...], "queries": 1834420, "cache": 9120}`,
			h:       withPath("action", action, w.dnsAction)}
	}
	return []route{
		// ---- sign in ----
		{Method: "POST", Path: "/login", Group: "Sign in", Title: "Sign in", Auth: public,
			Desc:   "Signs in and sets the session cookie, for scripts that prefer a session to a token. Five wrong tries in 15 minutes block the address for 15 minutes. With two-factor sign-in on, the first call without a code answers need_code. Calls with a session cookie (not a token) must also send the header X-DNS-UI: 1 on every request that is not a GET.",
			Params: []param{p("username", "body", "string", true, ""), p("password", "body", "string", true, ""), p("code", "body", "string", false, "the 6 digit two-factor code, when it is on")},
			Body:   `{"username": "admin", "password": "secret password", "code": "123456"}`, Returns: `{"ok": true}  or  {"need_code": true}`, h: w.login},
		{Method: "POST", Path: "/logout", Group: "Sign in", Title: "Sign out", Auth: public, Desc: "Ends the session of the cookie sent.", Returns: okJSON, h: w.logout},
		{Method: "GET", Path: "/me", Group: "Sign in", Title: "Who am I", Auth: admin, Desc: "The admin the session or token acts as.",
			Returns: `{"username": "admin", "totp": true, "theme": {"mode": "dark"}}`, h: w.me},
		{Method: "PUT", Path: "/ui/theme", Group: "Sign in", Title: "Save the theme", Auth: admin, Desc: "Stores the panel's look for this admin (any JSON object; the panel's own editor writes it).",
			Body: `{"mode": "dark", "accent": "#2f6fe4", "fs": 1.1, "zoom": 1.05}`, Returns: okJSON, h: w.putTheme},

		// ---- overview ----
		{Method: "GET", Path: "/status", Group: "Overview", Title: "Status", Auth: admin, Desc: "Version, update, whitelist mode, node health and DNS server state, as the top bar shows them.",
			Returns: `{"version": "v0.2.0", "latest": "v0.2.1", "update": true, "whitelist": false, "host": "panel", "arch": "amd64",
 "nodes": {"total": 3, "ok": 2, "warn": 0, "down": 1}, "dns": {"running": true, "since": 1796556000}, "time": 1796559600}`, h: w.status},
		{Method: "GET", Path: "/overview", Group: "Overview", Title: "Overview", Auth: admin,
			Desc:    "Everything on the Overview page: servers with status and 24 h traffic, the live numbers per server (kpi: dns, px, l7, l4 with sparklines), queries of the last minute (hist), the answer mix with p50/p95 response times, DNS listeners, host load and the top SNI names.",
			Returns: `{"servers": [...], "kpi": {"dns": {"by": {...}, "spark": {...}}, ...}, "throttled": 0, "hist": [...], "mix": {"l7": 812, "l4": 40, "direct": 2210, "total": 3062, "nx": 31, "p50": 4, "p95": 61}, "dns": {...}, "host": {...}, "top_sni": [...], "local": 1}`,
			h:       w.overview},

		// ---- DNS groups ----
		{Method: "GET", Path: "/groups", Group: "DNS groups", Title: "List DNS groups", Auth: admin, Desc: "In order: the first group that matches a name wins. queries_24h counts the answers of the last 24 hours.", Returns: "[" + groupJSON + "]", h: w.listGroups},
		{Method: "GET", Path: "/groups/{id}", Group: "DNS groups", Title: "Get a DNS group", Auth: admin, Params: []param{idParam}, Returns: groupJSON, h: w.getGroup},
		{Method: "POST", Path: "/groups", Group: "DNS groups", Title: "Add a DNS group", Auth: admin,
			Desc: "Domain rules: example.com (that name only), *.example.com (its subdomains), domain:example.com (the name and all subdomains), full:, keyword:, regexp:, and geosite:category, which moves to geosite. A Layer 4 group needs ports and gets a free pool IP of the node (pool_auto), or the pool_ip you give; ports that collide with another group are refused.",
			Params: []param{
				p("name", "body", "string", true, ""), p("enabled", "body", "boolean", false, ""),
				p("layer", "body", "string", true, "L7 (SNI proxy on 80/443) or L4 (ports forwarded by nftables)"),
				p("node_id", "body", "integer", true, "the server it forwards to (GET /nodes); the panel itself is a node too"),
				p("domains", "body", "string[]", false, "domain rules; with geosite at least one entry is needed"),
				p("geosite", "body", "string[]", false, "geosite.dat categories (GET /geo/sites)"),
				p("ports", "body", "object[]", false, `Layer 4 only: {"proto": "tcp", "udp" or "both", "from": port, "to": last port or 0}`),
				p("pool_auto", "body", "boolean", false, "Layer 4: let the panel pick a free pool IP"),
				p("pool_ip", "body", "string", false, "Layer 4: the pool IP to use when pool_auto is false"),
			},
			Body: groupL4JSON, Returns: groupJSON, h: w.saveGroup},
		{Method: "PUT", Path: "/groups/{id}", Group: "DNS groups", Title: "Change a DNS group", Auth: admin,
			Desc:   "Replaces the whole group: send every field, as GET /groups/{id} gives it (a field left out is reset, enabled included).",
			Params: []param{idParam}, Body: groupL4JSON, Returns: groupJSON, h: w.saveGroup},
		{Method: "PATCH", Path: "/groups/{id}", Group: "DNS groups", Title: "Turn a DNS group on or off", Auth: admin,
			Params: []param{idParam, p("enabled", "body", "boolean", true, "")}, Body: `{"enabled": false}`, Returns: groupJSON, h: w.toggleGroup},
		{Method: "DELETE", Path: "/groups/{id}", Group: "DNS groups", Title: "Delete a DNS group", Auth: admin, Desc: "Its names go back to normal answers from the upstream servers.", Params: []param{idParam}, Returns: okJSON, h: w.deleteGroup},
		{Method: "POST", Path: "/groups/check", Group: "DNS groups", Title: "Check Layer 4 ports", Auth: admin,
			Desc: "Checks a Layer 4 group before saving it: which pool IP it would get, and which ports collide on each pool IP of the node (row is the index in ports). Send the group as for POST /groups, with its id when it exists.",
			Body: groupL4JSON, Returns: `{"ok": false, "error": "UDP 27015 is used by Steam on 203.0.113.21", "pool": "", "pools": [{"ip": "203.0.113.21", "groups": 2, "clashes": [{"row": 0, "mine": {"proto": "udp", "from": 27000, "to": 27100}, "theirs": {"proto": "udp", "from": 27015}, "group": "Steam", "pool": "203.0.113.21"}]}], "alt": {"3": "198.51.100.40"}}`,
			h: w.checkGroupAPI},
		{Method: "POST", Path: "/groups/order", Group: "DNS groups", Title: "Reorder DNS groups", Auth: admin, Desc: "Sets the order: the first group that matches a name wins.",
			Params: []param{p("ids", "body", "integer[]", true, "every group id, in the new order")}, Body: `{"ids": [5, 3, 4]}`, Returns: okJSON, h: w.orderGroups},
		{Method: "GET", Path: "/geo/sites", Group: "DNS groups", Title: "Geosite categories", Auth: admin, Desc: "Every category in the geosite.dat in use, for the geosite list of a group.",
			Returns: `{"version": "202612052203", "sites": [{"name": "netflix", "rules": 34}, {"name": "spotify", "rules": 21}, ...]}`, h: w.geoSites},

		// ---- nodes ----
		{Method: "GET", Path: "/nodes", Group: "Nodes", Title: "List nodes", Auth: admin, Desc: "Every server, the panel itself included (local: true), with its live state, 24 h traffic and how its pool IPs are used.", Returns: "[" + nodeJSON + "]", h: w.listNodes},
		{Method: "GET", Path: "/nodes/{id}", Group: "Nodes", Title: "Get a node", Auth: admin, Params: []param{idParam}, Returns: nodeJSON, h: w.getNode},
		{Method: "POST", Path: "/nodes", Group: "Nodes", Title: "Add a node", Auth: admin,
			Desc: "Adds a node and answers with its install command (install): run it on the new server as root within 30 minutes.",
			Params: []param{
				p("name", "body", "string", true, ""), p("addr", "body", "string", true, "the node's public IPv4 address"),
				p("addr6", "body", "string", false, "its public IPv6 address"), p("api_port", "body", "integer", false, "port of the node API (default 2097)"),
				p("enabled", "body", "boolean", false, ""), p("l7", "body", "boolean", false, "forward Layer 7"), p("l4", "body", "boolean", false, "forward Layer 4 (at least one of l7 and l4)"),
				p("pool", "body", "string[]", false, "Layer 4 pool IPs (IPv4) on the node"),
			},
			Body:    `{"name": "node-nl", "addr": "203.0.113.11", "enabled": true, "l7": true, "l4": true, "pool": ["203.0.113.21"]}`,
			Returns: `{"id": 2, "name": "node-nl", ..., "install": "f=$(mktemp) && curl -fsSLk -o \"$f\" 'https://panel.example.com:2053/secret/node.sh' && echo \"…  $f\" | sha256sum -c --quiet && bash \"$f\" --join …; rm -f \"$f\""}`,
			h:       w.saveNode},
		{Method: "PUT", Path: "/nodes/{id}", Group: "Nodes", Title: "Change a node", Auth: admin,
			Desc:   "Replaces the node's settings: send every field, as GET /nodes/{id} gives it. For the panel itself (local) only l7, l4, pool and addr6 change.",
			Params: []param{idParam}, Body: `{"name": "node-nl", "addr": "203.0.113.11", "api_port": 2097, "enabled": true, "l7": true, "l4": true, "pool": ["203.0.113.21", "203.0.113.22"]}`, Returns: nodeJSON, h: w.saveNode},
		{Method: "PATCH", Path: "/nodes/{id}", Group: "Nodes", Title: "Turn a node on or off", Auth: admin, Desc: "A node that is off gets no traffic; its groups stay.",
			Params: []param{idParam, p("enabled", "body", "boolean", true, "")}, Body: `{"enabled": false}`, Returns: okJSON, h: w.toggleNode},
		{Method: "DELETE", Path: "/nodes/{id}", Group: "Nodes", Title: "Delete a node", Auth: admin, Desc: "Refused while DNS groups forward to it. Its certificate stops working at once; uninstall it on the server with dns-ui, option 9.", Params: []param{idParam}, Returns: okJSON, h: w.deleteNode},
		{Method: "POST", Path: "/nodes/{id}/restart", Group: "Nodes", Title: "Restart a node", Auth: admin, Desc: "Restarts DNS-UI on the node (for the panel itself: its forwarding engine).", Params: []param{idParam}, Returns: okJSON, h: w.restartNode},
		{Method: "POST", Path: "/nodes/{id}/update", Group: "Nodes", Title: "Update a node", Auth: admin,
			Desc:   "Moves an online node to the panel's version now: it downloads the binary, checks its SHA-256 and restarts. The answer comes once the update has started; the node list shows live.updating, then the new version (or live.update_error). With nodes_too on (PUT /settings/update), nodes follow the panel on their own.",
			Params: []param{idParam}, Returns: okJSON, h: w.updateNodeNow},
		{Method: "POST", Path: "/nodes/{id}/token", Group: "Nodes", Title: "New install command", Auth: admin,
			Desc:   "A fresh install command, valid 30 minutes. Running it on a server makes that server this node; a node joined before is replaced and its old certificate stops working.",
			Params: []param{idParam}, Returns: `{"install": "f=$(mktemp) && curl … --join …", "expires": 1796558000}`, h: w.nodeToken},
		{Method: "POST", Path: "/node/join", Group: "Nodes", Title: "Join (used by node.sh)", Auth: "node",
			Desc: "Called by a new node with its install token, not by API clients. The token's secret never travels: both sides prove they hold it with an HMAC of the request and of the answer.", h: w.nodeJoin},

		// ---- clients ----
		{Method: "GET", Path: "/clients", Group: "Clients", Title: "List clients", Auth: admin, Desc: "Whitelisted clients, each with its own data limit and speed. They apply in whitelist mode (PUT /settings/general, whitelist).", Returns: "[" + clientJSON + "]", h: w.listClients},
		{Method: "GET", Path: "/clients/{id}", Group: "Clients", Title: "Get a client", Auth: admin, Params: []param{idParam}, Returns: clientJSON, h: w.getClient},
		{Method: "POST", Path: "/clients", Group: "Clients", Title: "Add a client", Auth: admin,
			Params: []param{
				p("name", "body", "string", true, ""), p("enabled", "body", "boolean", false, ""),
				p("ips", "body", "string[]", true, "IP addresses or ranges (198.51.100.0/24); one IP belongs to one client"),
				p("all_groups", "body", "boolean", false, "use every DNS group (also when groups is empty)"),
				p("groups", "body", "integer[]", false, "the DNS groups it may use"),
				p("limit_gb", "body", "number", false, "data per period, 0 for no limit"),
				p("speed_mbps", "body", "number", false, "speed after the limit, 0 to block until the period ends"),
				p("reset", "body", "string", false, "when usage starts again: never, month (default), week or day"),
				p("expires", "body", "string", false, "last day, like 2027-03-01; empty for never"),
			},
			Body:    `{"name": "Office", "enabled": true, "ips": ["198.51.100.7"], "all_groups": false, "groups": [3, 5], "limit_gb": 50, "speed_mbps": 2, "reset": "month", "expires": "2027-03-01"}`,
			Returns: clientJSON, h: w.saveClient},
		{Method: "PUT", Path: "/clients/{id}", Group: "Clients", Title: "Change a client", Auth: admin, Desc: "Replaces the client's settings: send every field, as GET /clients/{id} gives it. Usage is kept.",
			Params: []param{idParam}, Body: `{"name": "Office", "enabled": true, "ips": ["198.51.100.7", "198.51.100.8"], "all_groups": true, "limit_gb": 0, "speed_mbps": 0, "reset": "never", "expires": ""}`, Returns: clientJSON, h: w.saveClient},
		{Method: "PATCH", Path: "/clients/{id}", Group: "Clients", Title: "Turn a client on or off", Auth: admin, Params: []param{idParam, p("enabled", "body", "boolean", true, "")}, Body: `{"enabled": false}`, Returns: clientJSON, h: w.toggleClient},
		{Method: "DELETE", Path: "/clients/{id}", Group: "Clients", Title: "Delete a client", Auth: admin, Desc: "Its IPs can no longer use the resolver.", Params: []param{idParam}, Returns: okJSON, h: w.deleteClient},
		{Method: "POST", Path: "/clients/{id}/reset", Group: "Clients", Title: "Reset usage", Auth: admin, Desc: "Sets the client's used data to zero and starts a new period.", Params: []param{idParam}, Returns: clientJSON, h: w.resetClient},

		// ---- logs ----
		{Method: "GET", Path: "/logs/info", Group: "Logs", Title: "Log storage", Auth: admin, Desc: "Database size, free disk, growth per month, row counts and warnings of the last 24 hours.",
			Returns: `{"retention": true, "size": 734003200, "free": 21474836480, "per_month": 2202009600, "dns": 1834420, "conn": 52311, "audit": 412, "sys_warn": 2, "dropped": 0}`, h: w.logInfo},
		{Method: "GET", Path: "/logs/live", Group: "Logs", Title: "Live DNS queries", Auth: admin, Desc: "The newest DNS queries, oldest first. Call again with after set to the last id to get only new ones.",
			Params:  []param{p("after", "query", "integer", false, "id of the last query you have"), p("n", "query", "integer", false, "how many, up to 2000 (default 500)")},
			Returns: `[{"id": 99120, "ts": 1796559600123, "client": "198.51.100.7", "cc": "IR", "name": "www.netflix.com", "type": 1, "type_name": "A", "group_id": 3, "node_id": 2, "layer": 1, "layer_name": "L7", "rcode": 0, "rcode_name": "NOERROR", "cache": false, "answer": "203.0.113.11", "ms": 3, "proto": "udp"}]`, h: w.logLive},
		{Method: "POST", Path: "/logs/{kind}/list", Group: "Logs", Title: "Search logs", Auth: admin,
			Desc:    "One page of log rows, newest first. For the next page send before = next from the last answer, or an offset.",
			Params:  []param{kind, filter, p("limit", "body", "integer", false, "rows per page"), p("before", "body", "integer", false, "next from the previous page"), p("offset", "body", "integer", false, "rows to skip"), p("count", "body", "boolean", false, "also count every matching row (total, capped)")},
			Body:    `{"filter": {"f": [{"k": "cc", "vals": ["IR"]}, {"k": "mode", "vals": ["L7"]}], "text": "netflix", "from": 1796473200, "to": 0}, "limit": 50, "count": true}`,
			Returns: `{"rows": [...], "next": 99021, "total": 1203, "capped": false}`, h: w.logList},
		{Method: "POST", Path: "/logs/{kind}/values", Group: "Logs", Title: "Values of a field", Auth: admin, Desc: "The values of one field with how often each appears, for the given filter (as in the Logs page filter menu).",
			Params: []param{kind, p("field", "body", "string", true, "a filter field, like cc or client"), filter}, Body: `{"field": "cc", "filter": {"f": [], "text": ""}}`, Returns: `[{"v": "IR", "n": 18201}, {"v": "DE", "n": 311}]`, h: w.logValues},
		{Method: "POST", Path: "/logs/{kind}/summary", Group: "Logs", Title: "Summary", Auth: admin, Desc: "Counts behind the summary line of the Logs page, for the given filter.",
			Params: []param{kind, filter}, Body: `{"filter": {"f": [{"k": "node", "vals": ["2"]}]}}`, Returns: `{"rows": 1203, ...}`, h: w.logSummary},
		{Method: "POST", Path: "/logs/{kind}/export", Group: "Logs", Title: "Export logs", Auth: admin, Desc: "Every matching row as a CSV or JSON file.", File: "text/csv or application/json",
			Params: []param{kind, filter, p("format", "body", "string", false, "csv (default) or json")}, Body: `{"filter": {"f": [{"k": "cc", "vals": ["IR"]}]}, "format": "csv"}`, h: w.logExport},
		{Method: "GET", Path: "/logs/audit", Group: "Logs", Title: "Audit log", Auth: admin, Desc: "Sign-ins and every change, newest first. For the next page send before = next.",
			Params:  []param{p("limit", "query", "integer", false, "up to 5000 (default 50)"), p("before", "query", "integer", false, "next from the previous page"), p("kind", "query", "string", false, "login, change, backup, node or system"), p("q", "query", "string", false, "text in the event, details or IP")},
			Returns: `{"rows": [{"id": 412, "ts": 1796559600, "kind": "change", "event": "DNS group added", "details": "Games, L4", "ip": "198.51.100.7", "cc": "IR", "result": "saved"}], "next": 362, "counts": {...}}`, h: w.auditList},
		{Method: "GET", Path: "/logs/sys", Group: "Logs", Title: "System log", Auth: admin, Desc: "The program's own log, newest first. For the next page send before = next.",
			Params:  []param{p("limit", "query", "integer", false, "up to 5000 (default 50)"), p("before", "query", "integer", false, "next from the previous page"), p("level", "query", "string", false, "info, warn or error"), p("comp", "query", "string", false, "component, like dns, panel or node:node-nl"), p("q", "query", "string", false, "text in the message")},
			Returns: `{"rows": [{"id": 9120, "ts": 1796559600123, "level": "info", "comp": "node:node-nl", "msg": "config applied version=..."}], "next": 9070, "counts": {...}, "comps": ["dns", "panel", ...]}`, h: w.sysList},

		// ---- settings ----
		{Method: "GET", Path: "/settings", Group: "Settings", Title: "All settings", Auth: admin, Desc: "Every settings section, the certificate in use and the account. Secrets come back as ********; send that value back to keep a secret unchanged.",
			Returns: `{"general": {...}, "ssl": {...}, "cert": {...}, "dns": {...}, "geo": {...}, "telegram": {...}, "api": {"enabled": true}, "update": {...}, "account": {"username": "admin", "totp": true}, "base_url": "https://panel.example.com:2053/secret/", "server_ip": "203.0.113.10", "version": "v0.2.0", "built": "2026-12-06T10:37:07Z"}`, h: w.getSettings},
		section("general", "General settings", "Changing the port, the path or the listen IP restarts the web server: the answer then has the new address in redirect.",
			[]param{
				p("port", "body", "integer", false, "panel port"), p("path", "body", "string", false, "panel path, starts and ends with / (letters, digits and . _ ~ - /)"),
				p("listen_ip", "body", "string", false, "address the panel listens on, empty for all"), p("domain", "body", "string", false, "the panel's address: a domain like panel.example.com or an IP address, used for SSL and node links"),
				p("whitelist", "body", "boolean", false, "only clients may use the resolver"), p("public_limit_gb", "body", "number", false, "public mode: data per IP and month, 0 for no limit"),
				p("public_speed_mbps", "body", "number", false, "public mode: speed after that limit"), p("retention", "body", "boolean", false, "delete logs older than one month"),
			}, `{"whitelist": true, "retention": true}`),
		section("ssl", "SSL", "The panel's certificate, also used by DNS over TLS and HTTPS, for the address in general.domain. An IP address gets a short-lived Let's Encrypt certificate (about 6 days) that renews on its own; it needs http, not cf. Then call POST /ssl/obtain.",
			[]param{
				p("method", "body", "string", false, "none, http (Let's Encrypt, HTTP-01), cf (Let's Encrypt, Cloudflare DNS) or custom (your files)"),
				p("email", "body", "string", false, "Let's Encrypt account email (optional)"), p("http_port", "body", "integer", false, "port for HTTP-01 (default 80)"),
				p("cf_token", "body", "string", false, "Cloudflare API token (secret)"), p("cert_path", "body", "string", false, "custom: certificate file"), p("key_path", "body", "string", false, "custom: key file"),
				p("auto_renew", "body", "boolean", false, "renew Let's Encrypt certificates on their own"),
			}, `{"method": "cf", "email": "admin@example.com", "cf_token": "********", "auto_renew": true}`),
		section("dns", "DNS server settings", "Listeners, upstream servers, cache and the TTL of forwarded answers. The DNS server and DoH restart with them.",
			[]param{
				p("listeners", "body", "object[]", false, `every listener: {"proto": "udp", "tcp", "dot", "doh" or "doq", "ip": "0.0.0.0", "port": 53, "path": "/dns-query" (doh), "enabled": true}; doh port 0 is the panel port`),
				p("upstreams", "body", "string[]", false, "like 9.9.9.9, tls://8.8.8.8 or https://1.1.1.1/dns-query"),
				p("cache", "body", "boolean", false, ""), p("ttl", "body", "integer", false, "TTL of forwarded answers in seconds (1 to 86400)"),
			}, `{"upstreams": ["https://1.1.1.1/dns-query", "tls://8.8.8.8"], "cache": true, "ttl": 60}`),
		section("geo", "Geo file settings", "", []param{p("interval_h", "body", "integer", false, "hours between update checks, 0 for never")}, `{"interval_h": 24}`),
		section("telegram", "Telegram", "Alerts and backups through a Telegram bot. POST /telegram/test checks them.",
			[]param{
				p("enabled", "body", "boolean", false, ""), p("token", "body", "string", false, "bot token (secret)"), p("chat_id", "body", "string", false, "admin chat ID"),
				p("via", "body", "integer", false, "0 to reach Telegram directly, or a node id whose Layer 7 forwards it"),
				p("notify", "body", "object", false, `{"login": true, "failed_login": true, "node_down": true, "cert_expiry": true}`),
				p("backup", "body", "boolean", false, "send backups"), p("backup_interval_h", "body", "integer", false, "hours between backups"),
				p("backup_password", "body", "string", false, "encrypts the backups (secret)"),
			}, `{"enabled": true, "token": "123456:ABC...", "chat_id": "11223344", "backup": true, "backup_interval_h": 24, "backup_password": "********"}`),
		section("api", "API on or off", "When it is off every token is refused (sessions still work). Turning it off with a token locks that token out too.",
			[]param{p("enabled", "body", "boolean", false, "")}, `{"enabled": true}`),
		section("update", "Update settings", "", []param{p("nodes_too", "body", "boolean", false, "update the nodes after the panel"), p("check_daily", "body", "boolean", false, "look for a new release every day")}, `{"nodes_too": true, "check_daily": true}`),

		// ---- DNS server ----
		{Method: "GET", Path: "/dns", Group: "DNS server", Title: "DNS server state", Auth: admin, Desc: "Whether it runs, since when, each listener with any error, the queries answered and the cache size.",
			Returns: `{"running": true, "since": 1796556000, "stopped": false, "listeners": [{"proto": "udp", "ip": "0.0.0.0", "port": 53, "enabled": true, "up": true}], "queries": 1834420, "cache": 9120, "cache_hits": 1400120, "cache_misses": 128410, "coalesced": 1650}`, h: w.dnsStatus},
		dnsAction("start", "Start the DNS server", "Starts it after a stop."),
		dnsAction("stop", "Stop the DNS server", "Clients get no answers until it starts again; it stays stopped across restarts."),
		dnsAction("restart", "Restart the DNS server", "Opens every listener again."),

		// ---- SSL, geo files, backup, Telegram ----
		{Method: "POST", Path: "/ssl/obtain", Group: "Settings", Title: "Get the certificate", Auth: admin, Desc: "Gets a Let's Encrypt certificate (or loads the custom files) with the SSL settings. Takes up to 3 minutes. reload: the panel moved to https.",
			Returns: `{"ok": true, "cert": {"domain": "panel.example.com", "issuer": "Let's Encrypt", "expires": 1804300000, "days": 89, "valid": true, "short": false}, "reload": true}`, h: w.sslObtain},
		{Method: "GET", Path: "/geo", Group: "Settings", Title: "Geo files", Auth: admin, Desc: "The geosite.dat and geoip.dat in use: release, sizes and whether they came with the program (bundled) or from an update.",
			Returns: `{"version": "202612052203", "bundled": "202612052203", "from_disk": false, "sites": 1412, "site_size": 11706640, "ip_codes": 251, "ip_size": 16752043, "settings": {"interval_h": 24, "last_check": 1796556000}}`, h: w.geoInfo},
		{Method: "POST", Path: "/geo/update", Group: "Settings", Title: "Update the geo files", Auth: admin, Desc: "Downloads the newest release now and loads it live (nodes follow).", Returns: `{"version": "202612062205", "changed": true}`, h: w.geoUpdate},
		{Method: "GET", Path: "/backup", Group: "Backup", Title: "Download a backup", Auth: admin, Desc: "One .tar.zst file with the database (settings, groups, nodes, clients, logs), the certificate authority and the SSL files. Keep it safe: it holds the keys.", File: "application/zstd", h: w.backup},
		{Method: "POST", Path: "/restore", Group: "Backup", Title: "Restore a backup", Auth: admin, Upload: true,
			Desc:    "Replaces everything with a backup; the panel restarts with it. A backup Telegram sent in parts is given as every part, in any order.",
			Params:  []param{p("file", "form", "file", true, "the backup (repeat the field for each part)"), p("password", "form", "string", false, "for an encrypted backup")},
			Returns: okJSON, h: w.restore},
		{Method: "POST", Path: "/telegram/test", Group: "Settings", Title: "Test Telegram", Auth: admin, Desc: "Sends a test message, and a backup when backups are on.", Returns: okJSON, h: w.telegramTest},

		// ---- API tokens ----
		{Method: "GET", Path: "/tokens", Group: "API tokens", Title: "List tokens", Auth: admin, Desc: "Only the last 4 characters of each token are kept.",
			Returns: `[{"id": 1, "name": "billing", "last4": "x9Qa", "created": 1796500000, "last_used": 1796559600, "expires": 0}]`, h: w.listTokens},
		{Method: "POST", Path: "/tokens", Group: "API tokens", Title: "New token", Auth: admin, Desc: "The secret is shown in this answer only.",
			Params:  []param{p("name", "body", "string", true, ""), p("days", "body", "integer", false, "valid for this many days, 0 for no end")},
			Body:    `{"name": "billing", "days": 365}`,
			Returns: `{"token": {"id": 2, "name": "billing", "last4": "x9Qa", "created": 1796559600, "last_used": 0, "expires": 1828095600}, "secret": "dns-ui_…"}`, h: w.newToken},
		{Method: "DELETE", Path: "/tokens/{id}", Group: "API tokens", Title: "Revoke a token", Auth: admin, Params: []param{idParam}, Returns: okJSON, h: w.deleteToken},

		// ---- update ----
		{Method: "GET", Path: "/update", Group: "Update", Title: "Update state", Auth: admin, Returns: `{"current": "v0.2.0", "built": "2026-12-06T10:37:07Z", "settings": {"nodes_too": true, "check_daily": true, "last_check": 1796556000, "latest": "v0.2.1", "latest_date": "2026-12-10", "notes": ["..."]}, "available": true}`, h: w.updateInfo},
		{Method: "POST", Path: "/update/check", Group: "Update", Title: "Look for an update", Auth: admin, Desc: "Asks GitHub for the newest release now.", Returns: `{"current": "v0.2.0", "settings": {...}, "available": true}`, h: w.updateCheck},
		{Method: "POST", Path: "/update/apply", Group: "Update", Title: "Update now", Auth: admin, Desc: "Makes a backup, downloads the new release, checks its SHA-256, swaps the binary and restarts (then the nodes, when nodes_too is on).", Returns: `{"ok": true, "steps": ["backup", "download", "verify", "restart"]}`, h: w.updateApply},

		// ---- account, panel ----
		{Method: "PUT", Path: "/account", Group: "Account", Title: "Change the account", Auth: admin,
			Desc: "Username, password and two-factor sign-in. The current password is always needed. A change signs out every other session.",
			Params: []param{
				p("current", "body", "string", true, "the current password"), p("username", "body", "string", false, "new username"),
				p("password", "body", "string", false, "new password, 8 characters to 72 bytes"),
				p("totp", "body", "boolean", false, "true with secret and code turns two-factor sign-in on, false turns it off"),
				p("secret", "body", "string", false, "from POST /account/totp"), p("code", "body", "string", false, "a code the authenticator app shows for that secret"),
			},
			Body: `{"current": "old password", "password": "new long password"}`, Returns: okJSON, h: w.putAccount},
		{Method: "POST", Path: "/account/totp", Group: "Account", Title: "New two-factor secret", Auth: admin, Desc: "A secret and its otpauth:// link for an authenticator app; turn it on with PUT /account.",
			Returns: `{"secret": "JBSWY3DPEHPK3PXP", "url": "otpauth://totp/DNS-UI:admin?secret=JBSWY3DPEHPK3PXP&issuer=DNS-UI"}`, h: w.totpSetup},
		{Method: "POST", Path: "/panel/restart", Group: "Account", Title: "Restart the panel", Auth: admin, Desc: "Restarts DNS-UI on the panel server (systemd starts it again in a few seconds).", Returns: okJSON, h: w.panelRestart},
		{Method: "GET", Path: "/docs", Group: "Account", Title: "This documentation", Auth: admin, Desc: "Every API call, as JSON. The API page of the panel is made from it.", Returns: `{"version": "v0.2.0", "base": "https://panel.example.com:2053/secret/api/v1", "enabled": true, "routes": [{"method": "GET", "path": "/groups", ...}]}`, h: w.docs},
	}
}

// api registers the routes under /api/v1 (paths here are relative to the panel path).
func (w *webServer) api() http.Handler {
	m := http.NewServeMux()
	for _, rt := range w.routes() {
		h := rt.h
		if rt.Auth == "admin" {
			h = w.authed(h)
		}
		m.HandleFunc(rt.Method+" /api/v1"+rt.Path, h)
	}
	m.HandleFunc("/api/", func(rw http.ResponseWriter, r *http.Request) { writeErr(rw, 404, "no such API call") })
	return m
}

func (w *webServer) docs(rw http.ResponseWriter, r *http.Request) {
	rs := w.routes()
	writeJSON(rw, map[string]any{"version": version.Version, "base": strings.TrimSuffix(w.baseURL(r), "/") + "/api/v1",
		"enabled": config.LoadAPI(w.p.DB).Enabled, "routes": rs})
}

func (w *webServer) panelRestart(rw http.ResponseWriter, r *http.Request) {
	w.audit(r, "system", "Panel restarted", "", "ok")
	writeJSON(rw, map[string]bool{"ok": true})
	go func() { time.Sleep(300 * time.Millisecond); w.p.requestRestart() }()
}
