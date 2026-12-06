package panel

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/logs"
	"github.com/UDPING/UDNS/internal/store"
)

type logReq struct {
	Filter logs.Filter `json:"filter"`
	Before int64       `json:"before"`
	Offset int         `json:"offset"`
	Limit  int         `json:"limit"`
	Field  string      `json:"field"`
	Format string      `json:"format"`
	Count  bool        `json:"count"`
}

// queryOut is a DNS query as the Logs page shows it.
type queryOut struct {
	logs.Query
	TypeName  string `json:"type_name"`
	RcodeName string `json:"rcode_name"`
	LayerName string `json:"layer_name"`
}

func qOut(q logs.Query) queryOut {
	t := dns.TypeToString[q.Type]
	if t == "" {
		t = strconv.Itoa(int(q.Type))
	}
	return queryOut{Query: q, TypeName: t, RcodeName: dns.RcodeToString[q.Rcode], LayerName: logs.LayerName(q.Layer)}
}

func (w *webServer) logList(rw http.ResponseWriter, r *http.Request) {
	var in logReq
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	kind := r.PathValue("kind")
	out := map[string]any{}
	switch kind {
	case "dns":
		rows, next, err := w.p.Logs.ListDNS(in.Filter, in.Before, in.Offset, in.Limit)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		list := make([]queryOut, 0, len(rows))
		for _, q := range rows {
			list = append(list, qOut(q))
		}
		out["rows"], out["next"] = list, next
	case "conn":
		rows, next, err := w.p.Logs.ListConns(in.Filter, in.Before, in.Offset, in.Limit)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		if rows == nil {
			rows = []logs.Conn{}
		}
		out["rows"], out["next"] = rows, next
	default:
		writeErr(rw, 404, "unknown log")
		return
	}
	if in.Count {
		n, capped, err := w.p.Logs.Count(kind, in.Filter, 1000000)
		if err == nil {
			out["total"], out["capped"] = n, capped
		}
	}
	writeJSON(rw, out)
}

func (w *webServer) logValues(rw http.ResponseWriter, r *http.Request) {
	var in logReq
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	vals, err := w.p.Logs.Values(r.PathValue("kind"), in.Field, in.Filter, 50000)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	writeJSON(rw, vals)
}

func (w *webServer) logSummary(rw http.ResponseWriter, r *http.Request) {
	var in logReq
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	s, err := w.p.Logs.SummaryOf(r.PathValue("kind"), in.Filter, 100000)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	writeJSON(rw, s)
}

// logLive returns queries newer than after from memory, oldest first.
func (w *webServer) logLive(rw http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n <= 0 || n > 2000 {
		n = 500
	}
	var list []queryOut
	if after == 0 {
		qs := w.p.Logs.LastQueries(n)
		if len(qs) < n {
			// right after a restart the memory is empty: fill from the database
			if db, _, err := w.p.Logs.ListDNS(logs.Filter{}, 0, 0, n); err == nil && len(db) > len(qs) {
				qs = db
			}
		}
		for i := len(qs) - 1; i >= 0; i-- {
			list = append(list, qOut(qs[i]))
		}
	} else {
		for _, q := range w.p.Logs.RecentQueries(after, n) {
			list = append(list, qOut(q))
		}
	}
	if list == nil {
		list = []queryOut{}
	}
	writeJSON(rw, list)
}

// logExport streams every matching row as CSV or JSON, page by page.
func (w *webServer) logExport(rw http.ResponseWriter, r *http.Request) {
	var in logReq
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	kind := r.PathValue("kind")
	if kind != "dns" && kind != "conn" {
		writeErr(rw, 404, "unknown log")
		return
	}
	// a bad filter is an error answer, not an empty file
	if _, _, err := w.p.Logs.Count(kind, in.Filter, 1); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	names := w.names()
	stamp := time.Now().Format("20060102-1504")
	csvOut := in.Format != "json"
	ext := "json"
	if csvOut {
		ext = "csv"
		rw.Header().Set("Content-Type", "text/csv; charset=utf-8")
	} else {
		rw.Header().Set("Content-Type", "application/json")
	}
	rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="udns-%s-%s.%s"`, kind, stamp, ext))
	var cw *csv.Writer
	first := true
	if csvOut {
		cw = csv.NewWriter(rw)
		if kind == "dns" {
			cw.Write([]string{"time", "country", "client", "query", "type", "group", "layer", "node", "answer", "result", "cache", "ms", "protocol"})
		} else {
			cw.Write([]string{"started", "ended", "layer", "country", "client", "destination", "port", "protocol", "node", "group", "pool_ip", "sent_bytes", "received_bytes", "result"})
		}
	} else {
		rw.Write([]byte("[\n"))
	}
	emit := func(m map[string]any, row []string) {
		if csvOut {
			cw.Write(row)
			return
		}
		b, _ := json.Marshal(m)
		if !first {
			rw.Write([]byte(",\n"))
		}
		first = false
		rw.Write(b)
	}
	ts := func(ms int64) string {
		if ms == 0 {
			return ""
		}
		return time.UnixMilli(ms).Format("2006-01-02 15:04:05")
	}
	before := in.Before
	for i := 0; i < 10000; i++ {
		var next int64
		if kind == "dns" {
			rows, n, err := w.p.Logs.ListDNS(in.Filter, before, 0, 2000)
			if err != nil {
				break
			}
			for _, q := range rows {
				o := qOut(q)
				cache := "miss"
				if q.Cache {
					cache = "hit"
				}
				emit(map[string]any{"time": ts(q.TS), "country": q.CC, "client": q.Client, "query": q.Name, "type": o.TypeName, "group": names.group[q.GroupID],
					"layer": o.LayerName, "node": names.node[q.NodeID], "answer": q.Answer, "result": o.RcodeName, "cache": cache, "ms": q.MS, "protocol": q.Proto},
					[]string{ts(q.TS), q.CC, q.Client, q.Name, o.TypeName, names.group[q.GroupID], o.LayerName, names.node[q.NodeID], q.Answer, o.RcodeName, cache, strconv.Itoa(q.MS), q.Proto})
			}
			next = n
		} else {
			rows, n, err := w.p.Logs.ListConns(in.Filter, before, 0, 2000)
			if err != nil {
				break
			}
			for _, c := range rows {
				l := logs.LayerName(c.Layer)
				emit(map[string]any{"started": ts(c.TS), "ended": ts(c.End), "layer": l, "country": c.CC, "client": c.Client, "destination": c.Dest, "port": c.Port, "protocol": c.Proto,
					"node": names.node[c.NodeID], "group": names.group[c.GroupID], "pool_ip": c.Pool, "sent_bytes": c.Up, "received_bytes": c.Down, "result": c.Result},
					[]string{ts(c.TS), ts(c.End), l, c.CC, c.Client, c.Dest, strconv.Itoa(c.Port), c.Proto, names.node[c.NodeID], names.group[c.GroupID], c.Pool, strconv.FormatInt(c.Up, 10), strconv.FormatInt(c.Down, 10), c.Result})
			}
			next = n
		}
		if csvOut {
			cw.Flush()
		}
		if f, ok := rw.(http.Flusher); ok {
			f.Flush()
		}
		if next == 0 {
			break
		}
		before = next
	}
	if csvOut {
		cw.Flush()
	} else {
		rw.Write([]byte("\n]\n"))
	}
}

type nameMaps struct {
	group map[int64]string
	node  map[int64]string
}

func (w *webServer) names() nameMaps {
	m := nameMaps{group: map[int64]string{}, node: map[int64]string{}}
	if gs, err := w.p.DB.Groups(); err == nil {
		for _, g := range gs {
			m.group[g.ID] = g.Name
		}
	}
	if ns, err := w.p.DB.Nodes(); err == nil {
		for _, n := range ns {
			m.node[n.ID] = n.Name
		}
	}
	return m
}

func (w *webServer) logInfo(rw http.ResponseWriter, r *http.Request) {
	gen := config.LoadGeneral(w.p.DB)
	size := fileSize(w.p.DB.Path)
	free, _ := diskFree(w.p.Dir)
	// growth: bytes per day over the days kept so far
	days := len(w.p.Logs.Tables("dns"))
	if days < 1 {
		days = 1
	}
	counts := map[string]int{}
	for _, kind := range []string{"dns", "conn"} {
		n, _, _ := w.p.Logs.Count(kind, logs.Filter{}, 10000000)
		counts[kind] = n
	}
	var audit, warn int
	w.p.DB.R.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&audit)
	w.p.DB.R.QueryRow(`SELECT COUNT(*) FROM syslog WHERE level IN ('warn','error') AND ts>?`, time.Now().Add(-24*time.Hour).UnixMilli()).Scan(&warn)
	writeJSON(rw, map[string]any{"retention": gen.Retention, "size": size, "free": free, "per_month": size / int64(days) * 30,
		"dns": counts["dns"], "conn": counts["conn"], "audit": audit, "sys_warn": warn, "dropped": w.p.Logs.Dropped()})
}

func (w *webServer) auditList(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 5000 {
		limit = 50
	}
	where, args := []string{"1"}, []any{}
	if before > 0 {
		where = append(where, "id<?")
		args = append(args, before)
	}
	if k := q.Get("kind"); k != "" {
		where = append(where, "kind=?")
		args = append(args, k)
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		where = append(where, "(event LIKE ? OR details LIKE ? OR ip LIKE ?)")
		like := "%" + s + "%"
		args = append(args, like, like, like)
	}
	rows, err := w.p.DB.R.Query(`SELECT id,ts,kind,event,details,ip,cc,result FROM audit WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []store.AuditEntry{}
	for rows.Next() {
		var e store.AuditEntry
		rows.Scan(&e.ID, &e.TS, &e.Kind, &e.Event, &e.Details, &e.IP, &e.CC, &e.Result)
		out = append(out, e)
	}
	var next int64
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}
	counts := map[string]int{}
	cr, err := w.p.DB.R.Query(`SELECT kind, COUNT(*) FROM audit GROUP BY kind`)
	if err == nil {
		for cr.Next() {
			var k string
			var n int
			cr.Scan(&k, &n)
			counts[k] = n
		}
		cr.Close()
	}
	writeJSON(rw, map[string]any{"rows": out, "next": next, "counts": counts})
}

func (w *webServer) sysList(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 5000 {
		limit = 50
	}
	where, args := []string{"1"}, []any{}
	if before > 0 {
		where = append(where, "id<?")
		args = append(args, before)
	}
	if l := q.Get("level"); l != "" {
		where = append(where, "level=?")
		args = append(args, l)
	}
	if c := q.Get("comp"); c != "" {
		where = append(where, "comp=?")
		args = append(args, c)
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		where = append(where, "msg LIKE ?")
		args = append(args, "%"+s+"%")
	}
	rows, err := w.p.DB.R.Query(`SELECT id,ts,level,comp,msg FROM syslog WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []store.SysEntry{}
	for rows.Next() {
		var e store.SysEntry
		rows.Scan(&e.ID, &e.TS, &e.Level, &e.Comp, &e.Msg)
		out = append(out, e)
	}
	var next int64
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].ID
	}
	counts := map[string]int{}
	comps := []string{}
	cr, err := w.p.DB.R.Query(`SELECT level, COUNT(*) FROM syslog GROUP BY level`)
	if err == nil {
		for cr.Next() {
			var k string
			var n int
			cr.Scan(&k, &n)
			counts[k] = n
		}
		cr.Close()
	}
	if cr, err := w.p.DB.R.Query(`SELECT DISTINCT comp FROM syslog ORDER BY comp`); err == nil {
		for cr.Next() {
			var c string
			cr.Scan(&c)
			comps = append(comps, c)
		}
		cr.Close()
	}
	writeJSON(rw, map[string]any{"rows": out, "next": next, "counts": counts, "comps": comps})
}
