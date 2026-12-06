// Package logs stores DNS queries and proxied connections in the SQLite file and reads them back.
//
// Write path: events go to an in-memory ring (live view) and a channel drained by one writer
// goroutine, which writes a transaction every 500 ms into day tables (dns_YYYYMMDD,
// conn_YYYYMMDD) with dictionary-encoded names and client IPs, and updates per-minute rollups.
// Read path: keyset pagination by id over the day tables in the time range (see query.go).
package logs

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/UDPING/UDNS/internal/store"
)

// Layers as stored.
const (
	Direct = 0
	L7     = 1
	L4     = 2
)

// LayerName returns DIRECT, L7 or L4.
func LayerName(l int) string {
	switch l {
	case L7:
		return "L7"
	case L4:
		return "L4"
	}
	return "DIRECT"
}

// Query is one DNS query.
type Query struct {
	ID      int64  `json:"id"`
	TS      int64  `json:"ts"` // unix ms
	Client  string `json:"client"`
	CC      string `json:"cc"`
	Name    string `json:"name"`
	Type    uint16 `json:"type"`
	GroupID int64  `json:"group_id"`
	NodeID  int64  `json:"node_id"`
	Layer   int    `json:"layer"`
	Rcode   int    `json:"rcode"`
	Cache   bool   `json:"cache"`
	Answer  string `json:"answer"`
	MS      int    `json:"ms"`
	Proto   string `json:"proto"` // udp, tcp, dot, doh
}

// Conn is one proxied connection (L7) or flow (L4).
type Conn struct {
	ID      int64  `json:"id"`
	TS      int64  `json:"ts"`  // start, unix ms
	End     int64  `json:"end"` // 0 while open
	Layer   int    `json:"layer"`
	Client  string `json:"client"`
	CC      string `json:"cc"`
	Dest    string `json:"dest"` // name for L7, real IP for L4
	Port    int    `json:"port"`
	Proto   string `json:"proto"` // tcp or udp
	NodeID  int64  `json:"node_id"`
	GroupID int64  `json:"group_id"`
	Pool    string `json:"pool"`
	Up      int64  `json:"up"`
	Down    int64  `json:"down"`
	Result  string `json:"result"` // open, closed, refused, failed
}

// Traffic is a node's byte counters for one minute and layer.
type Traffic struct {
	Minute int64
	NodeID int64
	Layer  int
	Up     int64
	Down   int64
	Conns  int64
}

// Logs is the log store.
type Logs struct {
	db      *store.DB
	in      chan any
	dns     *ring[Query]
	conn    *ring[Conn]
	lastMS  atomic.Int64
	seq     atomic.Int64
	mu      sync.Mutex
	tables  map[string]bool
	domains *dict
	clients *dict
	dropped atomic.Int64
	log     *slog.Logger
}

// New starts the writer. ringSize is the number of recent queries kept in memory.
func New(db *store.DB, ringSize int, log *slog.Logger) *Logs {
	l := &Logs{
		db:      db,
		in:      make(chan any, 65536),
		dns:     newRing[Query](ringSize),
		conn:    newRing[Conn](ringSize / 4),
		tables:  map[string]bool{},
		domains: newDict(db, "dict_domain", "name", 200000),
		clients: newDict(db, "dict_client", "ip", 100000),
		log:     log,
	}
	rows, err := db.R.Query(`SELECT name FROM sqlite_master WHERE type='table' AND (name LIKE 'dns_2%' OR name LIKE 'conn_2%')`)
	if err == nil {
		for rows.Next() {
			var n string
			rows.Scan(&n)
			l.tables[n] = true
		}
		rows.Close()
	}
	return l
}

// NextID returns a time-ordered unique id: unix ms * 1000 + a counter.
func (l *Logs) NextID(ms int64) int64 {
	for {
		last := l.lastMS.Load()
		if ms <= last {
			ms = last
		}
		if l.lastMS.CompareAndSwap(last, ms) {
			break
		}
	}
	n := l.seq.Add(1) % 1000
	id := ms*1000 + n
	return id
}

// AddQuery records a DNS query.
func (l *Logs) AddQuery(q Query) {
	if q.TS == 0 {
		q.TS = time.Now().UnixMilli()
	}
	q.ID = l.NextID(q.TS)
	l.dns.push(q)
	l.send(q)
}

// AddConn records a finished (or refused) connection.
func (l *Logs) AddConn(c Conn) {
	ms := time.Now().UnixMilli()
	c.ID = l.NextID(ms)
	l.conn.push(c)
	l.send(c)
}

// AddTraffic records per-minute byte counters.
func (l *Logs) AddTraffic(t Traffic) { l.send(t) }

func (l *Logs) send(v any) {
	select {
	case l.in <- v:
	default:
		l.dropped.Add(1)
	}
}

// RecentQueries returns queries newer than id from memory (oldest first), at most n.
func (l *Logs) RecentQueries(after int64, n int) []Query {
	return l.dns.after(after, n, func(q Query) int64 { return q.ID })
}

// RecentConns returns connections newer than id from memory (oldest first).
func (l *Logs) RecentConns(after int64, n int) []Conn {
	return l.conn.after(after, n, func(c Conn) int64 { return c.ID })
}

// LastQueries returns the newest n queries in memory, newest first.
func (l *Logs) LastQueries(n int) []Query { return l.dns.last(n) }

// Run drains the channel until ctx ends.
func (l *Logs) Run(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	var batch []any
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := l.write(batch); err != nil {
			l.log.Error("log write failed", "err", err, "rows", len(batch))
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case v := <-l.in:
					batch = append(batch, v)
				default:
					flush()
					return
				}
			}
		case v := <-l.in:
			batch = append(batch, v)
			if len(batch) >= 5000 {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}

// Day returns the YYYYMMDD of a unix ms time (UTC).
func Day(ms int64) string { return time.UnixMilli(ms).UTC().Format("20060102") }

func (l *Logs) ensure(tx *sql.Tx, kind, day string) (string, error) {
	name := kind + "_" + day
	l.mu.Lock()
	ok := l.tables[name]
	l.mu.Unlock()
	if ok {
		return name, nil
	}
	var ddl string
	if kind == "dns" {
		ddl = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %[1]s (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, client_id INTEGER NOT NULL,
			domain_id INTEGER NOT NULL, cc TEXT NOT NULL, qtype INTEGER NOT NULL, group_id INTEGER NOT NULL, node_id INTEGER NOT NULL,
			layer INTEGER NOT NULL, rcode INTEGER NOT NULL, cache INTEGER NOT NULL, answer TEXT NOT NULL, ms INTEGER NOT NULL, proto TEXT NOT NULL);
			CREATE INDEX IF NOT EXISTS %[1]s_c ON %[1]s(client_id, id);
			CREATE INDEX IF NOT EXISTS %[1]s_d ON %[1]s(domain_id, id);
			CREATE INDEX IF NOT EXISTS %[1]s_g ON %[1]s(group_id, id);
			CREATE INDEX IF NOT EXISTS %[1]s_e ON %[1]s(id) WHERE rcode<>0;
			CREATE INDEX IF NOT EXISTS %[1]s_s ON %[1]s(id) WHERE ms>100;`, name)
	} else {
		ddl = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %[1]s (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, end INTEGER NOT NULL, layer INTEGER NOT NULL,
			client_id INTEGER NOT NULL, cc TEXT NOT NULL, dest TEXT NOT NULL, port INTEGER NOT NULL, proto TEXT NOT NULL,
			node_id INTEGER NOT NULL, group_id INTEGER NOT NULL, pool TEXT NOT NULL, up INTEGER NOT NULL, down INTEGER NOT NULL, result TEXT NOT NULL);
			CREATE INDEX IF NOT EXISTS %[1]s_c ON %[1]s(client_id, id);`, name)
	}
	if _, err := tx.Exec(ddl); err != nil {
		return "", err
	}
	l.mu.Lock()
	l.tables[name] = true
	l.mu.Unlock()
	return name, nil
}

type rollKey struct {
	minute, node, group int64
	layer, rcode        int
	cc                  string
}

type rollVal struct{ n, ms, hits, slow int64 }

func (l *Logs) write(batch []any) (err error) {
	defer func() {
		if err != nil {
			// ids handed out inside a rolled back transaction are not valid
			l.domains.reset()
			l.clients.reset()
		}
	}()
	tx, err := l.db.W.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	roll := map[rollKey]*rollVal{}
	traffic := map[[3]int64]*Traffic{}
	stmts := map[string]*sql.Stmt{}
	stmt := func(table, q string) (*sql.Stmt, error) {
		if s, ok := stmts[table]; ok {
			return s, nil
		}
		s, err := tx.Prepare(fmt.Sprintf(q, table))
		if err != nil {
			return nil, err
		}
		stmts[table] = s
		return s, nil
	}
	for _, v := range batch {
		switch e := v.(type) {
		case Query:
			t, err := l.ensure(tx, "dns", Day(e.ID/1000))
			if err != nil {
				return err
			}
			s, err := stmt(t, `INSERT OR IGNORE INTO %s(id,ts,client_id,domain_id,cc,qtype,group_id,node_id,layer,rcode,cache,answer,ms,proto) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
			if err != nil {
				return err
			}
			cid, err := l.clients.id(tx, e.Client)
			if err != nil {
				return err
			}
			did, err := l.domains.id(tx, strings.ToLower(e.Name))
			if err != nil {
				return err
			}
			if _, err := s.Exec(e.ID, e.TS, cid, did, e.CC, e.Type, e.GroupID, e.NodeID, e.Layer, e.Rcode, b2i(e.Cache), e.Answer, e.MS, e.Proto); err != nil {
				return err
			}
			k := rollKey{minute: e.TS / 60000 * 60, node: e.NodeID, group: e.GroupID, layer: e.Layer, rcode: e.Rcode, cc: e.CC}
			r := roll[k]
			if r == nil {
				r = &rollVal{}
				roll[k] = r
			}
			r.n++
			r.ms += int64(e.MS)
			if e.Cache {
				r.hits++
			}
			if e.MS > 100 {
				r.slow++
			}
		case Conn:
			t, err := l.ensure(tx, "conn", Day(e.ID/1000))
			if err != nil {
				return err
			}
			s, err := stmt(t, `INSERT OR IGNORE INTO %s(id,ts,end,layer,client_id,cc,dest,port,proto,node_id,group_id,pool,up,down,result) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
			if err != nil {
				return err
			}
			cid, err := l.clients.id(tx, e.Client)
			if err != nil {
				return err
			}
			if _, err := s.Exec(e.ID, e.TS, e.End, e.Layer, cid, e.CC, e.Dest, e.Port, e.Proto, e.NodeID, e.GroupID, e.Pool, e.Up, e.Down, e.Result); err != nil {
				return err
			}
		case Traffic:
			k := [3]int64{e.Minute, e.NodeID, int64(e.Layer)}
			t := traffic[k]
			if t == nil {
				c := e
				c.Up, c.Down, c.Conns = 0, 0, 0
				t = &c
				traffic[k] = t
			}
			t.Up += e.Up
			t.Down += e.Down
			t.Conns += e.Conns
		}
	}
	for k, r := range roll {
		if _, err := tx.Exec(`INSERT INTO roll_dns(minute,node_id,group_id,layer,cc,rcode,n,ms,hits,slow) VALUES(?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT DO UPDATE SET n=n+excluded.n, ms=ms+excluded.ms, hits=hits+excluded.hits, slow=slow+excluded.slow`,
			k.minute, k.node, k.group, k.layer, k.cc, k.rcode, r.n, r.ms, r.hits, r.slow); err != nil {
			return err
		}
	}
	for _, t := range traffic {
		if _, err := tx.Exec(`INSERT INTO roll_traffic(minute,node_id,layer,up,down,conns) VALUES(?,?,?,?,?,?)
			ON CONFLICT DO UPDATE SET up=up+excluded.up, down=down+excluded.down, conns=conns+excluded.conns`,
			t.Minute, t.NodeID, t.Layer, t.Up, t.Down, t.Conns); err != nil {
			return err
		}
	}
	for _, s := range stmts {
		s.Close()
	}
	return tx.Commit()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Prune drops day tables older than keepDays (0 keeps everything) and trims small tables.
func (l *Logs) Prune(keepDays int) (int, error) {
	if keepDays <= 0 {
		return 0, nil
	}
	cut := time.Now().UTC().AddDate(0, 0, -keepDays).Format("20060102")
	l.mu.Lock()
	var drop []string
	for t := range l.tables {
		_, day, _ := strings.Cut(t, "_")
		if day < cut {
			drop = append(drop, t)
		}
	}
	l.mu.Unlock()
	for _, t := range drop {
		if _, err := l.db.W.Exec(`DROP TABLE IF EXISTS ` + t); err != nil {
			return 0, err
		}
		l.mu.Lock()
		delete(l.tables, t)
		l.mu.Unlock()
	}
	cutMS := time.Now().AddDate(0, 0, -keepDays).UnixMilli()
	l.db.W.Exec(`DELETE FROM roll_dns WHERE minute<?`, cutMS/1000)
	l.db.W.Exec(`DELETE FROM roll_traffic WHERE minute<?`, cutMS/1000)
	l.db.W.Exec(`DELETE FROM audit WHERE ts<?`, cutMS/1000)
	l.db.W.Exec(`DELETE FROM syslog WHERE ts<?`, cutMS)
	if len(drop) > 0 {
		// names and clients that no day table uses any more
		l.domains.reset()
		l.clients.reset()
		l.db.W.Exec(`PRAGMA incremental_vacuum`)
	}
	return len(drop), nil
}

// Tables returns the day tables of a kind, newest first.
func (l *Logs) Tables(kind string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for t := range l.tables {
		if strings.HasPrefix(t, kind+"_") {
			out = append(out, t)
		}
	}
	// newest first
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] > out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// Dropped is the number of events lost because the writer fell behind.
func (l *Logs) Dropped() int64 { return l.dropped.Load() }

// ---- ring buffer ----

type ring[T any] struct {
	mu   sync.RWMutex
	buf  []T
	next int
	full bool
}

func newRing[T any](n int) *ring[T] {
	if n < 16 {
		n = 16
	}
	return &ring[T]{buf: make([]T, n)}
}

func (r *ring[T]) push(v T) {
	r.mu.Lock()
	r.buf[r.next] = v
	r.next++
	if r.next == len(r.buf) {
		r.next = 0
		r.full = true
	}
	r.mu.Unlock()
}

// last returns up to n items, newest first.
func (r *ring[T]) last(n int) []T {
	r.mu.RLock()
	defer r.mu.RUnlock()
	size := r.next
	if r.full {
		size = len(r.buf)
	}
	if n > size {
		n = size
	}
	out := make([]T, 0, n)
	for i := 0; i < n; i++ {
		j := r.next - 1 - i
		if j < 0 {
			j += len(r.buf)
		}
		out = append(out, r.buf[j])
	}
	return out
}

// after returns items with id > after, oldest first, at most n (the newest n when more).
func (r *ring[T]) after(after int64, n int, id func(T) int64) []T {
	all := r.last(len(r.buf))
	var out []T
	for _, v := range all {
		if id(v) <= after {
			break
		}
		out = append(out, v)
		if len(out) >= n {
			break
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// ---- dictionaries ----

type dict struct {
	db    *store.DB
	table string
	col   string
	max   int
	mu    sync.Mutex
	ids   map[string]int64
}

func newDict(db *store.DB, table, col string, max int) *dict {
	return &dict{db: db, table: table, col: col, max: max, ids: map[string]int64{}}
}

func (d *dict) reset() {
	d.mu.Lock()
	d.ids = map[string]int64{}
	d.mu.Unlock()
}

func (d *dict) id(tx *sql.Tx, v string) (int64, error) {
	d.mu.Lock()
	id, ok := d.ids[v]
	d.mu.Unlock()
	if ok {
		return id, nil
	}
	err := tx.QueryRow(`SELECT id FROM `+d.table+` WHERE `+d.col+`=?`, v).Scan(&id)
	if err == sql.ErrNoRows {
		res, err := tx.Exec(`INSERT INTO `+d.table+`(`+d.col+`) VALUES(?)`, v)
		if err != nil {
			return 0, err
		}
		id, _ = res.LastInsertId()
	} else if err != nil {
		return 0, err
	}
	d.mu.Lock()
	if len(d.ids) >= d.max {
		d.ids = map[string]int64{}
	}
	d.ids[v] = id
	d.mu.Unlock()
	return id, nil
}
