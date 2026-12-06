// Package store keeps everything in one SQLite file (udns.db): settings, admins, sessions,
// API tokens, nodes, DNS groups, clients and the logs (see internal/logs).
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	_ "modernc.org/sqlite"
)

// DB has one write connection (SQLite allows one writer) and a pool of readers (WAL mode).
type DB struct {
	W    *sql.DB
	R    *sql.DB
	Path string
}

var ErrNotFound = errors.New("not found")

func dsn(path string) string {
	q := url.Values{}
	for _, p := range []string{"journal_mode(WAL)", "synchronous(NORMAL)", "busy_timeout(8000)", "foreign_keys(ON)", "auto_vacuum(INCREMENTAL)"} {
		q.Add("_pragma", p)
	}
	return "file:" + path + "?" + q.Encode()
}

// Open opens (and creates or migrates) the database.
func Open(path string) (*DB, error) {
	w, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	if err := migrate(w); err != nil {
		w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(8)
	return &DB{W: w, R: r, Path: path}, nil
}

func (d *DB) Close() error {
	d.R.Close()
	return d.W.Close()
}

var migrations = []string{
	`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
	CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, pass_hash TEXT NOT NULL,
		totp_secret TEXT NOT NULL DEFAULT '', theme TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL);
	CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
		created INTEGER NOT NULL, expires INTEGER NOT NULL, ip TEXT NOT NULL DEFAULT '');
	CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, last4 TEXT NOT NULL,
		created INTEGER NOT NULL, last_used INTEGER NOT NULL DEFAULT 0, expires INTEGER NOT NULL DEFAULT 0);
	CREATE TABLE nodes (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, local INTEGER NOT NULL DEFAULT 0,
		enabled INTEGER NOT NULL DEFAULT 1, addr TEXT NOT NULL DEFAULT '', addr6 TEXT NOT NULL DEFAULT '',
		api_port INTEGER NOT NULL DEFAULT 0, l7 INTEGER NOT NULL DEFAULT 1, l4 INTEGER NOT NULL DEFAULT 0,
		pool TEXT NOT NULL DEFAULT '[]', cert_serial TEXT NOT NULL DEFAULT '', cert_expires INTEGER NOT NULL DEFAULT 0,
		join_hash TEXT NOT NULL DEFAULT '', join_expires INTEGER NOT NULL DEFAULT 0, joined INTEGER NOT NULL DEFAULT 0,
		info TEXT NOT NULL DEFAULT '{}', created INTEGER NOT NULL);
	CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
		position INTEGER NOT NULL DEFAULT 0, domains TEXT NOT NULL DEFAULT '[]', geosite TEXT NOT NULL DEFAULT '[]',
		layer TEXT NOT NULL DEFAULT 'L7', node_id INTEGER NOT NULL REFERENCES nodes(id), pool_ip TEXT NOT NULL DEFAULT '',
		pool_auto INTEGER NOT NULL DEFAULT 1, ports TEXT NOT NULL DEFAULT '[]', created INTEGER NOT NULL, updated INTEGER NOT NULL);
	CREATE TABLE clients (id INTEGER PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
		ips TEXT NOT NULL DEFAULT '[]', all_groups INTEGER NOT NULL DEFAULT 1, group_ids TEXT NOT NULL DEFAULT '[]',
		limit_gb REAL NOT NULL DEFAULT 0, speed_mbps REAL NOT NULL DEFAULT 0, reset TEXT NOT NULL DEFAULT 'month',
		expires TEXT NOT NULL DEFAULT '', used_bytes INTEGER NOT NULL DEFAULT 0, period_start INTEGER NOT NULL DEFAULT 0,
		created INTEGER NOT NULL);
	CREATE TABLE audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, event TEXT NOT NULL,
		details TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', cc TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'ok');
	CREATE INDEX audit_ts ON audit(ts);
	CREATE TABLE syslog (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, level TEXT NOT NULL, comp TEXT NOT NULL, msg TEXT NOT NULL);
	CREATE INDEX syslog_ts ON syslog(ts);
	CREATE TABLE dict_domain (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
	CREATE TABLE dict_client (id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE);
	CREATE TABLE roll_dns (minute INTEGER NOT NULL, node_id INTEGER NOT NULL, group_id INTEGER NOT NULL, layer INTEGER NOT NULL,
		cc TEXT NOT NULL, rcode INTEGER NOT NULL, n INTEGER NOT NULL, ms INTEGER NOT NULL, hits INTEGER NOT NULL, slow INTEGER NOT NULL,
		PRIMARY KEY(minute, node_id, group_id, layer, cc, rcode)) WITHOUT ROWID;
	CREATE TABLE roll_traffic (minute INTEGER NOT NULL, node_id INTEGER NOT NULL, layer INTEGER NOT NULL,
		up INTEGER NOT NULL, down INTEGER NOT NULL, conns INTEGER NOT NULL,
		PRIMARY KEY(minute, node_id, layer)) WITHOUT ROWID;`,
	`CREATE TABLE public_usage (ip TEXT NOT NULL, period TEXT NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY(ip, period)) WITHOUT ROWID;`,
}

func migrate(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	if err := db.QueryRow(`SELECT COALESCE(MAX(v),0) FROM schema_version`).Scan(&v); err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_version (v) VALUES (?)`, i+1); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// ---- settings: one JSON value per section ----

// GetJSON reads a settings section into v. A missing key leaves v unchanged (defaults).
func (d *DB) GetJSON(key string, v any) error {
	var s string
	err := d.R.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&s)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(s), v)
}

// PutJSON stores a settings section.
func (d *DB) PutJSON(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = d.W.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, string(b))
	return err
}

// ---- helpers ----

func now() int64 { return time.Now().Unix() }

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func js(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func unjs(s string, v any) {
	if s != "" {
		_ = json.Unmarshal([]byte(s), v)
	}
}

// Tx runs fn in a write transaction.
func (d *DB) Tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}
