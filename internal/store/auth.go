package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// Admin is a panel login.
type Admin struct {
	ID         int64  `json:"id"`
	Username   string `json:"username"`
	PassHash   string `json:"-"`
	TOTPSecret string `json:"-"`
	Theme      string `json:"-"`
	Created    int64  `json:"created"`
}

// Token is an API token (the secret itself is shown once and stored hashed).
type Token struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Last4    string `json:"last4"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"last_used"`
	Expires  int64  `json:"expires"`
}

// Hash is the SHA-256 hex of a secret (sessions and tokens are long random values).
func Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// RandomString returns n random bytes as URL-safe base64 without padding.
func RandomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// RandomAlnum returns a random string of letters and digits.
func RandomAlnum(n int) string {
	const set = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = set[int(b[i])%len(set)]
	}
	return string(b)
}

func (d *DB) AdminCount() int {
	var n int
	d.R.QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&n)
	return n
}

func scanAdmin(row *sql.Row) (*Admin, error) {
	var a Admin
	err := row.Scan(&a.ID, &a.Username, &a.PassHash, &a.TOTPSecret, &a.Theme, &a.Created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

func (d *DB) AdminByName(name string) (*Admin, error) {
	return scanAdmin(d.R.QueryRow(`SELECT id,username,pass_hash,totp_secret,theme,created FROM admins WHERE username=?`, name))
}

func (d *DB) Admin(id int64) (*Admin, error) {
	return scanAdmin(d.R.QueryRow(`SELECT id,username,pass_hash,totp_secret,theme,created FROM admins WHERE id=?`, id))
}

// FirstAdmin returns the oldest admin (the single-admin panel uses it from the CLI).
func (d *DB) FirstAdmin() (*Admin, error) {
	return scanAdmin(d.R.QueryRow(`SELECT id,username,pass_hash,totp_secret,theme,created FROM admins ORDER BY id LIMIT 1`))
}

// SetAdmin creates the first admin or changes its username and password.
func (d *DB) SetAdmin(username, password string) error {
	if err := PasswordOK(password); err != nil {
		return err
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	a, err := d.FirstAdmin()
	if errors.Is(err, ErrNotFound) {
		_, err = d.W.Exec(`INSERT INTO admins(username,pass_hash,created) VALUES(?,?,?)`, username, string(h), now())
		return err
	}
	if err != nil {
		return err
	}
	_, err = d.W.Exec(`UPDATE admins SET username=?, pass_hash=? WHERE id=?`, username, string(h), a.ID)
	if err == nil {
		d.W.Exec(`DELETE FROM sessions WHERE admin_id=?`, a.ID)
	}
	return err
}

func (d *DB) UpdateAdmin(a *Admin) error {
	_, err := d.W.Exec(`UPDATE admins SET username=?, pass_hash=?, totp_secret=?, theme=? WHERE id=?`, a.Username, a.PassHash, a.TOTPSecret, a.Theme, a.ID)
	return uniq(err, "this username is taken")
}

// CheckPassword compares a password with the stored hash.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// PasswordOK checks a new password's length: 8 characters or more, and at most 72 bytes,
// all that bcrypt uses.
func PasswordOK(p string) error {
	if utf8.RuneCountInString(p) < 8 {
		return errors.New("use at least 8 characters for the password")
	}
	if len(p) > 72 {
		return errors.New("the password is too long (72 bytes at most)")
	}
	return nil
}

// HashPassword returns a bcrypt hash.
func HashPassword(p string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)
	return string(h), err
}

// ---- sessions ----

// NewSession stores a session and returns its secret.
func (d *DB) NewSession(adminID int64, ip string, ttl int64) (string, error) {
	tok := RandomString(32)
	t := now()
	_, err := d.W.Exec(`INSERT INTO sessions(token_hash,admin_id,created,expires,ip) VALUES(?,?,?,?,?)`, Hash(tok), adminID, t, t+ttl, ip)
	d.W.Exec(`DELETE FROM sessions WHERE expires<?`, t)
	return tok, err
}

// Session returns the admin of a live session.
func (d *DB) Session(tok string) (int64, error) {
	var id, exp int64
	err := d.R.QueryRow(`SELECT admin_id, expires FROM sessions WHERE token_hash=?`, Hash(tok)).Scan(&id, &exp)
	if err != nil || exp < now() {
		return 0, ErrNotFound
	}
	return id, nil
}

// DeleteOtherSessions signs an admin out everywhere but the session keep ("" for all).
func (d *DB) DeleteOtherSessions(adminID int64, keep string) {
	d.W.Exec(`DELETE FROM sessions WHERE admin_id=? AND token_hash<>?`, adminID, Hash(keep))
}

func (d *DB) DeleteSession(tok string) {
	d.W.Exec(`DELETE FROM sessions WHERE token_hash=?`, Hash(tok))
}

// ---- API tokens ----

const TokenPrefix = "udns_"

func (d *DB) Tokens() ([]*Token, error) {
	rows, err := d.R.Query(`SELECT id,name,last4,created,last_used,expires FROM api_tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Token{}
	for rows.Next() {
		var t Token
		if err := rows.Scan(&t.ID, &t.Name, &t.Last4, &t.Created, &t.LastUsed, &t.Expires); err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// NewToken creates a token and returns it with its secret (shown once).
func (d *DB) NewToken(name string, expires int64) (*Token, string, error) {
	secret := TokenPrefix + RandomAlnum(32)
	t := &Token{Name: name, Last4: secret[len(secret)-4:], Created: now(), Expires: expires}
	res, err := d.W.Exec(`INSERT INTO api_tokens(name,token_hash,last4,created,expires) VALUES(?,?,?,?,?)`, t.Name, Hash(secret), t.Last4, t.Created, t.Expires)
	if err != nil {
		return nil, "", err
	}
	t.ID, _ = res.LastInsertId()
	return t, secret, nil
}

// CheckToken validates a bearer token and records its use.
func (d *DB) CheckToken(secret string) bool {
	if !strings.HasPrefix(secret, TokenPrefix) {
		return false
	}
	var id, exp int64
	if err := d.R.QueryRow(`SELECT id, expires FROM api_tokens WHERE token_hash=?`, Hash(secret)).Scan(&id, &exp); err != nil {
		return false
	}
	if exp != 0 && exp < now() {
		return false
	}
	d.W.Exec(`UPDATE api_tokens SET last_used=? WHERE id=?`, now(), id)
	return true
}

func (d *DB) DeleteToken(id int64) error {
	_, err := d.W.Exec(`DELETE FROM api_tokens WHERE id=?`, id)
	return err
}

// ---- audit and system log ----

// AuditEntry is one panel event.
type AuditEntry struct {
	ID      int64  `json:"id"`
	TS      int64  `json:"ts"`
	Kind    string `json:"kind"` // login, change, backup, node, system
	Event   string `json:"event"`
	Details string `json:"details"`
	IP      string `json:"ip"`
	CC      string `json:"cc"`
	Result  string `json:"result"`
}

func (d *DB) Audit(e AuditEntry) {
	if e.TS == 0 {
		e.TS = now()
	}
	if e.Result == "" {
		e.Result = "ok"
	}
	d.W.Exec(`INSERT INTO audit(ts,kind,event,details,ip,cc,result) VALUES(?,?,?,?,?,?,?)`, e.TS, e.Kind, e.Event, e.Details, e.IP, e.CC, e.Result)
}

// SysEntry is one system log line.
type SysEntry struct {
	ID    int64  `json:"id"`
	TS    int64  `json:"ts"` // unix ms
	Level string `json:"level"`
	Comp  string `json:"comp"`
	Msg   string `json:"msg"`
}
