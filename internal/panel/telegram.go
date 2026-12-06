package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/UDPING/UDNS/internal/config"
	"github.com/UDPING/UDNS/internal/store"
)

// Telegram's limit for files sent by bots.
const tgPart = 49 << 20

// telegram returns an HTTP client for the Bot API, through a node when chosen.
func (p *Panel) telegramClient(t config.Telegram) *http.Client {
	tr := &http.Transport{TLSHandshakeTimeout: 15 * time.Second, ForceAttemptHTTP2: true}
	if t.Via != 0 {
		if n, err := p.DB.Node(t.Via); err == nil && n.Addr != "" {
			// connect to the node's Layer 7 port; it forwards api.telegram.org for the panel
			addr := net.JoinHostPort(n.Addr, "443")
			tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
			}
			tr.TLSClientConfig = &tls.Config{ServerName: "api.telegram.org"}
		}
	}
	return &http.Client{Timeout: 10 * time.Minute, Transport: tr}
}

func (p *Panel) tgCall(ctx context.Context, t config.Telegram, method string, body io.Reader, ctype string) error {
	if t.Token == "" || t.ChatID == "" {
		return errors.New("enter the bot token and the admin chat ID")
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://api.telegram.org/bot"+t.Token+"/"+method, body)
	req.Header.Set("Content-Type", ctype)
	resp, err := p.telegramClient(t).Do(req)
	if err != nil {
		// Go puts the request URL, bot token included, into the error: keep only the cause
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return errors.New("Telegram: " + strings.ReplaceAll(err.Error(), t.Token, "<token>"))
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if !out.OK {
		if out.Description == "" {
			out.Description = resp.Status
		}
		return tgAPIError("Telegram: " + out.Description)
	}
	return nil
}

// tgAPIError is an answer from Telegram itself (as opposed to not reaching it).
type tgAPIError string

func (e tgAPIError) Error() string { return string(e) }

// tgSend sends a text message to the admin chat. When the chosen node cannot be reached
// (the alert may well be about that node) it tries the other nodes, then the panel directly.
func (p *Panel) tgSend(ctx context.Context, t config.Telegram, text string) error {
	b, _ := json.Marshal(map[string]any{"chat_id": t.ChatID, "text": text, "disable_web_page_preview": true})
	routes := []int64{t.Via}
	if t.Via != 0 {
		nodes, _ := p.DB.Nodes()
		for _, n := range nodes {
			if !n.Local && n.Enabled && n.Joined && n.L7 && n.ID != t.Via {
				routes = append(routes, n.ID)
			}
		}
		routes = append(routes, 0)
	}
	var err error
	for _, via := range routes {
		tt := t
		tt.Via = via
		if err = p.tgCall(ctx, tt, "sendMessage", bytes.NewReader(b), "application/json"); err == nil {
			return nil
		}
		var api tgAPIError
		if errors.As(err, &api) {
			return err // Telegram answered: another route will not help
		}
	}
	return err
}

func (p *Panel) tgDocument(ctx context.Context, t config.Telegram, name string, r io.Reader, caption string) error {
	pr, pw := io.Pipe()
	defer pr.Close() // when tgCall returns without reading it all, the writer below stops too
	mw := multipart.NewWriter(pw)
	go func() {
		mw.WriteField("chat_id", t.ChatID)
		if caption != "" {
			mw.WriteField("caption", caption)
		}
		fw, err := mw.CreateFormFile("document", name)
		if err == nil {
			_, err = io.Copy(fw, r)
		}
		if err == nil {
			err = mw.Close()
		}
		pw.CloseWithError(err)
	}()
	return p.tgCall(ctx, t, "sendDocument", pr, mw.FormDataContentType())
}

// notify sends a notification when Telegram and that notification are on.
func (p *Panel) notify(kind, text string) {
	t := config.LoadTelegram(p.DB)
	if !t.Enabled {
		return
	}
	on := map[string]bool{"login": t.Notify.Login, "failed_login": t.Notify.FailedLogin, "node_down": t.Notify.NodeDown, "cert_expiry": t.Notify.CertExpiry}[kind]
	if !on {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := p.tgSend(ctx, t, "UDNS: "+text); err != nil {
			p.Log.Warn("telegram notification failed", "comp", "telegram", "err", err)
		}
	}()
}

// sendBackup makes a backup and sends it to the admin chat, in parts over 49 MiB.
func (p *Panel) sendBackup(ctx context.Context, reason string) error {
	t := config.LoadTelegram(p.DB)
	f, err := os.CreateTemp(p.Dir, ".tg-backup-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	if err := p.WriteBackup(io.MultiWriter(f, h), t.BackupPassword); err != nil {
		return err
	}
	size, _ := f.Seek(0, io.SeekCurrent)
	name := BackupName(t.BackupPassword != "")
	sum := hex.EncodeToString(h.Sum(nil))
	parts := int((size + tgPart - 1) / tgPart)
	if parts < 1 {
		parts = 1
	}
	for i := 0; i < parts; i++ {
		if _, err := f.Seek(int64(i)*tgPart, io.SeekStart); err != nil {
			return err
		}
		n, caption := name, ""
		if parts > 1 {
			n = fmt.Sprintf("%s.part%d", name, i+1)
		} else {
			caption = fmt.Sprintf("UDNS backup, %s, SHA-256 %s", humanBytes(size), sum[:16])
		}
		if err := p.tgDocument(ctx, t, n, io.LimitReader(f, tgPart), caption); err != nil {
			p.DB.Audit(store.AuditEntry{Kind: "backup", Event: "Backup", Details: reason + ", " + err.Error(), Result: "retry"})
			return err
		}
	}
	if parts > 1 {
		p.tgSend(ctx, t, fmt.Sprintf("UDNS backup %s sent in %d parts, %s in total.\nSHA-256 of the whole file: %s\nRestore accepts all parts together, or join them with: cat %s.part* > %s", name, parts, humanBytes(size), sum, name, name))
	}
	enc := "unencrypted"
	if t.BackupPassword != "" {
		enc = "encrypted"
	}
	p.DB.Audit(store.AuditEntry{Kind: "backup", Event: "Backup", Details: fmt.Sprintf("%s, %s .zst, %s, sent to Telegram", reason, humanBytes(size), enc), Result: "sent"})
	return nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
