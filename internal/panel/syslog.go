package panel

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/UDPING/UDNS/internal/store"
)

// sysHandler sends log records to stderr (journald) and to the syslog table for the Logs page.
type sysHandler struct {
	next  slog.Handler
	db    *store.DB
	ch    chan store.SysEntry
	attrs []slog.Attr
	group string
	once  *sync.Once
}

func newSysHandler(next slog.Handler, db *store.DB) *sysHandler {
	h := &sysHandler{next: next, db: db, ch: make(chan store.SysEntry, 4096), once: &sync.Once{}}
	return h
}

func (h *sysHandler) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var batch []store.SysEntry
	flush := func() {
		if len(batch) == 0 {
			return
		}
		tx, err := h.db.W.Begin()
		if err != nil {
			return
		}
		for _, e := range batch {
			tx.Exec(`INSERT INTO syslog(ts,level,comp,msg) VALUES(?,?,?,?)`, e.TS, e.Level, e.Comp, e.Msg)
		}
		tx.Commit()
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case e := <-h.ch:
			batch = append(batch, e)
			if len(batch) > 500 {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}

func (h *sysHandler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *sysHandler) Handle(ctx context.Context, r slog.Record) error {
	comp := "panel"
	var b strings.Builder
	b.WriteString(r.Message)
	add := func(a slog.Attr) bool {
		if a.Key == "comp" {
			comp = a.Value.String()
			return true
		}
		fmt.Fprintf(&b, " %s=%v", a.Key, a.Value.Any())
		return true
	}
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(add)
	lvl := strings.ToLower(r.Level.String())
	select {
	case h.ch <- store.SysEntry{TS: r.Time.UnixMilli(), Level: lvl, Comp: comp, Msg: b.String()}:
	default:
	}
	return h.next.Handle(ctx, r)
}

func (h *sysHandler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.attrs = append(append([]slog.Attr{}, h.attrs...), as...)
	c.next = h.next.WithAttrs(as)
	return &c
}

func (h *sysHandler) WithGroup(name string) slog.Handler {
	c := *h
	c.next = h.next.WithGroup(name)
	return &c
}
