package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/UDPING/UDNS/internal/logs"
)

// setL7 starts or stops the Layer 7 listeners (TCP 443 for TLS, TCP 80 for HTTP).
func (e *Engine) setL7(on bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if on && len(e.l7ln) > 0 {
		return nil
	}
	if !on {
		for _, ln := range e.l7ln {
			ln.Close()
		}
		e.l7ln = nil
		return nil
	}
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var err error
		c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) })
		return err
	}}
	var errs []error
	for i, port := range e.l7Ports {
		ln, err := lc.Listen(context.Background(), "tcp", ":"+strconv.Itoa(port))
		if err != nil {
			errs = append(errs, fmt.Errorf("layer 7 port %d: %w", port, err))
			continue
		}
		e.l7ln = append(e.l7ln, ln)
		tlsPort := i == 0
		go e.accept(ln, tlsPort)
	}
	return errors.Join(errs...)
}

func (e *Engine) accept(ln net.Listener, tlsPort bool) {
	wait := 5 * time.Millisecond
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// out of file descriptors or memory: wait and try again rather than stop for good
			time.Sleep(wait)
			if wait < time.Second {
				wait *= 2
			}
			continue
		}
		wait = 5 * time.Millisecond
		go e.handle(c, tlsPort)
	}
}

func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(t.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

func (e *Engine) handle(c net.Conn, tlsPort bool) {
	defer c.Close()
	start := time.Now()
	client := addrOf(c.RemoteAddr())
	port := 443
	if !tlsPort {
		port = 80
	}
	ev := logs.Conn{TS: start.UnixMilli(), Layer: logs.L7, Client: client.String(), Port: port, Proto: "tcp", NodeID: e.Config().NodeID}
	finish := func(result string) {
		ev.End = time.Now().UnixMilli()
		ev.Result = result
		if e.events != nil {
			e.events(ev)
		}
	}

	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var head []byte
	var name, path string
	var err error
	if tlsPort {
		head, name, err = readClientHello(c)
	} else {
		head, name, path, err = readHTTPHost(c)
	}
	c.SetReadDeadline(time.Time{})
	if err != nil || name == "" {
		// scanners and broken clients: not worth a log line each
		return
	}
	ev.Dest = name

	// HTTP-01 challenges for the panel's own certificate
	if !tlsPort && e.acme != nil {
		if body, ok := e.acme(name, path); ok {
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
			c.Write(body)
			return
		}
	}

	cfg := e.cfg.Load()
	gid := cfg.matcher.Match(name)
	ev.GroupID = gid
	cl, ok := cfg.client(client)
	allowed := gid != 0 && ok && cl.allows(gid)
	if cfg.trusted[client] {
		allowed = true // the panel itself, for example Telegram through this node
	}
	if !allowed {
		finish("refused")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	ips, err := e.res.Load().LookupIP(ctx, name, false)
	cancel()
	var dest netip.Addr
	for _, ip := range ips {
		if e.allowedDest(ip) {
			dest = ip
			break
		}
	}
	if !dest.IsValid() {
		finish("failed")
		return
	}
	up, err := net.DialTimeout("tcp", netip.AddrPortFrom(dest, uint16(port)).String(), 8*time.Second)
	if err != nil {
		finish("failed")
		return
	}
	defer up.Close()
	if _, err := up.Write(head); err != nil {
		finish("failed")
		return
	}
	e.counters.l7conns.Add(1)
	e.counters.open.Add(1)
	defer e.counters.open.Add(-1)

	var b *bucket
	if bps := cfg.rate(client); bps > 0 {
		v, _ := e.buckets.LoadOrStore(client, newBucket(bps))
		b = v.(*bucket)
	}
	ev.Up = int64(len(head))
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n := e.pipe(up, c, b, client, true)
		ev.Up += n
		if t, ok := up.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}()
	ev.Down = e.pipe(c, up, b, client, false)
	if t, ok := c.(*net.TCPConn); ok {
		t.CloseWrite()
	}
	// give the other direction a moment to finish after one side closed
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		c.Close()
		up.Close()
		<-done
	}
	e.addUsage(ev.Client, int64(len(head)))
	finish("closed")
}

// pipe copies src to dst, counting bytes (and slowing down when the client is throttled).
func (e *Engine) pipe(dst, src net.Conn, b *bucket, client netip.Addr, upstream bool) int64 {
	buf := make([]byte, 32*1024)
	var total int64
	ip := client.String()
	for {
		src.SetReadDeadline(time.Now().Add(10 * time.Minute))
		n, err := src.Read(buf)
		if n > 0 {
			if b != nil {
				b.wait(n)
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total + int64(n)
			}
			total += int64(n)
			if upstream {
				e.counters.l7up.Add(int64(n))
			} else {
				e.counters.l7down.Add(int64(n))
			}
			e.addUsage(ip, int64(n))
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return total
			}
			return total
		}
	}
}

// bucket is a token bucket shared by every connection of one throttled client.
type bucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	tokens float64
	last   time.Time
}

func newBucket(bps int64) *bucket {
	return &bucket{rate: float64(bps), tokens: float64(bps), last: time.Now()}
}

func (b *bucket) wait(n int) {
	b.mu.Lock()
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.rate {
		b.tokens = b.rate
	}
	b.last = now
	b.tokens -= float64(n)
	var sleep time.Duration
	if b.tokens < 0 {
		sleep = time.Duration(-b.tokens / b.rate * float64(time.Second))
	}
	b.mu.Unlock()
	if sleep > 0 {
		time.Sleep(sleep)
	}
}
