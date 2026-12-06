package panel

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/scrypt"

	"github.com/UDPING/UDNS/internal/store"
)

// Backups are one .tar.zst with the database (logs included), the node CA and the SSL files.
// With a password the archive is encrypted: "UDNSENC1", salt, then AES-256-GCM chunks.

const encMagic = "UDNSENC1"

// BackupName is the file name for a backup made now.
func BackupName(encrypted bool) string {
	n := "udns-backup-" + time.Now().Format("20060102-1504") + ".tar.zst"
	if encrypted {
		n += ".enc"
	}
	return n
}

// WriteBackup streams a backup to w.
func (p *Panel) WriteBackup(w io.Writer, password string) error {
	tmp, err := os.MkdirTemp(p.Dir, ".backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, "udns.db")
	// a consistent copy while the panel keeps writing
	if _, err := p.DB.W.Exec(`VACUUM INTO ?`, snap); err != nil {
		return fmt.Errorf("database snapshot: %w", err)
	}
	var out io.Writer = w
	var enc *encWriter
	if password != "" {
		enc, err = newEncWriter(w, password)
		if err != nil {
			return err
		}
		out = enc
	}
	zw, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	add := func(path, name string) error {
		f, err := os.Open(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: int64(st.Mode().Perm()), Size: st.Size(), ModTime: st.ModTime()}); err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		return err
	}
	if err := add(snap, "udns.db"); err != nil {
		return err
	}
	for _, d := range []string{"pki", "ssl"} {
		entries, _ := os.ReadDir(filepath.Join(p.Dir, d))
		for _, e := range entries {
			if e.Type().IsRegular() {
				if err := add(filepath.Join(p.Dir, d, e.Name()), d+"/"+e.Name()); err != nil {
					return err
				}
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if enc != nil {
		return enc.Close()
	}
	return nil
}

// Restore replaces the database, CA and SSL files with a backup, then asks for a restart.
var errBadPassword = errors.New("wrong password, or the backup is damaged")

func (p *Panel) Restore(r io.Reader, password string) error {
	br := bufio.NewReader(r)
	head, _ := br.Peek(len(encMagic))
	var in io.Reader = br
	if string(head) == encMagic {
		if password == "" {
			return errors.New("this backup is encrypted: enter its password")
		}
		dr, err := newEncReader(br, password)
		if err != nil {
			return err
		}
		in = dr
	}
	zr, err := zstd.NewReader(in, zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return err
	}
	defer zr.Close()
	// a small archive can unpack to a huge one: stop before the disk is full
	limit := int64(1) << 62
	if free, _ := diskFree(p.Dir); free > 0 {
		limit = int64(free) - 256<<20
	}
	var written int64
	tmp, err := os.MkdirTemp(p.Dir, ".restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	tr := tar.NewReader(zr)
	found := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errBadPassword) {
				return err
			}
			return fmt.Errorf("not a UDNS backup or a damaged one: %w", err)
		}
		name := filepath.Clean(h.Name)
		if strings.HasPrefix(name, "..") || filepath.IsAbs(name) || !(name == "udns.db" || strings.HasPrefix(name, "pki/") || strings.HasPrefix(name, "ssl/")) {
			continue
		}
		dst := filepath.Join(tmp, name)
		os.MkdirAll(filepath.Dir(dst), 0o700)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		n, err := io.Copy(f, io.LimitReader(tr, limit-written+1))
		f.Close()
		if err != nil {
			return err
		}
		if written += n; written > limit {
			return errors.New("the backup does not fit in the free disk space")
		}
		if name == "udns.db" {
			found = true
		}
	}
	if !found {
		return errors.New("the backup has no database")
	}
	// make sure the database opens before replacing anything
	test, err := store.Open(filepath.Join(tmp, "udns.db"))
	if err != nil {
		return fmt.Errorf("the backup database does not open: %w", err)
	}
	if test.AdminCount() == 0 {
		test.Close()
		return errors.New("the backup has no admin account")
	}
	test.Close()
	os.Remove(filepath.Join(tmp, "udns.db-wal"))
	os.Remove(filepath.Join(tmp, "udns.db-shm"))
	// stage next to the live files; main swaps them in before the database is opened again
	stage := filepath.Join(p.Dir, "restore")
	os.RemoveAll(stage)
	if err := os.Rename(tmp, stage); err != nil {
		return err
	}
	p.Log.Info("backup restored, restarting", "comp", "panel")
	p.requestRestart()
	return nil
}

// ApplyStagedRestore moves a staged restore into place. main calls it before opening the panel.
func ApplyStagedRestore(dir string) error {
	stage := filepath.Join(dir, "restore")
	if _, err := os.Stat(filepath.Join(stage, "udns.db")); err != nil {
		return nil
	}
	for _, s := range []string{"udns.db-wal", "udns.db-shm"} {
		os.Remove(filepath.Join(dir, s))
	}
	if err := os.Rename(filepath.Join(stage, "udns.db"), filepath.Join(dir, "udns.db")); err != nil {
		return err
	}
	for _, d := range []string{"pki", "ssl"} {
		if _, err := os.Stat(filepath.Join(stage, d)); err == nil {
			os.RemoveAll(filepath.Join(dir, d))
			os.Rename(filepath.Join(stage, d), filepath.Join(dir, d))
		}
	}
	return os.RemoveAll(stage)
}

// ---- encryption: scrypt key, AES-256-GCM in 1 MiB chunks ----

const chunk = 1 << 20

func deriveKey(password string, salt []byte) (cipher.AEAD, error) {
	key, err := scrypt.Key([]byte(password), salt, 1<<15, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

type encWriter struct {
	w    io.Writer
	aead cipher.AEAD
	buf  []byte
	n    uint64
}

func newEncWriter(w io.Writer, password string) (*encWriter, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	aead, err := deriveKey(password, salt)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(append([]byte(encMagic), salt...)); err != nil {
		return nil, err
	}
	return &encWriter{w: w, aead: aead}, nil
}

func (e *encWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		take := chunk - len(e.buf)
		if take > len(p) {
			take = len(p)
		}
		e.buf = append(e.buf, p[:take]...)
		p = p[take:]
		if len(e.buf) == chunk {
			if err := e.seal(false); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (e *encWriter) seal(last bool) error {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], e.n)
	if last {
		nonce[0] = 1
	}
	e.n++
	ct := e.aead.Seal(nil, nonce, e.buf, nil)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
	if _, err := e.w.Write(l[:]); err != nil {
		return err
	}
	_, err := e.w.Write(ct)
	e.buf = e.buf[:0]
	return err
}

func (e *encWriter) Close() error { return e.seal(true) }

type encReader struct {
	r    io.Reader
	aead cipher.AEAD
	buf  *bytes.Reader
	n    uint64
	done bool
}

func newEncReader(r io.Reader, password string) (*encReader, error) {
	head := make([]byte, len(encMagic)+16)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	aead, err := deriveKey(password, head[len(encMagic):])
	if err != nil {
		return nil, err
	}
	return &encReader{r: r, aead: aead, buf: bytes.NewReader(nil)}, nil
}

func (d *encReader) Read(p []byte) (int, error) {
	for d.buf.Len() == 0 {
		if d.done {
			return 0, io.EOF
		}
		var l [4]byte
		if _, err := io.ReadFull(d.r, l[:]); err != nil {
			return 0, errors.New("the encrypted backup is cut short")
		}
		n := binary.BigEndian.Uint32(l[:])
		if n > chunk+64 {
			return 0, errors.New("bad encrypted backup")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(d.r, ct); err != nil {
			return 0, errors.New("the encrypted backup is cut short")
		}
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint64(nonce[4:], d.n)
		pt, err := d.aead.Open(nil, nonce, ct, nil)
		if err != nil {
			nonce[0] = 1
			if pt, err = d.aead.Open(nil, nonce, ct, nil); err != nil {
				return 0, errBadPassword
			}
			d.done = true
		}
		d.n++
		d.buf = bytes.NewReader(pt)
	}
	return d.buf.Read(p)
}
