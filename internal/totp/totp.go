// Package totp implements RFC 6238 one-time codes (30 s, 6 digits, SHA-1) for two-factor sign-in.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random base32 secret.
func NewSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

func code(secret string, counter uint64) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	h := m.Sum(nil)
	off := h[len(h)-1] & 0x0f
	v := binary.BigEndian.Uint32(h[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000), nil
}

// Check accepts the code of the current 30 s step and one step either side.
func Check(secret, c string) bool {
	_, ok := Step(secret, c)
	return ok
}

// Step is Check that also returns the time step the code belongs to. A caller that keeps the
// last step used can refuse the same code a second time.
func Step(secret, c string) (uint64, bool) {
	c = strings.TrimSpace(c)
	if len(c) != 6 {
		return 0, false
	}
	now := uint64(time.Now().Unix() / 30)
	for _, d := range []int64{0, -1, 1} {
		step := uint64(int64(now) + d)
		want, err := code(secret, step)
		if err == nil && hmac.Equal([]byte(want), []byte(c)) {
			return step, true
		}
	}
	return 0, false
}

// URL is the otpauth:// link authenticator apps import.
func URL(secret, account string) string {
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s", url.PathEscape("UDNS:"+account), secret, url.QueryEscape("UDNS"))
}
