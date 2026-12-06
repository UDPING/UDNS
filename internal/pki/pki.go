// Package pki issues the certificates the panel and its nodes use to talk to each other (mTLS).
// The panel keeps a private CA; each node gets a certificate for its own key through a signed
// request, so node keys never leave the node.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const PanelName = "udns-panel"

// CA is the panel's certificate authority, which also issues the panel's client certificate.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
	PEM  []byte

	mu     sync.Mutex
	client *tls.Certificate
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

// LoadOrCreateCA reads dir/ca.crt and ca.key, creating them on first use.
func LoadOrCreateCA(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	crtPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if _, err := os.Stat(crtPath); errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		tpl := &x509.Certificate{
			SerialNumber:          serial(),
			Subject:               pkix.Name{CommonName: "UDNS node CA"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().AddDate(20, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		kd, _ := x509.MarshalECPrivateKey(key)
		if err := writePEM(keyPath, "EC PRIVATE KEY", kd, 0o600); err != nil {
			return nil, err
		}
		if err := writePEM(crtPath, "CERTIFICATE", der, 0o644); err != nil {
			return nil, err
		}
	}
	crtPEM, err := os.ReadFile(crtPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(crtPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("pki: bad CA files")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key, PEM: crtPEM}, nil
}

// ClientCertificate is the certificate the panel shows its nodes. It is valid for a year and
// replaced a month before it ends, so a panel that runs for years never shows an expired one.
func (c *CA) ClientCertificate() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client != nil && time.Until(c.client.Leaf.NotAfter) > 30*24*time.Hour {
		return c.client, nil
	}
	ck, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: PanelName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.Cert, &ck.PublicKey, c.Key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c.client = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ck, Leaf: leaf}
	return c.client, nil
}

// VerifyNodeCert checks that leaf is a server certificate this CA issued for node id. With
// allowExpired one past its end date passes too: the panel still lets such a node in, to renew
// it (its serial must then be the one the panel issued last).
func VerifyNodeCert(pool *x509.CertPool, leaf *x509.Certificate, id int64, allowExpired bool) error {
	opts := x509.VerifyOptions{Roots: pool, DNSName: NodeName(id), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	_, err := leaf.Verify(opts)
	if err == nil || !allowExpired || !time.Now().After(leaf.NotAfter) {
		return err
	}
	// check the chain at a time the certificate was valid: its last minute, or its first one
	for _, at := range []time.Time{leaf.NotAfter.Add(-time.Minute), leaf.NotBefore.Add(time.Minute)} {
		opts.CurrentTime = at
		if _, err2 := leaf.Verify(opts); err2 == nil {
			return nil
		}
	}
	return err
}

// Fingerprint is the SHA-256 of the CA certificate, carried in join tokens.
func (c *CA) Fingerprint() string {
	h := sha256.Sum256(c.Cert.Raw)
	return hex.EncodeToString(h[:])
}

// FingerprintPEM computes the fingerprint of a PEM certificate.
func FingerprintPEM(p []byte) (string, error) {
	b, _ := pem.Decode(p)
	if b == nil {
		return "", errors.New("bad certificate")
	}
	h := sha256.Sum256(b.Bytes)
	return hex.EncodeToString(h[:]), nil
}

// Pool returns a pool with the CA.
func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.Cert)
	return p
}

// NodeName is the certificate name of a node.
func NodeName(id int64) string { return "node-" + big.NewInt(id).String() }

// SignNode signs a node's certificate request for 2 years (at joining, and to renew it before
// it ends). addrs go into the certificate too.
func (c *CA) SignNode(csrPEM []byte, id int64, addrs []string) ([]byte, time.Time, string, error) {
	b, _ := pem.Decode(csrPEM)
	if b == nil {
		return nil, time.Time{}, "", errors.New("bad certificate request")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, time.Time{}, "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, time.Time{}, "", err
	}
	exp := time.Now().AddDate(2, 0, 0)
	sn := serial()
	tpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: NodeName(id)},
		DNSNames:     []string{NodeName(id)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     exp,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.Cert, csr.PublicKey, c.Key)
	if err != nil {
		return nil, time.Time{}, "", err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), exp, sn.Text(16), nil
}

// NewNodeKey makes a node key and a certificate request; it returns both as PEM.
func NewNodeKey() (keyPEM, csrPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "udns-node"}}, key)
	if err != nil {
		return nil, nil, err
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// SelfSigned makes a throwaway certificate for the panel before a real one exists.
func SelfSigned(hosts []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: "UDNS"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if h != "" {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
