package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/UDPING/UDNS/internal/pki"
)

// testNode makes a CA and a node 2 with a certificate valid until notAfter.
func testNode(t *testing.T, notAfter time.Time) (*pki.CA, *Server) {
	t.Helper()
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPEM, csrPEM, err := pki.NewNodeKey()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(csrPEM)
	csr, _ := x509.ParseCertificateRequest(b.Bytes)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: pki.NodeName(2)},
		DNSNames:     []string{pki.NodeName(2)},
		NotBefore:    time.Now().Add(-50 * time.Minute), // after the CA's start, as in real use
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, csr.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "node.key"), keyPEM, 0o600)
	os.WriteFile(filepath.Join(dir, "node.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	s := &Server{dir: dir, state: State{ID: 2}, log: slog.New(slog.NewTextHandler(io.Discard, nil)), caPool: ca.Pool()}
	c, err := loadNodeCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.cert.Store(c)
	return ca, s
}

func call(h http.HandlerFunc, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest("POST", "/", bytes.NewReader(b)))
	return rec
}

func TestRenewRoundTrip(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(24*time.Hour))
	old := s.cert.Load().Leaf.SerialNumber

	rec := call(s.newCSR, nil)
	var out struct {
		CSR string `json:"csr"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 || out.CSR == "" {
		t.Fatalf("csr: %d %s", rec.Code, rec.Body)
	}
	// a certificate for another node is refused
	other, _, _, _ := ca.SignNode([]byte(out.CSR), 3, nil)
	if rec := call(s.putCert, map[string]string{"cert": string(other)}); rec.Code == 200 {
		t.Fatal("a certificate for node 3 was installed on node 2")
	}
	cert, exp, serial, err := ca.SignNode([]byte(out.CSR), 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := call(s.putCert, map[string]string{"cert": string(cert)}); rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	now := s.cert.Load().Leaf
	if now.SerialNumber.Cmp(old) == 0 || now.SerialNumber.Text(16) != serial || !now.NotAfter.Equal(exp.Truncate(time.Second)) {
		t.Fatal("the node does not serve the new certificate")
	}
	// it is what the node loads after a restart too, and no renewal files are left
	c, err := loadNodeCert(s.dir)
	if err != nil || c.Leaf.SerialNumber.Text(16) != serial {
		t.Fatalf("after restart: %v", err)
	}
	for _, f := range []string{"node.key.new", "node.crt.new"} {
		if _, err := os.Stat(filepath.Join(s.dir, f)); err == nil {
			t.Fatalf("%s left behind", f)
		}
	}
	// a second certificate with no renewal started is refused
	if rec := call(s.putCert, map[string]string{"cert": string(cert)}); rec.Code == 200 {
		t.Fatal("a certificate was installed with no renewal started")
	}
}

func TestRenewInterruptedAfterKeyRename(t *testing.T) {
	ca, s := testNode(t, time.Now().Add(24*time.Hour))
	rec := call(s.newCSR, nil)
	var out struct {
		CSR string `json:"csr"`
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	cert, _, serial, _ := ca.SignNode([]byte(out.CSR), 2, nil)
	// as if the node stopped between the two renames in putCert
	os.WriteFile(filepath.Join(s.dir, "node.crt.new"), cert, 0o600)
	os.Rename(filepath.Join(s.dir, "node.key.new"), filepath.Join(s.dir, "node.key"))
	c, err := loadNodeCert(s.dir)
	if err != nil || c.Leaf.SerialNumber.Text(16) != serial {
		t.Fatalf("not recovered: %v", err)
	}
}

// serve runs the node API with s's certificate the way Run does.
func serve(t *testing.T, s *Server) (string, int) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/hello", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, Hello{Version: "test"}) })
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.cert.Load(), nil },
		ClientCAs:      s.caPool,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		MinVersion:     tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	p, _ := strconv.Atoi(port)
	return host, p
}

func TestClientChecksSerial(t *testing.T) {
	for _, tc := range []struct {
		name     string
		notAfter time.Time
		accept   bool
		ok       bool
	}{
		{"current", time.Now().Add(24 * time.Hour), true, true},
		{"revoked", time.Now().Add(24 * time.Hour), false, false},
		{"expired but still the latest, so it can be renewed", time.Now().Add(-10 * time.Minute), true, true},
	} {
		ca, s := testNode(t, tc.notAfter)
		host, port := serve(t, s)
		want := s.cert.Load().Leaf.SerialNumber.Text(16)
		c := NewClient(2, host, port, ca, func(serial string) bool { return tc.accept && serial == want })
		_, err := c.Hello(context.Background())
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		if tc.ok && c.Serial() != want {
			t.Errorf("%s: Serial() = %q, want %q", tc.name, c.Serial(), want)
		}
	}
	// a certificate for another node fails even with its serial accepted
	ca, s := testNode(t, time.Now().Add(24*time.Hour))
	host, port := serve(t, s)
	if _, err := NewClient(5, host, port, ca, func(string) bool { return true }).Hello(context.Background()); err == nil {
		t.Error("node 2's certificate was accepted for node 5")
	}
}
