package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yilmazmurad/renewalinfo"
)

func TestRunHelpAndUnknown(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("no args exit = %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("help exit = %d", code)
	}
	if !strings.Contains(stdout.String(), "renewalinfo check") {
		t.Fatalf("help output = %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown exit = %d", code)
	}
}

func TestCertIDCommand(t *testing.T) {
	cert, key := mustIssuedCert(t, big.NewInt(0x87654321), true)
	path := writePEM(t, cert, nil)

	var stdout, stderr bytes.Buffer
	if code := run([]string{"certid", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("certid exit = %d stderr=%s", code, stderr.String())
	}
	parsed, err := x509.ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	want, err := renewalinfo.CertID(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(stdout.String()) != want {
		t.Fatalf("certid = %q, want %q", stdout.String(), want)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"certid"}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing arg exit = %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"certid", filepath.Join(t.TempDir(), "missing.pem")}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing file exit = %d", code)
	}

	noAKI, _ := mustIssuedCert(t, big.NewInt(2), false)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"certid", writePEM(t, noAKI, nil)}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing AKI exit = %d", code)
	}

	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"certid", bad}, &stdout, &stderr); code != 2 {
		t.Fatalf("bad pem exit = %d", code)
	}

	_ = key
}

func TestCheckCommand(t *testing.T) {
	leafDER, _ := mustIssuedCert(t, big.NewInt(0x87654321), true)
	issuerDER, _ := mustIssuedCert(t, big.NewInt(99), true)
	path := writePEM(t, leafDER, issuerDER)
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	id, err := renewalinfo.CertID(leaf)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	futureStart := now.Add(48 * time.Hour).Format(time.RFC3339)
	futureEnd := now.Add(72 * time.Hour).Format(time.RFC3339)
	pastStart := now.Add(-48 * time.Hour).Format(time.RFC3339)
	pastEnd := now.Add(-24 * time.Hour).Format(time.RFC3339)

	mux := http.NewServeMux()
	var directoryURL string
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"renewalInfo":"`+directoryURL+`/renewal-info"}`)
	})
	mux.HandleFunc("/renewal-info/"+id, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		io.WriteString(w, `{
			"suggestedWindow":{"start":"`+futureStart+`","end":"`+futureEnd+`"},
			"explanationURL":"https://acme.example/docs/ari"
		}`)
	})
	mux.HandleFunc("/renew-now", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"renewalInfo":"`+directoryURL+`/past"}`)
	})
	mux.HandleFunc("/past/"+id, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		io.WriteString(w, `{"suggestedWindow":{"start":"`+pastStart+`","end":"`+pastEnd+`"}}`)
	})
	mux.HandleFunc("/no-ari", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"newNonce":"https://example/nonce"}`)
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"renewalInfo":"`+directoryURL+`/absent"}`)
	})
	mux.HandleFunc("/absent/"+id, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	directoryURL = srv.URL

	var stdout, stderr bytes.Buffer
	code := run([]string{"check", "--directory", srv.URL + "/directory", path}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("wait check exit = %d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	out := stdout.String()
	for _, want := range []string{"CertID: " + id, "Window start:", "(UTC)", "Explanation:", "Action: wait"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"check", "--directory", srv.URL + "/directory", "--json", path}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("json check exit = %d stderr=%s", code, stderr.String())
	}
	var report checkReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("json: %v\n%s", err, stdout.String())
	}
	if report.CertID != id || report.RenewNow {
		t.Fatalf("json report = %+v", report)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"check", "--directory", srv.URL + "/renew-now", path}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("renew-now exit = %d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "Action: renew now") {
		t.Fatalf("renew-now output = %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"check", "--directory", srv.URL + "/no-ari", path}, &stdout, &stderr)
	if code != 0 && code != 1 {
		t.Fatalf("fallback exit = %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "fallback") {
		t.Fatalf("fallback output = %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"check", "--directory", srv.URL + "/missing", path}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("404 exit = %d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check"}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing target exit = %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check", "--directory", srv.URL + "/directory", filepath.Join(t.TempDir(), "nope.pem")}, &stdout, &stderr); code != 2 {
		t.Fatalf("missing host/file exit = %d", code)
	}
}

func TestCheckLiveTLS(t *testing.T) {
	leafDER, key := mustIssuedCert(t, big.NewInt(42), true)
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	id, err := renewalinfo.CertID(leaf)
	if err != nil {
		t.Fatal(err)
	}

	tlsCert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	now := time.Now().UTC()
	var directoryURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"renewalInfo":"`+directoryURL+`/renewal-info"}`)
	})
	mux.HandleFunc("/renewal-info/"+id, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		io.WriteString(w, `{"suggestedWindow":{"start":"`+now.Add(24*time.Hour).Format(time.RFC3339)+`","end":"`+now.Add(48*time.Hour).Format(time.RFC3339)+`"}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	directoryURL = srv.URL

	var stdout, stderr bytes.Buffer
	code := run([]string{"check", "--directory", srv.URL + "/directory", ln.Addr().String()}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("tls check exit = %d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "CertID: "+id) {
		t.Fatalf("tls output = %s", stdout.String())
	}
}

func TestSplitHostPortAndPEM(t *testing.T) {
	hostport, name, err := splitHostPort("example.com:8443")
	if err != nil || hostport != "example.com:8443" || name != "example.com" {
		t.Fatalf("split host:port = %s %s %v", hostport, name, err)
	}
	hostport, name, err = splitHostPort("example.com")
	if err != nil || hostport != "example.com:443" || name != "example.com" {
		t.Fatalf("split host = %s %s %v", hostport, name, err)
	}
	if _, _, err := splitHostPort(""); err == nil {
		t.Fatal("empty host succeeded")
	}
	if _, _, err := splitHostPort("missing/path.pem"); err == nil {
		t.Fatal("missing path succeeded")
	}

	if _, err := parseLeafPEM([]byte("-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n")); err == nil {
		t.Fatal("non-certificate PEM succeeded")
	}
}

func mustIssuedCert(t *testing.T, serial *big.Int, withAKI bool) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "cli.example"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	if withAKI {
		tmpl.AuthorityKeyId = []byte{0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func writePEM(t *testing.T, leaf, issuer []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cert.pem")
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: leaf}); err != nil {
		t.Fatal(err)
	}
	if issuer != nil {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: issuer}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
